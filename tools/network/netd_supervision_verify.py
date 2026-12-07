"""Read-only netd evidence audit and bounded archive roundtrip; never runs a VM."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode = True
import netd_supervision_acceptance as n

ROOT = n.ROOT
require, sha = n.require, n.sha

def load(path):
    return json.loads(path.read_text(encoding='utf-8'))

def succeeded(record):
    require(record.get('exit', record.get('exit_code')) == 0, 'successful recorded command')

def supervision(record, folder):
    build = load(folder/'build.json')
    require(record['source'] == build['source']['sha256'] and record['kernel'] == build['kernel'], 'boot bound to exact build/source')
    run = record['run']; command = run['command']
    kernel = Path(command[command.index('-kernel')+1])
    n.config.command_guard(command, kernel, n.QEMU)
    require(command[command.index('-m')+1] == '20M' and command[command.index('-smp')+1] == '2', 'unchanged 20M/two-CPU guest')
    require(command[command.index('-cpu')+1] == record['cpu'], 'actual CPU profile')
    require(f"SERVICE_BOOT_EPOCH {record['ordinal']}\n" in run['output'], 'real durable cold/warm epoch')
    mode = 'fxsave-sse' if '-xsave' in record['cpu'] else 'xsave-avx'
    require('CONTEXT_MODE '+mode in run['output'], 'real context feature path')
    n.check(run, record['denied'])
    text = run['output']
    if not record['denied']:
        require(re.search(r'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 ', text), 'zero original network resources after actual wire')
    else:
        # No authorized actor or wire exists here. supervision_done asserts
        # the same zero tuple, then calls the original reset/drain directly;
        # socket_done is an actual-wire gate and must not be faked for denial.
        require('EXTERNAL_NIC_TX' not in text and 'EXTERNAL_NIC_RX' not in text, 'denial never starts a NIC worker')
    require(re.search(r'SERVICE_ACCEPTANCE_OK tasks=0 pages=\d+ fd=0 ipc=0 device=0 timers=0', text), 'zero original service resources')
    if record['denied']:
        require('NETD_LEASE' not in text and 'NETD_GRANT pid=' not in text, 'denied capability never published')
    else:
        require(text.count('NETD_GRANT pid=') == 5 and text.count('NETD_LEASE generation=') == 5, 'complete original instance observations')
    return run

def audit(out, *, source_root=ROOT):
    full = load(out/'full.json')
    require(full['status'] == 'formal_results_complete_pending_independent_verification', 'producer state never self-certifies independent acceptance')
    require(full['schema'] == 'elara.netd-supervision.v1', 'schema')
    require(full['supervision_boots'] == 8 and full['regression_boots'] == 6, 'complete applicable matrix')
    require(full['host_network_configuration_changes'] == full['public_connections'] == 0 and full['private_fixture_only'], 'private guest boundary')
    require(not any(full[k] for k in ['tls_verified','long_run_verified','lease_persistence_verified']), 'unverified scopes stay explicit')
    entries = full['source']['entries']
    for name, digest in entries.items():
        require(sha(source_root/name) == digest, 'frozen source '+name)
    encoded = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    require(hashlib.sha256(encoded).hexdigest() == full['source']['sha256'], 'source manifest self-consistency')
    for name, digest in full['files'].items():
        require(sha(out/name) == digest, 'raw evidence hash '+name)
    native = load(out/'native/native.json')
    dependency = native['dependency']
    require(sha(source_root/dependency['path']) == dependency['sha256'], 'actual locked protocol dependency')
    require(native['source'] == full['source'], 'native freeze')
    for k in ['netd_command','build','listing','run','format','clippy']: succeeded(native[k])
    for value in native['no_std'].values(): succeeded(value)
    require(len(native['no_std']) == 3 and len(set(native['identities'])) == 1368, 'full shared and no_std census')
    require('1368 passed; 0 failed; 0 ignored;' in native['run']['output'], 'shared execution complete')
    netd = load(out/'native/netd/net-service-acceptance.json')
    require(netd['checks'] == 2037 and len(netd['controls']) == 17 and len(netd['supervision_controls']) == 5, 'native checks and production gate census')
    succeeded(netd['native_build']); succeeded(netd['native']); succeeded(netd['freestanding_build'])
    for name, digest in netd['sources'].items(): require(sha(source_root/name) == digest, 'native source '+name)
    for control in netd['controls']+netd['supervision_controls']:
        succeeded(control['build'])
        require(control['failed']['exit'] == 1 and 'NET_SERVICE_NATIVE_FAIL ' in control['failed']['output'], 'compiled control reaches designated assertion')
    require(sha(out/'native/netd/netd.elf') == netd['elf']['sha256'], 'native actual ELF')
    records = []
    for label, features in [('allowed',['network-netd-supervision']), ('denied',['network-netd-supervision-denied-control'])]:
        folder = out/label; build = load(folder/'build.json')
        require(build['source'] == full['source'] and build['manifest']['features'] == features, 'exact service profile')
        succeeded(build['manifest']['build']); succeeded(build['manifest']['clippy'])
        require(sha(folder/'kernel32.elf') == build['kernel'] and sha(folder/'prog') == build['prog'], 'actual kernel and pressure ELF')
        for name,digest in build['images'].items(): require(sha(folder/name) == digest, 'actual boot ELF '+name)
        paths = sorted(out.glob(label+'-*.json'))
        if label == 'allowed': paths += sorted(out.glob('untrusted-*.json'))
        require(len(paths) == (6 if label == 'allowed' else 2), 'exact build boot count')
        for path in paths:
            record = load(path); supervision(record, folder); records.append(record)
            prefix = 'untrusted-' if path.name.startswith('untrusted-') else 'services-'
            raw = folder/(prefix+record['cpu'].replace(',','_')+'.raw')
            with raw.open('rb') as disk:
                disk.seek(1048576); volume = disk.read(record['volume']['bytes'])
            require(hashlib.sha256(volume).hexdigest() == record['volume']['sha256'], 'actual unchanged boot archive')
            with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
                require(sha(folder/'netd') == hashlib.sha256(archive.extractfile('bin/netd').read()).hexdigest(), 'executed actual netd image')
                definitions = archive.extractfile('etc/services').read().decode()
                require(('UNTRUSTED=1' in definitions) == path.name.startswith('untrusted-'), 'actual untrusted-definition control')
                require(archive.extractfile('etc/init.commands').read().decode() == n.commands(record['denied']), 'actual original init commands')
    require(sorted((r['denied'],r['cpu'],r['ordinal']) for r in records) == sorted([(False,c,o) for c in ['max','max,-avx,-avx2,-xsave'] for o in [1,2]]+[(True,'max',o) for o in [1,2]]*2), 'exact supervision matrix identities')
    for name in ['baremetal.json','baremetal-sse.json']:
        r = load(out/'regressions/default'/name)
        require(r['source'] == full['source'] and r['image_sha256'] == sha(out/'regressions/default/kernel32.elf'), 'default actual source/kernel')
        for key,marker in [('result','DATA_CREATED'),('reboot','DATA_RETAINED')]:
            run = r[key]; require(run['exit_code'] == 33 and marker in run['stdout'], 'default cold/warm result')
            require(re.findall(r'^PASS (\S+)',run['stdout'],re.M) == r['scenarios'] and 'USER_ACCEPTANCE_OK' in run['stdout'], 'all original default scenarios')
            require('CONTEXT_MODE '+r['context'] in run['stdout'], 'default actual context branch')
        require(len(r['scenarios']) == 19 and 'ring3_physical_exhaustion_oom_stop_offcpu_retry' in r['scenarios'], 'default OOM and full original scenario census')
    for name in ['default','config']:
        b = load(out/'regressions'/name/'build.json') if name == 'default' else load(out/'regressions/config/regression.json')['build']
        require(b['source'] == full['source'], 'regression build same freeze')
        succeeded(b['build']); succeeded(b['clippy'])
    r = load(out/'regressions/config/regression.json')
    require(r['source'] == full['source'] and len(r['runs']) == 2, 'config freeze and cold/warm pair')
    require(r['build']['artifact']['sha256'] == sha(out/'regressions/config/kernel32.elf'), 'config actual kernel')
    for ordinal,run in enumerate(r['runs'],1):
        command = run['command']; kernel = Path(command[command.index('-kernel')+1])
        n.config.check_run(run,False,ordinal,kernel,n.QEMU,r['uart_commands'])
        observation = load(out/f'regressions/config/observation-{ordinal}.json')
        n.config.observation_guard(observation,run,observation['identity'])
    return dict(source=full['source']['sha256'], supervision_boots=8, regression_boots=6, native_checks=2037, production_controls=22, shared_tests=1368, no_std=3)

def controls(out):
    original = load(out/'allowed-max-1.json'); folder = out/'allowed'; rejected = []
    for name,old,new in [('missing-grant','NETD_GRANT pid=','REMOVED_GRANT pid='),('wrong-epoch','SERVICE_BOOT_EPOCH 1','SERVICE_BOOT_EPOCH 9'),('missing-oom','PASS ring3_physical_exhaustion_oom_stop_offcpu_retry','OMITTED'),('missing-dma','EXTERNAL_DMA_RECLAIM pages=3','EXTERNAL_DMA_RECLAIM pages=0'),('missing-lease','NETD_LEASE generation=','REMOVED_LEASE generation='),('wrong-cpu','CONTEXT_MODE xsave-avx','CONTEXT_MODE fxsave-sse')]:
        changed = copy.deepcopy(original); require(old in changed['run']['output'],'mutation target exists')
        changed['run']['output'] = changed['run']['output'].replace(old,new,1)
        try: supervision(changed,folder)
        except AssertionError: rejected.append(name)
        else: raise AssertionError('accepted altered evidence '+name)
    return rejected

def roundtrip(out, destination):
    require(not destination.exists(), 'new roundtrip directory')
    destination.mkdir(parents=True)
    full = load(out/'full.json')
    files = {('source/'+name): ROOT/name for name in full['source']['entries']}
    dependency = load(out/'native/native.json')['dependency']['path']
    files['source/'+dependency] = ROOT/dependency
    # Original independent config observer reads this frozen historical contract.
    files['source/docs/network-shell-acceptance-2026-12-02.json'] = ROOT/'docs/network-shell-acceptance-2026-12-02.json'
    files['source/src/user_runtime/apps/net_service/README.md'] = ROOT/'src/user_runtime/apps/net_service/README.md'
    for path in out.rglob('*'):
        if path.is_file() and 'compiler-temp' not in path.parts and path.suffix not in ['.exe','.rlib']:
            files['evidence/'+path.relative_to(out).as_posix()] = path
    manifest = {name:dict(bytes=p.stat().st_size,sha256=sha(p)) for name,p in files.items()}
    archive_path = destination/'evidence.tar.gz'
    with tarfile.open(archive_path,'x:gz') as archive:
        for name,p in sorted(files.items()): archive.add(p,arcname=name,recursive=False)
    restored = destination/'restored'; restored.mkdir()
    with tarfile.open(archive_path,'r:gz') as archive:
        require(len(archive.getmembers()) == len(files), 'archive exact census')
        for member in archive.getmembers():
            require(member.isfile() and member.name in manifest and (restored/member.name).resolve().is_relative_to(restored), 'bounded regular member')
            data = archive.extractfile(member).read(); expected = manifest[member.name]
            require(len(data) == expected['bytes'] and hashlib.sha256(data).hexdigest() == expected['sha256'], 'reimported exact member')
            p = restored/member.name; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(data)
    result = audit(restored/'evidence',source_root=restored/'source')
    n.save(destination/'roundtrip.json',dict(archive_sha256=sha(archive_path),members=manifest,reimported_audit=result))
    return dict(archive_sha256=sha(archive_path),members=len(manifest),bytes=archive_path.stat().st_size)

def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--out-dir',type=Path,required=True); p.add_argument('--roundtrip',type=Path)
    args = p.parse_args(); out = (ROOT/args.out_dir).resolve()
    require(out.is_relative_to(ROOT/'target'), 'target evidence only')
    result = audit(out); result['rejected_tampering'] = controls(out)
    if args.roundtrip:
        destination = (ROOT/args.roundtrip).resolve(); require(destination.is_relative_to(ROOT/'target') and not destination.is_relative_to(out), 'separate bounded roundtrip destination')
        result['roundtrip'] = roundtrip(out,destination)
        n.save(destination/'verification.json',result)
    print('NETD_EVIDENCE_AUDIT_OK',json.dumps(result),flush=True)

if __name__ == '__main__': main()
