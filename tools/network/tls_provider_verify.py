"""Read-only independent provider evidence audit and bounded export/reimport."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]

def require(ok, message):
    if not ok: raise AssertionError(message)

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def load(path): return json.loads(path.read_text(encoding='utf-8'))
def succeeded(value): require(value.get('exit_code', value.get('exit')) == 0, 'recorded command succeeded')

def fixed_vm_command(command):
    value = list(command)
    at = value.index('-chardev')+1
    require(re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=[0-9]+', value[at]),
            'original loopback UART transport')
    # capture_vm allocates a fresh listener for each boot. Its port is not an
    # image/disk/CPU identity; every other argument must remain identical.
    value[at] = 'socket,id=uart,host=127.0.0.1,port=<ephemeral>'
    return value

def scenarios(root):
    tree = ast.parse((root/'tools/user_runtime/acceptance.py').read_text(encoding='utf-8'))
    values = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
              and any(isinstance(x, ast.Name) and x.id == 'SCENARIOS' for x in node.targets)]
    require(len(values) == 1 and len(values[0]) == 19, 'original scenario census')
    return values[0]

def provider_log(run, branch, cpu, original, warm=False):
    text, command = run['stdout'], run['command']
    require(run['exit_code'] == 33, 'guest exit33')
    require(command[command.index('-m')+1] == '20M' and command[command.index('-smp')+1] == '2', 'original guest limits')
    require(command[command.index('-net')+1] == 'none', 'no provider network transport')
    require(command[command.index('-cpu')+1] == cpu, 'actual selected CPU')
    require(not re.search(r'^FAIL(?:\s|$)|TLS_STACK_CLOBBER|ATA_ERROR', text, re.M), 'no guest fault')
    expected = original[:-1]+['ring3_mbedtls_provider_drbg_clienthello_reclaim']+original[-1:]
    require(re.findall(r'^PASS (\S+)', text, re.M) == expected, 'complete original scenario order')
    require('USER_ACCEPTANCE_OK' in text, 'final user acceptance')
    require(('DATA_RETAINED' if warm else 'DATA_CREATED') in text, 'real cold/warm persistent data')
    if warm: require('DATA_CREATED' not in text, 'warm reuses disk')
    mode = 'fxsave-sse' if '-xsave' in cpu else 'xsave-avx'
    require('CONTEXT_MODE '+mode in text, 'actual context branch')
    rows = re.findall(r'^TLS_PROVIDER (version=.*)$', text, re.M)
    require(len(rows) == 1, 'single provider result')
    fields = dict((key, int(value)) for key, value in re.findall(r'([a-z_]+)=([0-9]+)', rows[0]))
    require(fields['version'] == 0x04010200 and fields['error'] == fields['live_bytes'] == 0, 'actual provider and zero live allocations')
    markers = re.findall(r'^TLS_PROVIDER_RING3_RECLAIM_OK reads=([0-9]+) attempts=([0-9]+) words=([0-9]+) physical_free=([0-9]+)$', text, re.M)
    require(len(markers) == 1, 'single reclaim observation')
    reads, attempts, words, free = map(int, markers[0])
    require(free > 0, 'physical pool returned')
    if branch == 'approved':
        require(fields['denied'] == fields['source_error'] == 0, 'approved entropy')
        require(0 < fields['entropy_calls'] <= 4 and fields['seed_bytes'] > 0 and reads > 0 and words >= 6, 'real DRBG entropy')
        require(fields['allocations'] > 0 and 0 < fields['peak_bytes'] <= 131072 and 0 < fields['clienthello_bytes'] <= 4096, 'real provider ClientHello and bounded heap')
    else:
        error = dict(denied=9, unapproved=13, unsupported=38, partial=11)[branch]
        require(fields['denied'] == 1 and fields['source_error'] == error, 'exact entropy failure')
        require(all(fields[k] == 0 for k in ['seed_bytes','allocations','peak_bytes','clienthello_bytes']), 'failure exposes no seed or ClientHello')
        if branch == 'denied': require(reads == attempts == words == 0 and fields['entropy_calls'] == 1, 'denied provider untouched')
        elif branch in ['unapproved','unsupported']: require(reads == 1 and attempts == words == 0, 'source failure before instruction')
        else: require(reads == 1 and attempts > 1 and words == 1, 'real partial source failure')
    return fields

def elf(path):
    raw = path.read_bytes()
    require(raw[:6] == b'\x7fELF\x02\x01' and len(raw) <= 1048576, 'bounded ELF64 little endian')
    kind, machine = struct.unpack_from('<HH', raw, 16)
    require(kind == 2 and machine == 62, 'static x86_64 ET_EXEC')
    start = struct.unpack_from('<Q',raw,32)[0]
    stride, count = struct.unpack_from('<HH',raw,54)
    require(stride == 56 and 0 < count <= 16 and start+count*stride <= len(raw), 'program header bounds')
    executable = False
    for index in range(count):
        kind,flags,offset,address,_,size,memory,alignment = struct.unpack_from('<IIQQQQQQ',raw,start+index*stride)
        require(kind not in [2,3], 'no dynamic section or interpreter')
        if kind == 1:
            require(size <= memory and offset+size <= len(raw) and flags & 3 != 3, 'load segment W^X and bounds')
            executable |= bool(flags & 1)
    require(executable, 'real executable code')

def audit(out, root=ROOT, expected_tests=1385, expected_native_checks=21):
    full = load(out/'full.json')
    require(full['schema'] == 'elara.tls-provider.v1' and full['status'] == 'formal_results_complete_pending_independent_verification', 'producer state')
    require(full['provider_boots'] == 8 and full['regression_boots'] == 6, 'complete matrix')
    require(all(full[k] is False for k in ['authenticated_tls','https','trusted_time','root_certificates']), 'explicit incomplete dependencies')
    require(full['host_network_configuration_changes'] == full['public_connections'] == 0 and full['network_transport'] == 'none', 'no public or host configuration claim')
    entries = full['source']['entries']
    require(len(entries) == full['source']['files'], 'source census')
    require(hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest() == full['source']['sha256'], 'source manifest hash')
    for name,digest in entries.items(): require(sha(root/name) == digest, 'frozen source '+name)
    for name,digest in full['tools'].items(): require(sha(root/name) == digest, 'actual selected tool '+name)
    for name,record in full['files'].items():
        path = (out/name).resolve(); require(path.is_relative_to(out.resolve()), 'bounded evidence member')
        require(path.stat().st_size == record['bytes'] and sha(path) == record['sha256'], 'actual evidence '+name)
    build = load(out/'provider-build.json'); native = load(out/'platform-native.json')
    require(build['objects'] == 110 and sha(out/'probe.elf') == build['elf']['sha256'], 'actual linked provider')
    elf(out/'probe.elf')
    require(sha(out/'upstream.tar.bz2') == '392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126', 'official pinned source bytes')
    succeeded(build['link']); succeeded(build['archive']); succeeded(native['build']); succeeded(native['run'])
    for name,digest in native['source_sha256'].items():
        require(entries['src/user_runtime/sdk/tls/'+name] == digest, 'native platform source freeze')
    require('TLS_PLATFORM_NATIVE_OK cases='+str(expected_native_checks)+' transport=modeled_only' in native['run']['output'], 'native boundary cases')
    require([c['name'] for c in native['controls']] == ['owner','completion_deadline','identity','call_limit','free_zeroize','arena_overlap'], 'exact necessity controls')
    for control in native['controls']:
        succeeded(control['build'])
        require(control['run']['exit_code'] == 97 and 'TLS_BOUNDARY_RED' in control['run']['output'], 'designated compiled business failure')
    for name,digest in build['source_sha256'].items(): require(entries[name] == digest, 'build freeze')
    n = load(out/'native/native.json')
    require(sha(root/n['dependency']['path']) == n['dependency']['sha256'], 'locked native dependency')
    for key in ['compile','listing','run','format','clippy']: succeeded(n[key])
    require(len(n['no_std']) == 4 and len(n['identities']) == len(set(n['identities'])) == expected_tests, 'native roster')
    for record in n['no_std'].values(): succeeded(record)
    require(str(expected_tests)+' passed; 0 failed; 0 ignored;' in n['run']['output'], 'native tests executed')
    original = scenarios(root); total = 0
    require(full['profiles'] == [['approved-avx','approved','max',2],['approved-sse','approved','max,-avx,-avx2,-xsave',2],['denied','denied','max',1],['unapproved','unapproved','max',1],['unsupported','unsupported','max',1],['partial','partial','max',1]], 'exact profiles')
    for name,branch,cpu,repeats in full['profiles']:
        folder = out/name; d = load(folder/'development.json'); b = load(folder/'kernel-build.json')
        require(d['cpu'] == ('max,rdseed=off' if branch == 'unsupported' else cpu) and d['repeats'] == repeats, 'recorded actual profile')
        require(sha(folder/'kernel.bin') == d['kernel_sha256'] == b['artifact']['sha256'], 'raw kernel identity, not ELF hash')
        require(sha(folder/'probe.elf') == d['elf_sha256'] == sha(out/'probe.elf'), 'executed provider identity')
        require(d['source_sha256'] == b['source'], 'same build/boot source')
        for path,digest in d['source_sha256'].items(): require(entries[path] == digest, 'guest freeze')
        succeeded(b['build']); succeeded(b['clippy'])
        first = load(folder/'boot.json')
        for ordinal in range(1,repeats+1):
            run = first if ordinal == 1 else load(folder/'boot-2.json')
            provider_log(run,branch,d['cpu'],original,ordinal == 2); total += 1
            if ordinal == 2: require(fixed_vm_command(run['command']) == fixed_vm_command(first['command']), 'same image/disk warm reboot')
        with (folder/'unified-irq.raw').open('rb') as disk:
            disk.seek(1048576); volume = disk.read(d['archive_bytes'])
        require(hashlib.sha256(volume).hexdigest() == d['archive_sha256'], 'actual unchanged boot volume')
        with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
            require(hashlib.sha256(archive.extractfile('bin/tls_provider_probe').read()).hexdigest() == d['elf_sha256'], 'actual archive member executed')
    require(total == 8, 'eight provider boots')
    # Original default and Shell regression records, with their full source/ELF identities.
    for name in ['baremetal.json','baremetal-sse.json']:
        value = load(out/'regressions/default'/name)
        for path,digest in value['source']['entries'].items(): require(entries[path] == digest, 'default regression source')
        require(value['image_sha256'] == sha(out/'regressions/default/kernel32.elf'), 'default kernel bytes')
        for key,warm in [('result',False),('reboot',True)]:
            run=value[key]; require(run['exit_code'] == 33 and re.findall(r'^PASS (\S+)',run['stdout'],re.M) == original, 'complete default scenarios')
            require(('DATA_RETAINED' if warm else 'DATA_CREATED') in run['stdout'] and 'USER_ACCEPTANCE_OK' in run['stdout'], 'default cold/warm')
            require('CONTEXT_MODE '+value['context'] in run['stdout'] and not re.search(r'^FAIL(?:\s|$)|ATA_ERROR',run['stdout'],re.M), 'default context and fault gate')
    config = load(out/'regressions/config/regression.json')
    require(len(config['runs']) == 2, 'network Shell cold/warm')
    for group in ['default','config']:
        b = load(out/'regressions/default/build.json') if group == 'default' else config['build']
        for path,digest in b['source']['entries'].items(): require(entries[path] == digest, 'regression build freeze')
        succeeded(b['build']); succeeded(b['clippy'])
    import config_ring3_acceptance as original_config
    for ordinal,run in enumerate(config['runs'],1):
        kernel=Path(run['command'][run['command'].index('-kernel')+1])
        qemu=Path(run['command'][0])
        original_config.check_run(run,False,ordinal,kernel,qemu,config['uart_commands'])
        observation=load(out/f'regressions/config/observation-{ordinal}.json')
        original_config.observation_guard(observation,run,observation['identity'])
        require(observation['identity']['kernel_sha256'] == sha(out/'regressions/config/kernel32.elf'), 'network Shell observed exact kernel')
    return dict(source=full['source']['sha256'], provider_boots=8, regression_boots=6,
                shared_tests=expected_tests, native_checks=expected_native_checks, production_controls=6, no_std=4)

def controls(out,root=ROOT):
    original = scenarios(root); record = load(out/'approved-avx/boot.json'); rejected=[]
    hello = re.findall(r'clienthello_bytes=([0-9]+)',record['stdout'])
    require(len(hello)==1 and int(hello[0])>0,'actual positive ClientHello tamper target')
    for name,old,new in [('missing-hello','clienthello_bytes='+hello[0],'clienthello_bytes=0'),('wrong-source','source_error=0','source_error=13'),('leaked-heap','live_bytes=0','live_bytes=1'),('missing-oom','PASS ring3_physical_exhaustion_oom_stop_offcpu_retry','OMITTED'),('wrong-context','CONTEXT_MODE xsave-avx','CONTEXT_MODE fxsave-sse'),('missing-reclaim','TLS_PROVIDER_RING3_RECLAIM_OK','OMITTED_RECLAIM')]:
        changed=copy.deepcopy(record); require(old in changed['stdout'], 'tamper target '+name)
        changed['stdout']=changed['stdout'].replace(old,new,1)
        try: provider_log(changed,'approved','max',original)
        except AssertionError: rejected.append(name)
        else: raise AssertionError('accepted altered evidence '+name)
    warm=load(out/'approved-avx/boot-2.json')
    require(fixed_vm_command(record['command']) == fixed_vm_command(warm['command']),
            'unmodified warm command accepted')
    for flag in ['-kernel','-drive','-cpu','-m','-smp']:
        changed=list(warm['command']);at=changed.index(flag)+1;changed[at]+='changed'
        require(fixed_vm_command(record['command']) != fixed_vm_command(changed),
                'warm identity alteration rejected '+flag)
        rejected.append('warm'+flag)
    changed=list(warm['command']);at=changed.index('-chardev')+1
    changed[at]=changed[at].replace('127.0.0.1','0.0.0.0')
    try: fixed_vm_command(changed)
    except AssertionError: rejected.append('foreign-uart')
    else: raise AssertionError('accepted non-loopback UART')
    return rejected

def roundtrip(out,destination,auditor=audit,source_root=ROOT):
    require(not destination.exists(), 'fresh roundtrip directory'); destination.mkdir(parents=True)
    full=load(out/'full.json')
    files={'source/'+name:source_root/name for name in full['source']['entries']}
    dependency=load(out/'native/native.json')['dependency']['path']; files['source/'+dependency]=source_root/dependency
    for name in full['tools']: files['source/'+name]=source_root/name
    files.update({'evidence/'+name:out/name for name in full['files']})
    files['evidence/full.json']=out/'full.json'
    manifest={name:dict(bytes=p.stat().st_size,sha256=sha(p)) for name,p in files.items()}
    archive_path=destination/'evidence.tar.gz'
    with tarfile.open(archive_path,'x:gz') as archive:
        for name,path in sorted(files.items()): archive.add(path,arcname=name,recursive=False)
    restored=destination/'restored'; restored.mkdir()
    with tarfile.open(archive_path,'r:gz') as archive:
        members=archive.getmembers(); require(len(members)==len(files) and len(set(m.name for m in members))==len(files), 'exact archive census')
        for member in members:
            require(member.isfile() and member.name in manifest and (restored/member.name).resolve().is_relative_to(restored), 'bounded regular member')
            data=archive.extractfile(member).read(); expected=manifest[member.name]
            require(len(data)==expected['bytes'] and hashlib.sha256(data).hexdigest()==expected['sha256'], 'reimported exact bytes')
            path=restored/member.name; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(data)
    result=auditor(restored/'evidence',restored/'source')
    receipt=dict(archive_sha256=sha(archive_path),members=manifest,reimported_audit=result)
    (destination/'roundtrip.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    require(load(destination/'roundtrip.json')==receipt, 'roundtrip receipt')
    return dict(archive_sha256=sha(archive_path),members=len(manifest),bytes=archive_path.stat().st_size)

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--out-dir',type=Path,required=True);p.add_argument('--roundtrip',type=Path)
    args=p.parse_args();out=(ROOT/args.out_dir).resolve();require(out.is_relative_to(ROOT/'target'),'target evidence only')
    result=audit(out);result['rejected_tampering']=controls(out)
    if args.roundtrip:
        destination=(ROOT/args.roundtrip).resolve();require(destination.is_relative_to(ROOT/'target') and not destination.is_relative_to(out),'separate target roundtrip')
        result['roundtrip']=roundtrip(out,destination)
        (destination/'verification.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('TLS_PROVIDER_EVIDENCE_AUDIT_OK '+json.dumps(result,ensure_ascii=False),flush=True)

if __name__=='__main__': main()

