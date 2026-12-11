"""Independent Ring3 HTTPS fixture audit and evidence export/reimport."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[2]
CASES = [
    ('allow-tls13', 'allow', '1.3'), ('allow-tls12', 'allow', '1.2'),
    ('wrong-host', 'wrong-host', '1.3'), ('expired-cert', 'expired-cert', '1.3'),
    ('untrusted-root', 'untrusted-root', '1.3'), ('tcp-denied', 'tcp-denied', '1.3'),
    ('time-denied', 'time-denied', '1.3'), ('entropy-denied', 'entropy-denied', '1.3'),
    ('bad-handshake', 'bad-handshake', '1.3'),
]
TOOLS = ['target/platform-tools/qemu-20260811/qemu-system-x86_64.exe',
         'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe']


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def successful(row):
    require(row['exit_code'] == 0, 'actual build/clippy success')


def check_case(folder, name, control, version, source):
    entry = load(folder/'development.json')
    build = load(folder/'kernel-build.json')
    run = entry['run']; text = run['stdout']
    require(entry['source'] == build['source'] == source, name+' source identity')
    require(entry['control'] == control and entry['tls_version'] == version, name+' control identity')
    require(entry['host_network_modified'] is False and entry['public_https'] is False and
            entry['fixture_time'] is True and entry['fixture_root'] is True, name+' fixture boundary')
    require(build['features'] == (['network-https-shell-probe', 'network-https-shell-denied-control']
            if control == 'tcp-denied' else ['network-https-shell-probe', 'network-https-shell-time-denied-control']
            if control == 'time-denied' else ['network-https-shell-probe', 'network-https-shell-entropy-denied-control']
            if control == 'entropy-denied' else ['network-https-shell-probe']), name+' exact kernel features')
    successful(build['build']); successful(build['clippy'])
    require(sha(folder/'kernel.bin') == build['artifact']['sha256'], name+' executed kernel bytes')
    require(sha(folder/'net_https.elf') == entry['elf']['sha256'], name+' executed HTTPS ELF bytes')
    require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in text and
            'PASS ring3_shell_getent_curl_inherited_network' in text, name+' complete Ring3 lifecycle')
    command = run['command']; net = command[command.index('-netdev')+1]
    require('restrict=on' in net and 'guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:' in net, name+' restricted loopback fixture')
    require(command[command.index('-nic')+1] == 'none', name+' no implicit NIC')
    window = text.split('HTTPS_FIXTURE_BEGIN\n',1)[1].split('HTTPS_FIXTURE_END\n',1)[0]
    rows = entry['server_rows']; events = entry['server_events']
    if control == 'allow':
        require(len(rows) == 1 and not entry['server_errors'], name+' completed server HTTP exchange')
        request = bytes.fromhex(rows[0]['request_hex']); response = bytes.fromhex(rows[0]['response_hex'])
        require(rows[0]['tls'] == 'TLSv'+version, name+' negotiated TLS version')
        require(b'GET /robots.txt HTTP/1.1\r\n' in request and
                b'Host: fixture.elara\r\n' in request and
                b'User-Agent: ElaraOS\r\n' in request, name+' actual HTTP request and user agent')
        require(b'HTTP/1.1 200 OK\r\n' in response and b'ELARA_REAL_RING3_TLS_FIXTURE_OK\n' in response and
                'ELARA_REAL_RING3_TLS_FIXTURE_OK' in window and re.search(r'(?m)^0$',window), name+' actual response and CLI status')
        require('tls_handshake_ok version='+rows[0]['tls'] in events, name+' server handshake evidence')
    else:
        require(not rows and 'ELARA_REAL_RING3_TLS_FIXTURE_OK' not in window and re.search(r'(?m)^1$',window), name+' no body and failed CLI status')
        detail = re.search(r'(?m)^net: https detail result=([0-9]+).*?tls=(-?[0-9]+).*?system=(-?[0-9]+).*?verify_flags=([0-9]+)',window)
        if control in ('wrong-host','expired-cert','untrusted-root'):
            expected_flag = {'wrong-host':'4','expired-cert':'1','untrusted-root':'8'}[control]
            require(detail is not None and detail.group(1) == '6' and detail.group(4) == expected_flag, name+' exact certificate rejection')
            require(not any(event.startswith('tls_handshake_ok') for event in events), name+' rejection before TLS completion')
        elif control == 'tcp-denied':
            require(not re.search(r'EXTERNAL_NIC_(TX|RX) hex=',window) and
                    'result=12 transfer=12 tls=0 system=-13' in window and
                    'tcp_sent=0 tcp_received=0' in window, name+' permission denied before TLS with no payload transfer')
            require(not any(event.startswith('tls_handshake_ok') for event in events), name+' denied before TLS handshake')
        elif control == 'time-denied':
            require(not re.search(r'EXTERNAL_NIC_(TX|RX) hex=',window) and 'net: https error=13' in window, name+' denied before wire traffic')
        elif control == 'entropy-denied':
            require('result=3 transfer=3' in window and 'entropy=-9' in window and
                    'tcp_sent=0 tcp_received=0' in window and not any(event.startswith('tls_handshake_ok') for event in events),
                    name+' entropy denied before TLS traffic')
        elif control == 'bad-handshake':
            require('malformed_handshake_sent' in events and not any(event.startswith('tls_handshake_ok') for event in events),
                    name+' malformed record rejected before TLS completion')
            require(detail is not None and detail.group(1) != '0' and detail.group(2) != '0', name+' explicit TLS failure')
    disk = folder/'unified-irq.raw'
    with disk.open('rb') as handle:
        handle.seek(1048576); archive_bytes = handle.read(1048576)
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r:') as archive:
        elf = archive.extractfile('lib/net-https').read()
        roots = archive.extractfile('etc/tls/server-auth-roots.bin').read()
    require(hashlib.sha256(elf).hexdigest() == entry['elf']['sha256'], name+' ELF in actual boot volume')
    require(roots == (folder/'fixture-roots.bin').read_bytes(), name+' fixture root in actual boot volume')
    return dict(control=control,tls_version=version,exit_code=run['exit_code'],
                server_rows=len(rows),http_success=control=='allow')


def audit(out, source_root=ROOT, tool_root=ROOT):
    full = load(out/'full.json'); source = load(out/'source.json')
    require(full['schema']=='elara.https-ring3.v1' and
            full['status']=='formal_results_complete_pending_independent_verification', 'formal schema/status')
    require(full['source']==source and full['source_sha256']==hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(), 'source manifest identity')
    for name,digest in source.items(): require(sha(source_root/name)==digest, 'source bytes '+name)
    for name in TOOLS: require(sha(tool_root/name)==full['tools'][name], 'actual selected tool '+name)
    require(full['case_count']==len(CASES) and len(full['cases'])==len(CASES), 'exact case count')
    require(full['fixture_only'] is True and full['public_https'] is False and full['production_time'] is False and
            full['production_roots'] is False and full['host_network_configuration_changes']==0 and full['public_connections']==0, 'fixture/public boundary')
    for name,record in full['files'].items():
        path=(out/name).resolve(); require(path.is_relative_to(out.resolve()), 'bounded evidence path')
        require(path.stat().st_size==record['bytes'] and sha(path)==record['sha256'], 'evidence file hash '+name)
    results=[]
    for expected,row in zip(CASES,full['cases']):
        name,control,version=expected; require(row['name']==name and row['control']==control and row['tls_version']==version, 'case ordering/identity')
        require(sha(out/name/'development.json')==row['development_sha256'] and
                sha(out/name/'kernel.bin')==row['kernel_sha256'] and sha(out/name/'net_https.elf')==row['elf_sha256'], name+' case digest')
        results.append(check_case(out/name,name,control,version,source))
    return dict(source_sha256=full['source_sha256'],cases=results,case_count=len(results),
                fixture_only=True,public_https=False,production_time=False,production_roots=False)


def roundtrip(out,destination):
    require(not destination.exists(), 'fresh roundtrip target'); destination.mkdir(parents=True)
    full=load(out/'full.json')
    members={'source/'+name:ROOT/name for name in full['source']}
    members.update({'tools/'+name:ROOT/name for name in TOOLS})
    members.update({'evidence/'+name:out/name for name in [*full['files'].keys(),'full.json','source.json']})
    manifest={name:dict(bytes=path.stat().st_size,sha256=sha(path)) for name,path in members.items()}
    package=destination/'evidence.tar.gz'
    with tarfile.open(package,'x:gz') as archive:
        for name,path in sorted(members.items()): archive.add(path,arcname=name,recursive=False)
    restored=destination/'restored'; restored.mkdir()
    with tarfile.open(package,'r:gz') as archive:
        rows=archive.getmembers(); require(len(rows)==len(manifest) and len({r.name for r in rows})==len(manifest), 'archive census')
        for row in rows:
            require(row.isfile() and row.name in manifest and not Path(row.name).is_absolute() and '..' not in Path(row.name).parts, 'safe archive member')
            data=archive.extractfile(row).read(); expected=manifest[row.name]
            require(len(data)==expected['bytes'] and hashlib.sha256(data).hexdigest()==expected['sha256'], 'reimport bytes '+row.name)
            target=restored/row.name; target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(data)
    result=audit(restored/'evidence',restored/'source',restored/'tools')
    receipt=dict(archive_sha256=sha(package),archive_bytes=package.stat().st_size,members=len(manifest),audit=result)
    (destination/'verification.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    require(load(destination/'verification.json')==receipt, 'verification receipt readback')
    return receipt


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True); parser.add_argument('--roundtrip',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args(); out=(ROOT/args.out_dir).resolve(); destination=(ROOT/args.roundtrip).resolve(); receipt=(ROOT/args.receipt).resolve()
    require(out.is_relative_to(ROOT/'target') and destination.is_relative_to(ROOT/'target') and not destination.is_relative_to(out), 'target evidence bounds')
    require(not receipt.exists() and receipt.is_relative_to(ROOT/'docs'), 'fresh docs receipt path')
    result=audit(out); packed=roundtrip(out,destination)
    result.update(roundtrip=dict(archive_sha256=packed['archive_sha256'],archive_bytes=packed['archive_bytes'],members=packed['members']))
    value=dict(schema='elara.https-ring3.acceptance.v1',status='milestone_passed',formal_acceptance=True,
        source_sha256=result['source_sha256'],cases=result['cases'],fixture_only=True,public_https=False,
        production_time=False,production_roots=False,host_network_configuration_changes=0,public_connections=0,
        roundtrip=result['roundtrip'])
    receipt.parent.mkdir(parents=True,exist_ok=True); receipt.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    require(load(receipt)==value, 'formal receipt readback')
    print('HTTPS_RING3_EVIDENCE_AUDIT_OK '+json.dumps(value,ensure_ascii=False),flush=True)
