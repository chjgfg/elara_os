"""Independent audit and evidence roundtrip for real Ring3 public HTTPS."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode = True
import https_public_acceptance as acceptance
import tls_provider as provider

ROOT = provider.ROOT


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    return provider.digest(path)


def audit(out: Path, expected_hosts: list[str] | None = None, source_root=ROOT, tool_root=ROOT):
    out = out.resolve()
    require(out.is_relative_to(ROOT/'target') and out.is_dir(), 'formal evidence lives under target')
    full = load(out/'full.json')
    require(full['schema'] == 'elara.https-public-ring3.v1' and
            full['status'] == 'formal_results_complete_pending_independent_verification',
            'formal result awaiting independent verification')
    source = full['source']
    if source_root == ROOT:
        require(source == provider.source_identity(), 'current frozen source census')
    for name, digest in source.items():
        path = (source_root/name).resolve()
        require(path.is_relative_to(source_root.resolve()) and sha(path) == digest,
                'actual source bytes '+name)
    source_sha = hashlib.sha256(json.dumps(source, sort_keys=True).encode()).hexdigest()
    require(full['source'] == source and full['source_sha256'] == source_sha,
            'frozen source identity still matches the current tree')
    require(set(full['tools']) == set(acceptance.TOOLS), 'exact compiler and emulator identities')
    for name, digest in full['tools'].items():
        require(sha(tool_root/name) == digest, 'actual compiler/emulator bytes '+name)
    roots = source_root/'src/user_runtime/sdk/tls/roots/server-auth-roots.bin'
    root_hash = sha(roots)
    require(full['root_store'] == dict(path='src/user_runtime/sdk/tls/roots/server-auth-roots.bin',
            bytes=roots.stat().st_size, sha256=root_hash) and
            root_hash == '76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d',
            'pinned production NSS ServerAuth roots')
    hosts = [row['host'] for row in full['cases']]
    require(len(hosts) == len(set(hosts)) and full['case_count'] == len(hosts) and
            full['public_connections'] == len(hosts), 'unique public endpoint census')
    if expected_hosts is not None:
        require(hosts == expected_hosts, 'exact requested host scope')
    require(all(host in [name for name, _ in acceptance.CASES] for host in hosts),
            'only user-requested public hosts')
    essential = {'kernel.bin', 'net_https.elf', 'unified-irq.raw', 'source.json'}
    essential.update(host+suffix for host in hosts for suffix in
                     ('.json', '-boot.json', '-serial.log'))
    require(essential.issubset(full['files']), 'complete required raw evidence census')
    require(load(out/'source.json') == source, 'original source snapshot')
    with (out/'unified-irq.raw').open('rb') as disk:
        disk.seek(1048576)
        volume = disk.read(full['archive']['bytes'])
    require(hashlib.sha256(volume).hexdigest() == full['archive']['sha256'],
            'actual boot archive digest')
    with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
        names = archive.getnames()
        require(len(names) == len(set(names)), 'boot archive rejects path shadowing')
        root_entry = archive.getmember('etc/tls/server-auth-roots.bin')
        require(root_entry.mode == 0o444 and archive.extractfile(root_entry).read() == roots.read_bytes(),
                'production roots in the actual executed read-only boot volume')
        require(archive.extractfile('lib/net-https').read() == (out/'net_https.elf').read_bytes(),
                'actual executed HTTPS helper bytes')
    require(full['qemu_user_network'] and full['public_https'] and
            full['fixture_time'] and not full['production_time'] and
            full['host_network_configuration_changes'] == 0,
            'explicit public connection and unverified fixture-time boundary')
    for name, record in full['files'].items():
        path = (out/name).resolve()
        require(path.is_relative_to(out) and path.is_file(), 'bounded evidence member '+name)
        require(path.stat().st_size == record['bytes'] and sha(path) == record['sha256'],
                'evidence member bytes and digest '+name)
    rows_by_host = {row['host']: row for row in full['cases']}
    for host in hosts:
        summary = rows_by_host[host]
        row = load(out/(host+'.json'))
        require((host, row['path']) in acceptance.CASES, host+' exact bounded request target')
        require(summary == dict(host=host, path=row['path'], exit_code=row['exit_code'],
                http_status=row['http_status'], curl_status=row['curl_status'],
                stdout_sha256=row['stdout_sha256']), host+' full and case summary agree')
        boot_path = out/(host+'-boot.json')
        boot = load(boot_path)
        stdout = boot['stdout']
        serial = (out/(host+'-serial.log')).read_text(encoding='utf-8')
        require(serial.replace('\r\n', '\n') == stdout.replace('\r\n', '\n'),
                host+' original streaming serial and captured boot agree')
        require(boot['exit_code'] == 33 and row['exit_code'] == 33, host+' expected guest exit')
        require(row['stdout'] == stdout and row['stdout_sha256'] ==
                hashlib.sha256(stdout.encode()).hexdigest(), host+' exact captured serial output')
        require('USER_ACCEPTANCE_OK' in stdout and 'EXTERNAL_DMA_RECLAIM pages=3' in stdout,
                host+' complete Ring3 lifecycle')
        require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion'
                in stdout, host+' explicitly unverified fixture clock')
        names = acceptance.dns_query_names(stdout)
        sni = acceptance.tls_clienthello_sni(stdout)
        require(row['dns_query_names'] == names and host in names, host+' actual guest DNS query')
        require(row['tls_sni'] == sni == host, host+' exact TLS SNI')
        request = acceptance.segment(stdout, 'CURL')
        require(row['http_status'] == 200 and row['curl_status'] == 0 and
                re.search(r'(?im)^HTTP/1[.]1 200(?: |$)', request) and
                re.search(r'(?m)^0$', request), host+' real HTTPS HTTP 200')
        require('net: https error=' not in request, host+' no TLS failure output')
        details = [line for line in request.splitlines()
                   if line.startswith('net: https detail ')]
        require(len(details) == 1, host+' one TLS completion diagnostic')
        detail = {key: int(value) for key, value in
                  re.findall(r'([a-z_]+)=(-?[0-9]+)', details[0])}
        require(all(detail.get(key) == 0 for key in
                    ('result', 'transfer', 'tls', 'system', 'cleanup', 'entropy',
                     'verify_flags', 'live_bytes', 'slot_exhaustions', 'byte_limit_exhaustions',
                     'allocator_failures')), host+' verified and fully reclaimed TLS')
        require(0 < detail.get('peak_bytes', 0) <= 131072, host+' unchanged TLS memory limit')
        command = boot['command']
        require(row['command'] == command, host+' exact executed command')
        require(boot['uart_commands'][:5] == ['echo PUBLIC_CURL_BEGIN',
                'run /bin/curl -i https://'+host+row['path'], 'status',
                'echo PUBLIC_CURL_END', 'echo PUBLIC_HTTPS_END'],
                host+' exact request issued through guest Shell')
        require(command[command.index('-nic')+1] == 'none' and
                command[command.index('-netdev')+1].startswith('user,id=external,') and
                not any('guestfwd' in str(arg).lower() or 'hostfwd' in str(arg).lower()
                        for arg in command), host+' ordinary QEMU user networking')
        require(row['production_roots'] and row['production_roots_sha256'] == root_hash and
                row['fixture_time'] and not row['production_time'] and
                row['windows_network_configuration_changes'] == 0,
                host+' trust and platform boundaries')
    require(json.loads((out/'full.json').read_text(encoding='utf-8')) == full,
            'formal result JSON readback')
    return dict(schema='elara.https-public-ring3-verification.v1',
                status='independent_verification_passed', hosts=hosts,
                public_connections=len(hosts), evidence_files=len(full['files']),
                evidence_bytes=sum(item['bytes'] for item in full['files'].values()),
                source_sha256=source_sha, production_roots_sha256=root_hash,
                fixture_time=True, production_time=False,
                windows_network_configuration_changes=0)


def controls(out, hosts):
    """Reject changed claims in memory without altering original evidence."""
    original_load = load
    full = original_load(out/'full.json')
    cases = [
        ('public-time-overclaim', lambda value: value.update(production_time=True)),
        ('missing-endpoint', lambda value: value['cases'].pop()),
        ('missing-raw-serial', lambda value: value['files'].pop(hosts[0]+'-serial.log')),
        ('changed-source-hash', lambda value: value.update(source_sha256='0'*64)),
        ('wrong-root-pin', lambda value: value['root_store'].update(sha256='0'*64)),
        ('changed-exit-code', lambda value: value['cases'][0].update(exit_code=0)),
    ]
    rejected = []
    for name, mutate in cases:
        changed = copy.deepcopy(full)
        mutate(changed)
        def changed_load(path):
            return changed if path.resolve() == (out/'full.json').resolve() else original_load(path)
        globals()['load'] = changed_load
        try:
            try:
                audit(out, hosts)
            except AssertionError:
                rejected.append(name)
            else:
                raise AssertionError('accepted changed public evidence '+name)
        finally:
            globals()['load'] = original_load
    require(len(rejected) == len(cases), 'all public evidence tampering rejected')
    return rejected


def roundtrip(out: Path, destination: Path, expected_hosts: list[str] | None):
    destination = destination.resolve()
    require(destination.is_relative_to(ROOT/'target') and
            not destination.is_relative_to(out.resolve()) and not destination.exists(),
            'fresh, separate target roundtrip directory')
    result = audit(out, expected_hosts)
    rejected = controls(out, result['hosts'])
    full = load(out/'full.json')
    destination.mkdir(parents=True)
    archive_path = destination/'https-public-evidence.tar.gz'
    paths = {'evidence/'+name: out/name for name in [*full['files'], 'full.json']}
    paths.update({'source/'+name: ROOT/name for name in full['source']})
    paths.update({'tools/'+name: ROOT/name for name in full['tools']})
    manifest = {name: dict(bytes=path.stat().st_size, sha256=sha(path))
                for name, path in paths.items()}
    with tarfile.open(archive_path, 'x:gz') as archive:
        for name in sorted(manifest):
            archive.add(paths[name], arcname=name, recursive=False)
    restored = destination/'restored'
    restored.mkdir()
    with tarfile.open(archive_path, 'r:gz') as archive:
        members = archive.getmembers()
        require(len(members) == len(manifest) and
                len({member.name for member in members}) == len(manifest),
                'exact unique evidence archive member count')
        for member in members:
            relative = Path(member.name)
            require(member.isfile() and not relative.is_absolute() and
                    '..' not in relative.parts and len(relative.parts) >= 2 and
                    relative.parts[0] in ('evidence', 'source', 'tools'), 'safe evidence archive path')
            name = relative.as_posix()
            require(name in manifest and member.size == manifest[name]['bytes'],
                    'archive member matches manifest '+name)
            target = restored/name
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open('xb') as output:
                shutil.copyfileobj(source, output)
            require(target.stat().st_size == manifest[name]['bytes'] and
                    sha(target) == manifest[name]['sha256'], 'roundtrip bytes '+name)
    require(audit(restored/'evidence', expected_hosts, restored/'source', restored/'tools') == result,
            'independent audit of reimported source, tools and evidence')
    result['rejected_tampering'] = rejected
    result['roundtrip'] = dict(archive_bytes=archive_path.stat().st_size,
                               archive_sha256=sha(archive_path),
                               restored_files=len(manifest),
                               restored_bytes=sum(item['bytes'] for item in manifest.values()))
    provider.save(destination/'verification.json', result)
    require(load(destination/'verification.json') == result, 'verification receipt roundtrip')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--roundtrip', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--host', action='append', choices=[name for name, _ in acceptance.CASES],
                        help='expected host scope; repeat to check both requested hosts')
    args = parser.parse_args()
    out = (ROOT/args.out_dir).resolve()
    hosts = args.host if args.host else [name for name, _ in acceptance.CASES]
    verified = roundtrip(out, ROOT/args.roundtrip, hosts)
    receipt = (ROOT/args.receipt).resolve()
    require(receipt.is_relative_to(ROOT/'docs') and not receipt.exists(), 'fresh docs receipt')
    value = dict(schema='elara.https-public-ring3.acceptance.v1', status='milestone_passed',
                 formal_acceptance=True, **{key: verified[key] for key in (
                     'hosts', 'public_connections', 'source_sha256', 'production_roots_sha256',
                     'fixture_time', 'production_time', 'windows_network_configuration_changes',
                     'rejected_tampering', 'roundtrip')})
    provider.save(receipt, value)
    require(load(receipt) == value, 'formal receipt roundtrip')
    print('HTTPS_PUBLIC_EVIDENCE_AUDIT_OK '+json.dumps(verified, ensure_ascii=False),
          flush=True)
