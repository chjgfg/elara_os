"""Real Ring3 HTTPS checks for the requested public hostnames.

Uses QEMU user networking and the ordinary production ServerAuth roots. The
guest RTC is still an unverified fixture source; this tool never changes host
network configuration and does not claim that the RTC is a trusted clock.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import time
import struct
sys.dont_write_bytecode = True
import tls_provider as provider
import https_shell as https
import https_helper as helper
import shell_acceptance as shell
import shell_nss_ring3_acceptance as nss
import build_cache

ROOT = provider.ROOT
CASES = [('www.baidu.com', '/robots.txt'), ('ping.chinaz.com', '/robots.txt')]
PRODUCTION_ROOTS = ROOT/'src/user_runtime/sdk/tls/roots/server-auth-roots.bin'
TOOLS = ['target/platform-tools/qemu-20260811/qemu-system-x86_64.exe',
         'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe']


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def add_https_volume(app, output, root_bytes):
    path, _ = shell.disk(app, output)
    original = path.read_bytes()[1048576:2097152]
    obsolete = {'lib/net-cli-fixed', 'lib/net-cli-dhcp', 'lib/net-cli-result',
                'lib/net-http', 'lib/net-http-dhcp', 'bin/getent', 'bin/curl'}
    additions = {'lib/net-https': (output/'net_https.elf', 0o111)}
    for name in ['getent', 'curl']:
        additions['bin/'+name] = (output/'users/net_cli_https', 0o111)
    for name in ['fixed', 'dhcp', 'result']:
        additions['lib/net-cli-'+name+'-https'] = (output/'users'/('net_cli_'+name+'_https'), 0o111)
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(original), mode='r:') as old:
        old_members = {member.name: member for member in old.getmembers()}
        require('etc/tls/server-auth-roots.bin' in old_members, 'ordinary image carries production roots')
        observed = old.extractfile(old_members['etc/tls/server-auth-roots.bin']).read()
        require(observed == root_bytes, 'ordinary archive contains exact production roots')
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as new:
            for member in old.getmembers():
                if member.name not in obsolete and member.name not in additions:
                    new.addfile(member, old.extractfile(member) if member.isfile() else None)
            for name, (source, mode) in additions.items():
                payload = source.read_bytes()
                record = tarfile.TarInfo(name); record.size = len(payload); record.mode = mode
                new.addfile(record, io.BytesIO(payload))
    volume = stream.getvalue()
    require(len(volume) <= 1048576, 'unchanged one-MiB boot archive bound')
    with path.open('r+b') as disk:
        disk.seek(1048576); disk.write(volume+bytes(1048576-len(volume)))
    app.boot_trust.audit(volume)
    return path, dict(bytes=len(volume), sha256=hashlib.sha256(volume).hexdigest(),
                      production_roots=True, roots_bytes=len(root_bytes),
                      roots_sha256=hashlib.sha256(root_bytes).hexdigest())


def command(host, kernel, disk):
    args = nss.qemu_args(shell.users(https.QEMU, provider.ZIG), kernel, disk)
    args[args.index('-nic')+1] = 'none'
    args[args.index('-netdev')+1] = (
        'user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,'
        'dhcpstart=10.0.2.15,ipv6=off')
    app = shell.users(https.QEMU, provider.ZIG)
    app.UART_COMMANDS = [
        'echo PUBLIC_CURL_BEGIN', 'run /bin/curl -i https://'+host+'/robots.txt',
        'status', 'echo PUBLIC_CURL_END', 'echo PUBLIC_HTTPS_END', *app.UART_COMMANDS]
    return app, args


def segment(text, marker):
    return text.split('PUBLIC_'+marker+'_BEGIN\n', 1)[1].split('PUBLIC_'+marker+'_END\n', 1)[0]


def frames(text, direction):
    return [bytes.fromhex(value) for value in re.findall(
        r'EXTERNAL_NIC_'+direction+r' hex=([0-9a-fA-F]+)', text)]


def ipv4_payload(frame, protocol):
    if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[23] != protocol:
        return None
    start = 14 + (frame[14] & 15) * 4
    return frame, start


def dns_query_names(text):
    names = []
    for frame in frames(text, 'TX'):
        parsed = ipv4_payload(frame, 17)
        if not parsed:
            continue
        frame, start = parsed
        if len(frame) < start+8 or struct.unpack_from('!H', frame, start+2)[0] != 53:
            continue
        dns = frame[start+8:]
        if len(dns) < 17 or struct.unpack_from('!H', dns, 4)[0] != 1:
            continue
        at = 12; labels = []
        while at < len(dns) and dns[at]:
            size = dns[at]; at += 1
            if size > 63 or at+size > len(dns):
                labels = []; break
            labels.append(dns[at:at+size].decode('ascii', errors='strict').lower()); at += size
        if labels:
            names.append('.'.join(labels))
    return names


def tls_clienthello_sni(text):
    for frame in frames(text, 'TX'):
        parsed = ipv4_payload(frame, 6)
        if not parsed:
            continue
        frame, start = parsed
        if len(frame) < start+20 or struct.unpack_from('!H', frame, start+2)[0] != 443:
            continue
        tcp = frame[start:]
        payload_at = ((tcp[12] >> 4) & 15) * 4
        payload = tcp[payload_at:]
        if len(payload) < 9 or payload[0] != 22 or payload[5] != 1:
            continue
        hello = payload[9:]
        if len(hello) < 35:
            continue
        at = 34; sid = hello[at]; at += 1+sid
        if at+2 > len(hello):
            continue
        suites = struct.unpack_from('!H', hello, at)[0]; at += 2+suites
        if at >= len(hello):
            continue
        compression = hello[at]; at += 1+compression
        if at+2 > len(hello):
            continue
        ext_size = struct.unpack_from('!H', hello, at)[0]; at += 2
        end = min(len(hello), at+ext_size)
        while at+4 <= end:
            kind, size = struct.unpack_from('!HH', hello, at); at += 4
            ext = hello[at:at+size]; at += size
            if kind != 0 or len(ext) < 5:
                continue
            list_size = struct.unpack_from('!H', ext, 0)[0]
            if list_size+2 > len(ext) or ext[2] != 0:
                continue
            name_size = struct.unpack_from('!H', ext, 3)[0]
            if name_size+5 <= len(ext):
                return ext[5:5+name_size].decode('ascii', errors='strict').lower()
    return None


def run(out: Path):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh target evidence directory')
    require(PRODUCTION_ROOTS.is_file(), 'production root-store source exists')
    out.mkdir(parents=True)
    source = provider.source_identity()
    provider.save(out/'source.json', source)
    roots = PRODUCTION_ROOTS.read_bytes()
    root_hash = hashlib.sha256(roots).hexdigest()
    require(root_hash == '76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d',
            'pinned production NSS root store')
    app = shell.users(https.QEMU, provider.ZIG)
    app.snapshot = provider.source_identity
    build_cache.wrap_guest_capture(app, provider.CACHE)
    kernel = app.build_kernel(output=out, features=['network-https-shell-probe'])
    cli_images = https.cli_images(out)
    elf = helper.build(out, diagnostics=True)
    disk, archive = add_https_volume(app, out, roots)
    results = []
    for host, path in CASES:
        guest, args = command(host, kernel, disk)
        guest.UART_COMMANDS[1] = 'run /bin/curl -i https://'+host+path
        start = time.monotonic()
        try:
            with (out/(host+'-serial.log')).open('x', encoding='utf-8', newline='') as serial:
                def observe(line):
                    serial.write(line)
                    serial.flush()
                boot = guest.capture_vm(args, 33, on_line=observe, timeout=900)
        except BaseException as error:
            provider.save(out/(host+'-failed-boot.json'),
                          dict(host=host, command=list(map(str, args)), error=str(error)))
            raise
        elapsed = round(time.monotonic()-start, 3)
        raw = boot['stdout']
        provider.save(out/(host+'-boot.json'), boot)
        dns_names = dns_query_names(raw)
        sni = tls_clienthello_sni(raw)
        require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion' in raw,
                host+' explicit unverified RTC boundary')
        require('USER_ACCEPTANCE_OK' in raw and 'EXTERNAL_DMA_RECLAIM pages=3' in raw,
                host+' original guest lifecycle and resource reclaim')
        request = segment(raw, 'CURL')
        require(host.lower() in dns_names, host+' actual guest DNS wire query')
        require(sni == host.lower(), host+' exact TLS SNI')
        require(re.search(r'(?im)^HTTP/1[.]1 200(?: |$)', request), host+' real HTTPS status 200')
        require(re.search(r'(?m)^0$', request), host+' curl success status')
        require('net: https error=' not in request, host+' verified HTTPS path reported no TLS failure')
        details = [line for line in request.splitlines() if line.startswith('net: https detail ')]
        require(len(details) == 1, host+' exactly one HTTPS completion diagnostic')
        detail = {name: int(value) for name, value in re.findall(r'([a-z_]+)=(-?[0-9]+)', details[0])}
        require(all(detail.get(name) == 0 for name in
                    ('result', 'transfer', 'tls', 'system', 'cleanup', 'entropy',
                     'verify_flags', 'live_bytes', 'slot_exhaustions', 'byte_limit_exhaustions',
                     'allocator_failures')),
                host+' verified TLS path and provider resource limits')
        require(0 < detail.get('peak_bytes', 0) <= 131072, host+' unchanged TLS memory limit')
        require(not any(word in str(boot['command']).lower() for word in ['guestfwd', 'hostfwd']),
                host+' uses QEMU user networking without host forwarding fixture')
        row = dict(host=host, path=path, elapsed_seconds=elapsed, command=boot['command'],
                   exit_code=boot['exit_code'], stdout=raw,
                   stdout_sha256=hashlib.sha256(raw.encode()).hexdigest(),
                   dns_query_names=dns_names, tls_sni=sni, http_status=200, curl_status=0,
                   production_roots=True, production_roots_sha256=root_hash,
                   fixture_time=True, production_time=False,
                   windows_network_configuration_changes=0)
        provider.save(out/(host+'.json'), row)
        results.append(dict(host=host, path=path, exit_code=boot['exit_code'],
                            http_status=200, curl_status=0,
                            stdout_sha256=row['stdout_sha256']))
        require(provider.source_identity() == source, host+' frozen source unchanged')
        print('HTTPS_PUBLIC_CASE_OK host='+host+' status=200 exit='+str(boot['exit_code'])+
              ' production_roots=true production_time=false', flush=True)
    record = dict(schema='elara.https-public-ring3.v1', status='formal_results_complete_pending_independent_verification',
        source=source, source_sha256=hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(),
        root_store=dict(path='src/user_runtime/sdk/tls/roots/server-auth-roots.bin',
                        bytes=len(roots), sha256=root_hash),
        archive=archive, helper=elf, cli_images=cli_images, cases=results, case_count=len(results),
        tools={name: provider.digest(ROOT/name) for name in TOOLS},
        qemu_user_network=True, public_https=True, public_connections=len(results),
        fixture_time=True, production_time=False, host_network_configuration_changes=0)
    files = {p.relative_to(out).as_posix(): dict(bytes=p.stat().st_size, sha256=provider.digest(p))
             for p in sorted(out.rglob('*')) if p.is_file()}
    record['files'] = files
    provider.save(out/'full.json', record)
    require(json.loads((out/'full.json').read_text(encoding='utf-8')) == record, 'formal result roundtrip')
    print('HTTPS_PUBLIC_FORMAL_RESULTS_OK cases='+str(len(results))+
          ' public_connections='+str(len(results))+' production_time=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--host', choices=[host for host, _ in CASES],
                        help='run one named public endpoint; default runs both requested hosts')
    args = parser.parse_args()
    if args.host:
        CASES = [case for case in CASES if case[0] == args.host]
    run((ROOT/args.out_dir).resolve())
