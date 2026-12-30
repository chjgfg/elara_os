"""Development-only real DHCP -> pinned Roughtime -> HTTPS guest probe.

No Windows configuration or clock writes. Existing build cache and original
Runtime/guest/volume/HTTPS tools are reused. Not a formal acceptance receipt.
"""
from __future__ import annotations
import argparse
import io
import re
from pathlib import Path
import sys
import tarfile
sys.dont_write_bytecode = True
import build_cache
import compiler_memory
import https_helper as helper
import https_lifecycle as lifecycle
import https_public_acceptance as public
import https_shell as https
import https_link_recovery as link
import netd_renewal_wire as wire
import shell_acceptance as shell
import tls_provider as provider

ROOT = provider.ROOT

def check(boot, host, epoch, expected_hint=None):
    def dhcp(window):
        events=[dict(direction=d,hex=h) for d,h in wire.FRAME.findall(window)]
        rows=link.dhcp_messages(events)
        provider.require([r['kind'] for r in rows] == [1,2,3,5], 'fresh complete DORA')
        discover,offer,request,ack=rows
        provider.require(len({r['xid'] for r in rows}) == 1, 'one current exchange identity')
        provider.require(discover['ciaddr'] == bytes(4) and 54 not in discover['options']
            and discover['options'].get(50) == expected_hint, 'only exact historical DISCOVER preference')
        provider.require(request['options'][50] == offer['yiaddr'] == ack['yiaddr']
            and request['options'][54] == offer['options'][54] == ack['options'][54], 'fresh selected OFFER/ACK')
        frames=[(e['direction'],bytes.fromhex(e['hex'])) for e in events]
        ack_at=next(i for i,(d,f) in enumerate(frames) if d=='RX' and f[12:14]==b'\x08\x00'
            and f[34:38]==b'\x00C\x00D' and wire.dhcp(wire.packet(f)['payload'],d)['kind']==5)
        provider.require(any(i>ack_at and d=='TX' and f[12:14]==b'\x08\x06'
            and f[28:32]==bytes(4) and f[38:42]==ack['yiaddr'] for i,(d,f) in enumerate(frames)),
            'new ACK then original ARP conflict probe')
        return dict(xid=discover['xid'],messages=4,hint=expected_hint.hex() if expected_hint else None)
    result=lifecycle.check(boot,host,epoch,dhcp_check=dhcp)
    raw=boot['stdout']
    provider.require('TLS_TIME_SOURCE source=none quality=uninitialized policy=roughtime-pinned rtc_reads=0 rtc_writes=0' in raw,
        'no RTC initialization or approval')
    provider.require(raw.count('AUTHENTICATED_TIME_INSTALLED ')==1 and raw.count('AUTHENTICATED_TIME_RING3_OK ')==1,
        'exactly one verified time installation')
    provider.require('fixture_operator_assertion' not in raw, 'no fixture time authority')
    return result

def build(out, controls=False, control=None, *, default_boot=False):
    app = shell.users(https.QEMU, provider.ZIG)
    app.snapshot = lifecycle.source
    build_cache.wrap_guest_capture(app, provider.CACHE)
    features=['network-authenticated-time']
    if default_boot: features.append('network-default-boot')
    if control == 'entropy': features.append('network-cli-entropy-unapproved-control')
    if control == 'expired': features.append('network-authenticated-time-short-lease-control')
    kernel = app.build_kernel(output=out, features=features)
    https.cli_images(out)
    provider.save(out/'helper-build.json', helper.build(out, diagnostics=True))
    sdk = provider.SDK
    sources = [ROOT/'src/service_manager/init.c', sdk/'net/dns_config/mod.c',
        sdk/'net/dns_config/binding.c', sdk/'net/dns/mod.c', sdk/'net/resolver/mod.c',
        sdk/'net/nss/mod.c', sdk/'net/nss/selected/mod.c', sdk/'net/dns_config/resolver/mod.c',
        sdk/'net/client/mod.c', sdk/'net/http/mod.c']
    for path in sources: provider.require(path.is_file(), 'actual init source '+str(path))
    defines = ['-DEL_NET_AUTHENTICATED_TIME=1']
    if default_boot: defines.append('-DEL_NET_DEFAULT_BOOT=1')
    if controls: defines.append('-DEL_NET_AUTHENTICATED_TIME_CONTROLS=1')
    if control == 'timeout': defines.append('-DEL_NET_AUTHENTICATED_TIME_TIMEOUT=1')
    init = app.capture([*compiler_memory.flags(provider.ZIG), *defines,
        *lifecycle.init_flags(out), sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
        *sources, '-o', out/'users/init'])
    provider.save(out/'init-build.json', init)
    if default_boot:
        import manual_config_apply_build as manual_build
        import manual_config_request_cli_acceptance as request_cli
        netd = manual_build.build(out/'users', provider.ZIG, app.capture)
        cli_link, cli_audit = request_cli.build(out/'users', provider.ZIG, app.capture)
        provider.save(out/'manual-cli-build.json', dict(link=cli_link, elf=cli_audit))
    else:
        netd = app.capture([*compiler_memory.flags(provider.ZIG),
            *(['-DEL_NETD_MANUAL_CONFIG=1', '-Wl,--version-script=' + str(ROOT/'src/script/contract/shell-exports.ld')]
              if default_boot else []), sdk/'start.S', sdk/'runtime.c',
            sdk/'threads.c', sdk/'thread.S', sdk/'net/dhcp/mod.c',
            *([sdk/'net/manual_config/mod.c'] if default_boot else []),
            ROOT/'src/user_runtime/apps/net_service/policy.c', ROOT/'src/user_runtime/apps/net_service/mod.c',
            '-o', out/'users/netd'])
    provider.save(out/'netd-build.json', netd)
    disk, _ = public.add_https_volume(app, out, public.PRODUCTION_ROOTS.read_bytes())
    lifecycle.lifecycle_volume(app, out, disk)
    # Add the explicit trusted-time command between network readiness and TLS.
    old = disk.read_bytes()[1048576:2097152]
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(old)) as original, tarfile.open(
            fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as target:
        for member in original.getmembers():
            data = original.extractfile(member).read() if member.isfile() else None
            if member.name == 'etc/init.commands':
                provider.require(data.count(b'network-ready\nnetwork-shell\n') == 1, 'one startup command')
                data = data.replace(b'network-ready\nnetwork-shell\n', b'network-ready\nnetwork-time\nnetwork-shell\n')
                if control == 'entropy':
                    data=data.replace(b'network-time\nnetwork-shell\n',b'network-time-unavailable\nnetwork-time-tls-denied\n')
                elif control == 'expired':
                    data=data.replace(b'network-shell\n',b'network-time-expired\nnetwork-time-tls-denied\n')
                elif control == 'timeout':
                    data=data.replace(b'network-shell\n',b'network-time-tls-denied\n')
                if default_boot:
                    data=b'network-console\nresources\nquit\n'
                member.size = len(data)
            target.addfile(member, io.BytesIO(data) if data is not None else None)
    volume = stream.getvalue()
    provider.require(len(volume) <= 1048576, 'original volume capacity')
    app.boot_trust.audit(volume)
    with disk.open('r+b') as handle:
        handle.seek(1048576); handle.write(volume+bytes(1048576-len(volume)))
    return kernel, disk

def run(out, host, build_only=False, controls=False):
    provider.require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh target output')
    out.mkdir(parents=True)
    frozen = provider.source_identity(); provider.save(out/'source.json', frozen)
    kernel, disk = build(out, controls)
    if build_only:
        provider.save(out/'build-only.json', dict(kernel=str(kernel),disk=str(disk),formal_acceptance=False))
        print('AUTHENTICATED_TIME_BUILD_OK ring3=false', flush=True); return
    app, args = public.command(host, kernel, disk)
    with (out/'boot-serial.log').open('x', encoding='utf-8', newline='') as serial:
        def observe(line): serial.write(line); serial.flush()
        boot = app.capture_vm(args, 33, on_line=observe, timeout=900)
    provider.save(out/'boot.json', boot)
    provider.require('AUTHENTICATED_TIME_RING3_OK' in boot['stdout'], 'real guest signed time')
    provider.require('AUTHENTICATED_TIME_INSTALLED' in boot['stdout'], 'kernel installed verified anchor')
    if controls:
        for marker in ['boundary=passed', 'response=passed', 'installed_replay=denied']:
            provider.require('AUTHENTICATED_TIME_CONTROLS '+marker in boot['stdout'], 'real Ring3 '+marker)
    result = check(boot, host, 1)
    provider.require(provider.source_identity() == frozen, 'unchanged development input')
    provider.save(out/'development.json',dict(result=result,formal_acceptance=False,
        authenticated_time=True,windows_configuration_changes=0))
    print('AUTHENTICATED_TIME_DEVELOPMENT_OK formal_acceptance=false', flush=True)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--host', choices=['www.baidu.com','ping.chinaz.com'], default='www.baidu.com')
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    run(args.out_dir.resolve(), args.host, args.build_only, args.controls)
