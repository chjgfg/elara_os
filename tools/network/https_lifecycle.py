"""Ring3 DHCP -> applied DNS -> HTTPS -> same-disk reboot development probe.

QEMU user networking only. RTC approval is a fixture assertion; this does not
claim production trusted time or the unimplemented full recovery matrix.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode = True
import build_cache
import compiler_memory
import config_ring3_wire as dhcp_wire
import https_helper as helper
import https_public_acceptance as public
import https_shell as https
import shell_acceptance as shell
import tls_provider as provider
import tls_provider_acceptance as shared

ROOT = provider.ROOT
require = provider.require
CONTROLS = ['query-denied', 'dhcp-denied']
ISOLATION_TEST = ('user_runtime::tests::service_manager_runtime::'
    'restricted_service_does_not_inherit_controller_network_grants_but_ordinary_child_does')


def source():
    return shared.source()['entries']


def init_flags(out):
    exports = out/'users/init.exports'
    exports.write_text('{ global: _start; local: *; };', encoding='ascii')
    return ['-DEL_NET_HTTPS_LIFECYCLE=1', '-flto', '-Wl,--version-script='+str(exports)]


def build(out, control=None, fixture_roots=None):
    app = shell.users(https.QEMU, provider.ZIG)
    app.snapshot = source
    build_cache.wrap_guest_capture(app, provider.CACHE)
    features = ['network-https-lifecycle-probe']
    if control == 'query-denied': features.append('network-https-lifecycle-query-denied-control')
    if control == 'dhcp-denied': features.append('network-netd-supervision-denied-control')
    if control == 'tcp-denied': features.append('network-https-shell-denied-control')
    kernel = app.build_kernel(output=out, features=features)
    https.cli_images(out)
    provider.save(out/'helper-build.json',helper.build(out, fixture_roots, diagnostics=True,
                  single_port_control=control == 'single-port'))
    sdk = ROOT/'src/user_runtime/sdk'
    for name, sources, defines in [
        ('init', [ROOT/'src/service_manager/init.c', sdk/'net/dns_config/mod.c',
                  sdk/'net/dns_config/binding.c'],
         init_flags(out)),
        ('netd', [sdk/'net/dhcp/mod.c', ROOT/'src/user_runtime/apps/net_service/policy.c',
                  ROOT/'src/user_runtime/apps/net_service/mod.c'], []),
    ]:
        result = app.capture([*compiler_memory.flags(provider.ZIG), *defines,
            sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
            *sources, '-o', out/'users'/name])
        provider.save(out/(name+'-build.json'), result)
    if fixture_roots is None:
        disk, archive = public.add_https_volume(app, out, public.PRODUCTION_ROOTS.read_bytes())
    else:
        disk = https.disk(app, out, (out/'fixture-roots.bin').read_bytes())
        archive = dict(fixture_roots=True, production_roots=False)
    return kernel, disk, archive


def audit_volume(app, volume, fixture_bundle=None):
    if fixture_bundle is None:
        return app.boot_trust.audit(volume)
    # Verify the exact isolated bundle, then let the unchanged production
    # auditor validate the rest of this archive with its ordinary fixed root.
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(volume)) as old, tarfile.open(
            fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as new:
        entries = old.getmembers()
        require(len(entries) == len({member.name for member in entries}), 'unique fixture archive names')
        require(sum(member.name == app.boot_trust.NAME for member in entries) == 1, 'one fixture root member')
        for member in entries:
            if member.name == app.boot_trust.NAME:
                require(member.isfile() and member.mode == 0o444 and
                        old.extractfile(member).read() == fixture_bundle, 'exact read-only isolated fixture root')
                data = app.boot_trust.payload(ROOT); member.size = len(data)
                new.addfile(member, io.BytesIO(data))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    app.boot_trust.audit(stream.getvalue())
    return dict(fixture_roots=True,production_roots=False,sha256=hashlib.sha256(fixture_bundle).hexdigest())


def lifecycle_volume(app, out, disk, control=None, fixture_bundle=None):
    definition = ('netd|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|-|netd,--supervised|-\n')
    commands = ('start netd\nwait netd 3\nnetwork-ready\nnetwork-shell\n'
                'stop netd\nwait netd 7\nresources\nquit\n')
    if control == 'query-denied':
        commands = 'network-query-denied\nresources\nquit\n'
    if control == 'dhcp-denied':
        commands = 'start netd\nwait netd 8\nassert-failed netd\nstatus netd\nnetwork-unavailable\nresources\nquit\n'
    additions = {
        'bin/init': ((out/'users/init').read_bytes(), 0o111),
        'bin/netd': ((out/'users/netd').read_bytes(), 0o111),
        'etc/services': (definition.encode(), 0o444),
        'etc/init.commands': (commands.encode(), 0o444),
        'etc/nss-dns.conf': (b'dhcp 1 0\n', 0o444),
        'etc/nsswitch.conf': (b'hosts: dns\n', 0o444),
        'etc/hosts': (b'', 0o444),
    }
    original = disk.read_bytes()[1048576:2097152]
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(original), mode='r:') as old:
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as new:
            for member in old.getmembers():
                if member.name not in additions and member.name != 'etc/resolv.conf':
                    new.addfile(member, old.extractfile(member) if member.isfile() else None)
            for name, (payload, mode) in additions.items():
                member = tarfile.TarInfo(name); member.size, member.mode = len(payload), mode
                new.addfile(member, io.BytesIO(payload))
    volume = stream.getvalue()
    require(len(volume) <= 1048576, 'original bounded boot archive')
    audit_volume(app, volume, fixture_bundle)
    with disk.open('r+b') as handle:
        handle.seek(1048576); handle.write(volume+bytes(1048576-len(volume)))
    return dict(bytes=len(volume), sha256=hashlib.sha256(volume).hexdigest(),
                static_dns=False, hosts_override=False, dhcp=True)


def check(boot, host, epoch, *, dhcp_check=None):
    raw = boot['stdout']
    require(boot['exit_code'] == 33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL', raw, re.M), 'original kernel and init success')
    require('EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none' in raw, 'no preconfigured guest IPv4/route')
    require('HTTPS_LIFECYCLE_CLIENT_GRANT' in raw and 'dhcp_control=false' in raw, 'query/socket client is not DHCP controller')
    require('NETD_GRANT ' in raw and 'dhcp_only=true' in raw, 'separate supervised DHCP service authority')
    dhcp = (dhcp_check or dhcp_wire._exchange)(raw.split('HTTPS_LIFECYCLE_READY', 1)[0])
    for marker in ['HTTPS_LIFECYCLE_READY', 'HTTPS_LIFECYCLE_SHELL_COMPLETE status=47',
                   'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0',
                   'NETD_LIFECYCLE_ISOLATION pid=',
                   'SERVICE_RESOURCES_BALANCED', 'EXTERNAL_DMA_RECLAIM pages=3', 'USER_ACCEPTANCE_OK']:
        require(raw.count(marker) == 1, 'unique lifecycle marker '+marker)
    require('SERVICE_BOOT_EPOCH '+str(epoch)+'\n' in raw, 'persistent same-disk boot epoch')
    require(host in public.dns_query_names(raw), 'actual guest DNS wire query')
    require(public.tls_clienthello_sni(raw) == host, 'actual guest TLS SNI')
    part = public.segment(raw, 'CURL')
    require(re.search(r'(?m)^HTTP/1[.]1 200(?: |$)', part) and re.search(r'(?m)^0$', part), 'verified HTTPS and curl zero')
    require('net: https error=' not in part, 'no TLS error')
    # Kernel wire records may occur between the user's separate UART writes.
    # Remove only complete records, retaining every byte of the user stream.
    user_stream = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', part)
    details = [line for line in user_stream.splitlines() if line.startswith('net: https detail ')]
    require(len(details) == 1, 'exactly one HTTPS completion')
    detail = {name:int(value) for name,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',details[0])}
    require(all(detail.get(key) == 0 for key in ['result','transfer','tls','system','cleanup','verify_flags','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']), 'TLS verification and complete cleanup')
    require(0 < detail.get('peak_bytes',0) <= 131072, 'unchanged TLS allocation bound')
    return dict(host=host, epoch=epoch, exit_code=33, https_status=200, production_time=False, dhcp=dhcp, tls=detail)


def control_check(boot, control):
    raw = boot['stdout']
    require(boot['exit_code'] == 33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL',raw,re.M), 'control exits through original resource gates')
    marker = ('HTTPS_LIFECYCLE_QUERY_DENIED errno=13' if control == 'query-denied'
              else 'HTTPS_LIFECYCLE_DHCP_UNAVAILABLE no_fallback=true')
    for value in [marker,'SERVICE_RESOURCES_BALANCED','HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0','EXTERNAL_DMA_RECLAIM pages=3','USER_ACCEPTANCE_OK']:
        require(raw.count(value) == 1, 'unique control proof '+value)
    require('HTTPS_LIFECYCLE_READY' not in raw and 'ELARA_SHELL_READY' not in raw and 'EXTERNAL_NIC_TX' not in raw and 'EXTERNAL_NIC_RX' not in raw, 'denial has no static fallback or network wire')
    if control == 'dhcp-denied':
        require('NETD_GRANT_REJECTED' in raw and 'NETD_GRANT pid=' not in raw, 'actual DHCP authority rejection')
    return dict(control=control,exit_code=33,network_frames=0)


def run(out, host, boots, control=None):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'new target evidence directory')
    out.mkdir(parents=True)
    frozen = source(); provider.save(out/'source.json', frozen)
    kernel, disk, _ = build(out, control)
    app, args = public.command(host, kernel, disk)
    volume = lifecycle_volume(app, out, disk, control)
    rows = []
    for epoch in range(1, boots+1):
        try:
            if control:
                import nic_acceptance as native
                result = native.run(args, env=provider.environment(), expected=33, timeout=900)
                boot = dict(command=result['command'],exit_code=result['exit'],stdout=result['output'],seconds=result['seconds'],uart_commands=[])
                (out/('boot-'+str(epoch)+'-serial.log')).write_text(boot['stdout'],encoding='utf-8',newline='')
            else:
                with (out/('boot-'+str(epoch)+'-serial.log')).open('x', encoding='utf-8', newline='') as serial:
                    def observe(line):
                        serial.write(line); serial.flush()
                    boot = app.capture_vm(args, 33, on_line=observe, timeout=900)
        except BaseException as error:
            provider.save(out/'failed.json', dict(epoch=epoch, command=list(map(str,args)), error=str(error)))
            raise
        provider.save(out/('boot-'+str(epoch)+'.json'), boot)
        rows.append(control_check(boot,control) if control else check(boot, host, epoch))
        require(source() == frozen, 'unchanged source during probe')
        print('HTTPS_LIFECYCLE_DEV_BOOT_OK host='+host+' epoch='+str(epoch)+' control='+str(control)+' production_time=false', flush=True)
    record = dict(source=frozen, archive=volume, boots=rows, control=control, formal_acceptance=False, windows_network_configuration_changes=0)
    provider.save(out/'development.json', record)
    return record


def isolation_control(out, frozen):
    """Remove only network-domain isolation in an independently compiled copy."""
    import nic_acceptance as native
    tree = out/'source'; tree.mkdir(parents=True)
    for name in frozen:
        if name.endswith('.rs'):
            path = tree/name; path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT/name,path)
    path = tree/'src/user_runtime/program.rs'
    original = path.read_text(encoding='utf-8')
    pattern = r'(        let install = \(\|\| \{\n)            if restricted \{.*?\n            \}\n(            self.processes)'
    changed, count = re.subn(pattern, r'\1            inherit_services(io, parent, boot.pid)?;\n\2', original, count=1, flags=re.S)
    require(count == 1 and changed != original, 'one explicit isolated-domain gate removed')
    path.write_text(changed,encoding='utf-8',newline='\n')
    selected = public.ROOT/'target/network-guest-build-cache/native/trusted-entropy/dependencies/debug/deps'
    libraries = list(selected.glob('libsmoltcp-*.rlib')); require(len(libraries) == 1, 'one locked dependency')
    binary = out/'ambient-control.exe'
    build_result = shared.command(['rustc','--edition=2021','-D','warnings','--cfg','feature="large-exec"',
        '--test',tree/'src/network_runtime/harness.rs','--extern','smoltcp='+str(libraries[0]),
        '-L','dependency='+str(selected),'-o',binary])
    env = provider.environment(); env['RUST_MIN_STACK'] = '16777216'
    result = native.run([binary,ISOLATION_TEST,'--exact','--nocapture'],expected=101,env=env)
    require('0 passed; 1 failed;' in result['output'] and 'Err(Permission)' in result['output'] and
            'left: Ok(())' in result['output'], 'actual permission assertion fails without isolation')
    provider.save(out/'necessity.json',dict(build=build_result,run=result,test=ISOLATION_TEST,
        path='src/user_runtime/program.rs',before=frozen['src/user_runtime/program.rs'],
        after=provider.digest(path),binary_sha256=provider.digest(binary)))
    print('HTTPS_SERVICE_ISOLATION_NECESSITY_OK exact_permission_assertion_red=true',flush=True)


def full(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'new formal evidence directory')
    out.mkdir(parents=True)
    frozen = source(); provider.save(out/'source.json', frozen)
    for name, digest in frozen.items():
        target = out/'frozen'/name; target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT/name,target)
        require(provider.digest(target) == digest, 'frozen input '+name)
    shared.native(out/'native',expected_tests=1386,extra_rust=[
        'src/service_manager/kernel.rs','src/user_runtime/baremetal/external/mod.rs',
        'src/user_runtime/baremetal/external/netd.rs','tests/service_manager/runtime.rs'])
    isolation_control(out/'isolation-control',frozen)
    rows = {}
    for control in CONTROLS:
        rows[control] = run(out/control,'www.baidu.com',1,control)
    for host, _ in public.CASES:
        rows[host] = run(out/host,host,2)
    import netd_supervision_acceptance as netd
    netd.regressions(out/'regressions')
    netd.build(out/'supervision',False)
    for cpu in ['max','max,-avx,-avx2,-xsave']:
        netd.boots(out/'supervision',False,cpu)
    require(source() == frozen, 'one frozen source through full matrix')
    files = {p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
             for p in sorted(out.rglob('*')) if p.is_file() and 'frozen' not in p.relative_to(out).parts and 'compiler-temp' not in p.parts}
    record = dict(schema='elara.https-dhcp-boot.v1',status='formal_results_complete_pending_independent_verification',
        source=frozen,source_sha256=hashlib.sha256(json.dumps(frozen,sort_keys=True).encode()).hexdigest(),
        tools={name:provider.digest(ROOT/name) for name in public.TOOLS},files=files,cases=rows,
        positive_boots=4,control_boots=2,regression_boots=6,supervision_boots=4,
        public_connections=4,fixture_time=True,production_time=False,complete_p3=False,
        renewal_recovery_verified=False,windows_network_configuration_changes=0)
    provider.save(out/'full.json',record)
    print('HTTPS_DHCP_BOOT_FORMAL_RESULTS_OK positive=4 controls=2 regression=6 supervision=4 production_time=false complete_p3=false',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--host', choices=[host for host, _ in public.CASES], default='www.baidu.com')
    parser.add_argument('--boots', type=int, choices=[1,2], default=2)
    parser.add_argument('--control', choices=CONTROLS)
    parser.add_argument('--formal', action='store_true')
    args = parser.parse_args()
    if args.formal: full(args.out_dir.resolve())
    else: run(args.out_dir.resolve(), args.host, args.boots, args.control)
