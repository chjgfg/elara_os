"""Real Ring3 getent/curl through Shell, using QEMU user networking only.

Never configures host adapters, routes, DNS, firewall, proxy, services or drivers.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode = True
import external_acceptance as external
import compiler_memory
import census
import nic_acceptance as n
import shell_wire
import socket_acceptance as s
import unified_irq_acceptance as u

ROOT = n.ROOT
OUT = ROOT/'target/network-shell'
APP = ROOT/'src/user_runtime/apps/net_cli'
PRIOR = 'docs/network-fair-process-acceptance-2026-12-02.json'
CHANGED = {'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/main.rs',
           'src/user_runtime/baremetal/external/mod.rs', 'src/user_runtime/sdk/runtime.c',
           'README.md', 'docs/network.md'}
CLI_HELPERS = {'net_cli_fixed': 'lib/net-cli-fixed',
               'net_cli_dhcp': 'lib/net-cli-dhcp',
               'net_cli_result': 'lib/net-cli-result',
               'net_http': 'lib/net-http',
               'net_http_dhcp': 'lib/net-http-dhcp'}
FIXED_NSS = {'etc/nss-dns.conf': b'fixed\n',
             'etc/nsswitch.conf': b'hosts: files dns\n',
             'etc/hosts': b'203.0.113.9 local.elara\n',
             'etc/resolv.conf': b'nameserver 10.0.2.3\n'}


def native_source():
    import user_net_cli_nss_acceptance as cli
    return cli.native_source(boundary=True)


def native(zig):
    binary = OUT/'native-tests.exe'
    build = n.run([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                   '-x', 'c', '-', '-o', binary], source=native_source(), env=n.environment())
    run = n.run([binary], env=n.environment())
    n.require('NET_CLI_NATIVE_OK cases=27 transport=modeled_only nss_config=1' in run['output'], 'actual command boundary tests')
    return {'build': build, 'tests': run}


def users(qemu, zig):
    a = u.users(qemu, zig)
    original = a.build_users
    def build_users(root, output):
        original(root, output)
        builds = {}
        def capture(command):
            result = a.capture(command)
            if '-o' in command:
                name = Path(command[command.index('-o')+1]).name
                if name in ('net_http', 'net_http_dhcp'):
                    n.require(name not in builds, 'one strict HTTP image build')
                    builds[name] = result
            return result
        a.NET_CLI_IMAGES = compiler_memory.build(capture, root, output, zig)
        a.NET_CLI_BUILDS = builds
    a.build_users = build_users
    return a


def disk(a, output):
    path, volume, fixture = u.disk(a, output)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(volume), mode='r') as original:
            for member in original.getmembers():
                archive.addfile(member, original.extractfile(member))
        data = (output/'users/net_cli').read_bytes()
        for name in ['getent', 'curl']:
            info = tarfile.TarInfo('bin/'+name)
            info.size, info.mode, info.mtime = len(data), 0o111, 0
            archive.addfile(info, io.BytesIO(data))
        for name in ['compiler_memory', 'compiler_memory_override']:
            data = (output/'users'/name).read_bytes()
            info = tarfile.TarInfo('bin/'+name)
            info.size, info.mode, info.mtime = len(data), 0o111, 0
            archive.addfile(info, io.BytesIO(data))
        for executable, name in CLI_HELPERS.items():
            data = (output/'users'/executable).read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o111, 0
            archive.addfile(info, io.BytesIO(data))
        for name, data in FIXED_NSS.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o444, 0
            archive.addfile(info, io.BytesIO(data))
    volume = stream.getvalue()
    a.boot_trust.audit(volume)
    n.require(len(volume) <= 1024*1024, 'original one-MiB boot archive limit')
    with path.open('r+b') as f:
        f.seek(1024*1024)
        f.write(volume)
    return path, fixture


def commands(host):
    return ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status',
            'echo NET_SHELL_MEMORY_END', 'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN',
            '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END',
            'echo NET_SHELL_GETENT_BEGIN', '/bin/getent hosts '+host, 'status',
            'echo NET_SHELL_GETENT_END', 'echo NET_SHELL_REJECT_BEGIN',
            '/bin/curl https://'+host+'/', 'status', 'echo NET_SHELL_REJECT_END',
            'echo NET_SHELL_CURL_BEGIN', '/bin/curl -i http://'+host+'/robots.txt',
            'status', 'echo NET_SHELL_CURL_END']


def memory_guard(out):
    for name in ['MEMORY', 'MEMORY_OVERRIDE']:
        part = shell_wire.segment(out, name)
        n.require(part.count('COMPILER_MEMORY_OK cases=9 bytes=4096\n') == 1
                  and re.findall(r'(?m)^[0-9]+$', part) == ['0'], 'actual memory probe and its own sole zero status: '+name)
        n.require('EXTERNAL_NIC_' not in part, 'memory probe requires no network')


def memory_controls(out):
    rejected = []
    for mode in ['MEMORY', 'MEMORY_OVERRIDE']:
        part = shell_wire.segment(out, mode)
        controls = {'memory-nonzero-status': re.sub(r'(?m)^0$', '1', part),
                    'memory-missing-probe': part.replace('COMPILER_MEMORY_OK', 'MISSING_MEMORY')}
        for name, changed in controls.items():
            n.require(changed != part, 'actual memory probe mutation')
            begin = 'NET_SHELL_'+mode+'_BEGIN\n'
            prefix, rest = out.split(begin, 1)
            n.require(rest.startswith(part), 'exact memory window')
            mutated = prefix+begin+changed+rest[len(part):]
            try:
                memory_guard(mutated)
            except AssertionError:
                rejected.append(mode+':'+name)
            else:
                raise AssertionError('accepted memory probe mutation: '+mode+':'+name)
    return rejected


def guest(a, binary, output, host, denied=False):
    path, fixture = disk(a, output)
    args = [a.QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-smp', '2', '-m', '20M',
            '-object', 'memory-backend-ram,id=mem0,size=10M', '-object', 'memory-backend-ram,id=mem1,size=10M',
            '-numa', 'node,nodeid=0,cpus=0,memdev=mem0', '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
            '-numa', 'dist,src=0,dst=1,val=21',
            '-drive', f'file={path},format=raw,if=none,id=asyncblock,cache=writeback',
            '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-nic', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary,
            '-netdev', 'user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off',
            '-device', 'virtio-net-pci,disable-legacy=on,netdev=external,mac=02:00:00:00:00:01,addr=5']
    previous = a.UART_COMMANDS
    a.UART_COMMANDS = commands(host)+previous
    try:
        result = a.capture_vm(args, 33)
    finally:
        a.UART_COMMANDS = previous
    out = result['stdout']
    n.require('EXTERNAL_DMA_RECLAIM pages=3' in out and 'USER_ACCEPTANCE_OK' in out, 'original complete lifecycle and DMA reclaim')
    memory_guard(out)
    result['memory_controls'] = memory_controls(out)
    n.require(re.search(r'(?m)^2$', shell_wire.segment(out, 'REJECT'))
              and 'HTTP only; HTTPS/TLS is unavailable.' in out, 'HTTPS fails explicitly')
    rejected = shell_wire.segment(out, 'REJECT')
    n.require(not re.search(r'EXTERNAL_NIC_(TX|RX) hex=', rejected), 'unsupported HTTPS performs no network operation')
    if denied:
        n.require('SHELL_NETWORK_GRANT denied' in out and 'EXTERNAL_NIC_' not in out, 'no explicit grant means zero guest NIC frames')
        for name in ['GETENT', 'CURL']:
            part = shell_wire.segment(out, name)
            n.require('net: dns error=8' in part and re.search(r'(?m)^1$', part), 'real denied command fails: '+name)
        result['denial'] = 'both real commands fail before emitting any NIC frame'
    else:
        n.require('PASS ring3_shell_getent_curl_inherited_network' in out, 'inherited Shell grant lifecycle')
        result['wire_oracle'] = shell_wire.verify(out, host)
        result['oracle_controls'] = shell_wire.controls(out, host)
    with path.open('rb') as f:
        f.seek(-512, 2)
        n.require(f.read() == fixture, 'original async block fixture preserved')
    result['cli_elf_sha256'] = hashlib.sha256((output/'users/net_cli').read_bytes()).hexdigest()
    return result


def histories():
    prior = json.loads((ROOT/PRIOR).read_text(encoding='utf-8'))
    history = dict(prior['historical_receipts'])
    history[PRIOR] = hashlib.sha256((ROOT/PRIOR).read_bytes()).hexdigest()
    n.require(len(history) == 33 and all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
              for name, digest in history.items()), 'all thirty-three original immutable receipts')
    return history


def preserved():
    prior = json.loads((ROOT/PRIOR).read_text(encoding='utf-8'))
    original = {name: digest for name, digest in prior['source']['entries'].items() if name not in CHANGED}
    n.require(all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
                  for name, digest in original.items()), 'all untouched original source bytes and test gates')
    return original


def validate(value):
    n.require(value['schema'] == 'elara.network-shell.v1' and value['status'] == 'milestone_passed', 'formal Shell NET milestone')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == histories()
              and value['preserved'] == preserved(), 'exact current frozen inputs and original gates')
    evidence = value['evidence']
    census.validate(evidence['shared']['test_identities'])
    n.require(re.findall(r'^test (\S+) [.][.][.] ok$', evidence['shared']['tests']['output'], re.M)
              == evidence['shared']['test_identities'], 'actual unchanged complete shared test execution')
    census.validate_network(re.findall(r'^test (\S+) [.][.][.] ok$', evidence['root_network']['output'], re.M))
    n.require(evidence['native']['tests']['exit'] == evidence['legacy_native']['tests']['exit'] == 0, 'new and original actual C tests')
    n.require(evidence['compiler_memory_control']['bytes'] > 16*1024
              and '__clzsi2' in evidence['compiler_memory_control']['dynamic_symbols'], 'actual ABI-removal compile counterexample')
    pairs = {(group['mode'], item['host']) for group in evidence['shell'] for item in group['boots']}
    n.require(pairs == {(mode, host) for mode in ['intx', 'msix'] for host in ['www.baidu.com', 'www.youtube.com']}, 'both requested sites and interrupt configurations')
    for group in evidence['shell']:
        n.require(group['build']['source'] == value['source'], 'each Shell kernel built from these frozen sources')
        for item in group['boots']:
            boot, host = item['boot'], item['host']
            memory_guard(boot['stdout'])
            n.require(boot['memory_controls'] == memory_controls(boot['stdout']), 'independent memory probe controls')
            n.require(boot['wire_oracle'] == shell_wire.verify(boot['stdout'], host)
                      and boot['oracle_controls'] == shell_wire.controls(boot['stdout'], host), 'independently redecoded original Shell wire')
    denied = evidence['denied']['boot']['stdout']
    memory_guard(denied)
    n.require(evidence['denied']['boot']['memory_controls'] == memory_controls(denied), 'denied image memory controls')
    n.require(evidence['denied']['build']['source'] == value['source']
              and 'SHELL_NETWORK_GRANT denied' in denied and 'EXTERNAL_NIC_' not in denied, 'compiled real no-grant image emits no frames')
    for name in ['GETENT', 'CURL']:
        part = shell_wire.segment(denied, name)
        n.require('net: dns error=8' in part and re.search(r'(?m)^1$', part), 'real command requires its Shell grant')
    old = evidence['external_regression']
    n.require(old['build']['source'] == value['source'] and old['boot']['wire_oracle']
              == external.external_wire.verify(old['boot']['stdout'], 'www.baidu.com'), 'original automatic external path retained')
    n.require(evidence['udp_regression']['build']['source'] == value['source'], 'original non-external startup retained')
    runs = s.qemu_runs(evidence)
    n.require(len(runs) == value['full_guest_boots'] == 8 and all(run['exit_code'] == 33
              and 'USER_ACCEPTANCE_OK' in run['stdout'] for run in runs), 'eight complete actual guest boots')
    n.require(value['shared_tests'] == 782 and value['host_network_configuration_changes'] is False
              and value['tls_verified'] is False, 'precise scope')


def formal(args):
    target = args.receipt.resolve()
    n.require(target.is_relative_to(ROOT.resolve()) and not target.exists(), 'new local formal receipt only')
    before, history, original = u.snapshot(), histories(), preserved()
    s.OUT.mkdir(parents=True, exist_ok=True)
    _, flags = s.core.protocol_dependency()
    external.OUT.mkdir(parents=True, exist_ok=True)
    evidence = {'native': native(args.zig), 'legacy_native': external.native(args.zig),
                'compiler_memory_control': compiler_memory.control(
                    lambda command: n.run(command, env=n.environment()), ROOT, OUT/'compiler-memory-control', args.zig),
                'shared': s.policy(flags)}
    evidence['root_network'] = n.run(['cargo', 'test', '--offline', '--locked', '--lib', 'network::',
        '--target-dir', 'target/network-cargo', '--', '--test-threads=1'], env=n.environment(), timeout=300)
    evidence['shell'] = []
    for mode in ['intx', 'msix']:
        a = users(args.qemu, args.zig)
        output = OUT/(mode+'-www.baidu.com')
        binary = a.build_kernel(output=output, features=['network-shell-probe']+(['network-msix-probe'] if mode == 'msix' else []))
        group = {'mode': mode, 'build': json.loads((output/'kernel-build.json').read_text(encoding='utf-8')), 'boots': []}
        for host in ['www.baidu.com', 'www.youtube.com']:
            group['boots'].append({'host': host, 'boot': guest(a, binary, output, host)})
        evidence['shell'].append(group)
    a = users(args.qemu, args.zig)
    output = OUT/'intx-www.baidu.com-denied'
    binary = a.build_kernel(output=output, features=['network-shell-denied-control'])
    evidence['denied'] = {'build': json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
                          'boot': guest(a, binary, output, 'www.baidu.com', True)}
    a = external.users(args.qemu, args.zig, 'www.baidu.com')
    output = OUT/'original-external'
    binary = a.build_kernel(output=output, features=['network-external-probe'])
    evidence['external_regression'] = {'build': json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
                                       'boot': external.guest(a, binary, output, 'www.baidu.com')}
    a = s.users(args.qemu, args.zig)
    output = OUT/'original-udp'
    binary, build = s.build(a, ROOT, output, 'intx')
    evidence['udp_regression'] = {'build': build, 'boots': s.guests(a, binary, output, 'intx')}
    value = {'schema': 'elara.network-shell.v1', 'status': 'milestone_passed', 'source': before,
             'historical_receipts': history, 'preserved': original, 'evidence': evidence,
             'shared_tests': 782, 'full_guest_boots': 8, 'host_network_configuration_changes': False,
             'tls_verified': False, 'scope': 'explicitly granted Ring3 Shell getent hosts and bounded curl HTTP GET',
             'not_verified': ['TLS/HTTPS', 'ip/ping/ss', 'NSS/configuration service', 'IPv6 public egress',
                              'concurrent HTTP connections', 'complete seven-item network coverage']}
    validate(value)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n'); handle.flush(); os.fsync(handle.fileno())
    n.require(json.loads(target.read_text(encoding='utf-8')) == value, 'complete formal JSON round trip')
    print('NETWORK_SHELL_MILESTONE_OK shared=782 native=19 legacy_hostile=8192 boots=8 grant=required', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--native-only', action='store_true')
    parser.add_argument('--memory-only', action='store_true')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--receipt', type=Path, default=ROOT/'docs/network-shell-acceptance-2026-12-02.json')
    parser.add_argument('--verify-receipt', type=Path)
    parser.add_argument('--denied', action='store_true')
    parser.add_argument('--mode', choices=['intx', 'msix'], default='intx')
    parser.add_argument('--host', choices=['www.baidu.com', 'www.youtube.com'], default='www.baidu.com')
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print('NETWORK_SHELL_RECEIPT_OK shared=782 boots=8 grant=required tls=false', flush=True)
        return
    n.require(args.zig.is_file() and (args.native_only or args.qemu.is_file()), 'verified existing platform tools')
    OUT.mkdir(parents=True, exist_ok=True)
    if args.memory_only:
        output = OUT/'compiler-memory-build'
        (output/'users').mkdir(parents=True, exist_ok=True)
        capture = lambda command: n.run(command, env=n.environment())
        fixed = compiler_memory.build(capture, ROOT, output, args.zig)
        original = compiler_memory.control(capture, ROOT, OUT/'compiler-memory-control', args.zig)
        print('COMPILER_MEMORY_BUILD_OK fixed='+str(fixed)+' original_bytes='+str(original['bytes']), flush=True)
        return
    if args.full:
        n.require(not args.native_only and not args.denied, 'separate full acceptance mode')
        formal(args)
        return
    before = u.snapshot()
    evidence = {'native': native(args.zig)}
    if not args.native_only:
        a = users(args.qemu, args.zig)
        output = OUT/(args.mode+'-'+args.host+('-denied' if args.denied else ''))
        feature = 'network-shell-denied-control' if args.denied else 'network-shell-probe'
        binary = a.build_kernel(output=output, features=[feature]+(['network-msix-probe'] if args.mode == 'msix' else []))
        evidence['build'] = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
        evidence['boot'] = guest(a, binary, output, args.host, args.denied)
    n.require(u.snapshot() == before, 'all current source inputs remain frozen')
    value = {'schema': 'elara.network-shell.v1', 'status': 'development_passed', 'source': before,
             'host_network_configuration_changes': False, 'evidence': evidence}
    path = OUT/('native.json' if args.native_only else args.mode+'-'+args.host+('-denied' if args.denied else '')+'.json')
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'evidence JSON round trip')
    print('NETWORK_SHELL_DEVELOPMENT_OK native_only='+str(args.native_only)+' denied='+str(args.denied), flush=True)


if __name__ == '__main__':
    main()
