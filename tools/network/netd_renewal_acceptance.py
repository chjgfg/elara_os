"""Real netd T1/T2/NAK/expiry on private QEMU wire, no host configuration.

The server runs only on 127.0.0.1 and never contacts external DNS/Internet.
Named DNS answers are fixture data, not public reachability evidence.
"""
from __future__ import annotations
import argparse
import build_cache
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode = True
import net_service_integration as prior
import netd_renewal_fixture as fixture
import netd_renewal_wire as wire
import netd_renewal_control as control
import netd_renewal_output as output_native

config, ROOT = prior.config, prior.ROOT
require, sha, save = prior.require, prior.sha, prior.save
SCENARIOS = ('t1', 't2', 'nak', 'expiry')


def users(args):
    app = prior.users(args); original = app.build_users
    def build(root, output):
        original(root, output)
        build_probe(args, app, root, output)
    app.build_users = build
    return app


def build_probe(args, app, root, output):
    sdk = root / 'src/user_runtime/sdk'
    path = output / 'users/net_renewal'
    path.parent.mkdir(parents=True, exist_ok=True)
    exports = output / 'users/renewal.exports'
    exports.write_text('{ global: _start; local: *; };', encoding='ascii')
    app.capture([*config.compiler_memory.flags(args.zig), '-flto', '-fno-inline-functions', '-Wl,--no-undefined',
                 '-Wl,--version-script=' + str(exports),
                 sdk / 'start.S', sdk / 'runtime.c', sdk / 'threads.c', sdk / 'thread.S',
                 sdk / 'net/dhcp/mod.c', sdk / 'net/dns/mod.c',
                 sdk / 'net/dns_config/mod.c', sdk / 'net/dns_config/binding.c',
                 sdk / 'net/dns_config/resolver/mod.c',
                 root / 'src/user_runtime/apps/net_renewal/mod.c', '-o', path])
    audit = config.elf.elf_audit(path.read_bytes())
    print('NETD_RENEWAL_PROBE_BUILD_OK bytes=' + str(audit['bytes']), flush=True)


def disk(app, out):
    path, block, _ = prior.disk(app, out)
    with path.open('rb') as source:
        source.seek(1024 * 1024); original = source.read(1024 * 1024)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(original), mode='r:') as previous:
            for member in previous.getmembers():
                require(member.name != 'bin/net_renewal', 'one actual renewal probe')
                archive.addfile(member, previous.extractfile(member))
        data = (out / 'users/net_renewal').read_bytes()
        info = tarfile.TarInfo('bin/net_renewal'); info.mode, info.mtime, info.size = 0o111, 0, len(data)
        archive.addfile(info, io.BytesIO(data))
    data = stream.getvalue(); require(len(data) <= 1024 * 1024, 'original one MiB boot archive')
    with path.open('r+b') as output:
        output.seek(1024 * 1024); output.write(data)
    return path, block, dict(bytes=len(data), sha256=config.hashlib.sha256(data).hexdigest())


def command_guard(command, binary, qemu, port, disk=None):
    expected = 'socket,id=external,connect=127.0.0.1:' + str(port)
    netdevs = [command[i + 1] for i, word in enumerate(command[:-1]) if word == '-netdev']
    require(netdevs == [expected] and 0 < port < 65536, 'one exact private loopback Ethernet peer')
    for word in command:
        require(not str(word).startswith(('-netdev=', '-nic=', '-net=')), 'no hidden alternate network spelling')
    original_disk = binary.parent / 'unified-irq.raw'
    selected_disk = original_disk if disk is None else disk
    selected_drive = f'file={selected_disk},format=raw,if=none,id=asyncblock,cache=writeback'
    original_drive = f'file={original_disk},format=raw,if=none,id=asyncblock,cache=writeback'
    drives = [command[i + 1] for i, word in enumerate(command[:-1]) if word == '-drive']
    require(drives == [selected_drive], 'only the exact selected original or isolated control disk')
    replaced = [config.BACKEND if word == expected else original_drive if word == selected_drive else word
                for word in command]
    prior.command_guard(replaced, binary, qemu)


def commands(scenario):
    return ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status', 'echo NET_SHELL_MEMORY_END',
            'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN', '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END',
            'echo NET_RENEWAL_BEGIN', '/bin/net_renewal ' + scenario, 'status', 'echo NET_RENEWAL_END',
            '/bin/netcfg dhcp status', '/bin/ip -4 addr', '/bin/ip -4 route', '/bin/netcfg dhcp stop']


def kernel_guard(run):
    out = run['stdout']
    require(run['exit_code'] == 33 and run['uart_controls'] == [0, 1], 'complete original kernel boot')
    require(re.findall(r'^PASS (\S+)', out, re.M) == config.expected_passes(False), 'all original exact kernel scenarios')
    for marker in ('USER_ACCEPTANCE_OK', 'EXTERNAL_DMA_RECLAIM pages=3', 'DEVICE_ASYNC_SUBMITTED 2',
                   'DEVICE_ASYNC_COMPLETED 2 irq=', 'CONTEXT_MODE xsave-avx'):
        require(marker in out, 'original kernel lifecycle ' + marker)
    config.shell.memory_guard(out)
    require('SHELL_CONFIG_GRANT query_dhcp_explicit_udp53 inherited=true' in out, 'original explicit query/control and bounded UDP grant')


def basic(run, scenario, events):
    kernel_guard(run)
    out = run['stdout']
    require(out.count('NETD_RENEWAL_ACCEPTANCE_OK scenario=' + scenario) == 1 and 'NETD_RENEWAL_ERROR' not in out,
            'actual independent netd and application acceptance')
    require(re.search(r'NETD_RENEWAL_ACCEPTANCE_OK scenario=' + scenario + r'\n(?:shell>\n|foreground=[0-9]+\n)*0\n', out),
            'actual Shell command returned zero')
    frames = re.findall(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$', out, re.M)
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=') + out.count('EXTERNAL_NIC_RX hex='), 'complete raw NIC trace')
    for direction in ('TX', 'RX'):
        require([encoded for edge, encoded in frames if edge == direction] ==
                [item['hex'] for item in events if item['direction'] == direction], 'NIC and independent backend bytes agree: ' + direction)
    return dict(frames=len(frames), backend_events=len(events), scenario=scenario)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', choices=SCENARIOS)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--build-dir', type=Path)
    parser.add_argument('--cache-root', type=Path, default=build_cache.CACHE_ROOT)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--reuse-build', action='store_true', help='development only: frozen original local build')
    parser.add_argument('--build-probe-only', action='store_true')
    parser.add_argument('--necessity-control', action='store_true')
    args = parser.parse_args()
    args.cache_root = build_cache.checked_cache(args.cache_root)
    args.output_dir = args.output_dir.resolve()
    require(args.output_dir.is_relative_to(ROOT / 'target'), 'products in this worktree target')
    args.output_dir.mkdir(parents=True, exist_ok=True)
    before = config.u.snapshot(); app = users(args)
    build_cache.wrap_guest_capture(app, args.cache_root)
    output_checks = output_native.run(args.zig, args.output_dir / 'output-native')
    out = args.build_dir.resolve() if args.build_dir else args.output_dir / 'guest'
    require(out.is_relative_to(ROOT / 'target'), 'build artifacts within original target')
    out.mkdir(parents=True, exist_ok=True)
    if args.build_probe_only:
        build_probe(args, app, ROOT, out)
        return
    if args.reuse_build:
        build = json.loads((out / 'kernel-build.json').read_text(encoding='utf-8'))
        require(build['source'] == before, 'reused kernel frozen source matches exactly')
        binary = config.artifact(build['artifact']['path'])
        require(sha(binary) == build['artifact']['sha256'], 'actual reused kernel hash')
    else:
        binary = app.build_kernel(output=out, features=['network-netd-renewal-probe'])
        build = json.loads((out / 'kernel-build.json').read_text(encoding='utf-8'))
    disk_path, block, volume = disk(app, out)
    volume['disk'] = disk_path.relative_to(ROOT).as_posix()
    apps = {name: dict(path=(out / 'users' / name).relative_to(ROOT).as_posix(),
                       audit=config.elf.elf_audit((out / 'users' / name).read_bytes()))
            for name in ('netd', 'net_renewal')}
    original = list(app.UART_COMMANDS); groups = []
    for scenario in ([args.scenario] if args.scenario else SCENARIOS):
        result_path = args.output_dir / (scenario + '.json')
        require(not result_path.exists(), 'new immutable scenario evidence')
        app.UART_COMMANDS = commands(scenario) + original
        with fixture.Fixture(scenario) as server:
            command = config.vm_command(app, binary, disk_path)
            command[command.index('-netdev') + 1] = 'socket,id=external,connect=127.0.0.1:' + str(server.port)
            command_guard(list(map(str, command)), binary, args.qemu, server.port)
            identity = dict(scenario=scenario, source_sha256=before['sha256'], kernel_sha256=sha(binary))
            raw_path = args.output_dir / (scenario + '-raw.json')
            run = config.capture(app, command, raw_path, identity)
        record = dict(schema='elara.netd-renewal-development.v1', source=before, build=build, apps=apps,
                      scenario=scenario, port=server.port, run=run, backend_events=server.events,
                      fixture_errors=server.errors, peer_closed=server.peer_closed, volume=volume,
                      raw_observation=dict(path=raw_path.relative_to(ROOT).as_posix(), sha256=sha(raw_path)),
                      identity=identity, host_network_configuration_changes=False,
                      public_network_connections=0, old_tcp_retirement_verified=False, new_tcp_recovery_verified=False)
        save(result_path, record)
        require(not server.errors, 'private fixture without protocol/transport errors: ' + repr(server.errors))
        config.observation_guard(json.loads(raw_path.read_text(encoding='utf-8')), run, identity)
        derived = basic(run, scenario, server.events)
        derived['wire'] = wire.verify(run['stdout'], scenario, server.events)
        derived['wire_controls'] = wire.controls(run['stdout'], scenario, server.events)
        derived['observation_controls'] = config.observation_controls(json.loads(raw_path.read_text(encoding='utf-8')), run, identity)
        derived['observation'] = dict(path=result_path.relative_to(ROOT).as_posix(), sha256=sha(result_path))
        groups.append(derived)
        require(before == config.u.snapshot(), 'frozen current source throughout actual boot')
        with disk_path.open('rb') as source:
            source.seek(-512, 2); require(source.read() == block, 'original block fixture intact')
        print('NETD_RENEWAL_DEVELOPMENT_OK scenario=' + scenario + ' frames=' + str(derived['frames']), flush=True)
    if args.necessity_control:
        require(not args.scenario, 'formal necessity control follows all four positive scenarios')
        negative = control.run(args, app, binary, out, original, before, sys.modules[__name__])
        receipt = dict(schema='elara.netd-renewal-acceptance.v1', status='milestone_passed', source=before,
                       groups=groups, necessity=negative, guest_boots=5,
                       output_native=output_checks,
                       execution_root=str(ROOT), original_uart_commands=original,
                       build=build, apps=apps, old_tcp_retirement_verified=False,
                       new_tcp_recovery_verified=False, independent_supervision_verified=False,
                       lease_persistence_verified=False, file_nss_publication_verified=False,
                       host_network_configuration_changes=False, public_network_connections=0)
        save(args.output_dir / 'receipt.json', receipt)
        print('NETD_RENEWAL_RECEIPT_SAVED path=' + str(args.output_dir / 'receipt.json'), flush=True)
    print('NETD_RENEWAL_DEVELOPMENT_COMPLETE boots=' + str(len(groups)), flush=True)


if __name__ == '__main__':
    main()
