"""Original four fresh-disk ping boots under the new Echo RX source freeze.

This module never invokes the old hard-coded native identity union or aggregate.
Both ordinals use separate fresh disks and retain the original DATA_CREATED gate.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import build_cache
import dhcp_shell_nss_acceptance as shared
import ping_mainline_integration as prior

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'elara.echo-rx-original-ping.v1'
ROSTER = ((False, 0), (False, 1), (True, 0), (True, 1))
require = shared.require


def snapshot():
    import echo_rx_mainline
    return echo_rx_mainline.snapshot()


def load():
    prior.load()


def ref(path):
    path = Path(path).resolve()
    require(path.is_file() and path.is_relative_to((ROOT/'target').resolve()), 'ping-owned-existing-product')
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=path.stat().st_size, sha256=prior.sha(path))


def product(value):
    path = prior.target(value['path'])
    require(ref(path) == value, 'ping-exact-product-bytes')
    return path


def features(denied):
    return ['network-ping-probe'] + (['network-shell-denied-control'] if denied else [])


def kernel_command(action, denied):
    require(action in ('build', 'clippy'), 'ping-known-kernel-build-action')
    common = ['--offline', '--locked', '--manifest-path', ROOT/'src/user_runtime/baremetal/Cargo.toml',
              '--release', '--target', 'x86_64-unknown-none', '--target-dir', build_cache.CACHE_ROOT/'kernel',
              '--features', ','.join(features(denied))]
    return list(map(str, ['cargo', action, *common, *(['--', '-D', 'warnings'] if action == 'clippy' else [])]))


def image_command(zig, destination):
    sdk = ROOT/'src/user_runtime/sdk'
    return list(map(str, [zig, 'cc', '-target', 'x86_64-linux-musl', '-std=c11',
        '-nostdlib', '-ffreestanding', '-fno-stack-protector', '-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables', '-mno-red-zone', '-Oz', '-fno-vectorize',
        '-fno-slp-vectorize', '-g0', '-Wall', '-Wextra', '-Werror', '-fPIC',
        '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
        '-Wl,-e,_start,--gc-sections,--no-undefined,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096',
        sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
        *[sdk/'net'/name/'mod.c' for name in ('dns', 'resolver', 'nss')],
        ROOT/'src/user_runtime/apps/net_ping/mod.c', '-o', destination]))


def image_guard(value):
    image = value['image']; result = image['link']; path = product(image['artifact'])
    raw = path.read_bytes()
    require(result['artifact'] == path.relative_to(ROOT).as_posix()
            and result['build']['exit'] == 0
            and result['build']['command'] == image_command(value['zig'], path), 'ping-original-strict-image-command')
    require(len(raw) <= 16384 and prior.native.cli.fixture.elf_audit(raw) == result['elf']
            and prior.native.cli.fixture.elf_controls(raw) == result['elf_controls'], 'ping-original-elf-capacity-and-controls')
    require(result['runtime'] == prior.native.cli.fixture.runtime_identity(ROOT/'src/user_runtime/sdk/runtime.c')
            and result['executed'] is False and result['fresh_boots'] == 0, 'ping-original-link-runtime-identity')
    return raw


def provenance_guard(value):
    require(value['execution_root'] == str(ROOT.resolve()), 'ping-current-execution-root')
    require(value['build_cache'] == str(build_cache.CACHE_ROOT.resolve())
            and value['cache_environment'] == shared.cache_environment(build_cache.CACHE_ROOT), 'ping-existing-cache-environment')
    platform = ROOT/'target/platform-tools'
    for key, relative in [('zig', 'zig-x86_64-windows-0.14.1/zig.exe'),
                          ('qemu', 'qemu-20260811/qemu-system-x86_64.exe')]:
        require(value[key] == str((platform/relative).resolve()) and Path(value[key]).is_file(), 'ping-exact-tool:'+key)


def preflight(value):
    require(value['schema'] == SCHEMA and value['status'] == 'development_guest_passed', 'ping-schema-status')
    require(value['guest_boots'] == 4 and [(b['denied'], b['ordinal']) for b in value['boots']] == list(ROSTER),
            'ping-four-original-boot-roster')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections'] == 0
            and value['public_echo_proven'] is False and value['backend'] == 'qemu-user'
            and value['endpoint'] == '10.0.2.2', 'ping-original-private-scope')
    provenance_guard(value)
    for boot in value['boots']:
        require(boot['fresh_disk'] is True, 'ping-both-ordinals-are-fresh-disks')
        require(boot['original_uart_commands'] == value['original_uart_commands'], 'ping-recorded-original-uart-roster')
        build = prior.refread(boot['build_record'])
        require(build['source'] == value['source'] and build['features'] == features(boot['denied']), 'ping-same-source-features')
        for action in ('build', 'clippy'):
            require(build[action]['exit_code'] == 0 and build[action]['command'] == kernel_command(action, boot['denied']),
                    'ping-exact-cached-kernel-command:'+action)


def validate(value):
    load(); preflight(value)
    require(value['source'] == snapshot(), 'ping-current-frozen-source')
    args = argparse.Namespace(qemu=Path(value['qemu']), zig=Path(value['zig']))
    image = image_guard(value)
    require(len({boot['disk'] for boot in value['boots']}) == 4, 'ping-four-distinct-original-disks')
    for boot in value['boots']:
        prior.boot_guard(boot, value['source'], image, args)
        raw = prior.refread(boot['raw'])
        require(boot['raw_controls'] == prior.original.observation_controls(raw, boot['run'], boot['identity']),
                'ping-original-raw-observation-controls')
        require(boot['disk_after'] == ref(prior.target(boot['disk']))
                and boot['disk_before']['path'] == boot['disk']
                and boot['disk_before']['bytes'] == boot['disk_after']['bytes'], 'ping-original-disk-final-bytes')


def build_image(args, output, environment):
    output.mkdir()
    cli = prior.native.cli
    previous = cli.OUT, cli.CACHE, cli.environment
    cli.OUT, cli.CACHE = output, build_cache.CACHE_ROOT/'native'
    cli.environment = lambda: dict(prior.n.environment(), **environment)
    try:
        result = cli.link_app(args.zig, ROOT/'src/user_runtime/sdk/runtime.c', 'ping',
                              ['dns', 'resolver', 'nss'], [ROOT/'src/user_runtime/apps/net_ping/mod.c'])
        return dict(link=result, artifact=ref(ROOT/result['artifact']))
    finally:
        cli.OUT, cli.CACHE, cli.environment = previous


def run(output):
    load()
    output = Path(output).resolve()
    require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(), 'ping-fresh-owned-output')
    platform = ROOT/'target/platform-tools'
    args = argparse.Namespace(qemu=(platform/'qemu-20260811/qemu-system-x86_64.exe').resolve(),
                              zig=(platform/'zig-x86_64-windows-0.14.1/zig.exe').resolve())
    require(args.qemu.is_file() and args.zig.is_file(), 'ping-existing-tools')
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT)
    environment = shared.configure_build_cache(cache)
    output.mkdir()
    value = dict(schema=SCHEMA, status='building', source=snapshot(), boots=[], guest_boots=0,
        execution_root=str(ROOT.resolve()), build_cache=str(cache), cache_environment=environment,
        qemu=str(args.qemu), zig=str(args.zig), backend='qemu-user', endpoint='10.0.2.2',
        host_network_configuration_changes=False, public_network_connections=0, public_echo_proven=False)
    value['image'] = build_image(args, output/'image', environment)
    image = image_guard(value); image_path = product(value['image']['artifact'])
    for denied in (False, True):
        group = output/('denied' if denied else 'allowed'); group.mkdir()
        app = build_cache.wrap_guest_capture(prior.echo.base.sh.users(args.qemu, args.zig), cache)
        app.snapshot = snapshot
        original_users = app.build_users

        def users(root, destination):
            original_users(root, destination)
            (destination/'users/ping').write_bytes(image)

        app.build_users = users
        original_uart = list(app.UART_COMMANDS)
        if 'original_uart_commands' not in value:
            value['original_uart_commands'] = original_uart
        require(value['original_uart_commands'] == original_uart, 'ping-original-uart-roster-stable')
        app.UART_COMMANDS = prior.MEMORY + prior.echo.command_lines() + original_uart
        kernel = app.build_kernel(output=group, features=features(denied))
        buildref = prior.ref(group/'kernel-build.json')
        require(snapshot() == value['source'], 'ping-source-stable-through-build')
        for ordinal in (0, 1):
            folder = group/str(ordinal); folder.mkdir()
            disk, volume = prior.disk(app, group, folder, image_path)
            before = ref(disk)
            command = list(map(str, prior.echo.base.qemu_args(app, kernel, disk)))
            identity = dict(denied=denied, ordinal=ordinal, source_sha256=value['source']['sha256'],
                            kernel_sha256=prior.sha(kernel), ping_sha256=hashlib.sha256(image).hexdigest())
            raw = folder/'raw-observation.json'
            result = prior.original.capture(app, command, raw, identity)
            boot = dict(denied=denied, ordinal=ordinal, fresh_disk=True, run=result, build_record=buildref,
                disk=disk.relative_to(ROOT).as_posix(), volume=volume, raw=prior.ref(raw), identity=identity,
                requested_command=command, original_uart_commands=original_uart, disk_before=before, disk_after=ref(disk),
                wire=prior.echo.validate(result['stdout'], denied),
                raw_controls=prior.original.observation_controls(prior.read(raw), result, identity))
            prior.original.save(folder/'boot.json', boot)
            prior.boot_guard(boot, value['source'], image, args)
            value['boots'].append(boot); value['guest_boots'] += 1
            require(snapshot() == value['source'], 'ping-source-stable-through-boot')
            prior.original.save(output/('progress-'+str(int(denied))+'-'+str(ordinal)+'.json'), value)
            print('ECHO_RX_ORIGINAL_PING_BOOT_OK denied='+str(denied)+' ordinal='+str(ordinal)+' fresh_disk=true', flush=True)
    value['status'] = 'development_guest_passed'
    validate(value); prior.original.save(output/'ping.json', value)
    print('ECHO_RX_ORIGINAL_PING_OK boots=4 fresh_disks=4 exchanges=8 host_changes=0 public_connections=0', flush=True)
    return value
