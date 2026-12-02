"""Real Ring3 netd on QEMU user networking; saved-evidence replay by default.

Runs only guest DHCP/ARP. Never changes Windows adapters, routes, DNS, proxy,
firewall, registry, drivers or services. Long lease renewal and supervision
remain outside this milestone.
"""
from __future__ import annotations

import argparse
import copy
import io
import json
from pathlib import Path
import re
import sys
import tarfile

sys.dont_write_bytecode = True
import config_ring3_acceptance as config
import net_service_wire as wire

n, u, ROOT = config.n, config.u, config.ROOT
SCHEMA = 'elara.network-net-service-ring3.v1'
RECEIPT = ROOT / 'docs/network-net-service-acceptance-2026-12-02.json'
COMMANDS = [
    ('LINK_BEFORE', '/bin/ip link'), ('ADDR_BEFORE', '/bin/ip -4 addr'),
    ('ROUTE_BEFORE', '/bin/ip -4 route'), ('DHCP_BEFORE', '/bin/netcfg dhcp status'),
    ('NETD_ACQUIRE', '/bin/netd --for-ticks 600'), ('DHCP_BOUND', '/bin/netcfg dhcp status'),
    ('ADDR_BOUND', '/bin/ip -4 addr'), ('ROUTE_BOUND', '/bin/ip -4 route'),
    ('NETD_RESTART', '/bin/netd --for-ticks 40'), ('DHCP_RESTART', '/bin/netcfg dhcp status'),
    ('STOP', '/bin/netcfg dhcp stop'), ('ADDR_STOP', '/bin/ip -4 addr'),
    ('ROUTE_STOP', '/bin/ip -4 route'), ('DHCP_STOP', '/bin/netcfg dhcp status'),
    ('NETD_AGAIN', '/bin/netd --for-ticks 600'), ('DHCP_AGAIN', '/bin/netcfg dhcp status'),
    ('STOP_AGAIN', '/bin/netcfg dhcp stop'),
]
APPS = ('ip', 'netcfg', 'netd')
CONTRACTS = (*config.contracts(), 'src/user_runtime/apps/net_service/README.md',
             'src/network_runtime/sockets/dns_publication/README.md',
             'src/network_runtime/sockets/tcp_attachment/README.md')
STAGES = {
    'driver': ('net_service_acceptance.py', 'net-service-acceptance.json', 17),
    'publication': ('dns_publication_acceptance.py', 'dns-publication-acceptance.json', 6),
    'attachment': ('tcp_attachment_acceptance.py', 'tcp-attachment-acceptance.json', 7),
}
PUBLICATION_TESTS = frozenset('network_runtime::sockets::dns_publication::tests::' + name for name in (
    'dns_publication_applied_lease_only_and_stable_reads_keep_identity',
    'dns_publication_same_address_dns_and_expiry_changes_revoke_old_tickets',
    'dns_publication_stop_expiry_and_negative_ack_withdraw_before_next_query',
    'dns_publication_generation_exhaustion_is_permanent_and_fail_closed',
    'dns_publication_complete_interface_and_service_identity_reject_foreign_copies',
    'dns_publication_blocked_candidate_never_replaces_old_applied_dns',
    'dns_publication_refreshes_renewal_at_ingress_without_a_read',
    'dns_publication_fixed_storage_cost_is_reported',
    'dns_publication_valid_old_lease_survives_blocked_candidate_with_explicit_state',
    'dns_publication_no_servers_and_link_loss_do_not_create_fallback_dns',
    'dns_publication_read_does_not_grant_query_dhcp_socket_or_network_budget',
))
ATTACHMENT_TESTS = frozenset('network_runtime::sockets::tcp_attachment::tests::' + name for name in (
    'tcp_attachment_invalid_interface_keeps_live_pool_queue_identity_and_budget',
    'tcp_attachment_interface_mismatch_returns_pool_for_correct_retry',
    'tcp_attachment_foreign_service_returns_original_pool_with_its_queue_intact',
    'tcp_attachment_closed_pool_returns_bad_handle_without_losing_the_input',
    'tcp_attachment_already_attached_preserves_both_pools_and_active_candidate',
    'tcp_attachment_full_service_returns_no_memory_and_recoverable_live_pool',
    'tcp_attachment_stale_interface_and_stale_pool_keep_distinct_errors_and_recovery',
    'tcp_attachment_retry_uses_original_stream_buffers_without_granting_user_rights',
    'tcp_attachment_legacy_api_preserves_success_and_error_mappings',
))
sha, save, require = config.sha, config.save, n.require


def contracts():
    return {name: sha(ROOT / name) for name in CONTRACTS}


def commands():
    result = ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status', 'echo NET_SHELL_MEMORY_END',
              'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN', '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END']
    require(tuple(name for name, _ in COMMANDS) == wire.NAMES, 'independent oracle command identities')
    for name, command in COMMANDS:
        result += ['echo NET_CONFIG_' + name + '_BEGIN', command, 'status', 'echo NET_CONFIG_' + name + '_END']
    return result


def users(args):
    a = config.users(args)
    original = a.build_users
    def build(root, output):
        original(root, output)
        sdk, app = root / 'src/user_runtime/sdk', root / 'src/user_runtime/apps/net_service'
        path = output / 'users/netd'
        a.capture([*config.compiler_memory.flags(args.zig), '-Wl,--no-undefined',
                   sdk / 'start.S', sdk / 'runtime.c', sdk / 'threads.c', sdk / 'thread.S',
                   sdk / 'net/dhcp/mod.c', app / 'policy.c', app / 'mod.c', '-o', path])
        config.elf.elf_audit(path.read_bytes())
    a.build_users = build
    return a


def disk(a, output):
    path, fixture, _ = config.disk(a, output)
    with path.open('rb') as source:
        source.seek(1024 * 1024)
        original = source.read(1024 * 1024)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(original), mode='r') as prior:
            for member in prior.getmembers():
                require(member.name != 'bin/netd', 'netd is added once to original image')
                archive.addfile(member, prior.extractfile(member))
        data = (output / 'users/netd').read_bytes()
        info = tarfile.TarInfo('bin/netd')
        info.size, info.mode, info.mtime = len(data), 0o111, 0
        archive.addfile(info, io.BytesIO(data))
    volume = stream.getvalue()
    require(len(volume) <= 1024 * 1024, 'original one-MiB boot archive limit')
    with path.open('r+b') as target:
        target.seek(1024 * 1024)
        target.write(volume)
    return path, fixture, dict(bytes=len(volume), sha256=config.hashlib.sha256(volume).hexdigest())


def identity(group, ordinal):
    return dict(denied=group['denied'], ordinal=ordinal, source_sha256=group['build']['source']['sha256'],
                kernel_sha256=group['build']['artifact']['sha256'], apps=group['apps'])


def command_guard(command, kernel, qemu):
    config.command_guard(command, kernel, qemu)
    drives = [command[i + 1] for i, item in enumerate(command) if item == '-drive' and i + 1 < len(command)]
    expected = f'file={kernel.parent / "unified-irq.raw"},format=raw,if=none,id=asyncblock,cache=writeback'
    require(drives == [expected], 'only the exact original guest disk is executed')


def volume_guard(group, kernel, candidate=None):
    volume = group['volume']
    require(set(volume) == {'bytes', 'sha256'} and type(volume['bytes']) is int
            and 0 < volume['bytes'] <= 1024 * 1024, 'original bounded boot volume descriptor')
    path = kernel.parent / 'unified-irq.raw'
    with path.open('rb') as source:
        source.seek(1024 * 1024)
        disk_data = source.read(volume['bytes'])
        source.seek(-512, 2)
        fixture = bytearray(512)
        fixture[:4], fixture[252] = b'ELAR', 73
        require(source.read() == fixture, 'original block fixture remains intact during replay')
    data = disk_data if candidate is None else candidate
    require(len(data) == volume['bytes'] and config.hashlib.sha256(data).hexdigest() == volume['sha256'],
            'actual executed boot volume matches its frozen byte count and hash')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        require(len(names) == len(set(names)), 'no duplicate or shadowed boot archive entries')
        for name in APPS:
            member = archive.getmember('bin/' + name)
            require(member.isfile() and member.mode == 0o111, 'actual executable archive member')
            payload = archive.extractfile(member).read()
            require(payload == (kernel.parent / 'users' / name).read_bytes()
                    and config.elf.elf_audit(payload) == group['apps'][name], 'archive and registered ELF are identical: ' + name)
    return data


def volume_controls(group, kernel):
    data = volume_guard(group, kernel)
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        member = archive.getmember('bin/netd')
        changed = bytearray(data)
        changed[member.offset_data] ^= 1
    cases = [('wrong-volume-hash', copy.deepcopy(group), data)]
    cases[0][1]['volume']['sha256'] = '0' * 64
    altered = copy.deepcopy(group)
    altered['volume']['sha256'] = config.hashlib.sha256(changed).hexdigest()
    cases.append(('wrong-archived-netd-with-repaired-hash', altered, bytes(changed)))
    rejected = []
    for name, descriptor, candidate in cases:
        try:
            volume_guard(descriptor, kernel, candidate)
        except (AssertionError, KeyError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('accepted damaged actual boot archive: ' + name)
    return rejected


def check_run(run, denied, ordinal, kernel, qemu, uart_commands):
    require(set(run) == config.RESULT_KEYS and run['exit_code'] == 33
            and run['uart_commands'] == uart_commands and run['uart_controls'] == [0, 1],
            'all actual Shell commands and original interactive controls consumed')
    command_guard(run['command'], kernel, qemu)
    out = run['stdout']
    require(re.findall(r'^PASS (\S+)', out, re.M) == config.expected_passes(denied), 'exact original full kernel scenarios')
    require('USER_ACCEPTANCE_OK' in out and 'EXTERNAL_DMA_RECLAIM pages=3' in out
            and 'DEVICE_ASYNC_SUBMITTED 2' in out and 'DEVICE_ASYNC_COMPLETED 2 irq=' in out
            and 'CONTEXT_MODE xsave-avx' in out, 'complete original DMA/IRQ/context lifecycle')
    require(('DATA_CREATED' if ordinal == 1 else 'DATA_RETAINED') in out
            and (ordinal == 1 or 'DATA_CREATED' not in out), 'original fresh/reboot persistence')
    config.shell.memory_guard(out)
    return dict(wire=wire.verify(out, denied), controls=wire.controls(out, denied))


def guest(args, denied):
    a = users(args)
    output = args.output_dir / ('denied' if denied else 'allowed')
    binary = a.build_kernel(output=output, features=['network-config-denied-control' if denied else 'network-config-probe'])
    build = json.loads((output / 'kernel-build.json').read_text(encoding='utf-8'))
    kernel_elf = output / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    apps = {name: config.elf.elf_audit((output / 'users' / name).read_bytes()) for name in APPS}
    path, fixture, volume = disk(a, output)
    a.UART_COMMANDS = commands() + a.UART_COMMANDS
    group = dict(denied=denied, build=build, apps=apps, uart_commands=a.UART_COMMANDS, volume=volume,
                 qemu=str(args.qemu), kernel_elf=dict(path=kernel_elf.relative_to(ROOT).as_posix(), sha256=sha(kernel_elf)),
                 entry_layout=config.sockets.entry_layout(kernel_elf), runs=[], observations=[], derived=[])
    for ordinal in (1, 2):
        command = config.vm_command(a, binary, path)
        command_guard(list(map(str, command)), binary, args.qemu)
        require(sha(binary) == build['artifact']['sha256'] and build['source'] == u.snapshot(), 'frozen build before each boot')
        record = output / f'boot-observation-{ordinal}.json'
        run = config.capture(a, command, record, identity(group, ordinal))
        group['runs'].append(run)
        group['observations'].append(record.relative_to(ROOT).as_posix())
        group['derived'].append(check_run(run, denied, ordinal, binary, args.qemu, a.UART_COMMANDS))
        with path.open('rb') as source:
            source.seek(-512, 2)
            require(source.read() == fixture, 'original block fixture intact')
            source.seek(1024 * 1024)
            require(config.hashlib.sha256(source.read(volume['bytes'])).hexdigest() == volume['sha256'], 'boot volume read-only')
    return group


def native_checks(native):
    require(set(native) == set(STAGES), 'all three exact native stages')
    shared = []
    for name, (_, _, count) in STAGES.items():
        item = native[name]
        path = config.artifact(item['path'])
        require(sha(path) == item['sha256'] and item['command']['exit'] == 0, 'unaltered successful native stage')
        value = json.loads(path.read_text(encoding='utf-8'))
        require(value['host_network_operations'] == 0 and len(value['controls']) == count, 'exact native necessity controls')
        require(len({x['name'] for x in value['controls']}) == count, 'unique native controls')
        for control in value['controls']:
            require(control['build']['exit'] == 0 and control['failed']['exit'] == (1 if name == 'driver' else 101),
                    'each mutation compiles and fails only during execution')
            output = control['failed']['output']
            require(('NET_SERVICE_NATIVE_FAIL ' in output) if name == 'driver' else
                    ('0 passed; 1 failed' in output and ' ... FAILED' in output), 'actual designated execution failure')
        if name == 'driver':
            require(value['checks'] == 1745 and 'checks=1745' in value['native']['output'], 'all 1745 actual driver checks')
            require(value['sources'] == __import__('net_service_acceptance').hashes(), 'current frozen driver closure')
        else:
            require(value['source_drift'] == 0 and value['no_std']['exit'] == value['all']['exit'] == 0, 'shared/no_std strict success')
            require(value['sources'] == __import__('dns_publication_acceptance' if name == 'publication' else 'tcp_attachment_acceptance').hashes(),
                    'current frozen shared closure')
            match = re.search(r'test result: ok\. (\d+) passed; 0 failed', value['all']['output'])
            require(match and int(match[1]) == 861, '861 unique shared tests, never sum repeated runs')
            roster = item['roster']
            wanted = config.census.expected() | PUBLICATION_TESTS | ATTACHMENT_TESTS
            require(len(wanted) == 861 and roster['exit'] == 0, '841 original plus 20 new named tests')
            names = re.findall(r'^(\S+): test$', roster['output'], re.M)
            require(len(names) == len(set(names)) == 861 and set(names) == wanted, 'exact executable shared test identities')
            shared.append(int(match[1]))
    return shared[0]


def validate(value, receipt):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'netd milestone schema and status')
    require(value['source'] == u.snapshot() and value['historical_receipts'] == config.histories(receipt)
            and value['contracts'] == contracts(), 'full source/history/contract freeze')
    require(native_checks(value['native']) == value['shared_tests'] == 861, 'shared native evidence count')
    require(value['full_guest_boots'] == 4 and value['netd_ring3_verified'] is True
            and value['persistent_supervision_verified'] is False and value['long_lease_renewal_verified'] is False
            and value['nss_publication_verified'] is False and value['public_network_connections'] == 0
            and value['host_network_configuration_changes'] is False, 'precise milestone limits')
    require([g['denied'] for g in value['guests']] == [False, True], 'allowed and denied complete groups')
    for group in value['guests']:
        build = group['build']
        feature = 'network-config-denied-control' if group['denied'] else 'network-config-probe'
        require(build['source'] == value['source'] and build['features'] == [feature]
                and build['build']['exit_code'] == build['clippy']['exit_code'] == 0, 'strict matching kernel build and authority feature')
        kernel = config.artifact(build['artifact']['path'])
        require(sha(kernel) == build['artifact']['sha256'], 'actual frozen kernel')
        volume_guard(group, kernel)
        require(len(volume_controls(group, kernel)) == 2, 'actual archive hash and member mismatch controls')
        kernel_elf = config.artifact(group['kernel_elf']['path'])
        require(sha(kernel_elf) == group['kernel_elf']['sha256']
                and config.sockets.entry_layout(kernel_elf) == group['entry_layout'], 'original entry layout')
        require(set(group['apps']) == set(APPS), 'three exact actual programs')
        original = config.users(argparse.Namespace(qemu=group['qemu'], zig=None)).UART_COMMANDS
        require(group['uart_commands'] == commands() + original, 'exact unmodified original Shell commands after netd windows')
        output = kernel_elf.parents[3]
        for name in APPS:
            require(config.elf.elf_audit((output / 'users' / name).read_bytes()) == group['apps'][name], 'actual bounded user ELF: ' + name)
        require(len(group['runs']) == len(group['observations']) == len(group['derived']) == 2, 'fresh and reboot actual captures')
        for ordinal, (run, record, derived) in enumerate(zip(group['runs'], group['observations'], group['derived']), 1):
            observation = json.loads(config.artifact(record).read_text(encoding='utf-8'))
            config.observation_guard(observation, run, identity(group, ordinal))
            config.observation_controls(observation, run, identity(group, ordinal))
            require(derived == check_run(run, group['denied'], ordinal, kernel, group['qemu'], group['uart_commands']),
                    'replayed full lifecycle and independent actual wire evidence')


def replay_controls(value, receipt):
    rejected = []
    for name in ('wrong-source', 'wrong-feature', 'wrong-app', 'wrong-volume', 'wrong-boot-count', 'false-supervision',
                 'missing-original-pass', 'missing-device-submit', 'missing-memory', 'missing-capture', 'wrong-derived'):
        changed = copy.deepcopy(value)
        group = changed['guests'][0]
        if name == 'wrong-source':
            changed['source']['sha256'] = '0' * 64
        elif name == 'wrong-feature':
            group['build']['features'] = ['network-config-denied-control']
        elif name == 'wrong-app':
            group['apps']['netd']['sha256'] = '0' * 64
        elif name == 'wrong-volume':
            group['volume']['bytes'] -= 512
        elif name == 'wrong-boot-count':
            changed['full_guest_boots'] = 3
        elif name == 'false-supervision':
            changed['persistent_supervision_verified'] = True
        elif name == 'missing-capture':
            group['observations'].pop()
        elif name == 'wrong-derived':
            group['derived'][0]['wire']['frames'] = 0
        else:
            original = group['runs'][0]['stdout']
            pattern = {'missing-original-pass': r'^PASS .*\n', 'missing-device-submit': r'^DEVICE_ASYNC_SUBMITTED .*\n',
                       'missing-memory': r'^COMPILER_MEMORY.*\n'}[name]
            text = re.sub(pattern, '', original, flags=re.M)
            require(text != original, 'receipt control actually changes evidence: ' + name)
            group['runs'][0]['stdout'] = text
        try:
            validate(changed, receipt)
        except (AssertionError, KeyError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('accepted damaged netd receipt: ' + name)
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--full', action='store_true')
    mode.add_argument('--verify-receipt', type=Path)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'target/network-net-service-ring3')
    parser.add_argument('--cargo-target-dir', type=Path, help='reuse only Cargo compilation products; artifact identity is independently selected')
    parser.add_argument('--receipt', type=Path, default=RECEIPT)
    args = parser.parse_args()
    args.output_dir = args.output_dir.resolve()
    args.cargo_target_dir = (args.cargo_target_dir or args.output_dir / 'dependency').resolve()
    receipt = (args.verify_receipt or args.receipt).resolve()
    require(args.output_dir.is_relative_to((ROOT / 'target').resolve())
            and args.cargo_target_dir.is_relative_to((ROOT / 'target').resolve()) and receipt.is_relative_to(ROOT), 'local products')
    if not args.full:
        value = json.loads(receipt.read_text(encoding='utf-8'))
        validate(value, receipt)
        replay_controls(value, receipt)
        print('NET_SERVICE_RECEIPT_OK shared=861 recorded_boots=4 fresh_boots=0 sha256=' + sha(receipt), flush=True)
        return
    require(not receipt.exists() and args.qemu.is_file() and args.zig.is_file(), 'new receipt and existing selected tools')
    args.output_dir.mkdir(parents=True, exist_ok=True)
    before, history, contract = u.snapshot(), config.histories(receipt), contracts()
    native = {}
    for name, (script, result, _) in STAGES.items():
        output = args.output_dir / name
        command = [sys.executable, '-X', 'utf8', '-B', '-u', ROOT / 'tools/network' / script, '--out-dir', output]
        command += ['--zig', args.zig] if name == 'driver' else ['--cargo-target-dir', args.cargo_target_dir]
        run = n.run_chain(command, silence_timeout=600, env=n.environment())
        path = output / result
        native[name] = dict(path=path.relative_to(ROOT).as_posix(), sha256=sha(path), command=run)
        if name != 'driver':
            executable = output / ('publication.exe' if name == 'publication' else 'attachment.exe')
            native[name]['roster'] = n.run([executable, '--list'], env=n.environment())
        require(before == u.snapshot() and history == config.histories(receipt) and contract == contracts(), 'freeze after native stage')
        save(args.output_dir / ('native-' + name + '.json'), native[name])
    native_checks(native)
    groups = []
    for denied in (False, True):
        group = guest(args, denied)
        save(args.output_dir / ('guest-denied.json' if denied else 'guest-allowed.json'), group)
        groups.append(group)
    value = dict(schema=SCHEMA, status='milestone_passed', source=before, historical_receipts=history, contracts=contract,
                 native=native, guests=groups, shared_tests=861, full_guest_boots=4, netd_ring3_verified=True,
                 persistent_supervision_verified=False, long_lease_renewal_verified=False, nss_publication_verified=False,
                 public_network_connections=0, host_network_configuration_changes=False)
    validate(value, receipt)
    value['replay_controls'] = replay_controls(value, receipt)
    save(receipt, value)
    print('NET_SERVICE_RING3_ACCEPTANCE_OK shared=861 boots=4 netd=1 supervision=0 nss=0 receipt=' + str(receipt), flush=True)


if __name__ == '__main__':
    main()
