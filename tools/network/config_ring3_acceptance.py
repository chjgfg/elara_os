"""Real Shell ip/netcfg on an unconfigured guest VirtIO interface.

Only QEMU user networking is used. No host adapter, route, DNS, proxy, firewall,
service, driver or registry configuration is touched. Default is receipt replay.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode = True
import census
import compiler_memory
import config_acceptance as query
import dhcp_control_acceptance as dhcp
import dhcp_deadline_acceptance as deadline
import output_record_acceptance as output_records
import config_ring3_wire as wire
import shell_acceptance as shell
import socket_acceptance as sockets
import user_dns_pipeline_ring3_acceptance as elf

n, u, ROOT = shell.n, shell.u, shell.ROOT
OUT = ROOT / 'target/network-config-ring3'
RECEIPT = ROOT / 'docs/network-config-acceptance-2026-12-02.json'
SCHEMA = 'elara.network-config-ring3.v1'
RESULT_KEYS = frozenset(['command', 'exit_code', 'seconds', 'stdout', 'uart_commands', 'uart_controls'])
BACKEND = 'user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off'
COMMANDS = [
    ('LINK_BEFORE', '/bin/ip link'), ('ADDR_BEFORE', '/bin/ip -4 addr'),
    ('ROUTE_BEFORE', '/bin/ip -4 route'), ('DHCP_BEFORE', '/bin/netcfg dhcp status'),
    ('ACQUIRE', '/bin/netcfg dhcp acquire 6000'), ('DHCP_BOUND', '/bin/netcfg dhcp status'),
    ('ADDR_BOUND', '/bin/ip -4 addr'), ('ROUTE_BOUND', '/bin/ip -4 route'),
    ('STOP', '/bin/netcfg dhcp stop'), ('ADDR_STOP', '/bin/ip -4 addr'),
    ('ROUTE_STOP', '/bin/ip -4 route'), ('DHCP_STOP', '/bin/netcfg dhcp status'),
    ('ACQUIRE_AGAIN', '/bin/netcfg dhcp acquire 6000'),
    ('DHCP_AGAIN', '/bin/netcfg dhcp status'), ('STOP_AGAIN', '/bin/netcfg dhcp stop'),
]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write('\n'); output.flush(); os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'durable JSON roundtrip')


def artifact(name):
    path = (ROOT / name).resolve()
    n.require(path.is_relative_to((ROOT / 'target').resolve()) and path.is_file(), 'existing local target artifact')
    return path


def contracts():
    names = ['src/user_runtime/apps/net_config/README.md', 'src/user_runtime/apps/net_dhcp/README.md']
    return {name: sha(ROOT / name) for name in names}


def histories(receipt):
    values = {p.relative_to(ROOT).as_posix(): sha(p) for p in sorted((ROOT / 'docs').glob('network*-acceptance*.json'))
              if p.resolve() != receipt.resolve()}
    n.require(len(values) >= 39 and 'docs/network-user-dns-pipeline-acceptance-2026-12-02.json' in values,
              'all prior immutable network receipts including delivered DNS pipeline')
    return values


def expected_passes(denied):
    old = json.loads((ROOT / 'docs/network-shell-acceptance-2026-12-02.json').read_text(encoding='utf-8'))
    text = old['evidence']['denied']['boot']['stdout'] if denied else old['evidence']['shell'][0]['boots'][0]['boot']['stdout']
    values = re.findall(r'^PASS (\S+)', text, re.M)
    n.require(len(values) == len(set(values)) == (20 if denied else 21), 'exact original complete Shell scenario identities')
    return [name.replace('ring3_shell_getent_curl_inherited_network', 'ring3_shell_ip_dhcp_control_inherited_network') for name in values]


def command_guard(command, kernel, qemu):
    n.require(Path(command[0]).resolve() == Path(qemu).resolve() and Path(command[0]).name.lower() == 'qemu-system-x86_64.exe',
              'exact selected QEMU executable')
    netdevs = []
    for at, arg in enumerate(command):
        n.require(not str(arg).startswith(('-netdev=', '-nic=', '-net=')), 'no alternate network option spelling')
        if arg == '-netdev':
            n.require(at + 1 < len(command), 'complete network option'); netdevs.append(command[at + 1])
        if arg in ['-nic', '-net']:
            n.require(at + 1 < len(command) and command[at + 1] == 'none', 'no default host interface backend')
    n.require(netdevs == [BACKEND] and command.count('-nic') == 1, 'only explicit guest QEMU user backend')
    n.require(command.count('-kernel') == 1 and Path(command[command.index('-kernel') + 1]).resolve() == kernel.resolve(),
              'exact built kernel executed')


def commands():
    values = ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status', 'echo NET_SHELL_MEMORY_END',
              'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN', '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END']
    for name, command in COMMANDS:
        values += ['echo NET_CONFIG_' + name + '_BEGIN', command, 'status', 'echo NET_CONFIG_' + name + '_END']
    return values


def users(args):
    a = shell.users(args.qemu, args.zig); original = a.build_users
    def build_users(root, output):
        original(root, output); sdk = root / 'src/user_runtime/sdk'
        for name, component, app in [('ip', 'config', 'net_config'), ('netcfg', 'dhcp', 'net_dhcp')]:
            path = output / 'users' / name
            a.capture([*compiler_memory.flags(args.zig), '-Wl,--no-undefined', sdk / 'start.S', sdk / 'runtime.c',
                       sdk / 'threads.c', sdk / 'thread.S', sdk / 'net' / component / 'mod.c',
                       *([sdk / 'net/manual_config/mod.c'] if name == 'netcfg' else []),
                       *(['-Wl,-T,' + str(root / compiler_memory.DISCARD_COMMENTS_SCRIPT)] if name == 'netcfg' else []),
                       root / 'src/user_runtime/apps' / app / 'mod.c', '-o', path])
            elf.elf_audit(path.read_bytes())
    a.build_users = build_users
    return a


def disk(a, output):
    path, fixture = shell.disk(a, output)
    with path.open('rb') as source:
        source.seek(1024 * 1024); original = source.read(1024 * 1024)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(original), mode='r') as prior:
            for member in prior.getmembers():
                archive.addfile(member, prior.extractfile(member))
        for name in ['ip', 'netcfg']:
            data = (output / 'users' / name).read_bytes()
            info = tarfile.TarInfo('bin/' + name); info.size, info.mode, info.mtime = len(data), 0o111, 0
            archive.addfile(info, io.BytesIO(data))
    volume = stream.getvalue(); a.boot_trust.audit(volume)
    n.require(len(volume) <= 1024 * 1024, 'original one-MiB boot archive limit')
    with path.open('r+b') as target:
        target.seek(1024 * 1024); target.write(volume)
    return path, fixture, dict(bytes=len(volume), sha256=hashlib.sha256(volume).hexdigest())


def vm_command(a, binary, path):
    return [a.QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-smp', '2', '-m', '20M',
            '-object', 'memory-backend-ram,id=mem0,size=10M', '-object', 'memory-backend-ram,id=mem1,size=10M',
            '-numa', 'node,nodeid=0,cpus=0,memdev=mem0', '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
            '-numa', 'dist,src=0,dst=1,val=21',
            '-drive', f'file={path},format=raw,if=none,id=asyncblock,cache=writeback',
            '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-nic', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary,
            '-netdev', BACKEND, '-device', 'virtio-net-pci,disable-legacy=on,netdev=external,mac=02:00:00:00:00:01,addr=5']


def capture(a, command, path, identity):
    observed = []; value = dict(schema='elara.network-config-boot-observation.v1', identity=identity,
                               requested_command=list(map(str, command)), expected_exit=33)
    try:
        result = a.capture_vm(command, 33, observed.append)
    except BaseException as error:
        value.update(status='capture_raised', uart=''.join(observed), uart_complete=False, exit_code=None,
                     exception=dict(type=type(error).__name__, message=str(error)))
        save(path, value); raise
    value.update(status='capture_returned', result=copy.deepcopy(result), uart=''.join(observed))
    save(path, value)
    n.require(set(result) == RESULT_KEYS, 'exact complete original capture keys')
    return result


def observation_guard(observation, run, identity):
    n.require(observation['schema'] == 'elara.network-config-boot-observation.v1'
              and observation['status'] == 'capture_returned' and set(observation['result']) == RESULT_KEYS
              and observation['result'] == run and observation['expected_exit'] == 33
              and observation['uart'] and run['stdout'].startswith(observation['uart'])
              and observation['identity'] == identity, 'complete raw observation keys, UART, result and build identity')
    requested = list(observation['requested_command']); actual = run['command']
    n.require(requested.count('-serial') == 1 and '-chardev' not in requested
              and requested[requested.index('-serial') + 1] == 'stdio'
              and len(actual) == len(requested) + 2 and actual[-2] == '-chardev', 'only original capture serial rewrite')
    serial = re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([0-9]+)', actual[-1])
    n.require(serial is not None and 0 < int(serial[1]) < 65536, 'actual bounded loopback UART port')
    requested[requested.index('-serial') + 1] = 'chardev:uart'
    n.require(actual[:-2] == requested, 'requested and actually executed commands agree exactly')


def observation_controls(observation, run, identity):
    rejected = []
    for key in sorted(RESULT_KEYS):
        changed = copy.deepcopy(observation); del changed['result'][key]
        try: observation_guard(changed, run, identity)
        except (AssertionError, KeyError): rejected.append(key)
        else: raise AssertionError('accepted incomplete raw observation result: ' + key)
    return rejected


def guest(args, denied):
    a = users(args); output = OUT / ('denied' if denied else 'allowed')
    feature = 'network-config-denied-control' if denied else 'network-config-probe'
    binary = a.build_kernel(output=output, features=[feature])
    build = json.loads((output / 'kernel-build.json').read_text(encoding='utf-8'))
    kernel_elf = output / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    apps = {name: elf.elf_audit((output / 'users' / name).read_bytes()) for name in ['ip', 'netcfg']}
    path, fixture, volume = disk(a, output); runs = []; observations = []
    a.UART_COMMANDS = commands() + a.UART_COMMANDS
    for ordinal in [1, 2]:
        command = vm_command(a, binary, path); command_guard(list(map(str, command)), binary, args.qemu)
        n.require(sha(binary) == build['artifact']['sha256'] and build['source'] == u.snapshot(), 'frozen source/kernel before each boot')
        record = output / ('boot-observation-' + str(ordinal) + '.json')
        identity = dict(denied=denied, ordinal=ordinal, source_sha256=build['source']['sha256'],
                        kernel_sha256=sha(binary), apps=apps)
        result = capture(a, command, record, identity)
        # Save raw evidence before any derived wire/scenario assertion can fail.
        runs.append(result); observations.append(record.relative_to(ROOT).as_posix())
        check_run(result, denied, ordinal, binary, args.qemu, a.UART_COMMANDS)
        with path.open('rb') as source:
            source.seek(-512, 2); n.require(source.read() == fixture, 'original async block fixture remains intact')
    return dict(denied=denied, build=build, kernel_elf=dict(path=kernel_elf.relative_to(ROOT).as_posix(), sha256=sha(kernel_elf)),
                entry_layout=sockets.entry_layout(kernel_elf), apps=apps, runs=runs, observations=observations,
                uart_commands=a.UART_COMMANDS, volume=volume, qemu=str(args.qemu))


def check_run(run, denied, ordinal, kernel, qemu, uart_commands):
    n.require(set(run) == RESULT_KEYS and run['exit_code'] == 33 and run['uart_commands'] == uart_commands
              and run['uart_controls'] == [0, 1], 'complete original boot and interactive controls')
    text = run['stdout']; command_guard(run['command'], kernel, qemu)
    n.require(re.findall(r'^PASS (\S+)', text, re.M) == expected_passes(denied), 'all exact original full Shell scenario identities')
    n.require('USER_ACCEPTANCE_OK' in text and 'EXTERNAL_DMA_RECLAIM pages=3' in text
              and 'DEVICE_ASYNC_COMPLETED 2 irq=' in text and 'CONTEXT_MODE xsave-avx' in text, 'full DMA/IRQ/CPU lifecycle')
    n.require(('DATA_CREATED' if ordinal == 1 else 'DATA_RETAINED') in text
              and (ordinal == 1 or 'DATA_CREATED' not in text), 'original volume fresh/reboot persistence')
    shell.memory_guard(text); wire.verify(text, denied=denied); wire.controls(text, denied=denied)


def control_checks(items, expected, prefix, *, rust=False):
    n.require(len(items) == len(expected) and {item['name'] for item in items} == set(expected), 'exact necessity control identities')
    for item in items:
        built, failed = item['build'], item['failed']
        n.require(built['exit'] == 0 and failed['exit'] == (101 if rust else 1), 'mutation compiles and fails only during execution')
        if rust:
            test = failed['command'][1]
            n.require(failed['command'][2:] == ['--exact', '--nocapture'] and test.endswith('::' + expected[item['name']])
                      and 'test ' + test + ' ... FAILED' in failed['output']
                      and '0 passed; 1 failed' in failed['output'], 'designated unique Rust assertion actually fails')
        else:
            n.require(prefix + '_FAIL ' + expected[item['name']] in failed['output'], 'designated native assertion actually fails')


def native_checks(native):
    records = {name: json.loads(artifact(native[name + '_receipt']).read_text(encoding='utf-8'))
               for name in ['query', 'dhcp', 'output', 'deadline']}
    n.require(set(native['artifacts']) == {native[name + '_receipt'] for name in records}, 'exact four original native receipts')
    for name, digest in native['artifacts'].items():
        n.require(sha(artifact(name)) == digest, 'unaltered raw native acceptance evidence')
    for name, provider in [('query', query.source_hashes), ('dhcp', dhcp.hashes),
                           ('output', output_records.hashes), ('deadline', deadline.hashes)]:
        record = records[name]
        n.require(record['sources'] == provider() and native[name + '_command']['exit'] == 0, 'current exact native source and successful stage')
    q, d, o, t = (records[name] for name in ['query', 'dhcp', 'output', 'deadline'])
    census.validate(re.findall(r'^test (\S+) \.\.\. ok$', q['rust_all']['output'], re.M))
    for record, marker, count in [(q, 'NET_CONFIG_NATIVE', 565), (d, 'NET_DHCP_NATIVE', 997), (t, 'NET_DHCP_NATIVE', 997)]:
        n.require(record['native_build']['exit'] == record['native']['exit'] == 0
                  and marker + '_OK checks=' + str(count) in record['native']['output'], 'actual complete native positive execution')
    for record in [q, d]:
        n.require(record['rust_build']['exit'] == record['rust_all']['exit'] == record['no_std']['exit'] == 0, 'actual Rust build/full execution/no_std')
    n.require('14 passed; 0 failed' in q['rust_query']['output'] and q['rust_query']['exit'] == 0
              and '2 passed; 0 failed' in q['rust_network_query']['output'] and q['rust_network_query']['exit'] == 0
              and '14 passed; 0 failed' in d['rust_control']['output'] and d['rust_control']['exit'] == 0, 'all targeted query and DHCP Rust tests')
    control_checks(q['controls'], dict(zip(['route-scope', 'query-generation', 'duplicate-grant', 'original-budget', 'independent-grant', 'writable-output', 'second-pin-cleanup', 'exact-service'],
        ['query_route_view_never_includes_other_interfaces_or_mutates_route_selection', 'query_snapshots_validate_instance_generation_and_read_current_configuration', 'query_authorization_is_atomic_for_foreign_stale_duplicate_and_empty_interfaces', 'query_task_and_global_budget_denials_never_enter_provider_or_charge', 'query_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot', 'query_readonly_destination_is_rejected_before_provider_or_budget', 'query_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge', 'query_inner_service_key_is_revalidated_after_runtime_entry_without_charge'])), '', rust=True)
    control_checks(d['controls'], dict(zip(['independent-grant', 'original-budget', 'writable-output', 'stop-identity'],
        ['dhcp_control_ungranted_actor_cannot_borrow_another_control_record', 'dhcp_control_original_budget_denial_and_wait_never_mutate', 'dhcp_control_validates_and_pins_output_before_any_configuration_effect', 'dhcp_control_abi_drives_real_dora_and_requires_backend_and_full_probe_wait'])), '', rust=True)
    control_checks(q['native_controls'], {'query-op': 'only actual query syscall is permitted', 'snapshot-validation': 'malformed kernel bytes are not rendered'}, 'NET_CONFIG_NATIVE')
    control_checks(d['native_controls'], {'dhcp-op': 'only actual DHCP control syscall is permitted', 'snapshot-validation': 'malformed kernel bytes never rendered', 'bound-completion': 'acquire waits for bound after queued backend and probe states'}, 'NET_DHCP_NATIVE')
    control_checks(t['controls'], {'historical-command': 'bound control completion at or beyond deadline is timeout', 'fresh-ticks': 'bound control completion at or beyond deadline is timeout', 'strict-deadline': 'bound control completion at or beyond deadline is timeout', 'clock-reversal': 'bound control clock reversal is rejected before success'}, 'NET_DHCP_NATIVE')
    n.require(t['historical_commit'] == '7fb2acbe807739164550a5754f1d6d29b00601fd'
              and o['historical_commit'] == '023c84d60ae40027520ec8d78e6759dc7abe7802' and set(o['apps']) == {'ip', 'netcfg'}, 'exact historical controls and both output programs')
    for name, item in o['apps'].items():
        marker = 'NET_CONFIG_NATIVE' if name == 'ip' else 'NET_DHCP_NATIVE'
        n.require(item['native_build']['exit'] == item['native']['exit'] == item['elf_build']['exit'] == 0
                  and marker + '_OK' in item['native']['output'], 'actual current formatter and ELF builds')
        control_checks(item['controls'], {'historical-emitter': 'one raw write per complete record', 'fragmented-emitter': 'one bounded complete line per write', 'short-write-accepted': 'partial AGAIN zero and failed output never retry or continue'}, marker)
    library = Path(q['dependency']['path'])
    n.require(library.is_file() and sha(library) == q['dependency']['sha256'] == d['dependency']['sha256']
              and library.resolve() == Path(d['dependency']['path']).resolve(), 'query and DHCP use the identical selected protocol artifact')


def validate(value, receipt):
    n.require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed' and value['source'] == u.snapshot(), 'same complete current source freeze')
    n.require(value['historical_receipts'] == histories(receipt) and value['contracts'] == contracts(), 'all prior raw receipts and current module contracts')
    native_checks(value['native'])
    n.require(len(value['guests']) == 2 and [g['denied'] for g in value['guests']] == [False, True], 'both compiled authority modes')
    for group in value['guests']:
        denied = group['denied']; build = group['build']; kernel = artifact(build['artifact']['path'])
        feature = 'network-config-denied-control' if denied else 'network-config-probe'
        n.require(build['source'] == value['source'] and build['features'] == [feature]
                  and build['build']['exit_code'] == build['clippy']['exit_code'] == 0
                  and sha(kernel) == build['artifact']['sha256'], 'exact strict same-source compiled feature/kernel')
        kelf = artifact(group['kernel_elf']['path'])
        n.require(sha(kelf) == group['kernel_elf']['sha256'] and sockets.entry_layout(kelf) == group['entry_layout']
                  and len(group['entry_layout']['executable_entries']) > 20, 'actual executable interrupt/context entry layout')
        for name, app in group['apps'].items():
            n.require(elf.elf_audit((kernel.parent / 'users' / name).read_bytes()) == app, 'executed strict ELF identity')
        n.require(set(group['apps']) == {'ip', 'netcfg'} and len(group['runs']) == len(group['observations']) == 2, 'both actual programs and fresh/reboot pairs')
        for ordinal, (run, record) in enumerate(zip(group['runs'], group['observations']), 1):
            observation = json.loads(artifact(record).read_text(encoding='utf-8'))
            identity = dict(denied=denied, ordinal=ordinal, source_sha256=value['source']['sha256'],
                            kernel_sha256=build['artifact']['sha256'], apps=group['apps'])
            observation_guard(observation, run, identity)
            n.require(set(observation_controls(observation, run, identity)) == RESULT_KEYS, 'all six missing raw result keys rejected independently')
            command_guard(observation['requested_command'], kernel, group['qemu'])
            check_run(run, denied, ordinal, kernel, group['qemu'], group['uart_commands'])
    n.require(value['shared_tests'] == census.TOTAL == 841 and value['full_guest_boots'] == 4
              and value['dhcp_ring3_verified'] is True and value['public_network_connections'] == 0
              and value['nss_publication_verified'] is False and value['persistent_lease_daemon'] is False
              and value['host_network_configuration_changes'] is False, 'precise bounded configuration milestone')


def replay_controls(value, receipt):
    rejected = []
    for name in ['missing-original-pass', 'wrong-source', 'duplicated-role', 'wrong-app', 'missing-observation', 'forged-boot-count', 'requested-command-drift']:
        changed = copy.deepcopy(value); group = changed['guests'][0]
        if name == 'missing-original-pass':
            group['runs'][0]['stdout'] = group['runs'][0]['stdout'].replace('PASS unified_boot_pool', 'HIDDEN unified_boot_pool', 1)
            if changed == value:
                group['runs'][0]['stdout'] = group['runs'][0]['stdout'].replace('PASS ', 'HIDDEN ', 1)
        elif name == 'wrong-source': group['build']['source']['sha256'] = '0' * 64
        elif name == 'duplicated-role': changed['guests'][1]['denied'] = False
        elif name == 'wrong-app': group['apps']['ip']['sha256'] = '0' * 64
        elif name == 'missing-observation': group['observations'] = []
        elif name == 'forged-boot-count': changed['full_guest_boots'] = 8
        else:
            observation = json.loads(artifact(group['observations'][0]).read_text(encoding='utf-8'))
            observation['requested_command'] += ['-smp', '99']
            try: observation_guard(observation, group['runs'][0], observation['identity'])
            except (AssertionError, KeyError): rejected.append(name); continue
            raise AssertionError('accepted changed requested command')
        n.require(changed != value, 'nonempty receipt necessity control')
        try: validate(changed, receipt)
        except (AssertionError, KeyError, ValueError): rejected.append(name)
        else: raise AssertionError('accepted corrupted configuration receipt: ' + name)
    return dict(synthetic_only=True, fresh_boots=0, rejected=rejected)


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__); mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--full', action='store_true'); mode.add_argument('--verify-receipt', type=Path)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--output-dir', type=Path, default=OUT); parser.add_argument('--receipt', type=Path, default=RECEIPT)
    args = parser.parse_args(); OUT = args.output_dir.resolve(); receipt = (args.verify_receipt or args.receipt).resolve()
    n.require(OUT.is_relative_to((ROOT / 'target').resolve()) and receipt.is_relative_to(ROOT.resolve()), 'local declared product locations')
    if not args.full:
        value = json.loads(receipt.read_text(encoding='utf-8')); validate(value, receipt); replay_controls(value, receipt)
        print('CONFIG_RING3_RECEIPT_OK shared=841 recorded_boots=4 fresh_boots=0 dhcp_ring3=1 nss_publication=0 sha256=' + sha(receipt), flush=True); return
    n.require(not receipt.exists() and args.qemu.is_file() and args.zig.is_file(), 'new receipt and existing selected tools')
    OUT.mkdir(parents=True, exist_ok=True); before = u.snapshot(); history = histories(receipt); contract = contracts()
    native = dict(artifacts={}); python = [sys.executable, '-X', 'utf8', '-B', '-u']
    stages = [('query', 'config_acceptance.py', 'config-acceptance.json', ['--cargo-target-dir', str(OUT / 'dependency')]),
              ('dhcp', 'dhcp_control_acceptance.py', 'dhcp-control-acceptance.json', []),
              ('output', 'output_record_acceptance.py', 'output-record-acceptance.json', ['--before-commit', '023c84d60ae40027520ec8d78e6759dc7abe7802']),
              ('deadline', 'dhcp_deadline_acceptance.py', 'dhcp-deadline-acceptance.json', ['--before-commit', '7fb2acbe807739164550a5754f1d6d29b00601fd'])]
    for name, script, result, extra in stages:
        output = OUT / name
        if name == 'dhcp':
            selected = json.loads(artifact(native['query_receipt']).read_text(encoding='utf-8'))['dependency']['path']
            extra = ['--smoltcp-rlib', selected]
        native[name + '_command'] = n.run_chain([*python, ROOT / 'tools/network' / script, '--zig', args.zig, '--out-dir', output, *extra], silence_timeout=600)
        path = output / result; native['artifacts'][path.relative_to(ROOT).as_posix()] = sha(path)
        native[name + '_receipt'] = path.relative_to(ROOT).as_posix()
        n.require(u.snapshot() == before and histories(receipt) == history and contracts() == contract, 'all frozen inputs after native stage')
        save(OUT / ('native-stage-' + name + '.json'), dict(source=before, completed_stage=name, native=native))
    groups = []
    for denied in [False, True]:
        group = guest(args, denied)
        save(OUT / ('guest-denied.json' if denied else 'guest-allowed.json'), group)
        groups.append(group)
    value = dict(schema=SCHEMA, status='milestone_passed', source=before, historical_receipts=history, contracts=contract,
                 native=native, guests=groups, shared_tests=841, full_guest_boots=4, dhcp_ring3_verified=True,
                 public_network_connections=0, nss_publication_verified=False, persistent_lease_daemon=False,
                 host_network_configuration_changes=False)
    validate(value, receipt); value['replay_controls'] = replay_controls(value, receipt); save(receipt, value)
    print('CONFIG_RING3_ACCEPTANCE_OK shared=841 boots=4 dhcp_ring3=1 nss_publication=0 receipt=' + str(receipt), flush=True)


if __name__ == '__main__':
    main()
