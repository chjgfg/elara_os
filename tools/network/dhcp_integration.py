"""Integrate trusted DHCPv4 core; recheck its receipt without running tools.

Four original static UDP4/UDP6 Ring3 boots are compatibility regressions only.
They do not exercise DHCP in Ring3 or claim a user network configuration service.
All network traffic stays inside the original QEMU hub; no host network setup.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import acceptance as core
import census
import dhcp_acceptance as d
import socket_acceptance as s
import udp6_ring3_acceptance as six

n, u, ROOT = s.n, s.u, s.ROOT
OUT = ROOT/'target/network-dhcp-integration'
RECEIPT = ROOT/'docs/network-dhcp-acceptance-2026-12-02.json'
SCHEMA = 'elara.network-dhcp-integration.v1'
CONTROL_TESTS = {
    'response-before-handoff': 'dhcp_offer_and_ack_require_actual_backend_commit',
    'probe-before-handoff': 'dhcp_probe_wait_starts_only_after_backend_acceptance_and_next_clock',
    'active-transport': 'dhcp_active_tcp_blocks_address_change_without_destroying_transport',
    'lease-expiry': 'dhcp_expiry_via_regular_time_gate_preserves_ipv6_identity_queue_and_socket',
    'ipv4-handle-revocation': 'dhcp_expiry_via_regular_time_gate_preserves_ipv6_identity_queue_and_socket',
    'route-atomicity': 'dhcp_route_capacity_blocks_atomic_application_until_capacity_returns',
    'icmp-revocation': 'dhcp_withdrawal_revokes_deferred_icmp_with_accurate_reason',
    'blocked-candidate-conflict': 'dhcp_applyblocked_conflict_must_not_bind_duplicate_address',
    'same-renewal-provenance': 'dhcp_same_configuration_blocked_renewal_does_not_monitor_new_address_conflicts',
    'blocked-link-proof-reset': 'dhcp_blocked_probe_proof_is_invalidated_by_link_down',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def historical(receipt):
    result = {p.relative_to(ROOT).as_posix(): sha(p)
              for p in sorted((ROOT/'docs').glob('network*-acceptance*.json'))
              if p.resolve() != receipt.resolve()}
    n.require(len(result) >= 37 and 'docs/network-user-nss-acceptance-2026-12-02.json' in result,
              'all existing network acceptance receipts including delivered NSS')
    return result


def identities(result, prefix=''):
    n.require(result['exit'] == 0, 'successful exact test process')
    names = re.findall(r'^test (\S+) \.\.\. ok$', result['output'], re.M)
    n.require(names and len(names) == len(set(names)) and all(x.startswith(prefix) for x in names),
              'unique actual test output identities')
    n.require(f'test result: ok. {len(names)} passed; 0 failed; 0 ignored' in result['output'],
              'all declared tests executed without ignored failures')
    return names


def dhcp_core(flags):
    d.OUT = OUT/'core'
    d.OUT.mkdir(parents=True, exist_ok=True)
    sources = {p.relative_to(d.SOURCE).as_posix(): p.read_text(encoding='utf-8')
               for p in d.SOURCE.rglob('*.rs')}
    binary = d.OUT/'network-dhcp-tests.exe'
    no_std = d.run(['rustc', '--edition=2021', '-D', 'warnings', '--crate-type', 'rlib',
                    '--crate-name', 'elara_dhcp_core', *flags, d.SOURCE/'standalone.rs',
                    '-o', d.OUT/'libelara_dhcp_core.rlib'])
    compiled = d.run(['rustc', '--edition=2021', '-D', 'warnings', '--test', *flags,
                      d.SOURCE/'standalone.rs', '-o', binary])
    tests = d.run([binary, '--test-threads=1'])
    return dict(no_std=no_std, compile_tests=compiled, tests=tests,
                controls=d.controls(flags, sources))


def validate_shared(shared):
    names = identities(shared['tests'])
    n.require(len(names) == 811 and names == shared['test_identities'], '811 actual shared tests')
    n.require(census.TOTAL == 811 and census.validate(names) == shared['test_groups'] == census.GROUPS,
              'complete current declared census with all original identities')
    groups = Counter(name.split('::', 1)[0] for name in names)
    n.require(groups['network'] == 346 and groups['network_runtime'] == 83,
              '346 core and 83 original Service tests')
    n.require(len(census.DHCP_TESTS) == 29 and census.DHCP_TESTS <= set(names),
              '28 DHCP production tests and one original Service gate')
    for key in ['formatting', 'no_std', 'user_no_std', 'compile_tests', 'clippy']:
        n.require(shared[key]['exit'] == 0, 'strict shared '+key)
    roots = shared['roots']
    n.require(len(roots) == 2, 'both original root-library regressions')
    host = ROOT/'src/user_runtime/host_tests.rs'
    frozen = json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
    n.require(sha(host) == frozen['source']['entries']['src/user_runtime/host_tests.rs'],
              'unchanged original host fixture')
    host_names = {'user_runtime::tests::service_tests::host_tests::'+name for name in
                  re.findall(r'#\[test\]\s+fn (\w+)\(', host.read_text(encoding='utf-8'))}
    n.require(len(host_names) == 6, 'six explicitly named original host-only tests')
    for root, prefix in zip(roots, ['network_runtime::', 'user_runtime::']):
        expected = {name for name in names if name.startswith(prefix)}
        if prefix == 'user_runtime::':
            expected |= host_names
        n.require(set(identities(root, prefix)) == expected, 'complete root regression '+prefix)
    return names


def validate_core(item, shared_names):
    for key in ['no_std', 'compile_tests']:
        n.require(item[key]['exit'] == 0, 'strict standalone DHCP '+key)
    names = identities(item['tests'], 'network::')
    n.require(len(names) == 346 and set(names) == {x for x in shared_names if x.startswith('network::')},
              'all 346 same-source core identities')
    dhcp = {x for x in names if x.startswith(d.PREFIX)}
    declared = {d.PREFIX+name for name in re.findall(
        r'^fn (dhcp_\w+)\(', (d.SOURCE/'dhcp/tests.rs').read_text(encoding='utf-8'), re.M)}
    n.require(len(dhcp) == 28 and dhcp == declared, 'all 28 current production DHCP cases')
    controls = item['controls']
    n.require(len(controls) == 10 and {x['name'] for x in controls} == set(CONTROL_TESTS),
              'ten distinct production necessity controls')
    for control in controls:
        name = control['name']; result = control['test']
        n.require(control['build']['exit'] == 0 and result['exit'] == 101,
                  'control compiled then failed its business assertion '+name)
        test = d.PREFIX+CONTROL_TESTS[name]
        n.require(result['command'][1:] == [test, '--exact', '--nocapture']
                  and 'assertion' in result['output']
                  and '0 passed; 1 failed' in result['output']
                  and re.search(r'^test '+re.escape(test)+r' \.\.\. FAILED$', result['output'], re.M),
                  'designated named DHCP failure, never a compile error or timeout '+name)


def private_command(command):
    n.require(command and Path(command[0]).name.lower() == 'qemu-system-x86_64.exe',
              'actual original QEMU executable')
    hubs = []
    for at, arg in enumerate(command):
        if arg == '-netdev':
            n.require(at+1 < len(command), 'complete netdev argument')
            hubs.append(command[at+1])
        if arg in ['-nic', '-net']:
            n.require(at+1 < len(command) and command[at+1] == 'none', 'no implicit host networking')
    n.require(hubs == ['hubport,id=n0,hubid=0', 'hubport,id=n1,hubid=0']
              and '-nic' in command, 'only two original internal QEMU hub ports')


def validate_guests(groups, source):
    n.require([group['kind'] for group in groups] == ['udp4-static', 'udp6-static'],
              'explicit static compatibility regressions, not DHCP Ring3')
    a = u.users(Path('unused-qemu'), Path('unused-zig'))
    scenarios = a.SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1, u.ASYNC)
    boots = 0
    for group in groups:
        kind, build, batch = group['kind'], group['build'], group['guests']
        extra = [*u.EXTRA, s.EXTRA if kind == 'udp4-static' else six.EXTRA]
        feature = 'network-socket-probe' if kind == 'udp4-static' else 'network-udp6-probe'
        n.require(build['source'] == source and build['features'] == [feature]
                  and build['build']['exit_code'] == build['clippy']['exit_code'] == 0,
                  'strict same-source original static guest build '+kind)
        n.require(build['artifact']['sha256'] == batch['kernel_sha256']
                  and len(build['entry_layout']['executable_entries']) > 20,
                  'same linked original kernel and executable IRQ/context entry layout')
        n.require(batch['mode'] == 'intx' and batch['cpu'] == 'max' and batch['failure'] is None
                  and batch['scenarios'] == scenarios and batch['extra'] == extra
                  and len(batch['runs']) == 2, 'complete original fresh/reboot pair '+kind)
        for index, run in enumerate(batch['runs']):
            text = run['stdout']; passes = re.findall(r'^PASS (\S+)', text, re.M)
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in text and not a.kernel_failed(text),
                      'full original guest success '+kind)
            n.require([x for x in passes if x not in extra] == scenarios
                      and all(passes.count(x) == 1 for x in extra), 'every original scenario and resource gate')
            n.require('DEVICE_ASYNC_SUBMITTED 2' in text and 'DEVICE_ASYNC_COMPLETED 2 irq=' in text
                      and 'CONTEXT_MODE xsave-avx' in text, 'original block IRQ and real CPU context path')
            n.require(('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in text
                      and (index == 0 or 'DATA_CREATED' not in text), 'original persistent fresh/reboot data')
            socket = s.wire(text) if kind == 'udp4-static' else {
                'udp6': six.wire(text), 'oracle_controls': six.wire_controls(text)}
            n.require(run['independent_wire'] == {'raw_irq': u.wire(text, 'intx'), 'socket': socket},
                      'independent re-decode of original UART, wire, resource and lifecycle gates')
            private_command(run['command'])
            kernel = run['command'][run['command'].index('-kernel')+1]
            n.require(Path(kernel).resolve() == (ROOT/build['artifact']['path']).resolve(),
                      'executed exact built kernel artifact')
            boots += 1
    n.require(boots == 4 and len(s.qemu_runs(groups)) == 4, 'exactly four original static compatibility boots')


def validate(value, receipt):
    n.require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'formal DHCP integration receipt')
    n.require(value['source'] == u.snapshot(), 'exact current production, test and runner source freeze')
    n.require(value['historical_receipts'] == historical(receipt), 'every prior raw network receipt remains intact')
    evidence = value['evidence']; dependency = evidence['dependency']
    n.require(dependency['exit'] == 0 and dependency['protocol']['version'] == '0.14.0'
              and dependency['protocol']['name'] == 'smoltcp'
              and not {'alloc', 'std', 'default', 'phy-raw_socket', 'phy-tuntap_interface'}.intersection(
                  dependency['protocol']['features']), 'exact pinned host-free protocol dependency')
    n.require(evidence['dhcp_formatting']['exit'] == 0, 'all new DHCP Rust files retain strict formatting')
    names = validate_shared(evidence['shared'])
    validate_core(evidence['dhcp'], names)
    validate_guests(evidence['compatibility'], value['source'])
    n.require(value['shared_tests'] == 811 and value['dhcp_core_tests'] == 28
              and value['dhcp_controls'] == 10 and value['full_guest_boots'] == 4
              and value['dhcp_ring3_verified'] is False and value['public_network_connections'] == 0
              and value['host_network_configuration_changes'] is False, 'precise trusted-core and static regression scope')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--full', action='store_true')
    mode.add_argument('--verify-receipt', type=Path)
    p.add_argument('--receipt', type=Path, default=RECEIPT)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    args = p.parse_args()
    path = (args.verify_receipt or args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()), 'receipt stays inside this workspace')
    if not args.full:
        validate(json.loads(path.read_text(encoding='utf-8')), path)
        print('DHCP_INTEGRATION_RECEIPT_OK shared=811 core=346 dhcp=28 controls=10 recorded_boots=4 fresh_boots=0 dhcp_ring3=0', flush=True)
        return
    n.require(not path.exists() and path.parent == (ROOT/'docs').resolve(), 'new formal documentation receipt only')
    n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig paths required')
    OUT.mkdir(parents=True, exist_ok=True)
    before, history = u.snapshot(), historical(path)
    dependency, flags = core.protocol_dependency()
    s.OUT = OUT/'shared'; s.OUT.mkdir(parents=True, exist_ok=True)
    evidence = dict(dependency=dependency, shared=s.policy(flags))
    rust = [ROOT/name for name in ['src/network/dhcp/mod.rs', 'src/network/dhcp/tests.rs',
        'src/network/dhcp/wire/mod.rs', 'src/network/engine/dhcp/mod.rs',
        'src/network_runtime/sockets/dhcp/mod.rs']]
    evidence['dhcp_formatting'] = n.run(['rustfmt', '--check', '--edition=2021', '--config',
        'reorder_modules=false,skip_children=true', *rust], env=n.environment())
    evidence['dhcp'] = dhcp_core(flags)
    evidence['compatibility'] = []
    for kind, runner in [('udp4-static', s), ('udp6-static', six)]:
        output = OUT/kind
        a = runner.users(args.qemu, args.zig)
        binary, compiled = runner.build(a, ROOT, output, 'intx')
        result = runner.guests(a, binary, output, 'intx', cpu='max')
        evidence['compatibility'].append(dict(kind=kind, build=compiled, guests=result))
    n.require(u.snapshot() == before and historical(path) == history, 'source and all historical receipt bytes stayed frozen')
    value = dict(schema=SCHEMA, status='milestone_passed', source=before, historical_receipts=history,
        evidence=evidence, shared_tests=811, dhcp_core_tests=28, dhcp_controls=10, full_guest_boots=4,
        dhcp_ring3_verified=False, public_network_connections=0, host_network_configuration_changes=False,
        scope='trusted bounded DHCPv4 core and original Service; static UDP4/UDP6 Ring3 compatibility only',
        not_verified=['DHCP Ring3 management ABI or user configuration service', 'DHCP lease persistence or NSS publication',
                      'DHCP interoperability with a public server or physical NIC', 'seamless active TCP IPv4 reconfiguration',
                      'full RFC5227 address defense', 'complete network subsystem'])
    validate(value, path)
    with path.open('x', encoding='utf-8', newline='\n') as f:
        json.dump(value, f, ensure_ascii=False, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete formal receipt JSON roundtrip')
    print('DHCP_INTEGRATION_MILESTONE_OK shared=811 core=346 dhcp=28 controls=10 boots=4 dhcp_ring3=0', flush=True)


if __name__ == '__main__':
    main()
