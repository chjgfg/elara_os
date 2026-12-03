"""Explicit caller-driven IPv6 RS through the original ND queue/TX gates."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import acceptance as core
import nic_acceptance as runner
import ra_acceptance as ra

ROOT = core.ROOT
OUT = ROOT/'target/network-rs'
TEST = 'network::engine::ipv6_rs::tests::'


def cases():
    engine = 'engine/ipv6_rs/mod.rs'
    wire = 'ipv6/rs/mod.rs'
    source = TEST+'final_backend_and_direct_commit_recheck_original_rs_source'
    backpressure = TEST+'backpressure_rejection_and_original_budget_never_advance_rs'
    retries = TEST+'retries_anchor_after_acceptance_and_stop_after_exactly_three_handoffs'
    exact = TEST+'rs_wire_has_exact_multicast_source_slla_hop_and_independent_checksum'
    policy = TEST+'explicit_policy_and_preferred_address_are_required_before_any_rs'
    return [
        ('rs-opt-in', engine, 'Ok(if !i.router_discovery.enabled {',
         'Ok(if !i.router_discovery.enabled && false {', policy, 'assertion'),
        ('rs-preferred', engine, 'a.state != super::super::AddressState6::Preferred {',
         'a.state != super::super::AddressState6::Preferred && false {', policy, 'assertion'),
        ('rs-hop', wire, 'frame.bytes[7] = 255;', 'frame.bytes[7] = 64;', exact, 'RS header and hop limit'),
        ('rs-checksum', wire, 'wire::transport_checksum(source, ALL_ROUTERS, 58,',
         'wire::transport_checksum(source, ALL_ROUTERS, 17,', exact, 'RS independently verified pseudoheader checksum'),
        ('rs-source', wire, 'frame.bytes[8..24].copy_from_slice(&source.0);',
         'frame.bytes[8..24].copy_from_slice(&Ipv6::UNSPECIFIED.0);', exact, 'RS Preferred static source'),
        ('rs-slla', wire, 'frame.bytes[50..56].copy_from_slice(&mac.0);',
         'frame.bytes[50..56].copy_from_slice(&mac.0); frame.bytes[55] ^= 1;', exact, 'RS reserved bytes and SLLA'),
        ('rs-interval', wire, 'RS_INTERVAL_MS: u64 = 4000;', 'RS_INTERVAL_MS: u64 = 3999;',
         retries, 'RS interval starts after actual handoff'),
        ('rs-attempt-limit', wire, 'RS_ATTEMPTS: u8 = 3;', 'RS_ATTEMPTS: u8 = 4;',
         retries, 'RS must stop after three accepted packets'),
        ('rs-commit-hook', 'engine.rs', 'ipv6_rs::committed(interface, frame.as_bytes());',
         'ipv6_rs::committed(interface, &[]);', backpressure, 'only committed RS advances accepted count'),
        ('rs-backpressure', 'engine.rs', 'if matches!(status, TransmitStatus::Accepted) {',
         'if !matches!(status, TransmitStatus::Rejected(_)) {', backpressure, 'assertion'),
        ('rs-filter-discard', 'engine.rs', 'ipv6_rs::discarded(i, frame.as_bytes());',
         'ipv6_rs::discarded(i, &[]);',
         TEST+'filter_revocation_restores_unsent_rs_without_spending_previous_attempts',
         'filter-discarded RS remains retryable without false acceptance'),
        ('rs-ra-cancel', 'engine/ipv6_ra/mod.rs',
         'state.solicitation = crate::network::ipv6::rs::RouterSolicitation6::RouterReceived {',
         'state.solicitation = crate::network::ipv6::rs::RouterSolicitation6::Ready {',
         TEST+'accepted_ra_cancels_only_rs_and_preserves_original_data_fifo_and_tickets', 'assertion'),
        ('rs-disable-purge', 'engine/ipv6_ra/mod.rs',
         'let discard = self.validate_rs_transmit(at, original).is_err()', 'let discard = false',
         TEST+'disable_link_cycle_and_recreated_address_cancel_old_rs_without_resurrection', 'disable removes the old RS'),
        ('rs-final-backend', 'engine.rs',
         'self.validate_ra_transmit(at, &frame)?;\n        budget.check', 'budget.check',
         source, 'stale RS source must not reach backend'),
        ('rs-direct-commit', 'engine.rs',
         'self.validate_ra_transmit(at, &frame)?;\n        budget.charge', 'budget.charge',
         source, 'direct commit must revalidate RS source'),
        ('rs-exact-frame', engine, 'if frame.as_bytes() != expected.as_bytes() {',
         'if frame.as_bytes() != expected.as_bytes() && false {', source, 'stale RS source must not reach backend'),
        ('rs-static-gateway', engine, 'else if a.config.gateway().is_some() {',
         'else if a.config.gateway().is_some() && false {',
         TEST+'static_default_gateway_suppresses_rs_and_retains_route_precedence',
         'static gateway must not solicit replacement policy'),
    ]


def controls(flags):
    originals = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
                 for p in core.SOURCE.rglob('*.rs')}
    results = []
    for name, file, old, new, guard, message in cases():
        sources = dict(originals)
        runner.require(sources[file].count(old) == 1, 'single original RS authority: '+name)
        sources[file] = sources[file].replace(old, new, 1)
        source = core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        binary = output/'tests.exe'
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_rs_control',
                            '-D', 'warnings', *flags, '-', '-o', binary], source=source,
                           env=runner.environment(), timeout=300)
        tested = runner.run([binary, guard, '--exact', '--nocapture'], expected=101,
                            env=runner.environment(), timeout=30)
        out = tested['output']
        runner.require(built['exit'] == 0 and tested['exit'] == 101 and message in out
                       and 'panicked at ' in out and f'test {guard} ... FAILED' in out
                       and '0 passed; 1 failed' in out, 'compiled RS counterexample reaches exact business assertion: '+name)
        results.append(dict(name=name, file='src/network/'+file, guard=guard, build=built,
                            test=tested, mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=Path('target/network-rs/acceptance.json'))
    args = parser.parse_args()
    path = (ROOT/args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new worktree-local RS receipt')
    OUT.mkdir(parents=True, exist_ok=True)
    paths = sorted(core.SOURCE.rglob('*.rs')) + [ROOT/'tools/network'/name for name in
        ['rs_acceptance.py', 'ra_acceptance.py', 'acceptance.py', 'nic_acceptance.py']]
    snapshot = lambda: {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before = snapshot()
    dependency, flags = ra.protocol()
    no_std = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_network',
                         '-D', 'warnings', *flags, core.SOURCE/'standalone.rs', '-o', OUT/'libelara_network.rlib'],
                        env=runner.environment(), timeout=300)
    binary = OUT/'network-tests.exe'
    built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_network', '-D', 'warnings',
                       *flags, core.SOURCE/'standalone.rs', '-o', binary], env=runner.environment(), timeout=300)
    tests = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=300)
    identities = re.findall(r'^test (network::\S+) \.\.\. ok$', tests['output'], re.M)
    rs_tests = [name for name in identities if name.startswith(TEST)]
    runner.require(len(rs_tests) == 12 and len(identities) == len(set(identities)), 'twelve actual RS business tests and unique original test identities')
    negative = controls(flags)
    ra.OUT = OUT/'ra-regression'
    old_negative = ra.controls(flags)
    runner.require(snapshot() == before, 'exact current sources remain frozen')
    value = dict(schema='elara.network-rs-core.v1', status='core_milestone_passed', source=before,
                 dependency=dependency, no_std=no_std, build=built, tests=tests,
                 test_identities=identities, rs_test_identities=rs_tests,
                 negative_controls=negative, ra_regression_controls=old_negative,
                 scope='caller-driven bounded RS on existing Preferred static IPv6 Ethernet address; original ND queue, filter, Budget and Accepted commit',
                 acceptance_clock='Accepted commits increment count; next explicit poll anchors conservative 4000ms retry wait',
                 limits=dict(attempts=3, interval_ms=4000, additional_packet_queues=0),
                 not_verified=['Ring3 or NIC RS exchange', 'public IPv6 egress', 'SLAAC or multiple addresses',
                               'full NUD or SEND', 'automatic restart after router expiry', 'randomized initial solicitation delay'],
                 host_network_configuration_changes=0, host_network_socket_operations=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete RS JSON round trip')
    print('NETWORK_RS_CORE_OK', 'tests='+str(len(identities)), 'rs='+str(len(rs_tests)),
          'controls='+str(len(negative)), 'ra_controls='+str(len(old_negative)), flush=True)


if __name__ == '__main__':
    main()
