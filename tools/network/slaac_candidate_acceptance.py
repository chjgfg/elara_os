"""Real bounded autonomous candidate/DAD closure; no IPv6 data activation claim."""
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
OUT = ROOT/'target/network-slaac-candidate'
TEST = 'network::engine::ipv6_addressing::tests::'


def cases():
    state = 'ipv6/addressing/mod.rs'
    engine = 'engine/ipv6_addressing/mod.rs'
    lifecycle = TEST+'actual_ra_candidate_ns_accepted_dad_wait_reaches_preferred_without_data_activation'
    pio = TEST+'autonomous_flag_prefix_length_lifetimes_and_global_prefix_are_real_gates'
    final = TEST+'final_backend_and_direct_commit_reject_expired_candidate_without_poll_or_budget_charge'
    return [
        ('candidate-opt-in', state, '} = self.policy\n        else {',
         '} = (match self.policy { SlaacPolicy6::Disabled => SlaacPolicy6::CandidateOnly { identifier: [0,0,0,0,0,0,0,17], initial_delay_ms: 0 }, other => other })\n        else {',
         TEST+'explicit_policy_valid_identifier_and_original_preferred_control_are_required', 'disabled SLAAC must not hide a reserved autonomous candidate'),
        ('preferred-control', engine, 'self.ipv6_source(at)?;', 'let _ = self.ipv6_source(at);',
         TEST+'explicit_policy_valid_identifier_and_original_preferred_control_are_required', 'assertion'),
        ('autonomous-bit', state, 'option[3] & 0x40 != 0', 'option[3] & 0x80 != 0', pio, 'unusable PIO must not reserve a candidate'),
        ('prefix-64', state, 'option[2] == 64', 'option[2] == 63', pio, 'unusable PIO must not reserve a candidate'),
        ('preferred-valid-order', state, '&& preferred <= valid', '&& true', pio, 'unusable PIO must not reserve a candidate'),
        ('original-accepted-hook', 'engine/ipv6_nd/mod.rs', 'submitted(&mut c.address);', 'let _ = &mut c.address;', lifecycle, 'original Accepted commit owns candidate DAD'),
        ('original-discard-hook', 'engine/ipv6_nd/mod.rs', 'discarded(&mut c.address);', 'let _ = &mut c.address;',
         TEST+'full_original_queue_and_filter_revocation_preserve_old_fifo_and_retryable_dad', 'the original filter-discard hook restores candidate DAD'),
        ('dad-multicast-membership', 'engine/ipv6_nd/mod.rs', '&& ip.destination == c.address.config.address().solicited_node()',
         '&& false && ip.destination == c.address.config.address().solicited_node()',
         TEST+'actual_ns_and_na_conflicts_retire_only_candidate_probe_and_leave_static_address_usable', 'real ND conflict must reach candidate DAD'),
        ('real-conflict', engine, 'let tentative = !matches!(', 'let tentative = false && !matches!(',
         TEST+'actual_ns_and_na_conflicts_retire_only_candidate_probe_and_leave_static_address_usable', 'real ND conflict must reach candidate DAD'),
        ('original-dad-wait', 'engine/ipv6_nd/mod.rs', 'AddressState6::Waiting { until } if now >= until => AddressState6::Preferred,',
         'AddressState6::Waiting { until } if now >= until.saturating_sub(1) => AddressState6::Preferred,', lifecycle, 'assertion'),
        ('candidate-capacity', state, 'Slot::Live(_) => self.update = SlaacUpdate6::AtCapacity,',
         'Slot::Live(_) if false => self.update = SlaacUpdate6::AtCapacity,',
         TEST+'refresh_preserves_generation_and_dad_while_other_prefix_has_explicit_capacity_outcome', 'one candidate slot must not silently replace a live prefix'),
        ('preferred-deprecation', state, 'AddressState6::Preferred if c.preferred.live(now) =>', 'AddressState6::Preferred if true =>',
         TEST+'preferred_and_valid_deadlines_deprecate_then_expire_without_implicit_extension', 'preferred expiry is distinct from valid expiry'),
        ('withdrawal', state, 'self.retire(SlaacRetirement6::AdvertisedWithdrawal);', 'let _ = SlaacRetirement6::AdvertisedWithdrawal;',
         TEST+'tentative_withdrawal_and_expiry_purge_old_probe_without_reusing_its_identity', 'assertion'),
        ('two-hour-guard', state, 'TWO_HOURS_MS: u64 = 7_200_000;', 'TWO_HOURS_MS: u64 = 7_199_999;',
         TEST+'unauthenticated_valid_lifetime_reduction_uses_the_two_hour_guard_and_keeps_preferred_separate',
         'unauthenticated RA cannot erase more than the two-hour validity guard'),
        ('candidate-epoch', state, '.checked_add(1)', '.checked_add(0)',
         TEST+'clocks_identity_exhaustion_and_cross_interface_collisions_fail_before_partial_ra_update', 'assertion'),
        ('final-lifetime', engine, '&& c.valid.live(self.now)', '&& true', final, 'expired candidate DAD must fail before backend'),
        ('final-backend', 'engine.rs', 'self.validate_ra_transmit(at, &frame)?;\n        budget.check', 'budget.check', final, 'expired candidate DAD must fail before backend'),
        ('direct-commit', 'engine.rs', 'self.validate_ra_transmit(at, &frame)?;\n        budget.charge', 'budget.charge', final, 'direct commit must validate autonomous candidate lifetime'),
    ]


def controls(flags):
    originals = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8') for p in core.SOURCE.rglob('*.rs')}
    results = []
    for name, file, old, new, guard, message in cases():
        sources = dict(originals)
        runner.require(sources[file].count(old) == 1, 'single production candidate authority: '+name)
        sources[file] = sources[file].replace(old, new, 1)
        source = core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        binary = output/'tests.exe'
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_slaac_control', '-D', 'warnings',
                            *flags, '-', '-o', binary], source=source, env=runner.environment(), timeout=300)
        tested = runner.run([binary, guard, '--exact', '--nocapture'], expected=101, env=runner.environment(), timeout=30)
        out = tested['output']
        runner.require(built['exit'] == 0 and tested['exit'] == 101 and message in out and 'panicked at ' in out
                       and f'test {guard} ... FAILED' in out and '0 passed; 1 failed' in out,
                       'compiled candidate counterexample reaches the specified business assertion: '+name)
        results.append(dict(name=name, file='src/network/'+file, guard=guard, build=built, test=tested,
                            mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=Path('target/network-slaac-candidate/acceptance.json'))
    args = parser.parse_args()
    path = (ROOT/args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new worktree-local candidate receipt')
    OUT.mkdir(parents=True, exist_ok=True)
    paths = sorted(core.SOURCE.rglob('*.rs')) + [ROOT/'tools/network'/name for name in
        ['slaac_candidate_acceptance.py', 'ra_acceptance.py', 'acceptance.py', 'nic_acceptance.py']]
    snapshot = lambda: {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before = snapshot()
    dependency, flags = ra.protocol()
    no_std = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_network', '-D', 'warnings',
                         *flags, core.SOURCE/'standalone.rs', '-o', OUT/'libelara_network.rlib'], env=runner.environment(), timeout=300)
    binary = OUT/'network-tests.exe'
    built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_network', '-D', 'warnings',
                        *flags, core.SOURCE/'standalone.rs', '-o', binary], env=runner.environment(), timeout=300)
    tested = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=300)
    identities = re.findall(r'^test (network::\S+) \.\.\. ok$', tested['output'], re.M)
    own = [name for name in identities if name.startswith(TEST)]
    runner.require(len(own) == 15 and len(identities) == len(set(identities)), 'fifteen actual candidate production tests and unique baseline tests')
    negative = controls(flags)
    runner.require(snapshot() == before, 'exact candidate sources remain frozen during acceptance')
    value = dict(schema='elara.network-slaac-candidate.v1', status='candidate_dad_prerequisite_passed', source=before,
                 dependency=dependency, no_std=no_std, build=built, tests=tested, test_identities=identities,
                 candidate_test_identities=own, negative_controls=negative,
                 scope='one explicit autonomous /64 candidate with caller-supplied IID; original DAD NS/NA, shared queue/filter/Budget/Accepted gates; static data source remains unchanged',
                 limits=dict(candidate_slots=1, additional_packet_queues=0, dad_probes=1, caller_initial_delay_max_ms=1000),
                 not_verified=['SLAAC data-plane activation', 'multiple autonomous addresses', 'UDP/TCP source selection and old socket address identity invalidation',
                               'Ring3 or NIC autonomous address exchange', 'public IPv6', 'full NUD or SEND', 'identifier entropy or privacy'],
                 host_network_configuration_changes=0, host_network_socket_operations=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete candidate receipt JSON round trip')
    print('NETWORK_SLAAC_CANDIDATE_OK', 'tests='+str(len(identities)), 'candidate='+str(len(own)), 'controls='+str(len(negative)),
          'data_activation=not_implemented', flush=True)


if __name__ == '__main__':
    main()
