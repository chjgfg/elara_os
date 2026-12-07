"""Explicit autonomous address activation and original UDP data-plane closure."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import acceptance as core
import nic_acceptance as runner
import ra_acceptance as ra
import rs_acceptance as rs
import slaac_candidate_acceptance as candidate

ROOT = core.ROOT
OUT = ROOT/'target/network-slaac-udp'
TEST = 'network::engine::ipv6_addressing::data_tests::'


def cases():
    engine = 'engine/ipv6_addressing/data.rs'
    activation = TEST+'activation_requires_exact_preferred_candidate_and_does_not_switch_old_static_sockets'
    expiry = TEST+'final_handoff_and_direct_commit_validate_expiry_independently_of_maintenance'
    deprecated = TEST+'preferred_expiry_blocks_new_source_selection_but_valid_old_binding_still_transfers_udp'
    reused = TEST+'deactivation_and_same_address_recreation_cannot_resurrect_old_socket_or_frame'
    real = TEST+'two_original_stacks_exchange_real_ns_na_and_bidirectional_binary_udp_on_slaac_addresses'
    return [
        ('activation-dad', engine, 'if c.address.state != super::super::super::AddressState6::Preferred {',
         'if c.address.state != super::super::super::AddressState6::Preferred && false {', activation, 'tentative candidate cannot be activated'),
        ('activation-exact-epoch', engine, '|| c.generation != candidate.generation', '|| (c.generation != candidate.generation && false)',
         activation, 'activation validates the whole address identity'),
        ('explicit-activation', engine, '&& i.addressing.active == Some(c.generation)', '&& (i.addressing.active == Some(c.generation) || true)', activation, 'assertion'),
        ('binding-epoch', engine, '&& c.generation == id.generation', '&& (c.generation == id.generation || true)', reused,
         'old address identity cannot bind equal bytes again'),
        ('deprecated-new-binding', 'engine/ipv6.rs', 'if !info.preferred.live(self.now) {', 'if !info.preferred.live(self.now) && false {',
         deprecated, 'deprecated source cannot create a new binding'),
        ('deprecated-new-source', engine, '&& info.preferred.live(self.now)', '&& (info.preferred.live(self.now) || true)',
         deprecated, 'deprecated source cannot seed a new connection'),
        ('valid-lifetime', engine, '&& c.valid.live(self.now)', '&& (c.valid.live(self.now) || true)', expiry,
         'expired source must fail before backend'),
        ('source-final-backend', 'engine.rs', 'self.validate_ra_transmit(at, &frame)?;\n        budget.check', 'budget.check',
         expiry, 'expired source must fail before backend'),
        ('source-direct-commit', 'engine.rs', 'self.validate_ra_transmit(at, &frame)?;\n        budget.charge', 'budget.charge',
         expiry, 'direct commit checks source validity without a maintenance purge'),
        ('expiry-queue-purge', engine, 'if self.validate_address_transmit6(at, packet).is_err() {',
         'if self.validate_address_transmit6(at, packet).is_err() && false {',
         TEST+'public_expiry_purges_only_autonomous_bindings_and_preserves_ipv4_static_fifo_and_tickets',
         'address retirement preserves unrelated FIFO and exact TX identities'),
        ('udp-destination-demux', 'engine/ipv6.rs', 'address.address() == ip.destination', 'address.address() == ip.destination || true',
         TEST+'same_port_receive_demultiplexes_both_live_addresses_by_actual_destination', 'same-port receive must match the actual local destination'),
        ('udp-wire-owner-source', 'engine/egress/mod.rs', 'address.address() == local.address', 'address.address() == local.address || true',
         TEST+'public_expiry_purges_only_autonomous_bindings_and_preserves_ipv4_static_fifo_and_tickets',
         'address retirement preserves unrelated FIFO and exact TX identities'),
        ('udp-close-source', 'engine.rs', 'p.protocol == 17 && Some(p.source) == address6',
         'p.protocol == 17 && (Some(p.source) == address6 || address6.is_some())',
         TEST+'identical_udp_ports_are_scoped_to_address_and_close_preserves_the_other_source',
         'closing one same-port socket removes only its own source bytes'),
        ('active-nd-target', 'engine/ipv6_addressing/mod.rs', '} else if tentative || self.data_address6(at, address).is_err() {',
         '} else if tentative || self.data_address6(at, address).is_err() || true {', real, 'active autonomous target answers real NS'),
        ('bound-ns-source', 'engine/ipv6_nd/mod.rs', 'nd::solicitation(a.address, hop, mac)',
         'nd::solicitation(if a.address == source { self.ipv6_source(at)? } else { a.address }, hop, mac)', real,
         'neighbor discovery uses the bound global source'),
        ('stable-exact-selection', 'engine.rs', 'self.purge_address_sockets6(at);', 'self.purge_address_bindings6(at);',
         TEST+'clock_advance_between_exact_selection_and_handoff_cannot_send_a_different_survivor',
         'a clock advance cannot shift an exact TX selection onto another packet'),
        ('original-neighbor-discard', engine, 'super::super::ipv6_nd::discarded(i, packet.as_bytes());',
         'let _ = packet.as_bytes();', TEST+'expired_pending_neighbor_probe_is_discarded_through_original_hook_and_can_retry',
         'retiring autonomous NS invokes the original neighbor discard hook'),
        ('a-not-onlink', 'ipv6/addressing/mod.rs', 'Ipv6Config::new(address, 128, None)?', 'Ipv6Config::new(address, 64, None)?',
         TEST+'autonomous_only_pio_uses_learned_router_and_never_becomes_an_implicit_on_link_prefix',
         'the A bit alone cannot create an on-link route'),
    ]


def controls(flags):
    originals = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8') for p in core.SOURCE.rglob('*.rs')}
    results = []
    for name, file, old, new, guard, message in cases():
        sources = dict(originals)
        runner.require(sources[file].count(old) == 1, 'single production address/UDP authority: '+name)
        sources[file] = sources[file].replace(old, new, 1)
        source = core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        binary = output/'tests.exe'
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_slaac_udp_control', '-D', 'warnings',
                            *flags, '-', '-o', binary], source=source, env=runner.environment(), timeout=300)
        tested = runner.run([binary, guard, '--exact', '--nocapture'], expected=101, env=runner.environment(), timeout=30)
        out = tested['output']
        runner.require(built['exit'] == 0 and tested['exit'] == 101 and message in out and 'panicked at ' in out
                       and f'test {guard} ... FAILED' in out and '0 passed; 1 failed' in out,
                       'strict compiled address/UDP counterexample reaches exact assertion: '+name)
        results.append(dict(name=name, file='src/network/'+file, guard=guard, build=built, test=tested,
                            mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
        print('SLAAC_UDP_CONTROL_OK', name, flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=Path('target/network-slaac-udp/acceptance.json'))
    args = parser.parse_args()
    path = (ROOT/args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new worktree-local address/UDP receipt')
    OUT.mkdir(parents=True, exist_ok=True)
    paths = sorted(core.SOURCE.rglob('*.rs')) + [ROOT/'tools/network'/name for name in
        ['slaac_udp_acceptance.py', 'slaac_candidate_acceptance.py', 'rs_acceptance.py', 'ra_acceptance.py', 'acceptance.py', 'nic_acceptance.py']]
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
    runner.require(len(own) == 17 and len(identities) == len(set(identities)), 'seventeen actual address/UDP tests and unique baseline identities')
    candidate.OUT = OUT/'candidate-regression'
    ra.OUT = OUT/'ra-regression'
    rs.OUT = OUT/'rs-regression'
    # Each group compiles immutable sources into its own directory. Keep the
    # original runners and exact assertions, with four bounded independent jobs.
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(check, flags) for check in
                [controls, candidate.controls, ra.controls, rs.controls]]
        negative, candidate_negative, ra_negative, rs_negative = [job.result() for job in jobs]
    print('SLAAC_UDP_CANDIDATE_REGRESSION_OK', len(candidate_negative), flush=True)
    print('SLAAC_UDP_RA_REGRESSION_OK', len(ra_negative), flush=True)
    print('SLAAC_UDP_RS_REGRESSION_OK', len(rs_negative), flush=True)
    runner.require(snapshot() == before, 'address/UDP source authority remains unchanged during acceptance')
    value = dict(schema='elara.network-slaac-udp.v1', status='bounded_core_udp_data_plane_passed', source=before,
                 dependency=dependency, no_std=no_std, build=built, tests=tested, test_identities=identities,
                 address_udp_test_identities=own, negative_controls=negative,
                 test_isolation_revision='candidate final-lifetime fixture advances n.now directly: time() now retires expired epochs; production gates, legacy runner and assertions are unchanged',
                 counterexample_workers=4,
                 candidate_regression_controls=candidate_negative, ra_regression_controls=ra_negative, rs_regression_controls=rs_negative,
                 scope='one static and one explicit caller-IID autonomous address; RA/DAD/exact activation, two original stacks exchange real NS/NA and bidirectional binary UDP; original filter/Budget/Accepted queues',
                 limits=dict(address_slots=2, autonomous_slots=1, additional_packet_queues=0, additional_udp_sockets=0),
                 not_verified=['autonomous TCP address binding and smoltcp synchronization', 'multiple autonomous addresses or full RFC 6724 source selection',
                               'Ring3, NIC or public IPv6', 'full NUD, SEND or SLAAC privacy', 'identifier entropy'],
                 host_network_configuration_changes=0, host_network_socket_operations=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete address/UDP receipt JSON roundtrip')
    print('NETWORK_SLAAC_UDP_OK', 'tests='+str(len(identities)), 'address_udp='+str(len(own)),
          'controls='+str(sum(map(len,[negative,candidate_negative,ra_negative,rs_negative]))), 'tcp_activation=not_implemented', flush=True)


if __name__ == '__main__':
    main()
