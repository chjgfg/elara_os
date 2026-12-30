"""Incremental ND learning matrix, sharing the NUD runner, not its saved results."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import ipv6_nud_formal as nud
import ipv6_nud_controls as original

ROOT, save, digest, execute = nud.ROOT, nud.save, nud.digest, nud.execute
products, toolchain = nud.products, nud.toolchain
BASELINE = '6c5af90086301449a37325bc61d0e7fcf72f4082'
CONTRACT = 'docs/network-ipv6-nd-learning-contract.md'
RECEIPT = 'docs/network-ipv6-nd-learning-acceptance-2026-12-30.json'
TRACKED = {
    CONTRACT, RECEIPT, 'docs/network.md', 'docs/network-resume.md',
    'src/network/engine.rs', 'src/network/types.rs', 'src/network/ipv6/ra/mod.rs',
    'src/network/engine/ipv6_nd/mod.rs', 'src/network/engine/ipv6_nud/mod.rs',
    'src/network/engine/ipv6_nud/learning/mod.rs', 'src/network/engine/ipv6_nud/tests.rs',
    'src/network/engine/ipv6_ra/mod.rs', 'src/network/engine/ipv6_ra/tests.rs',
    'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/external/ping6.rs',
    'src/user_runtime/baremetal/external/nud/mod.rs',
    *('tools/network/ipv6_nud_'+n+'.py' for n in ('controls', 'formal', 'guest', 'wire', 'verify')),
    *('tools/network/ipv6_nd_learning_'+n+'.py' for n in ('fixture', 'formal', 'wire')),
}
LANES = [('controls0', 'controls1', 'controls2', 'controls3'), ('learning', 'guest', 'regressions', 'default')]
STEPS = {'native', *LANES[0], *LANES[1]}
RA = 'network::engine::ipv6_ra::tests::'
RA_SLLA = RA+'detect_ra_slla_routes_first_udp_as_stale_and_retires_old_mac'
RA_BARE = RA+'bare_ra_changes_only_router_identity_even_on_withdrawal_or_pending_resolution'
NS = original.CACHE+'detect_ns_learns_stale_cancels_resolution_and_preserves_same_mac_probe'
CAPACITY = original.CACHE+'passive_capacity_reserves_demand_and_reclaims_only_for_outbound_resolution'
ADDITIONS = [RA_SLLA, RA_BARE, NS, CAPACITY,
             original.CACHE+'admitted_ns_learning_is_independent_of_reply_and_failed_sends_do_not_pin',
             original.CACHE+'ns_requires_valid_admitted_option_and_real_local_target']
LEARN = 'network/engine/ipv6_nud/learning/mod.rs'
CASES = original.CASES + [
    ('ra-slla', LEARN, 'Router(mac) => (mac, true)', 'Router(mac) => (mac.filter(|_| false), true)', RA_SLLA),
    ('ns-slla', LEARN, 'Solicitation(mac) => (Some(mac), false)', 'Solicitation(mac) => (Some(mac).filter(|_| false), false)', NS),
    ('bare-router', LEARN, '=> *router = true,', '=> *router = false,', RA_BARE),
    ('same-mac', LEARN, 'if reachable.mac() == mac {', 'if reachable.mac() == mac && false {', NS),
    # RA has a second route purge. Only NS isolates this cache purge.
    ('old-data', LEARN, 'self.purge_nud_transmit(at)?;', 'if false { self.purge_nud_transmit(at)?; }', NS),
    ('arp-direction', 'network/engine.rs', 'if direction == Direction::Ingress {', 'if direction == Direction::Ingress && false {', CAPACITY),
    ('pin-demand', 'network/engine/ipv6_nud/mod.rs', '*usage = NeighborUse6::Demand;', '*usage = NeighborUse6::Passive;', CAPACITY),
    ('full-accounting', LEARN, 'nd_learning_full.saturating_add(1)', 'nd_learning_full.saturating_add(0)', CAPACITY),
]


def expected():
    return dict(nud.expected(), schema='elara.ipv6-nd-learning-results.v1', baseline=BASELINE,
                shared_tests=1487, business_controls=28, learning_boots=3, total_boots=12)


def inputs():
    return nud.inputs(CONTRACT, RECEIPT)


def ownership():
    scope = nud.ownership(TRACKED, ())
    assert set(scope['files']) | {RECEIPT} == TRACKED
    return scope


def roster(frozen):
    return sorted(nud.roster(frozen) + ADDITIONS)


def main(spec=sys.modules[__name__]):
    parser = argparse.ArgumentParser()
    parser.add_argument('--out-dir', type=Path, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--worker', choices=sorted(spec.STEPS))
    action.add_argument('--verify', type=Path, metavar='REVIEW_DIR')
    action.add_argument('--prepare', action='store_true')
    action.add_argument('--step', choices=sorted(spec.STEPS))
    action.add_argument('--finalize', action='store_true')
    args = parser.parse_args(); out = args.out_dir.resolve()
    if args.worker:
        return nud.worker(args.worker, out, spec=spec)
    if args.verify:
        import ipv6_nud_verify as review
        return review.run(out, args.verify, ROOT/spec.RECEIPT, spec=spec)
    if not args.step and not args.finalize:
        nud.prepare(out, spec=spec)
    if args.prepare:
        return
    def lane(names):
        for name in names:
            nud.run_step(name, out, spec=spec)
    try:
        if args.step:
            return lane([args.step])
        if not args.finalize:
            lane(['native'])
            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(lane, spec.LANES))
        nud.finalize(out, spec=spec)
    except BaseException as error:
        state = json.loads((out/'formal.json').read_bytes())
        if state['status'] == 'running':
            save(out/'formal.json', dict(state, status='failed', error=repr(error)))
        raise


if __name__ == '__main__':
    main()
