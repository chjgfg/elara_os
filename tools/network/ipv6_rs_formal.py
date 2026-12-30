"""Resilient multicast RS on the original worker, frozen with prior ND regressions."""
import sys
import ipv6_nd_learning_formal as prior
import ipv6_nud_formal as nud

ROOT, save, digest, execute = nud.ROOT, nud.save, nud.digest, nud.execute
products, toolchain = nud.products, nud.toolchain
BASELINE = 'c5fb6023b0796f6d36b3d8af3d8c2c5026afc3eb'
CONTRACT = 'docs/network-ipv6-rs-worker-contract.md'
RECEIPT = 'docs/network-ipv6-rs-worker-acceptance-2026-12-31.json'
TRACKED = {
    CONTRACT, RECEIPT, 'docs/network.md', 'docs/network-resume.md',
    *('src/network/engine/ipv6_'+area+'/'+name+'.rs' for area in ('ra','rs') for name in ('mod','tests')),
    'src/network/ipv6/ra/mod.rs', 'src/network/ipv6/rs/mod.rs',
    'src/network_runtime/sockets/nud_entropy/mod.rs', 'src/network_runtime/sockets/nud_entropy/tests.rs',
    'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/external/mod.rs',
    'src/user_runtime/baremetal/external/ping6.rs', 'src/user_runtime/baremetal/external/router/mod.rs',
    'tools/network/ipv6_nd_learning_formal.py',
    *('tools/network/ipv6_nud_'+name+'.py' for name in ('formal','guest','verify')),
    *('tools/network/ipv6_rs_'+name+'.py' for name in ('formal','fixture','wire')),
}
LANES = [(*prior.LANES[0], 'controls4'), ('router', *prior.LANES[1])]
STEPS = {'native', *LANES[0], *LANES[1]}
RS = 'network::engine::ipv6_rs::tests::'
RUNTIME = 'network_runtime::tests::socket_tests::nud_entropy_tests::'
ZERO = prior.RA+'zero_lifetime_ra_cannot_cancel_queued_or_waiting_router_solicitation'
RESTART = prior.RA+'resilient_discovery_rearms_only_after_last_router_expires_or_withdraws'
LOSS = RS+'resilient_retries_anchor_after_handoff_saturate_and_never_spend_queued_attempts'
OWNER = RUNTIME+'router_worker_samples_only_new_intervals_and_charges_original_control_owner'
ADDITIONS = [ZERO, RESTART, LOSS, OWNER,
             RS+'resilient_discard_requeues_without_resampling_and_link_cycle_restarts_after_dad',
             RUNTIME+'router_worker_wait_and_unapproved_source_do_not_invent_a_deadline']
ENGINE = 'network/engine/ipv6_rs/mod.rs'
TIMER = 'network/ipv6/rs/mod.rs'
SERVICE = 'network_runtime/sockets/nud_entropy/mod.rs'
CASES = prior.CASES + [
    ('rs-no-default', 'network/engine/ipv6_ra/mod.rs', 'if state.has_router() {', 'if state.has_router() || true {', ZERO),
    ('rs-restart', ENGINE, 'if !state.has_router() =>', 'if !state.has_router() && false =>', RESTART),
    ('rs-initial', ENGINE, 'rs::scale(word, 1000)', 'rs::scale(word, 0)', LOSS),
    ('rs-loss', ENGINE, 'accepted == RS_ATTEMPTS && i.router_discovery.retry == Retry::Bounded', 'accepted == RS_ATTEMPTS', LOSS),
    ('rs-backoff', TIMER, 'jitter(2 * previous_ms,', 'jitter(previous_ms,', LOSS),
    ('rs-cap', TIMER, 'MAX_RS_INTERVAL_MS / 10)', 'MAX_RS_INTERVAL_MS / 20)', LOSS),
    ('rs-owner', SERVICE, 'if let Err(error) = runtime.validate_io_owner(owner) {',
     'if let Err(error) = runtime.validate_io_owner(owner).or(Ok::<(), ServiceIoError>(())) {', OWNER),
    ('rs-word', SERVICE, 'self.now_ms, Some(word))', 'self.now_ms, Some(word & 0))', OWNER),
]


def expected():
    return dict(prior.expected(), schema='elara.ipv6-rs-worker-results.v1', baseline=BASELINE,
                shared_tests=1493, business_controls=36, router_boots=4, total_boots=16)


def inputs():
    return nud.inputs(CONTRACT, RECEIPT)


def ownership():
    scope = nud.ownership(TRACKED, ())
    assert set(scope['files']) | {RECEIPT} == TRACKED
    return scope


def roster(frozen):
    return sorted(prior.roster(frozen) + ADDITIONS)


if __name__ == '__main__':
    prior.main(sys.modules[__name__])
