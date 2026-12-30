"""Bounded reacquisition of an expired active address with a live default."""
import sys
import ipv6_slaac_formal as prior
import ipv6_nd_learning_formal as matrix
import ipv6_nud_formal as nud

ROOT, save, digest, execute = nud.ROOT, nud.save, nud.digest, nud.execute
products, toolchain = nud.products, nud.toolchain
BASELINE = '207f2b7c2634d4a27f410a0ed03be6ef6d0d8aee'
CONTRACT = 'docs/network-ipv6-prefix-recovery-contract.md'
RECEIPT = 'docs/network-ipv6-prefix-recovery-acceptance-2026-12-31.json'
PREFIX_RECOVERY = True
TRACKED = {
    CONTRACT, RECEIPT, 'docs/network.md', 'docs/network-resume.md',
    'src/network/engine/ipv6_addressing/data_tests.rs',
    *('src/network/engine/ipv6_'+area+'/mod.rs' for area in ('addressing', 'ra', 'rs')),
    'src/network/ipv6/ra/mod.rs', 'src/network/ipv6/addressing/mod.rs',
    'src/network_runtime/sockets/nud_entropy/mod.rs',
    'src/user_runtime/baremetal/external/mod.rs', 'src/user_runtime/baremetal/external/slaac/mod.rs',
    *('tools/network/ipv6_nud_'+name+'.py' for name in ('formal', 'guest', 'verify')),
    'tools/network/ipv6_prefix_formal.py', 'tools/network/ipv6_slaac_fixture.py', 'tools/network/ipv6_slaac_wire.py',
}
DUE = prior.ADDRESS+'prefix_expiry_with_live_router_rearms_only_after_activated_valid_lifetime'
CANCEL = prior.ADDRESS+'prefix_recovery_ignores_inactive_epochs_and_policy_changes_cancel_unsent_rs'
REPLY = prior.ADDRESS+'prefix_router_only_ra_preserves_unsent_request_but_stops_after_delivery'
LOSS = prior.ADDRESS+'prefix_loss_is_bounded_by_handoffs_unless_last_default_is_lost'
RS = 'network/engine/ipv6_rs/mod.rs'
RA = 'network/engine/ipv6_ra/mod.rs'
CASES = prior.CASES + [
    ('prefix-due', RS, 'if i.addressing.refresh == PrefixRefresh::Due =>',
     'if i.addressing.refresh == PrefixRefresh::Due && false =>', DUE),
    ('prefix-active', 'network/ipv6/addressing/mod.rs', '&& self.active.is_some()', '', CANCEL),
    ('prefix-cancel', 'network/engine/ipv6_addressing/mod.rs', 'if state.refresh == addressing::PrefixRefresh::Soliciting {',
     'if state.refresh == addressing::PrefixRefresh::Soliciting && false {', CANCEL),
    ('prefix-renew', 'network/ipv6/addressing/mod.rs', 'self.refresh = PrefixRefresh::Idle;', '', CANCEL),
    ('prefix-unsent', RA, 'if state.solicitation.accepted() != 0 {', 'if true {', REPLY),
    ('prefix-reply', RA, 'if state.solicitation.accepted() != 0 {', 'if false {', REPLY),
    ('prefix-cap', RS, 'accepted: RS_ATTEMPTS', 'accepted: 4', LOSS),
    ('prefix-route-priority', RS, 'if !state.has_router() {', 'if !state.has_router() && false {', LOSS),
]
LANES = [tuple('controls'+str(i) for i in range((len(CASES)+6)//7)), prior.LANES[1]]
STEPS = {'native', *LANES[0], *LANES[1]}


def expected():
    return dict(prior.expected(), schema='elara.ipv6-prefix-recovery-results.v1', baseline=BASELINE,
                shared_tests=1502, business_controls=54, slaac_boots=4, total_boots=20)


def inputs():
    return nud.inputs(CONTRACT, RECEIPT)


def ownership():
    scope = nud.ownership(TRACKED, ())
    assert set(scope['files']) | {RECEIPT} == TRACKED
    return scope


def roster(frozen):
    return sorted(prior.roster(frozen) + [DUE, CANCEL, REPLY, LOSS])


if __name__ == '__main__':
    matrix.main(sys.modules[__name__])
