"""Supervised netd managed IPv6 lifecycle, alongside all previous IPv6 gates."""
import sys
import ipv6_query_formal as prior
import ipv6_nd_learning_formal as matrix
import ipv6_nud_formal as nud

ROOT, save, digest, execute = nud.ROOT, nud.save, nud.digest, nud.execute
products, toolchain = nud.products, nud.toolchain
BASELINE = '5c2ea91450ed13fa14470896a739f8c85c7bb111'
CONTRACT = 'docs/network-ipv6-managed-contract.md'
RECEIPT = 'docs/network-ipv6-managed-acceptance-2026-12-31.json'
PREFIX_RECOVERY = True
TRACKED = {
    CONTRACT, RECEIPT, 'docs/network.md', 'docs/network-resume.md',
    'src/network/engine/ipv6_ra/mod.rs', 'src/network/engine/ipv6_ra/tests.rs',
    'tests/service_manager/runtime/manual_config/mod.rs',
    *('src/network_runtime/sockets/'+f+'.rs' for f in ('mod', 'dhcp_control/mod', 'dhcp_control/policy',
        'dhcp_control/tests', 'dhcp_control/managed_ipv6/mod', 'dhcp_control/managed_ipv6/worker/mod',
        'manual_config/supervised/mod', 'slaac/mod', 'slaac/tests', 'slaac/managed_tests/mod')),
    *('src/user_runtime/sockets/'+f+'.rs' for f in ('mod', 'dhcp_control/mod', 'dhcp_control/tests',
        'dhcp_control/tests/managed_ipv6/mod')),
    'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/sdk/net/managed_ipv6/control.h',
    *('src/user_runtime/baremetal/'+f+'.rs' for f in ('main', 'platform_entropy', 'external/mod',
        'external/netd', 'external/managed_ipv6/mod')),
    'src/user_runtime/apps/net_service/mod.c', 'src/user_runtime/apps/net_service/native_tests.c',
    'tools/network/netd_supervision_acceptance.py', 'tools/network/ipv6_nud_formal.py', 'tools/network/ipv6_nud_verify.py',
    'tools/network/ipv6_nud_wire.py',
    *('tools/network/ipv6_managed_'+n+'.py' for n in ('formal', 'guest', 'native', 'wire', 'verify')),
}
ABI = 'user_runtime/sockets/dhcp_control/mod.rs'
CONTROL = 'network_runtime/sockets/dhcp_control/managed_ipv6/'
WORKER = CONTROL+'worker/mod.rs'
RUNTIME = 'network_runtime::tests::socket_tests::nud_entropy_tests::slaac_tests::managed_tests::managed_'
USER = 'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::managed_ipv6::managed_ipv6_'
GRANT = USER+'needs_independent_authority'
BUDGET = USER+'denied_or_deferred_budget_leaves_policy_stopped'
PINS = USER+'pins_full_reply_before_intent_and_never_inherits_control'
SUPERVISION = 'user_runtime::tests::service_manager_runtime::manual_config::managed_ipv6_grant_checks_actual_manager_generation_root_and_program'
STALE = 'network_runtime::sockets::dhcp_control::tests::managed_controller_cannot_follow_a_reused_interface_slot'
EXIT = RUNTIME+'exit_before_flush_retires_queued_probe_before_drain'
INTENT = RUNTIME+'worker_requires_intent_owner_and_paid_samples_before_discovery'
ACTIVATE = RUNTIME+'activation_link_reset_and_exit_revoke_the_actual_data_epoch'
FIFO = 'network::engine::ipv6_ra::tests::managed_withdrawal_retires_only_unsubmitted_dad_without_reordering_ipv4'
CASES = prior.CASES + [
    ('managed-header', ABI, '|| header[32..] != [0; 32]\n', '|| header[33..] != [0; 31]\n', PINS),
    ('managed-charge', ABI, 'if controlled.is_ok() {', 'if controlled.is_ok() || true {', GRANT),
    ('managed-budget', ABI, 'IoAdmission::Wait { .. } => return Err(Errno::Again),',
     'IoAdmission::Wait { .. } => return Err(Errno::Permission),', BUDGET),
    ('managed-program', 'network_runtime/sockets/manual_config/supervised/mod.rs', 'definition.path.text() != "/bin/netd"',
     'definition.path.text().is_empty()', SUPERVISION),
    ('managed-scope', CONTROL+'mod.rs', 'controller.interface != interface ||', 'controller.interface.slot != interface.slot ||', PINS),
    ('managed-worker', WORKER, 'worker.task() != grant.worker', 'worker.task() != grant.worker && false', INTENT),
    ('managed-exit', WORKER, 'self.forget_managed_ipv6(grant.owner);', 'if false { self.forget_managed_ipv6(grant.owner); }', EXIT),
    ('managed-clear', 'network/engine/ipv6_ra/mod.rs', 'if control.state == crate::network::AddressState6::ProbeQueued {',
     'if false && control.state == crate::network::AddressState6::ProbeQueued {', FIFO),
    ('managed-phase', CONTROL+'mod.rs', 'if active => Phase::Deprecated,', 'if active => Phase::Preferred,', ACTIVATE),
    ('managed-activation', WORKER, 'Intent::ActivatePreferred', 'Intent::CandidateOnly', ACTIVATE),
    ('managed-link', 'network_runtime/sockets/mod.rs', 'self.reset_managed_link(interface).map_err(errno)?;',
     'if false { self.reset_managed_link(interface).map_err(errno)?; }', ACTIVATE),
    ('managed-intent', WORKER, '.filter(|g| g.requested)', '.filter(|_| true)', INTENT),
]
LANES = [tuple('controls'+str(i) for i in range((len(CASES)+6)//7)), ('managed6', 'denied6', *prior.LANES[1])]
STEPS = {'native', *LANES[0], *LANES[1]}


def expected():
    return dict(prior.expected(), schema='elara.ipv6-managed-results.v1', baseline=BASELINE,
                shared_tests=1515, business_controls=77, managed6_boots=2, total_boots=23,
                compat_netd_checks=4793, managed_netd_checks=5110, managed_native_controls=5,
                configuration_write=True, default_managed_ipv6=False)


def inputs():
    return nud.inputs(CONTRACT, RECEIPT)


def ownership():
    scope = nud.ownership(TRACKED, ())
    assert set(scope['files']) | {RECEIPT} == TRACKED
    return scope


def roster(frozen):
    return sorted(prior.roster(frozen)+[GRANT, BUDGET, PINS, SUPERVISION, STALE, EXIT, INTENT, ACTIVATE, FIFO])


if __name__ == '__main__':
    matrix.main(sys.modules[__name__])
