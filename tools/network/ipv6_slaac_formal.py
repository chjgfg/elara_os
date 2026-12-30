"""Active autonomous data epochs on the original RS/RA, DAD, NUD and socket paths."""
import sys
import ipv6_rs_formal as prior
import ipv6_nd_learning_formal as matrix
import ipv6_nud_formal as nud

ROOT, save, digest, execute = nud.ROOT, nud.save, nud.digest, nud.execute
products, toolchain = nud.products, nud.toolchain
BASELINE = '7c9e91a39ec3c3b599e871b6edf8864014911e42'
CONTRACT = 'docs/network-ipv6-slaac-worker-contract.md'
RECEIPT = 'docs/network-ipv6-slaac-worker-acceptance-2026-12-31.json'
TRACKED = {
    CONTRACT, RECEIPT, 'docs/network.md', 'docs/network-resume.md',
    'src/network/echo6/mod.rs', 'src/network/engine/echo6/mod.rs', 'src/network/engine/egress/mod.rs',
    'src/network/engine/ingress/echo6/mod.rs', 'src/network/engine/ipv6.rs',
    'src/network/engine/ipv6_addressing/data.rs', 'src/network/engine/ipv6_addressing/data_tests.rs',
    'src/network_runtime/sockets/mod.rs', 'src/network_runtime/sockets/udp6/mod.rs',
    'src/network_runtime/sockets/echo6/description.rs', 'src/network_runtime/sockets/echo6/service_tests.rs',
    *('src/network_runtime/sockets/'+area+'/'+name+'.rs' for area in ('nud_entropy','slaac') for name in ('mod','tests')),
    'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/external/mod.rs',
    'src/user_runtime/baremetal/external/ping6.rs', 'src/user_runtime/baremetal/external/slaac/mod.rs',
    *('tools/network/ipv6_nud_'+name+'.py' for name in ('formal','guest','verify','wire')),
    *('tools/network/ipv6_slaac_'+name+'.py' for name in ('formal','fixture','wire')),
    'tools/network/ping6_fixture.py', 'tools/network/ping6_wire.py',
}
ADDRESS = 'network::engine::ipv6_addressing::data_tests::'
RUNTIME = prior.RUNTIME+'slaac_tests::'
RX = ADDRESS+'autonomous_echo_reply_preview_and_ingest_share_the_active_address'
LIFE = ADDRESS+'autonomous_echo_deprecation_expiry_and_equal_bytes_never_revive_old_handles'
ACTIVATE = RUNTIME+'worker_jitter_owner_and_handoff_gate_activation'
SYSCALL = RUNTIME+'deprecated_existing_echo_and_udp_retain_owner_until_valid_expiry'
DUPLICATE = RUNTIME+'duplicate_never_activates_and_link_cycle_requires_fresh_dad'
ECHO = 'network/engine/echo6/mod.rs'
SERVICE = 'network_runtime/sockets/slaac/mod.rs'
CASES = prior.CASES + [
    ('slaac-preview', 'network/engine/ingress/echo6/mod.rs', 'self.echo6_wire_binding(interface, ip.destination)',
     'self.echo6_binding(interface)', RX),
    ('slaac-rx-fifo', ECHO, 'r.binding == binding', 'r.binding.interface() == binding.interface()', RX),
    ('slaac-epoch', ECHO, 'binding.local())? != binding {', 'binding.local())?.epoch() != binding.epoch() {', LIFE),
    ('slaac-late-close', ECHO, 'if self.address_binding6(binding.address).is_err() {',
     'if self.address_binding6(binding.address).is_err() && false {', LIFE),
    ('slaac-rx-retire', 'network/engine/ipv6_addressing/data.rs', 'if self.address_binding6(reply.binding.address_id()).is_err() {',
     'if self.address_binding6(reply.binding.address_id()).is_err() && false {', LIFE),
    ('slaac-owner', SERVICE, 'runtime.validate_io_owner(owner).map_err(Failure::Owner)?;',
     'let _ = runtime.validate_io_owner(owner).map_err(Failure::Owner);', ACTIVATE),
    ('slaac-delay', SERVICE, 'rs::scale(word, DAD_WAIT_MS)', 'rs::scale(word, DAD_WAIT_MS - 1)', ACTIVATE),
    ('slaac-intent', SERVICE, 'false, Intent::ActivatePreferred, SlaacState6::CandidatePreferred(c)',
     'false, _, SlaacState6::CandidatePreferred(c)', ACTIVATE),
    ('slaac-udp', 'network_runtime/sockets/udp6/mod.rs', '.bind_connected_udp6(policy.interface, peer, request.local_port)',
     '.bind_udp6(policy.interface, request.local_port)', SYSCALL),
    ('slaac-conflict', SERVICE, 'SlaacState6::CandidatePreferred(c)) =>',
     'SlaacState6::CandidatePreferred(c) | SlaacState6::Duplicate(c)) =>', DUPLICATE),
]
LANES = [tuple('controls'+str(i) for i in range((len(CASES)+6)//7)), ('slaac', *prior.LANES[1])]
STEPS = {'native', *LANES[0], *LANES[1]}


def expected():
    return dict(prior.expected(), schema='elara.ipv6-slaac-worker-results.v1', baseline=BASELINE,
                shared_tests=1498, business_controls=46, slaac_boots=3, total_boots=19)


def inputs():
    return nud.inputs(CONTRACT, RECEIPT)


def ownership():
    scope = nud.ownership(TRACKED, ())
    assert set(scope['files']) | {RECEIPT} == TRACKED
    return scope


def roster(frozen):
    return sorted(prior.roster(frozen) + [RX, LIFE, ACTIVATE, SYSCALL, DUPLICATE])


if __name__ == '__main__':
    matrix.main(sys.modules[__name__])
