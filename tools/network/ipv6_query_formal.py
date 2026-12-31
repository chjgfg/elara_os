"""Explicit per-interface IPv6 status: original Runtime, SDK, Ring3 and NIC."""
import sys
import ipv6_prefix_formal as prior
import ipv6_nd_learning_formal as matrix
import ipv6_nud_formal as nud

ROOT, save, digest, execute = nud.ROOT, nud.save, nud.digest, nud.execute
products, toolchain = nud.products, nud.toolchain
BASELINE = 'ad92c4a18b486a8e0d69d2c2dbb1a52faef223c9'
CONTRACT = 'docs/network-ipv6-query-contract.md'
RECEIPT = 'docs/network-ipv6-query-acceptance-2026-12-31.json'
PREFIX_RECOVERY = True
TRACKED = {
    CONTRACT, RECEIPT, 'docs/network.md', 'docs/network-resume.md',
    'src/network/engine/query/mod.rs',
    *('src/network_runtime/sockets/'+f+'.rs' for f in ('mod', 'query/mod', 'query/ipv6/mod', 'retirement/tests', 'slaac/tests')),
    *('src/user_runtime/sockets/'+f+'.rs' for f in ('mod', 'query/mod', 'query/tests')),
    'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/external/mod.rs',
    'src/user_runtime/sdk/net/config/config.h', 'src/user_runtime/sdk/net/config/mod.c',
    'src/user_runtime/apps/net_config/mod.c', 'src/user_runtime/apps/net_config/native_tests.c',
    'tools/network/config_acceptance.py', 'tools/network/ipv6_query_wire.py', 'tools/network/ipv6_query_formal.py',
    *('tools/network/ipv6_nud_'+n+'.py' for n in ('controls', 'formal', 'guest', 'verify', 'volume')),
}
TEST = 'user_runtime::tests::service_tests::socket_tests::query_tests::ipv6_status_'
GRANT = TEST+'requires_explicit_extension_even_with_static_query_rights'
INDEX = TEST+'exact_index_pins_admission_and_process_lifetime'
STALE = 'network_runtime::sockets::retirement_tests::ipv6_status_revalidates_granted_interface_generation_after_slot_reuse'
STATE = prior.prior.RUNTIME+'ipv6_status_observes_dad_lifetimes_router_prefix_and_nud_without_polling'
QUERY = 'network_runtime/sockets/query/ipv6/mod.rs'
ABI = 'user_runtime/sockets/query/mod.rs'
CASES = prior.CASES + [
    ('query6-index', ABI, '!(1..=4).contains(&index)', '!(0..=4).contains(&index)', INDEX),
    ('query6-denied-cost', ABI, 'if queried.is_ok() {', 'if queried.is_ok() || true {', GRANT),
    ('query6-budget', ABI, '.admit(task, QUERY_BYTES as u64, r.now())', '.admit(task, 1, r.now())', GRANT),
    ('query6-extension', QUERY, 'if grant.ipv6_details & (1 << id.slot) == 0 {',
     'if grant.ipv6_details & (1 << id.slot) == 0 && false {', GRANT),
    ('query6-scope', QUERY, 'grant.ipv6_details |= bit;', 'grant.ipv6_details |= bit | 2;', INDEX),
    ('query6-stale', QUERY, 'if !grant.interfaces.contains(&Some(id)) {',
     'if !grant.interfaces.iter().flatten().any(|item| item.slot == id.slot) {', STALE),
    ('query6-clock', QUERY, 'net.observation_time_ms()', 'net.observation_time_ms().saturating_sub(1)', INDEX),
    ('query6-dad', QUERY, 'row[48] = dad;', 'row[48] = dad.max(2);', STATE),
    ('query6-valid', QUERY, 'lifetime(row, 40, 51, address.valid);', 'lifetime(row, 40, 51, address.preferred);', STATE),
    ('query6-router', QUERY, 'row[17] = u8::from(router);', 'row[17] = u8::from(!router);', STATE),
    ('query6-retire', QUERY, 'put(&mut b, 56, id.generation());', 'put(&mut b, 56, id.generation() - 1);', STATE),
]
LANES = [tuple('controls'+str(i) for i in range((len(CASES)+6)//7)), ('query6', *prior.LANES[1])]
STEPS = {'native', *LANES[0], *LANES[1]}


def expected():
    return dict(prior.expected(), schema='elara.ipv6-query-results.v1', baseline=BASELINE,
                shared_tests=1506, business_controls=65, query6_boots=1, total_boots=21,
                static_checks=565, query6_checks=356, sdk_controls=4, configuration_write=False)


def inputs():
    return nud.inputs(CONTRACT, RECEIPT)


def ownership():
    scope = nud.ownership(TRACKED, ())
    assert set(scope['files']) | {RECEIPT} == TRACKED
    return scope


def roster(frozen):
    return sorted(prior.roster(frozen) + [GRANT, INDEX, STALE, STATE])


if __name__ == '__main__':
    matrix.main(sys.modules[__name__])
