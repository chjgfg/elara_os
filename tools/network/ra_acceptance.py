"""Opt-in RA routing through the original network/ND/TX gates, in-process only."""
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

ROOT = core.ROOT
OUT = ROOT / 'target/network-ra'
TEST = 'network::engine::ipv6_ra::tests::'


def cases():
    wire = 'ipv6/ra/mod.rs'
    engine = 'engine.rs'
    malformed = TEST + 'malformed_ra_source_hop_code_checksum_options_and_slla_leave_routes_unchanged'
    expiry = TEST + 'exact_expiry_stops_backend_and_direct_commit_without_spending_budget'
    return [
        ('ra-source', wire, '!ip.source.link_local()', '(!ip.source.link_local() && false)', malformed, 'malformed RA must fail before learning, case 0'),
        ('ra-hop', wire, 'ip.hop_limit != 255', '(ip.hop_limit != 255 && false)', malformed, 'malformed RA must fail before learning, case 1'),
        ('ra-code', wire, 'data[1] != 0', '(data[1] != 0 && false)', malformed, 'malformed RA must fail before learning, case 2'),
        ('ra-checksum', wire, 'wire::transport_checksum(ip.source, ip.destination, 58, data) != 0',
         'wire::transport_checksum(ip.source, ip.destination, 58, data) != 0 && false', malformed, 'malformed RA must fail before learning, case 3'),
        ('ra-slla', wire, 'mac != source_mac', '(mac != source_mac && false)', malformed, 'malformed RA must fail before learning, case 6'),
        ('ra-duplicate-slla', wire, 'size != 8 || source_option', 'size != 8 || (source_option && false)', malformed, 'malformed RA must fail before learning, case 7'),
        ('ra-lifetime-zero', wire, 'self.routers[slot] = None;', 'let _ = slot;',
         TEST + 'learned_prefix_router_lifetimes_are_independent_and_static_policy_wins', 'zero lifetime removes the selected learned router'),
        ('ra-final-backend', engine, 'self.validate_ra_transmit(at, &frame)?;\n        budget.check', 'budget.check', expiry, 'expired RA route cannot reach backend'),
        ('ra-next-hop-mac', 'engine/ipv6_ra/mod.rs', 'mac == ethernet.destination', '(mac == ethernet.destination || true)', expiry, 'changed neighbor MAC cannot reach backend'),
        ('ra-slla-not-proof', 'engine/ipv6_ra/mod.rs', 'self.interface_mut(at).router_discovery = updated;',
         'self.interface_mut(at).router_discovery = updated; self.interface_mut(at).neighbors[0] = Some(Neighbor { address: ip.source.into(), published: true, queued: false, state: NeighborState::Reachable { mac: source, expires: now.saturating_add(60_000) } });',
         TEST + 'opt_in_ra_routes_real_udp6_through_published_ns_na_without_trusting_slla', 'RA SLLA never becomes reachable neighbor evidence'),
        ('ra-direct-commit', engine, 'self.validate_ra_transmit(at, &frame)?;\n        budget.charge', 'budget.charge', expiry, 'assertion'),
        ('ra-withdraw-purge', 'engine/ipv6_ra/mod.rs', 'self.purge_ra_transmit(at, false)?;', 'let _ = at;',
         TEST + 'withdrawal_purges_only_invalid_data_and_preserves_ipv4_nd_and_survivor_fifo', 'assertion'),
        ('ra-opt-in', 'engine/ipv6_nd/mod.rs', 'self.interface(at).router_discovery.enabled && ip.data.first()',
         'ip.data.first()', TEST + 'opt_in_ra_routes_real_udp6_through_published_ns_na_without_trusting_slla', 'assertion'),
        ('ra-original-filter', engine, 'if decision.action == Action::Drop {\n            return Ok(Receive::Ignored(Ignore::Filtered));\n        }\n        self.receive_frame',
         'if decision.action == Action::Drop && false {\n            return Ok(Receive::Ignored(Ignore::Filtered));\n        }\n        self.receive_frame',
         TEST + 'original_filter_budget_clock_destination_and_endpoint_gates_still_apply', 'assertion'),
    ]


def protocol():
    built = runner.run(['cargo', 'build', '--offline', '--locked', '--lib', '--message-format=json',
                        '--target-dir', 'target/network-ra-cargo'], env=runner.environment(), timeout=600)
    artifacts = [json.loads(line) for line in built['output'].splitlines() if line.startswith('{')]
    artifacts = [item for item in artifacts if item.get('reason') == 'compiler-artifact'
                 and item.get('target', {}).get('name') == 'smoltcp']
    runner.require(len(artifacts) == 1, 'one pinned protocol artifact')
    item = artifacts[0]
    runner.require(item['package_id'].endswith('#smoltcp@0.14.0'), 'pinned smoltcp version')
    runner.require(not set(item['features']).intersection({'alloc', 'std', 'default', 'phy-raw_socket', 'phy-tuntap_interface'}), 'no host socket or allocation protocol features')
    files = [Path(p) for p in item['filenames'] if p.endswith('.rlib')]
    runner.require(len(files) == 1 and files[0].is_file(), 'real protocol library')
    library = files[0]
    return built, ['--extern', 'smoltcp=' + str(library), '-L', 'dependency=' + str(library.parent)]


def controls(flags):
    originals = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
                 for p in core.SOURCE.rglob('*.rs')}
    result = []
    for name, file, old, new, guard, message in cases():
        sources = dict(originals)
        runner.require(sources[file].count(old) == 1, 'one exact RA authority anchor: ' + name)
        sources[file] = sources[file].replace(old, new, 1)
        source = core.inline_source(sources)
        output = OUT / 'controls' / name
        output.mkdir(parents=True, exist_ok=True)
        binary = output / 'tests.exe'
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_ra_control',
                            '-D', 'warnings', *flags, '-', '-o', binary], source=source,
                           env=runner.environment(), timeout=300)
        ran = runner.run([binary, guard, '--exact', '--nocapture'], expected=101,
                         env=runner.environment(), timeout=30)
        out = ran['output']
        runner.require(built['exit'] == 0 and ran['exit'] == 101 and message in out
                       and 'panicked at ' in out and f'test {guard} ... FAILED' in out
                       and '0 passed; 1 failed' in out, 'strict build then designated business failure: ' + name)
        result.append(dict(name=name, file='src/network/' + file, guard=guard, build=built,
                           test=ran, mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--receipt', type=Path, default=Path('target/network-ra/acceptance.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    paths = sorted(core.SOURCE.rglob('*.rs')) + [Path(__file__).resolve()]
    snapshot = lambda: {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before = snapshot()
    dependency, flags = protocol()
    library = OUT / 'libelara_network.rlib'
    no_std = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_network',
                         '-D', 'warnings', *flags, core.SOURCE / 'standalone.rs', '-o', library],
                        env=runner.environment(), timeout=300)
    binary = OUT / 'network-tests.exe'
    build = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_network', '-D', 'warnings',
                        *flags, core.SOURCE / 'standalone.rs', '-o', binary], env=runner.environment(), timeout=300)
    tests = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=300)
    names = re.findall(r'^test (network::\S+) \.\.\. ok$', tests['output'], re.M)
    ra_names = [name for name in names if name.startswith(TEST)]
    runner.require(len(ra_names) == 8 and len(names) == len(set(names)), 'eight exact RA business tests and unique original network identities')
    negative = controls(flags)
    runner.require(before == snapshot(), 'source unchanged during acceptance')
    receipt = dict(schema='elara.network-ra-core.v1', status='core_milestone_passed', source=before,
                   test_identities=names, ra_test_identities=ra_names, dependency=dependency,
                   no_std=no_std, build=build, tests=tests, negative_controls=negative,
                   scope='explicit RA router/on-link learning on one existing static IPv6 Ethernet address; original ND/TX gates',
                   limitations=['no SLAAC or multiple local addresses', 'no complete NUD or SEND',
                                'no Router Solicitation timer', 'no Ring3, NIC or public IPv6 connectivity claim'],
                   host_network_configuration_changes=0, host_network_socket_operations=0)
    path = (ROOT / args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()), 'receipt remains in worktree')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == receipt, 'receipt JSON roundtrip')
    print('NETWORK_RA_CORE_OK', 'tests=' + str(len(names)), 'ra=' + str(len(ra_names)),
          'controls=' + str(len(negative)), 'receipt=' + str(path), flush=True)


if __name__ == '__main__':
    main()
