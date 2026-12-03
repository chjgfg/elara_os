"""Strict shared tests, no_std and designated production controls for UDP6 RX."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import rx_owner_acceptance as rx
import udp6_rx_owner_acceptance as udp6

s, n, ROOT = udp6.s, udp6.n, udp6.ROOT
GUARD = s.NET+'udp6_rx_tests::ipv6_rx_charges_exact_readable_socket_and_wait_keeps_the_original_frame'
PREVIEW = 'network::engine::ipv6::rx_tests::preview_requires_live_dad_filter_exact_mac_source_and_udp6_checksum'


def execute(args):
    out = args.output.resolve()
    n.require(out.is_relative_to((ROOT/'target').resolve()) and not out.exists(), 'fresh native target directory')
    out.mkdir(parents=True)
    before = s.u.snapshot()
    dependency, flags = s.core.protocol_dependency()
    value = {'status': 'native_development_passed', 'source': before, 'dependency': dependency,
             'scope': 'connected unfragmented UDP6 RX and original shared harness',
             'host_network_configuration_changes': 0}
    binary = out/'tests.exe'
    value['build'] = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                            ROOT/'src/network_runtime/harness.rs', '-o', binary], env=n.environment())
    listing = n.run([binary, '--list', '--format', 'terse'], env=n.environment())
    identities = re.findall(r'^([A-Za-z0-9_:]+): test$', listing['output'], re.M)
    base = n.run([args.baseline_tests, '--list', '--format', 'terse'], env=n.environment())
    original = set(re.findall(r'^([A-Za-z0-9_:]+): test$', base['output'], re.M))-{GUARD}
    n.require(len(original) == 993 and set(identities) == original|{GUARD, PREVIEW}
              and len(identities) == len(set(identities)), 'all 993 original shared test identities retained')
    value['shared'] = {'listing': listing, 'identities': identities,
                       'baseline_listing': base, 'baseline_binary_sha256': hashlib.sha256(args.baseline_tests.read_bytes()).hexdigest(),
                       'original_count': len(original),
                       'run': n.run([binary, '--test-threads=1', '--quiet'], env=n.environment())}
    value['no_std'] = n.run(['rustc', '--edition=2021', '--crate-type', 'lib', '-D', 'warnings', *flags,
                             ROOT/'src/network_runtime/harness.rs', '-o', out/'network-runtime.rlib'], env=n.environment())
    udp6.save(out/'native-progress.json', value)
    cases = [
        ('worker-charge', 'src/network_runtime/sockets/mod.rs',
         'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();',
         'let charged_owner = owner;', GUARD, 'Processed'),
        ('foreign-peer', 'src/network_runtime/sockets/udp6/rx.rs',
         '|| expected_peer != peer', '|| (expected_peer != peer && false)', GUARD,
         'UDP6 foreign peer must remain worker owned'),
        ('readable-description', 'src/network_runtime/sockets/udp6/rx.rs',
         '|| !entry.read', '|| (!entry.read && false)', GUARD,
         'UDP6 write-only descriptions cannot supply an RX owner'),
        ('ambiguous-description', 'src/network_runtime/sockets/udp6/rx.rs',
         'if description.is_some() {', 'if false && description.is_some() {', GUARD,
         'UDP6 ambiguous descriptions remain worker owned'),
        ('mandatory-checksum', 'src/network/ipv6/wire.rs',
         'if wire::word(bytes, 6) == 0 || checksum(ip.source, ip.destination, bytes) != 0 {',
         'if (wire::word(bytes, 6) == 0 || checksum(ip.source, ip.destination, bytes) != 0) && false {',
         GUARD, 'UDP6 mandatory checksum must validate before selecting an owner'),
        ('runtime-readable-owner', 'src/user_runtime/sockets/ownership/mod.rs',
         'handle.read\n                    } else {', 'handle.read || handle.write\n                    } else {',
         'user_runtime::tests::service_tests::socket_tests::ownership_tests::only_owned_authorized_network_references_can_supply_a_task',
         'RX ownership requires a live owned read reference'),
    ]
    def control(case):
        name, file, old, new, test, reason = case
        dest = out/'controls'/name; root = dest/'source'; rx.source_copy(root)
        path = root/file; text = path.read_text(encoding='utf-8')
        # Literal newline anchors are decoded here, never by a shell.
        n.require(text.count(old) == 1, 'unique actual UDP6 RX production authority '+name)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        executable = dest/'tests.exe'
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                       root/'src/network_runtime/harness.rs', '-o', executable], env=n.environment())
        run = n.run([executable, test, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require(test in run['output'] and reason in run['output'] and '0 passed; 1 failed' in run['output'],
                  'designated UDP6 RX business rejection '+name)
        result = {'name': name, 'file': file, 'guard': test, 'reason': reason, 'build': build, 'run': run}
        udp6.save(dest/'control.json', result)
        return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        value['controls'] = list(pool.map(control, cases))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                             '--target-dir', 'target/network-cargo', '--', '-D', 'warnings'], env=n.environment(), timeout=1800)
    n.require(before == s.u.snapshot(), 'same source throughout UDP6 RX native acceptance')
    udp6.save(out/'acceptance.json', value)
    print('UDP6_RX_NATIVE_OK shared='+str(len(identities))+' controls='+str(len(cases))+' no_std=1', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'target/network-udp6-rx-owner-native-r4')
    parser.add_argument('--baseline-tests', type=Path,
                        default=ROOT/'target/network-udp6-rx-owner-baseline-r2/tests.exe')
    execute(parser.parse_args())


if __name__ == '__main__':
    main()
