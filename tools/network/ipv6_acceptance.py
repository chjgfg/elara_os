"""Shared-pool IPv6 loopback UDP acceptance; no host network socket or setup.

IPv6 is tested in process. Full mode also re-executes the original TCP4/Ring3,
NIC/DMA/IRQ and block chain on the same sources with QEMU internal hubport.
Historical receipts are immutable; development stages are not delivery evidence.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
import census
import listener_acceptance as listener
import startup_acceptance as startup

s = listener.s
n = s.n
core = s.core
ROOT = s.ROOT
OUT = ROOT/'target/network-ipv6'
PREFIX = 'network::ipv6::tests::'


def historical():
    result = listener.stream.historical()
    path = 'docs/network-listener-acceptance-2026-12-01.json'
    result[path] = hashlib.sha256((ROOT/path).read_bytes()).hexdigest()
    n.require(len(result) == 13, 'thirteen immutable network milestone receipts')
    return result


def independent_wire(binary):
    """RFC pseudo-header checksum implemented independently from Rust."""
    address = bytes(15)+bytes([1])
    def udp(source, destination, payload):
        length = len(payload)+8
        segment = struct.pack('!HHHH', source, destination, length, 0)+payload
        pseudo = address+address+struct.pack('!I3xB', length, 17)
        check = core.checksum(pseudo+segment) or 65535
        return segment[:6]+struct.pack('!H', check)+segment[8:]
    def frame(source, destination, payload, first=0x60000000, hop=64):
        segment = udp(source, destination, payload)
        return struct.pack('!IHBB16s16s', first, len(segment), 17, hop, address, address)+segment
    seed = address+address+struct.pack('!I3xBHHHH', 10, 17, 1234, 4321, 10, 0)+bytes(2)
    zero = struct.pack('!H', core.checksum(seed))
    n.require(udp(1234, 4321, zero)[6:8] == bytes([255, 255]), 'independent computed-zero checksum vector')
    vectors = [('empty', b'', 0x60000000, 64),
               ('binary-odd', b'IPv6\0independent\xff', 0x60000000, 64),
               ('maximum', bytes(i % 256 for i in range(1452)), 0x60000000, 64),
               ('computed-zero', zero, 0x60000000, 64),
               ('local-hop-zero', b'flow label', 0x6a5abcde, 0)]
    results = []
    for name, payload, first, hop in vectors:
        incoming = frame(1234, 4321, payload, first, hop)
        run = n.run([binary, '--ipv6', incoming.hex()], env=n.environment())
        fields = dict(line.split('=', 1) for line in run['output'].splitlines() if line.startswith('IPV6_') and '_HEX=' in line)
        received = bytes.fromhex(fields['IPV6_RECEIVED_HEX'])
        emitted = bytes.fromhex(fields['IPV6_UDP_HEX'])
        n.require(received == payload and emitted == frame(4321, 1234, payload), 'independent exact IPv6/UDP header, payload and checksum: '+name)
        n.require(core.checksum(address+address+struct.pack('!I3xB', len(emitted)-40, 17)+emitted[40:]) == 0, 'independent emitted IPv6 UDP checksum')
        n.require('IPV6_LOOPBACK_OK bytes='+str(len(payload))+' sockets=3 shared_slots=8 tracking=NotIpv4 backend=in_process' in run['output'], 'real original-stack roundtrip marker')
        results.append({'name': name, 'input_hex': incoming.hex(), 'output_hex': emitted.hex(),
                        'payload_hex': payload.hex(), 'result': run})
    return results


def probe(flags):
    formatting = n.run(['rustfmt', '--check', '--edition=2021', ROOT/'src/network/mod.rs',
                        ROOT/'src/network/standalone.rs', ROOT/'src/network/harness.rs'], env=n.environment())
    library = OUT/'libelara_network.rlib'
    common = ['rustc', '--edition=2021', '-D', 'warnings', *flags]
    build = n.run([*common, '--crate-type', 'lib', '--crate-name', 'elara_network',
                   ROOT/'src/network/standalone.rs', '-o', library], env=n.environment())
    binary = OUT/'network-tests.exe'
    compiled = n.run([*common, '--test', ROOT/'src/network/standalone.rs', '-o', binary], env=n.environment())
    tests = n.run([binary, '--test-threads=1'], env=n.environment())
    identities = re.findall(r'^test (network::\S+) \.\.\. ok$', tests['output'], re.M)
    n.require(census.validate_network(identities) == census.GROUPS['network'], 'all original and named current network tests')
    harness = OUT/'network-demo.exe'
    harness_build = n.run([*common, ROOT/'src/network/harness.rs', '--extern', 'elara_network='+str(library),
                           '-o', harness], env=n.environment())
    demo = n.run([harness], env=n.environment())
    n.require(all(marker in demo['output'] for marker in ['LOOPBACK_ICMP_UDP_OK', 'IPV6_LOOPBACK_OK',
              'TCP_STREAM_OK', 'DNS_TCP_FALLBACK_OK', 'NETWORK_CORE_OK']), 'all existing demos and IPv6 loopback run')
    vectors = independent_wire(harness)
    return {'formatting': formatting, 'no_std': build, 'test_build': compiled, 'tests': tests,
            'test_identities': identities, 'harness_build': harness_build, 'demo': demo, 'wire': vectors}


def cases():
    dual = PREFIX+'dual_family_same_port_uses_shared_eight_socket_slots_and_distinct_datagrams'
    check = PREFIX+'ipv6_checksum_is_mandatory_and_covers_payload_both_addresses_and_length'
    route = PREFIX+'ipv6_routes_sources_interfaces_time_and_link_lifecycle_are_explicit'
    header = PREFIX+'ipv6_base_header_lengths_extensions_and_ethertype_never_become_ipv4_fragments'
    history = PREFIX+'ipv6_recorded_handoff_is_typed_exemption_and_preserves_ipv4_same_port_history'
    filt = PREFIX+'ipv6_filter_prefix_boundaries_family_scope_ports_and_order_are_exact'
    return [
        ('socket-family', 'engine/ipv6.rs', '.family != family {', '.family != family && false {',
         PREFIX+'wrong_family_and_foreign_handles_cannot_inspect_send_or_consume_the_other_family'),
        ('bind-family', 'engine.rs', 's.interface == interface && s.family == family && s.port == port',
         's.interface == interface && (s.family == family || true) && s.port == port', dual),
        ('ipv4-demux', 'engine.rs', '&& s.family == AddressFamily::Ipv4\n', '&& (s.family == AddressFamily::Ipv4 || true)\n', dual),
        ('ipv6-demux', 'engine/ipv6.rs', 's.family == AddressFamily::Ipv6 &&', '(s.family == AddressFamily::Ipv6 || true) &&', dual),
        ('mandatory-checksum', 'ipv6/wire.rs', 'wire::word(bytes, 6) == 0 || checksum', '(wire::word(bytes, 6) == 0 && false) || checksum', check),
        ('verify-checksum', 'ipv6/wire.rs', 'checksum(ip.source, ip.destination, bytes) != 0', '(checksum(ip.source, ip.destination, bytes) != 0 && false)', check),
        ('udp-length', 'ipv6/wire.rs', 'wire::word(bytes, 4) as usize != bytes.len()', '(wire::word(bytes, 4) as usize != bytes.len() && false)', check),
        ('ipv6-version', 'ipv6/wire.rs', 'if bytes[0] >> 4 != 6 {', 'if bytes[0] >> 4 != 6 && false {', header),
        ('extension-rejection', 'ipv6/wire.rs', 'if matches!(', 'if false && matches!(', header),
        ('loopback-source', 'engine/ipv6.rs', 'if ip.source != Ipv6::LOOPBACK {', 'if ip.source != Ipv6::LOOPBACK && false {', route),
        ('local-destination', 'engine/ipv6.rs', 'if ip.destination != Ipv6::LOOPBACK {', 'if ip.destination != Ipv6::LOOPBACK && false {', route),
        ('local-route', 'engine/ipv6.rs', 'if destination.address != Ipv6::LOOPBACK {', 'if destination.address != Ipv6::LOOPBACK && false {', route),
        ('ipv4-only-header-write', 'fragment.rs', 'if is_ip && frame.bytes[header + 6] & 0x40 == 0 {',
         'if (is_ip || frame.bytes[header] >> 4 == 6) && frame.bytes[header + 6] & 0x40 == 0 {',
         PREFIX+'ipv6_hop_zero_is_local_and_tx_preserves_flow_label_without_ipv4_id_or_checksum_writes'),
        ('ipv4-only-wire-cost', 'fragment.rs', 'wire::NetworkPayload::Ipv4(_)\n        );',
         'wire::NetworkPayload::Ipv4(_) | wire::NetworkPayload::Ipv6(_)\n        );',
         PREFIX+'ipv6_hop_zero_is_local_and_tx_preserves_flow_label_without_ipv4_id_or_checksum_writes'),
        ('typed-history-exemption', 'engine/history.rs', 'Prepared::Exempt(TrackingExemption::NotIpv4)',
         'Prepared::Exempt(TrackingExemption::UnsupportedOrigin)', history),
        ('ipv4-history-owner', 'engine/history.rs', 's.family == AddressFamily::Ipv4 && s.port == port',
         '(s.family == AddressFamily::Ipv4 || true) && s.port == port', history),
        ('family-owned-purge', 'engine.rs', '(AddressFamily::Ipv4, wire::NetworkPayload::Ipv4(bytes))',
         '(_, wire::NetworkPayload::Ipv4(bytes))',
         PREFIX+'closing_either_family_purges_only_its_own_same_port_wire_and_preserves_fifo'),
        ('ipv4-reassembly-isolation', 'engine.rs', 'if original.family == AddressFamily::Ipv4 {',
         'if original.family == AddressFamily::Ipv4 || true {', PREFIX+'closing_ipv6_does_not_revoke_incomplete_ipv4_reassembly'),
        ('filter6-source', 'filter.rs', 'prefix6.contains(src6)', '{ let _ = (prefix6, src6); true }', filt),
        ('filter6-destination', 'filter.rs', 'prefix6.contains(dst6)', '{ let _ = (prefix6, dst6); true }', filt),
        ('filter6-protocol', 'filter.rs', 'wanted6 == next6', '{ let _ = (wanted6, next6); true }', filt),
        ('filter6-source-port', 'filter.rs', 'range6.contains(s)', '{ let _ = (range6, s); true }', filt),
        ('filter6-destination-port', 'filter.rs', 'range6.contains(d)', '{ let _ = (range6, d); true }', filt),
        ('receive-exactly-once', 'engine/ipv6.rs', 'let data = s.receive.pop().expect("front was present");',
         'let data = s.receive.front().expect("front was present");', dual),
    ]


def controls(flags):
    originals = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
                 for p in core.SOURCE.rglob('*.rs')}
    results = []
    wanted = cases()
    n.require(len(wanted) == 24 and len({x[0] for x in wanted}) == 24, 'twenty-four distinct required guards')
    for name, file, old, new, guard in wanted:
        n.require(originals[file].count(old) == 1, 'unique IPv6 authority anchor: '+name)
        n.require(guard in census.IPV6_TESTS, 'designated named positive IPv6 test')
        sources = dict(originals)
        sources[file] = sources[file].replace(old, new, 1)
        source = core.inline_source(sources)
        binary = OUT/'controls'/name/'tests.exe'
        binary.parent.mkdir(parents=True, exist_ok=True)
        build = n.run(['rustc', '--edition=2021', '--test', '--crate-name', 'ipv6_control',
                       '-D', 'warnings', *flags, '-', '-o', binary], source=source, env=n.environment())
        test = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require(guard in test['output'] and 'assertion' in test['output']
                  and '0 passed; 1 failed' in test['output'], 'compiled IPv6 guard must fail at its assertion: '+name)
        results.append({'name': name, 'file': 'src/network/'+file, 'guard': guard, 'build': build,
                        'test': test, 'mutated_source_sha256': hashlib.sha256(source.encode()).hexdigest()})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['probe', 'controls', 'full'], default='probe')
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--zig', type=Path)
    parser.add_argument('--receipt', type=Path, default=Path('target/network-ipv6/acceptance.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    before, history = s.u.snapshot(), historical()
    dependency, flags = core.protocol_dependency()
    evidence = {'dependency': dependency, 'probe': probe(flags)}
    if args.stage in ['controls', 'full']:
        evidence['controls'] = controls(flags)
    if args.stage == 'full':
        n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig required')
        evidence['startup'] = startup.run(args.zig, flags)
        evidence['listener_command'] = n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u',
            ROOT/'tools/network/listener_acceptance.py', '--stage', 'full', '--qemu', args.qemu,
            '--zig', args.zig, '--receipt', 'target/network-ipv6/listener-acceptance.json'],
            silence_timeout=300, env=n.environment())
        base = json.loads((OUT/'listener-acceptance.json').read_text(encoding='utf-8'))
        n.require(base['status'] == 'milestone_passed' and base['source'] == before
                  and base['shared_tests'] == census.TOTAL and base['test_groups'] == census.GROUPS, 'same-source full original chain plus all named current identities')
        evidence['listener_base'] = base
        runs = s.qemu_runs(base['evidence'])
        codes = Counter(r.get('exit_code', r.get('exit')) for r in runs)
        n.require(len(runs) == 77 and codes == {33: 57, 35: 20}, 'all seventy-seven original boots including twenty required faults')
        for run in runs:
            for at, arg in enumerate(run['command']):
                if arg == '-netdev': n.require(run['command'][at+1].startswith('hubport,'), 'internal hub only')
                if arg in ['-nic', '-net']: n.require(run['command'][at+1] == 'none', 'no implicit host network backend')
    n.require(s.u.snapshot() == before and historical() == history, 'unchanged source and thirteen historical receipts')
    formal = args.stage == 'full'
    value = {'schema': 'elara.network-ipv6-loopback.v1' if formal else 'elara.network-ipv6-loopback.development.v1',
             'date': '2026-12-02', 'status': 'milestone_passed' if formal else 'development_passed',
             'source': before, 'historical_receipts': history, 'stage': args.stage, 'evidence': evidence,
             'scope': 'IPv6 UDP loopback on original dual-family socket pool, filters, TX/RX queues, credit and lifecycle',
             'shared_tests': census.TOTAL if formal else None, 'network_tests': census.GROUPS['network'],
             'host_network_configuration_changes': 0, 'ipv6_host_socket_operations': 0,
             'host_network_backend': 'IPv6 in-process only; existing hardware regression QEMU internal hubport; UART sockets console only',
             'not_verified': ['IPv6 Ethernet or external connectivity', 'ND/DAD/RA, IPv6 routing and source-address lifecycle',
                              'IPv6 extension headers, fragmentation/jumbograms and ICMPv6 error generation',
                              'TCP6 and UDP6 Runtime/Ring3 ABI', 'remaining network matrix and complete userspace NET']}
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in history}, 'new local receipt, never overwrite history')
    n.require(formal or path.is_relative_to((ROOT/'target').resolve()), 'development receipts are build products only')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete receipt JSON roundtrip')
    print('NETWORK_IPV6_LOOPBACK_OK stage='+args.stage+' network='+str(census.GROUPS['network'])+' shared='+str(value['shared_tests'])
          +' controls='+str(len(evidence.get('controls', [])))+' qemu='+('77' if formal else '0')
          +' source='+before['sha256'], flush=True)


if __name__ == '__main__':
    main()
