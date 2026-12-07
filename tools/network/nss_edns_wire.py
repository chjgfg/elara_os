"""Independent private-wire prototype. No fixture or production codec imports."""
from __future__ import annotations
from dataclasses import dataclass
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct


class OracleError(AssertionError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def need(condition, code):
    if not condition:
        raise OracleError(code)


def checksum(data):
    total = sum((data[i] << 8) | (data[i+1] if i+1 < len(data) else 0)
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def u16(data, offset=0):
    need(offset+2 <= len(data), 'u16-bounds')
    return int.from_bytes(data[offset:offset+2], 'big')


def dns_name(data, offset):
    labels, visited, end, expanded = [], set(), None, 1
    for _ in range(128):
        need(0 <= offset < len(data) and offset not in visited, 'dns-name-cycle-or-bounds')
        visited.add(offset)
        length = data[offset]
        if length & 192 == 192:
            need(offset+2 <= len(data), 'dns-pointer-bounds')
            if end is None:
                end = offset+2
            offset = ((length & 63) << 8) | data[offset+1]
            continue
        need(not length & 192 and length <= 63 and offset+1+length <= len(data), 'dns-label-bounds')
        offset += 1
        if not length:
            return b'.'.join(labels).lower(), end if end is not None else offset
        expanded += length+1
        need(expanded <= 255, 'dns-expanded-name-bound')
        labels.append(data[offset:offset+length]); offset += length
    raise OracleError('dns-name-work-bound')


def parse_dns(data):
    need(12 <= len(data) <= 65535, 'dns-message-width')
    identity, flags, qd, an, ns, ar = struct.unpack_from('!6H', data)
    need(qd == 1 and an+ns+ar <= 64, 'dns-question-or-record-bound')
    host, at = dns_name(data, 12)
    need(at+4 <= len(data), 'dns-question-width')
    question = (host, u16(data, at), u16(data, at+2)); at += 4
    records, opt = [], None
    for index in range(an+ns+ar):
        section = 'answer' if index < an else 'authority' if index < an+ns else 'additional'
        owner_at = at
        owner, at = dns_name(data, at)
        owner_end = at
        need(at+10 <= len(data), 'dns-rr-header')
        kind, klass, ttl, count = struct.unpack_from('!HHIH', data, at); at += 10
        need(at+count <= len(data), 'dns-rr-rdata')
        rr = dict(section=section, owner=owner, type=kind, klass=klass, ttl=ttl, data=data[at:at+count])
        if kind == 41:
            need(section == 'additional' and owner == b'' and data[owner_at] == 0 and
                 owner_end == owner_at+1, 'dns-opt-location-or-owner')
            need(opt is None, 'dns-duplicate-opt')
            options, cursor = [], at
            while cursor < at+count:
                need(cursor+4 <= at+count, 'dns-opt-option-header')
                code, size = struct.unpack_from('!HH', data, cursor); cursor += 4
                need(cursor+size <= at+count, 'dns-opt-option-data')
                options.append((code, data[cursor:cursor+size])); cursor += size
                need(len(options) <= 16, 'dns-opt-option-count')
            opt = dict(udp_payload=klass, extended_rcode=ttl >> 24, version=(ttl >> 16) & 255,
                       flags=ttl & 65535, options=options)
        elif kind == 1 and klass == 1:
            need(count == 4, 'dns-a-width')
            rr['ipv4'] = str(ipaddress.IPv4Address(rr['data']))
        elif kind == 28 and klass == 1:
            need(count == 16, 'dns-aaaa-width')
        elif kind in (2, 5, 12) and klass == 1:
            target, after = dns_name(data, at)
            need(after == at+count, 'dns-name-rdata-exact-width')
            if kind == 5:
                rr['cname'] = target
            rr['name_target'] = target
        records.append(rr); at += count
    need(at == len(data), 'dns-trailing-data')
    return dict(id=identity, flags=flags, question=question, records=records, opt=opt,
                rcode=(flags & 15) | ((opt['extended_rcode'] if opt else 0) << 4),
                truncated=bool(flags & 512), wire=data)


def check_dns_identity(message, host, response):
    wanted = host.lower().removesuffix('.').encode('ascii')
    need(message['question'] == (wanted, 1, 1), 'dns-expected-question')
    need(bool(message['flags'] & 32768) == response and not message['flags'] & 30720, 'dns-qr-or-opcode')


def check_opt(message, udp_payload=1232, dnssec_ok=True, required=True, query=False):
    opt = message['opt']
    need(not required or opt is not None, 'dns-required-opt')
    if opt is None:
        return
    need(opt['version'] == 0, 'dns-edns-version')
    need(opt['udp_payload'] == udp_payload, 'dns-edns-advertised-payload')
    need(opt['flags'] == (32768 if dnssec_ok else 0), 'dns-edns-do-or-reserved-flags')
    # Production edns_scan treats <=16 unknown response options as opaque.
    # Generated queries contain none; do not turn a fixture profile into a
    # stricter production reply policy. Bounds are checked in parse_dns.
    if query:
        need(not opt['options'], 'dns-query-unexpected-options')
        need(not opt['extended_rcode'], 'dns-query-extended-rcode')


def answer_addresses(message):
    current = message['question'][0]
    visited = set()
    for _ in range(8):
        need(current not in visited, 'dns-cname-cycle')
        visited.add(current)
        relevant = [r for r in message['records'] if r['section'] == 'answer' and r['owner'] == current]
        addresses = {r['ipv4'] for r in relevant if 'ipv4' in r}
        if addresses:
            return sorted(addresses)
        aliases = {r['cname'] for r in relevant if 'cname' in r}
        if not aliases:
            return []
        need(len(aliases) == 1, 'dns-ambiguous-cname')
        current = aliases.pop()
    raise OracleError('dns-cname-chain-bound')


@dataclass(frozen=True)
class Packet:
    ordinal: int
    direction: str
    source: bytes
    destination: bytes
    protocol: int
    source_port: int
    destination_port: int
    payload: bytes
    sequence: int = 0
    acknowledgement: int = 0
    flags: int = 0


def decode_frame(event):
    need(event['direction'] in ('TX', 'RX'), 'frame-direction')
    encoded = event['hex']
    need(isinstance(encoded, str) and len(encoded) % 2 == 0 and
         re.fullmatch('[0-9a-fA-F]*', encoded) is not None, 'frame-hex')
    raw = bytes.fromhex(encoded)
    need(14 <= len(raw) <= 65549, 'ethernet-width')
    kind = u16(raw, 12)
    if kind == 2054:
        need(len(raw) >= 42 and raw[14:20] == b'\x00\x01\x08\x00\x06\x04' and
             u16(raw, 20) in (1, 2), 'arp-fixed-header')
        return None
    need(kind == 2048, 'ethernet-ipv4-only')
    ip = raw[14:]
    need(len(ip) >= 20 and ip[0] >> 4 == 4, 'ipv4-version-or-width')
    header = (ip[0] & 15)*4
    need(20 <= header <= 60 and header <= len(ip), 'ipv4-header-width')
    total = u16(ip, 2)
    need(header <= total <= len(ip) and checksum(ip[:header]) == 0, 'ipv4-length-or-checksum')
    need(not u16(ip, 6) & 49151, 'ipv4-fragment-or-reserved-flag')
    need(ip[8] > 0, 'ipv4-ttl')
    protocol, source, destination, transport = ip[9], ip[12:16], ip[16:20], ip[header:total]
    need(protocol in (6, 17), 'ipv4-dns-transport-only')
    minimum = 8 if protocol == 17 else 20
    need(len(transport) >= minimum, 'transport-header-width')
    pseudo = source+destination+bytes((0, protocol))+len(transport).to_bytes(2, 'big')
    if protocol == 17:
        need(u16(transport, 4) == len(transport), 'udp-exact-length')
        need(u16(transport, 6) != 0, 'udp-checksum-required')
    need(checksum(pseudo+transport) == 0, 'transport-checksum')
    a, b = u16(transport), u16(transport, 2)
    if protocol == 17:
        return Packet(event['ordinal'], event['direction'], source, destination, protocol, a, b, transport[8:])
    width = (transport[12] >> 4)*4
    need(20 <= width <= 60 and width <= len(transport), 'tcp-data-offset')
    need(not transport[12] & 15, 'tcp-reserved-bits')
    sequence, ack = struct.unpack_from('!II', transport, 4)
    return Packet(event['ordinal'], event['direction'], source, destination, protocol, a, b,
                  transport[width:], sequence, ack, transport[13])


class TcpStream:
    def __init__(self):
        self.base = None
        self.bytes = {}
        self.fin = None
        self.syn_ordinal = None
        self.syn_ack = None
        self.acks = []

    def add(self, packet):
        need(not packet.flags & 4, 'tcp-reset')
        if packet.flags & 2:
            base = (packet.sequence+1) & 4294967295
            need(self.base is None or self.base == base, 'tcp-inconsistent-syn')
            self.base = base
            if self.syn_ordinal is None:
                self.syn_ordinal = packet.ordinal
            if packet.flags & 16:
                self.syn_ack = packet.acknowledgement
        need(self.base is not None, 'tcp-missing-direction-syn')
        if packet.flags & 16:
            self.acks.append((packet.ordinal, packet.acknowledgement))
        sequence = (packet.sequence + bool(packet.flags & 2)) & 4294967295
        relative = (sequence-self.base) & 4294967295
        need(relative <= 65535 and relative+len(packet.payload) <= 65535, 'tcp-relative-stream-bound')
        if packet.flags & 1:
            end = relative+len(packet.payload)
            need(self.fin is None or self.fin == end, 'tcp-inconsistent-fin')
            self.fin = end
        if self.fin is not None:
            need(relative+len(packet.payload) <= self.fin or not packet.payload, 'tcp-payload-after-fin')
        for offset, value in enumerate(packet.payload, relative):
            need(offset not in self.bytes or self.bytes[offset] == value, 'tcp-conflicting-retransmission')
            self.bytes[offset] = value

    def complete(self):
        need(self.bytes and len(self.bytes) == max(self.bytes)+1, 'tcp-stream-hole')
        if self.fin is not None:
            need(len(self.bytes) == self.fin, 'tcp-fin-truncates-stream')
        return bytes(self.bytes[i] for i in range(len(self.bytes)))


def stream_dns(data):
    messages, at = [], 0
    while at < len(data):
        need(at+2 <= len(data), 'tcp-dns-prefix')
        size = u16(data, at); at += 2
        need(size >= 12 and at+size <= len(data), 'tcp-dns-body')
        messages.append(parse_dns(data[at:at+size])); at += size
    need(messages, 'tcp-dns-empty')
    return messages


def audit_exchange(events, config):
    need(isinstance(events, list) and len(events) <= 10000, 'event-work-bound')
    previous_time = -1
    for ordinal, event in enumerate(events):
        need(event['ordinal'] == ordinal and isinstance(event['elapsed_ns'], int) and
             event['elapsed_ns'] >= previous_time, 'event-order-or-clock')
        previous_time = event['elapsed_ns']
    first, last = config.get('first_ordinal', 0), config.get('last_ordinal', len(events)-1)
    need(0 <= first <= len(events) and first-1 <= last < len(events), 'explicit-window-bounds')
    selected = events[first:last+1]
    if not config.get('expect_dns', True):
        need(not selected, 'local-answer-emitted-nic')
        return dict(status='not_accepted', modeled_window=True, frames=0, dns=False)
    guest = ipaddress.IPv4Address(config.get('guest', '10.0.2.15')).packed
    server = ipaddress.IPv4Address(config['server']).packed
    queries, responses = [], []
    tcp = {'TX': TcpStream(), 'RX': TcpStream()}
    tcp_count, arp = 0, 0
    matched_tc, ignored = [], []
    for event in selected:
        packet = decode_frame(event)
        if packet is None:
            arp += 1; continue
        local, peer = (packet.source, packet.destination) if packet.direction == 'TX' else (packet.destination, packet.source)
        local_port, peer_port = (packet.source_port, packet.destination_port) if packet.direction == 'TX' else (packet.destination_port, packet.source_port)
        need(local == guest and peer == server and peer_port == 53, 'dns-network-authority')
        if packet.protocol == 6:
            need(local_port == config.get('tcp_port', 54000), 'tcp-local-port')
            tcp[packet.direction].add(packet); tcp_count += 1
            continue
        need(local_port == config.get('udp_port', 53000), 'udp-local-port')
        message = parse_dns(packet.payload)
        if packet.direction == 'TX':
            check_dns_identity(message, config['host'], False)
            check_opt(message, config.get('udp_payload', 1232), config.get('dnssec_ok', True), query=True)
            need(message['id'] == config['nonce'], 'seed-to-udp-query-id')
            need(message['flags'] == 256 and all(r['type'] == 41 for r in message['records']), 'dns-query-shape')
            need(not queries or message['wire'] == queries[0][1]['wire'], 'udp-retransmit-query-changed')
            queries.append((event['ordinal'], message))
        else:
            need(queries and event['ordinal'] > queries[0][0], 'dns-response-before-query')
            if message['id'] != config['nonce'] or message['question'] != queries[0][1]['question']:
                ignored.append(event['ordinal']); continue
            check_dns_identity(message, config['host'], True)
            need(len(packet.payload) <= config.get('udp_payload', 1232), 'udp-response-advertised-bound')
            check_opt(message, config.get('udp_payload', 1232), config.get('dnssec_ok', True), required=False)
            responses.append((event['ordinal'], message))
            if message['truncated']:
                matched_tc.append(event['ordinal'])
    need(queries, 'missing-emitted-dns-query')
    expected_tcp = config.get('expect_tcp', False)
    if expected_tcp:
        need(tcp_count and matched_tc and tcp['TX'].syn_ordinal is not None and
             min(matched_tc) < tcp['TX'].syn_ordinal, 'tcp-before-authenticated-tc')
        need(tcp['RX'].base is not None and tcp['RX'].syn_ack == tcp['TX'].base and
             any(order > tcp['RX'].syn_ordinal and ack == tcp['RX'].base for order, ack in tcp['TX'].acks), 'tcp-three-way-handshake')
        sent = stream_dns(tcp['TX'].complete()); received = stream_dns(tcp['RX'].complete())
        need(len(sent) == len(received) == 1, 'one-shot-tcp-dns-message-count')
        need(sent[0]['wire'] == queries[0][1]['wire'], 'tcp-fallback-retains-query-opt-id')
        answer = received[0]
        check_dns_identity(answer, config['host'], True)
        need(answer['id'] == config['nonce'], 'seed-to-tcp-response-id')
        check_opt(answer, config.get('udp_payload', 1232), config.get('dnssec_ok', True), required=False)
    else:
        need(not tcp_count, 'unexpected-tcp-without-fallback')
        final = [m for _, m in responses if not m['truncated']]
        need(final, 'missing-complete-udp-response')
        answer = final[-1]
    need(not answer['truncated'] and answer['rcode'] == config.get('rcode', 0), 'dns-final-rcode-or-truncation')
    addresses = answer_addresses(answer)
    if 'addresses' in config:
        need(addresses == sorted(config['addresses']), 'dns-final-addresses')
    return dict(status='not_accepted', scope='independent private-wire development analysis only',
                frames=len(selected), arp_frames=arp, tcp_frames=tcp_count,
                udp_queries=len(queries), ignored_identity_ordinals=ignored,
                authenticated_tc_ordinals=matched_tc, nonce=config['nonce'],
                server=config['server'], host=config['host'], addresses=addresses,
                rcode=answer['rcode'], opt_present=answer['opt'] is not None,
                reply_sha256=hashlib.sha256(answer['wire']).hexdigest(),
                real_boot_proven=False, dnssec_validated=False)


def decode_ers1(raw):
    need(len(raw) == 64, 'ers1-exact-packet')
    need(raw[:8] == b'ERS1\x01\x00\x30\x00', 'ers1-magic-version-header')
    source, quality, flags = struct.unpack_from('<HHI', raw, 8)
    instance, generation, object_id, size = struct.unpack_from('<4Q', raw, 16)
    need(source == quality == 1 and flags <= 1 and instance and generation and object_id and size == 16, 'ers1-provenance-or-size')
    return dict(instance=instance, generation=generation, object=object_id,
                flags=flags, nonce=int.from_bytes(raw[48:50], 'little'),
                packet_bytes=64, seed_bytes=16, physical_entropy_quality_proven=False)


def fields(line, prefix):
    need(line.startswith(prefix+' '), 'trace-prefix')
    result = {}
    for token in line[len(prefix)+1:].split():
        need(token.count('=') == 1, 'trace-key-value')
        key, value = token.split('=')
        need(key not in result, 'trace-duplicate-key')
        result[key] = value
    return result


def audit_seed_uart(uart, begin_marker, end_marker, nonce, expect_dns=True):
    lines = uart.splitlines()
    begins = [i for i, line in enumerate(lines) if line == begin_marker]
    ends = [i for i, line in enumerate(lines) if line == end_marker]
    need(len(begins) == len(ends) == 1 and begins[0] < ends[0], 'unique-serial-lookup-window')
    begin, end = begins[0], ends[0]
    sources = [(i, fields(line, 'ENTROPY_SOURCE')) for i, line in enumerate(lines) if line.startswith('ENTROPY_SOURCE ')]
    need(len(sources) == 1 and sources[0][0] < begin, 'unique-original-provider-source')
    identity = sources[0][1]
    need(identity.get('source') == 'rdseed' and identity.get('quality') == 'hardware-seed' and identity.get('supported') == 'true', 'original-provider-supported')
    reads = [(i, fields(line, 'NETWORK_CLI_ENTROPY_READ')) for i, line in enumerate(lines) if line.startswith('NETWORK_CLI_ENTROPY_READ ')]
    summaries = [fields(line, 'NETWORK_CLI_ENTROPY_SUMMARY') for line in lines if line.startswith('NETWORK_CLI_ENTROPY_SUMMARY ')]
    need(len(summaries) == 1, 'complete-provider-summary')
    summary = summaries[0]
    need(int(summary['suppressed']) == 0 and int(summary['reads']) == len(reads), 'incomplete-provider-read-trace')
    need(int(summary['published'])+int(summary['failed']) == len(reads), 'provider-summary-accounting')
    for key in ('instance', 'generation', 'object'):
        need(int(identity[key]) > 0 and summary[key] == identity[key], 'provider-identity-summary')
    relevant = [(i, item) for i, item in reads if begin < i < end]
    wire_queries, nic_lines = [], 0
    for i in range(begin+1, end):
        match = re.fullmatch(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-fA-F]+)', lines[i])
        if not match: continue
        nic_lines += 1
        packet = decode_frame(dict(ordinal=i, direction=match[1], hex=match[2]))
        if packet is not None and packet.direction == 'TX' and packet.protocol == 17 and packet.destination_port == 53:
            wire_queries.append((i, parse_dns(packet.payload)))
    if not expect_dns:
        need(not relevant and not nic_lines, 'local-answer-consumed-seed-or-query')
        return dict(status='not_accepted', visible_provider_reads=0, query_count=0, raw_ers1_present=False)
    need(len(relevant) == 1 and wire_queries, 'one-provider-read-for-selected-dns')
    order, item = relevant[0]
    required = set('sequence instance generation object packet_bytes seed_bytes result published unchanged attempts words total_attempts total_words nonce'.split())
    need(set(item) == required, 'provider-read-exact-schema')
    need(item['published'] == 'true' and int(item['result']) == int(item['packet_bytes']) == 64 and
         int(item['seed_bytes']) == 16 and int(item['nonce']) == nonce, 'provider-successful-seed-shape')
    for key in ('instance', 'generation', 'object'):
        need(item[key] == identity[key], 'provider-read-identity')
    need(order < wire_queries[0][0] and all(query['id'] == nonce for _, query in wire_queries), 'provider-before-query-seed-causality')
    need([int(read['sequence']) for _, read in reads] == list(range(1, len(reads)+1)), 'provider-sequence-uniqueness')
    return dict(status='not_accepted', visible_provider_reads=1, query_count=len(wire_queries), nonce=nonce,
                provider_identity={k: int(identity[k]) for k in ('instance', 'generation', 'object')},
                raw_ers1_present=False, proof='original provider UART publication precedes emitted UDP ID in explicit serial window',
                physical_entropy_quality_proven=False, real_boot_proven=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    request = json.loads(args.input.read_bytes())
    report = audit_exchange(request['events'], request['config'])
    report.update(schema='elara.nss-edns-wire.oracle-development.v1', formal_acceptance=False,
                  input_sha256=hashlib.sha256(args.input.read_bytes()).hexdigest(), qemu_invocations=0)
    with args.output.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2); handle.write('\n')
    need(json.loads(args.output.read_bytes()) == report, 'report-roundtrip')
    print('NSS_EDNS_WIRE_ORACLE_DEVELOPMENT_OK status=not_accepted qemu=0')


if __name__ == '__main__':
    main()
