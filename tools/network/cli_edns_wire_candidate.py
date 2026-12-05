"""Independent complete-wire verifier candidate for fixed CLI EDNS only.

DNS decisions use the independent parser, never the candidate fixture or
production DNS codec. Historical HTTP byte/provenance functions are reused
without invoking a runner. verify() needs actual UART/backend inputs; the
caller must additionally run original kernel/disk/raw/pipeline guards.
"""
from __future__ import annotations

import copy
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.insert(0, str(ROOT / 'tools/network'))
import cli_dns_entropy_wire as provenance
import cli_vfs_denied_wire as echo
import dhcp_shell_nss_wire as transport
import netd_renewal_wire as raw
import nss_edns_wire as dns

SCHEMA = 'elara.fixed-cli-edns.wire-candidate.v1'
PROFILES = {'edns-large-do0': 'approved', 'edns-no-opt-compatible': 'approved',
            'vfs-mode0000': 'vfs', 'entropy-capability-denied': 'denied'}
ROSTER = ('LITERAL', 'LOCAL', 'DNS', 'HTTP')
records, integer, require = provenance.records, provenance.integer, raw.require


def audit_dns_exchange(query, reply, host, mode, nonce):
    """Independently decode question/OPT and the actual DNS payload width."""
    require(mode in ('large', 'no-opt', 'tc'), 'explicit-EDNS-exchange-mode')
    sent, received = dns.parse_dns(query), dns.parse_dns(reply)
    dns.check_dns_identity(sent, host, False)
    dns.check_dns_identity(received, host, True)
    require(struct.unpack_from('!5H', query, 2) == (0x100, 1, 0, 0, 1), 'exact-query-header-and-counts')
    canonical = b''.join(bytes((len(label),)) + label.encode('ascii') for label in host.split('.')) + bytes.fromhex('0000010001')
    require(query[12:12+len(canonical)] == canonical and len(query) == 12+len(canonical)+11, 'complete-uncompressed-question-separate-from-OPT')
    dns.check_opt(sent, udp_payload=1232, dnssec_ok=False, required=True, query=True)
    require(sent['id'] == received['id'] == nonce and 0 <= nonce <= 65535, 'seed-to-query-and-reply-id')
    require(received['question'] == sent['question'] and received['rcode'] == 0, 'exact-reply-question-and-RCODE')
    if mode == 'tc':
        require(struct.unpack_from('!5H', reply, 2) == (0x8380, 1, 0, 0, 1), 'exact-truncated-reply')
        require(received['truncated'] and not dns.answer_addresses(received), 'TC-no-answer')
        dns.check_opt(received, udp_payload=1232, dnssec_ok=False, required=True)
    else:
        require(received['flags'] == 0x8180 and not received['truncated']
                and dns.answer_addresses(received) == ['10.0.2.80'], 'exact-successful-private-answer')
        if mode == 'large':
            require(512 < len(reply) <= 1232, 'actual-DNS-UDP-response-exceeds-512')
            require(struct.unpack_from('!4H', reply, 4) == (1, 1, 0, 2), 'large-reply-section-counts')
            dns.check_opt(received, udp_payload=1232, dnssec_ok=False, required=True)
        else:
            require(len(reply) <= 512 and received['opt'] is None
                    and struct.unpack_from('!4H', reply, 4) == (1, 1, 0, 0), 'legal-no-OPT-reply-compatible-with-OPT-query')
    return dict(host=host, mode=mode, nonce=nonce, query_bytes=len(query), reply_bytes=len(reply),
                query_opt=True, advertised_udp=1232, do=False, reply_opt=received['opt'] is not None)


def windows(out, profile):
    require(profile in PROFILES, 'explicit-fixed-CLI-EDNS-profile')
    state = PROFILES[profile]
    roster = ROSTER + (('TC',) if state == 'approved' else ())
    begin = list(re.finditer(r'^CLI_ENTROPY_BEGIN name=([A-Z]+) tick=([0-9]+)$', out, re.M))
    end = list(re.finditer(r'^CLI_ENTROPY_END name=([A-Z]+) status=(-?[0-9]+) child=(-?[0-9]+) tick=([0-9]+)$', out, re.M))
    require(tuple(m[1] for m in begin) == tuple(m[1] for m in end) == roster
            and out.count('CLI_ENTROPY_BEGIN ') == len(roster)
            and out.count('CLI_ENTROPY_END ') == len(roster), 'complete-unconditional-public-process-roster')
    starts = re.findall(r'^CLI_ENTROPY_START selector=fixed state=(\w+) anchor=([0-9]+) deadline=([0-9]+)$', out, re.M)
    require(len(starts) == out.count('CLI_ENTROPY_START ') == 1 and starts[0][0] == state
            and int(starts[0][2]) - int(starts[0][1]) == 21000, 'original-coordinator-absolute-deadline')
    result, children, previous = {}, [], -1
    for a, b in zip(begin, end):
        require(previous < a.start() < a.end() < b.start(), 'ordered-distinct-public-process-windows')
        previous = b.end(); name = a[1]; start, finish = int(a[2]), int(b[4])
        require(int(starts[0][1]) <= start <= finish < int(starts[0][2]), 'actual-command-inside-coordinator-deadline')
        # BEGIN precedes spawn; the child's own 8000-tick anchor is internal.
        # Never invent that anchor from parent UART. Native true-chain tests
        # retain its pre/post-seed, AGAIN and partial-publication deadline gates.
        expected = 1 if state == 'vfs' or name == 'TC' or (state == 'denied' and name in ('DNS', 'HTTP')) else 0
        require(int(b[2]) == expected and int(b[3]) > 0, 'exact-real-child-status:' + name)
        children.append(int(b[3])); part = out[a.end()+1:b.start()]
        result[name] = dict(begin=a.end()+1, end=b.start(), start_tick=start, end_tick=finish)
        if not expected and name in ('LITERAL', 'LOCAL', 'DNS'):
            answer = {'LITERAL': '10.0.2.80 10.0.2.80', 'LOCAL': '203.0.113.9 local.elara', 'DNS': '10.0.2.80 www.baidu.com'}[name]
            require(re.findall(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ .*$', part, re.M) == [answer]
                    and 'net: dns error=' not in part, 'exact-public-result:' + name)
        if expected:
            code = '9' if name == 'TC' else '10'
            require(re.findall(r'^net: dns error=([0-9]+)$', part, re.M) == [code]
                    and 'net: http error=' not in part and 'HTTP/1.1 200' not in part
                    and 'ELARA_CHUNKED_BODY' not in part
                    and not re.search(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ', part, re.M), 'precise-refusal-without-fabricated-result:' + name)
    require(len(set(children)) == len(children), 'all-actual-public-children-distinct')
    require(out.count('CLI_ENTROPY_OK ') == 1 and re.search(r'^CLI_ENTROPY_OK selector=fixed state=' + state + r'\n(?:shell>\n|foreground=[0-9]+\n)*0\n', out, re.M), 'actual-coordinator-Shell-status-zero')
    return result, children


def entropy(out, spans, state):
    sources, grants = records(out, 'ENTROPY_SOURCE'), records(out, 'NETWORK_CLI_ENTROPY_GRANT')
    summaries, reads = records(out, 'NETWORK_CLI_ENTROPY_SUMMARY'), records(out, 'NETWORK_CLI_ENTROPY_READ')
    require(len(sources) == len(grants) == len(summaries) == 1, 'unique-provider-grant-summary')
    source, grant, summary = sources[0], grants[0], summaries[0]
    require(source['source'] == 'rdseed' and source['quality'] == 'hardware-seed'
            and source['supported'] == 'true', 'original-supported-provider')
    require(grant['readable'] == 'true' and integer(grant, 'token') > 0
            and grant['inherited'] == ('false' if state == 'denied' else 'true'), 'capability-inheritance-not-environment-text')
    require(set(summary) - {'_offset'} == provenance.SUMMARY_KEYS, 'complete-provider-summary-schema')
    for value in [source, grant, summary, *reads]:
        require(all(integer(value, key) == integer(source, key) > 0 for key in provenance.IDENTITY), 'exact-provider-instance-generation-object')
    require(source['_offset'] < spans['LITERAL']['begin'] and grant['_offset'] < spans['LITERAL']['begin']
            and summary['_offset'] > max(v['end'] for v in spans.values()), 'original-provider-and-complete-summary-order')
    counters = {key: integer(summary, key) for key in provenance.SUMMARY_KEYS - set(provenance.IDENTITY)}
    nonces, attempts, words = {}, 0, 0
    if state != 'approved':
        require(not reads and all(v == 0 for v in counters.values()), 'VFS-or-capability-denial-never-touches-provider')
        return nonces, counters
    require(len(reads) == counters['reads'] == counters['published'] == 3
            and counters['failed'] == counters['atomic_failures'] == counters['suppressed'] == 0
            and counters['words'] == 6, 'exact-three-complete-seeds-not-old-two-seed-census')
    for sequence, value in enumerate(reads, 1):
        require(set(value) - {'_offset'} == provenance.READ_KEYS and integer(value, 'sequence') == sequence, 'exact-read-schema-and-sequence')
        owners = [k for k, span in spans.items() if span['begin'] <= value['_offset'] < span['end']]
        name = ('DNS', 'HTTP', 'TC')[sequence-1]
        require(owners == [name] and name not in nonces, 'seed-only-at-selected-DNS-branch')
        require(value['result'] == '64' and value['published'] == 'true'
                and integer(value, 'packet_bytes') == 64 and integer(value, 'seed_bytes') == 16
                and integer(value, 'words') == 2 and 2 <= integer(value, 'attempts') <= 32
                and value['unchanged'] in ('true', 'false'), 'complete-ERS1-atomic-publication')
        attempts += integer(value, 'attempts'); words += 2
        require(integer(value, 'total_attempts') == attempts and integer(value, 'total_words') == words, 'exact-provider-per-packet-accounting')
        nonce = integer(value, 'nonce'); require(0 <= nonce <= 65535, 'LE16-zero-and-repeated-nonces-valid')
        nonces[name] = dict(nonce=nonce, offset=value['_offset'])
    require(counters['attempts'] == attempts and counters['words'] == words, 'complete-final-provider-totals')
    return nonces, counters


def audit_tcp_owner(packet, owners, state):
    require(packet.protocol == 6, 'actual-TCP-before-TCP-ownership-check')
    require(53 not in (packet.source_port, packet.destination_port), 'zero-TCP53-over-whole-boot')
    require(state == 'approved' and owners == ['HTTP'], 'all-TCP-only-approved-curl-window')


def verify(out, backend, http_rows, *, profile):
    spans, children = windows(out, profile); state = PROFILES[profile]
    nonces, accounting = entropy(out, spans, state)
    frames = list(raw.FRAME.finditer(out))
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=') + out.count('EXTERNAL_NIC_RX hex='), 'complete-all-NIC-records')
    require([v['ordinal'] for v in backend] == list(range(len(backend)))
            and all(v['direction'] in ('TX', 'RX') and type(v['elapsed_ns']) is int and v['elapsed_ns'] >= 0 for v in backend)
            and all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(backend, backend[1:])), 'complete-independent-backend-chronology')
    for direction in ('TX', 'RX'):
        require([m[2] for m in frames if m[1] == direction] == [v['hex'] for v in backend if v['direction'] == direction], 'complete-per-direction-byte-mapping:' + direction)
    ordinals = {d: iter([v['ordinal'] for v in backend if v['direction'] == d]) for d in ('TX', 'RX')}
    begins = list(re.finditer(r'^CLI_ENTROPY_ECHO_BEGIN$', out, re.M)); ends = list(re.finditer(r'^CLI_ENTROPY_ECHO_END close=0$', out, re.M))
    require(len(begins) == len(ends) == 1 and max(v['end'] for v in spans.values()) < begins[0].start() < ends[0].start(), 'independent-echo-after-every-public-process-and-close')
    datagrams, packets, echoes, arps = [], [], [], []
    totals = dict(TX=0, RX=0)
    for match in frames:
        direction, encoded = match[1], match[2]; frame = bytes.fromhex(encoded)
        ordinal = next(ordinals[direction]); totals[direction] += len(frame)
        link = (frame[6:12] == raw.MAC and frame[:6] in (echo.PEER, bytes((255,))*6)) if direction == 'TX' else (frame[6:12] == echo.PEER and frame[:6] == raw.MAC)
        require(60 <= len(frame) <= 1514 and link, 'complete-private-Ethernet-identities')
        owned = [k for k, span in spans.items() if span['begin'] <= match.start() < span['end']]
        in_echo = begins[0].end() < match.start() < ends[0].start()
        require((state == 'approved' and len(owned) == 1 and owned[0] in ('DNS', 'HTTP', 'TC')) or (not owned and in_echo), 'every-frame-owned-no-local-or-denied-or-late-traffic')
        if frame[12:14] == bytes.fromhex('0806'):
            name = owned[0] if owned else 'ECHO'
            target = echo._arp(frame, direction, name)
            arps.append(dict(name=name, target=target, direction=direction, ordinal=ordinal)); continue
        require(frame[12:14] == bytes.fromhex('0800') and frame[14] == 0x45
                and not any(frame[14+int.from_bytes(frame[16:18], 'big'):]), 'original-IPv4-header-and-zero-Ethernet-padding')
        value = dns.decode_frame(dict(ordinal=ordinal, direction=direction, hex=encoded))
        require(value is not None, 'complete-IP-packet')
        if value.protocol == 6:
            audit_tcp_owner(value, owned, state)
            packet = transport.tcp.packet(frame)
            packet.update(direction=direction, ordinal=ordinal, offset=match.start()); packets.append(packet); continue
        expected = (raw.ADDRESS, raw.DNS1, 53000, 53) if direction == 'TX' else (raw.DNS1, raw.ADDRESS, 53, 53000)
        require((value.source, value.destination, value.source_port, value.destination_port) == expected, 'unchanged-explicit-DNS-echo-UDP-tuple')
        item = dict(direction=direction, ordinal=ordinal, offset=match.start(), payload=value.payload)
        if in_echo:
            require(len(frame) == 202 and value.payload == echo.PAYLOAD, 'exact-P160-independent-datagram'); echoes.append(item)
        else:
            item['name'] = owned[0]; datagrams.append(item)
    exchanges = []
    for name, host in (('DNS', 'www.baidu.com'), ('HTTP', 'www.youtube.com'), ('TC', 'www.baidu.com')):
        pair = [v for v in datagrams if v['name'] == name]
        if state != 'approved':
            require(not pair, 'whole-denied-boot-zero-DNS'); continue
        require(len(pair) == 2 and [v['direction'] for v in pair] == ['TX', 'RX'], 'one-actual-query-reply:' + name)
        query, reply = pair
        require(nonces[name]['offset'] < query['offset'] < reply['offset'] and query['ordinal'] < reply['ordinal'], 'successful-seed-before-causal-query-reply')
        mode = 'tc' if name == 'TC' else 'large' if profile == 'edns-large-do0' else 'no-opt'
        exchanges.append(audit_dns_exchange(query['payload'], reply['payload'], host, mode, nonces[name]['nonce']))
        if name == 'HTTP':
            require(packets and all(p['offset'] > reply['offset'] and p['ordinal'] > reply['ordinal'] for p in packets), 'all-HTTP-TCP-after-matching-DNS-reply')
    require(len(echoes) == 4 and [v['direction'] for v in echoes] == ['TX', 'RX', 'TX', 'RX']
            and all(a['ordinal'] < b['ordinal'] for a, b in zip(echoes, echoes[1:])), 'two-complete-causal-UDP-rounds')
    rounds = list(re.finditer(r'^CLI_ENTROPY_ECHO_ROUND round=([12]) sent=160 received=160$', out, re.M))
    require([m[1] for m in rounds] == ['1', '2']
            and all(echoes[2*i]['offset'] < echoes[2*i+1]['offset'] < rounds[i].start() for i in (0, 1))
            and rounds[0].end() < echoes[2]['offset'] and rounds[1].end() < ends[0].start(), 'actual-echo-replies-before-rounds-and-close')
    pending = {}
    for item in sorted(arps, key=lambda v: v['ordinal']):
        key = (item['name'], item['target'])
        if item['direction'] == 'TX':
            require(key not in pending, 'one-outstanding-ARP'); pending[key] = item['ordinal']
        else:
            require(key in pending and pending.pop(key) < item['ordinal'], 'causal-ARP-response')
    require(not pending, 'all-ARP-answered')
    http = transport.http_verify(out, spans['HTTP'], http_rows, packets) if state == 'approved' else None
    if state != 'approved':
        require(not packets and not http_rows and not datagrams, 'entire-denied-boot-zero-DNS-TCP-HTTP')
    lifecycle = re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$', out, re.M)
    require(len(lifecycle) == out.count('EXTERNAL_NETWORK_LIFECYCLE ') == 1
            and list(map(int, lifecycle[0][:2])) == [totals['TX'], totals['RX']]
            and min(totals.values()) > 240 and int(lifecycle[0][3]) > 0, 'zero-resource-lifecycle-and-complete-byte-accounting')
    return dict(schema=SCHEMA, status='candidate_wire_replayed_not_acceptance', profile=profile,
        commands=len(children), children=children, frames=len(frames), dns_queries=len(exchanges),
        exchanges=exchanges, provider=accounting, http=http, echo_rounds=2,
        tx_bytes=totals['TX'], rx_bytes=totals['RX'], TCP53_frames=0, real_boot_proven=False,
        child_8000_tick_deadline_proven_by_this_wire_module=False)


def controls(out, backend, http_rows, *, profile):
    """Replay full actual evidence, then reject effective named mutations."""
    verify(out, backend, http_rows, profile=profile)
    cases = [
        ('missing-summary', re.sub(
            r'^NETWORK_CLI_ENTROPY_SUMMARY .*\n', '', out, flags=re.M),
         backend, 'unique-provider-grant-summary'),
        ('public-status', re.sub(
            r'(CLI_ENTROPY_END name=LITERAL status=)-?[0-9]+',
            r'\g<1>99', out, count=1), backend,
         'exact-real-child-status:LITERAL'),
        ('missing-echo-round', out.replace(
            'CLI_ENTROPY_ECHO_ROUND round=2 sent=160 received=160\n',
            '', 1), backend,
         'actual-echo-replies-before-rounds-and-close'),
    ]
    if PROFILES[profile] == 'approved':
        cases += [
            ('short-seed', out.replace(
                'seed_bytes=16', 'seed_bytes=2', 1), backend,
             'complete-ERS1-atomic-publication'),
            ('tc-fabricated-success', out.replace(
                'CLI_ENTROPY_END name=TC status=1',
                'CLI_ENTROPY_END name=TC status=0', 1), backend,
             'exact-real-child-status:TC'),
        ]
    altered = copy.deepcopy(backend)
    require(bool(altered), 'actual-independent-events-required-for-controls')
    removed = altered.pop()
    cases.append(('complete-backend', out, altered,
                  'complete-per-direction-byte-mapping:' +
                  removed['direction']))
    rejected = []
    for name, uart, events, expected in cases:
        require(uart != out or events != backend,
                'effective-wire-evidence-mutation:' + name)
        try:
            verify(uart, events, http_rows, profile=profile)
        except AssertionError as error:
            require(str(error) == expected,
                    'unrelated-wire-evidence-rejection:' + name)
            rejected.append(dict(name=name, expected_gate=expected))
        else:
            raise AssertionError('accepted-altered-real-wire-evidence:' + name)
    return rejected
