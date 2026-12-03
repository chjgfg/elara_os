"""Independent raw UART/wire verifier for actual netd lease lifetimes.

No production parser, fixture implementation, VM or socket is imported.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct

MAC = bytes.fromhex('020000000001')
ADDRESS = bytes((10, 0, 2, 15))
SERVER1, SERVER2 = bytes((10, 0, 2, 2)), bytes((10, 0, 2, 4))
DNS1, DNS2 = bytes((10, 0, 2, 3)), bytes((10, 0, 2, 5))
BROADCAST = bytes((255,)) * 4
RECORD = re.compile(r'^netd state=([a-z-]+) tick=([0-9]+) service_ms=([0-9]+) xid=([0-9]+) start_tick=([0-9]+) nss=unchanged$', re.M)
FRAME = re.compile(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$', re.M)


def require(value, why):
    if not value:
        raise AssertionError(why)


def checksum(data):
    data += bytes(len(data) % 2)
    words = struct.unpack('!' + str(len(data) // 2) + 'H', data)
    total = sum(words)
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(raw):
    require(60 <= len(raw) <= 1514, 'bounded complete Ethernet frame')
    if raw[12:14] == bytes.fromhex('0806'):
        require(raw[14:20] == bytes.fromhex('000108000604'), 'ARP wire shape')
        return None
    require(raw[12:14] == bytes.fromhex('0800'), 'only Ethernet ARP/IPv4')
    ip = raw[14:]
    require(ip[0] == 0x45 and checksum(ip[:20]) == 0, 'independent IPv4 checksum/header')
    total = int.from_bytes(ip[2:4], 'big')
    require(28 <= total <= len(ip) and ip[9] == 17 and int.from_bytes(ip[6:8], 'big') & 0x3fff == 0,
            'complete unfragmented IPv4 UDP')
    data = ip[20:total]
    source, target, size, check = struct.unpack_from('!HHHH', data)
    require(size == len(data) and size >= 8, 'exact UDP length')
    require(check != 0 and checksum(ip[12:20] + struct.pack('!BBH', 0, 17, size) + data) == 0, 'independent UDP checksum')
    return dict(source=ip[12:16], target=ip[16:20], first=source, second=target, payload=data[8:])


def dhcp(payload, direction):
    require(241 <= len(payload) <= 548 and payload[:4] == bytes((1 if direction == 'TX' else 2, 1, 6, 0)), 'BOOTP direction and bounded width')
    require(payload[28:34] == MAC and payload[236:240] == bytes((99, 130, 83, 99)), 'BOOTP exact guest/cookie')
    options, at, ended = {}, 240, False
    while at < len(payload):
        code = payload[at]; at += 1
        if code == 255:
            require(not any(payload[at:]), 'only zero DHCP padding'); ended = True; break
        if code == 0:
            continue
        require(at < len(payload), 'DHCP option length exists')
        width = payload[at]; at += 1
        require(code not in options and code != 52 and at + width <= len(payload), 'unique non-overload bounded DHCP TLV')
        options[code] = payload[at:at + width]; at += width
    require(ended and 53 in options and len(options[53]) == 1, 'DHCP END and single message type')
    return dict(xid=int.from_bytes(payload[4:8], 'big'), kind=options[53][0], ciaddr=payload[12:16],
                yiaddr=payload[16:20], options=options)


def dns(payload):
    require(len(payload) >= 17, 'complete DNS question')
    nonce, flags, qd, answers, ns, extra = struct.unpack_from('!HHHHHH', payload)
    require(qd == 1 and ns == extra == 0, 'one simple question')
    at, labels = 12, []
    for _ in range(16):
        require(at < len(payload), 'DNS label bound')
        width = payload[at]; at += 1
        if width == 0:
            break
        require(0 < width <= 63 and at + width <= len(payload), 'uncompressed bounded label')
        labels.append(payload[at:at + width].decode('ascii')); at += width
    else:
        raise AssertionError('too many DNS labels')
    require(payload[at:at + 4] == bytes.fromhex('00010001'), 'DNS A/IN question')
    at += 4
    if flags == 0x0100:
        require(answers == 0 and at == len(payload), 'exact DNS query')
    else:
        require(flags == 0x8180 and answers == 1 and payload[at:] == bytes.fromhex('c00c000100010000000a00040a000250'), 'exact private fixture DNS answer')
    return dict(nonce=nonce, flags=flags, host='.'.join(labels))


def verify(out, scenario, backend):
    require(scenario in ('t1', 't2', 'nak', 'expiry'), 'known renewal scenario')
    initial = re.findall(r'^NETD_RENEWAL_INITIAL generation=([0-9]+) obtained=([0-9]+) renew=([0-9]+) rebind=([0-9]+) expires=([0-9]+)$', out, re.M)
    recovered = re.findall(r'^NETD_RENEWAL_RECOVERED generation=([0-9]+) obtained=([0-9]+) old_send=stale old_retirement=closed$', out, re.M)
    require(len(initial) == len(recovered) == 1, 'one original and replacement applied DNS publication')
    generation, obtained, renew, rebind, expires = map(int, initial[0]); newer, replaced_at = map(int, recovered[0])
    require((renew - obtained, rebind - obtained, expires - obtained) == (3000, 6000, 10000), 'actual wire seconds map to exact unscaled service deadlines')
    require(newer > generation and replaced_at >= renew, 'replacement requires a new identity after real T1')
    records = [(mode, *map(int, values)) for mode, *values in RECORD.findall(out)]
    require(len(records) >= 5 and records[0][0] == 'disabled' and records[-1][0] == 'stopped', 'actual continuous netd process lifespan')
    require(out.count('netd state=') == len(records), 'all netd output is complete')
    start = records[0][-1]
    require(all(r[-1] == start and start <= r[1] for r in records), 'one original invocation tick anchor')
    require(all(a[1] <= b[1] and a[2] <= b[2] for a, b in zip(records, records[1:])), 'separate tick and service clocks monotonic')
    require(all(r[1] < start + 2300 for r in records[:-1]) and records[-1][1] >= start + 2300, 'actual netd absolute duration without resets')
    require(all(r[0] in ('disabled', 'selecting', 'requesting', 'probing', 'bound', 'renewing', 'rebinding', 'backoff', 'budget-wait', 'stopped') for r in records), 'no hidden netd error/exhaustion/apply-blocked')
    require(any(r[0] == 'renewing' and r[2] >= renew for r in records), 'real T1 observed by production netd')
    if scenario in ('t2', 'expiry'):
        require(any(r[0] == 'rebinding' and r[2] >= rebind for r in records), 'real T2 observed by production netd')
    withdrawal = re.findall(r'^NETD_RENEWAL_WITHDRAWN detail=([0-9]+) tick=([0-9]+) old_send=stale old_retirement=closed$', out, re.M)
    require(len(withdrawal) == (1 if scenario in ('nak', 'expiry') else 0), 'exact loss-dependent DNS withdrawal')
    if withdrawal:
        require(int(withdrawal[0][0]) == (0x202 if scenario == 'nak' else 0x201), 'typed NAK/expiry DNS reason')
        require(any(r[0] == 'backoff' for r in records), 'netd continues original DHCP backoff')
        if scenario == 'expiry':
            require(replaced_at >= expires + 4000, 'real expiry followed by unchanged four-second retry')
    frames = list(FRAME.finditer(out))
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=') + out.count('EXTERNAL_NIC_RX hex='), 'all NIC traces complete')
    require([item['ordinal'] for item in backend] == list(range(len(backend))) and
            all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(backend, backend[1:])), 'complete independent backend order')
    for direction in ('TX', 'RX'):
        require([m[2] for m in frames if m[1] == direction] == [x['hex'] for x in backend if x['direction'] == direction], 'UART agrees with independently recorded raw backend: ' + direction)
    # UART can report the two directions at different poll points. Preserve
    # each direction's exact bytes, then use the independent backend order for
    # request/reply causality instead of trusting the UART print order.
    ordinals = {direction: iter([x['ordinal'] for x in backend if x['direction'] == direction])
                for direction in ('TX', 'RX')}
    messages, queries, replies = [], [], []
    for match in frames:
        direction, encoded = match.groups(); raw = bytes.fromhex(encoded)
        ordinal = next(ordinals[direction])
        require(raw[6:12] == MAC if direction == 'TX' else raw[:6] in (MAC, bytes((255,)) * 6), 'Ethernet guest direction')
        value = packet(raw)
        if value is None:
            continue
        if (value['first'], value['second']) in ((68, 67), (67, 68)):
            require((value['first'] == 68) == (direction == 'TX'), 'DHCP direction ports')
            item = dhcp(value['payload'], direction); item.update(value); item.update(direction=direction, offset=match.start(), ordinal=ordinal); messages.append(item)
        else:
            require((value['first'], value['second']) == ((53000, 53) if direction == 'TX' else (53, 53000)), 'only original permitted DNS flow; revoked port53001 emits nothing')
            item = dns(value['payload']); item.update(value); item.update(offset=match.start(), ordinal=ordinal)
            (queries if direction == 'TX' else replies).append(item)
    require(len(queries) == len(replies) == 2, 'only initial and recovered DNS lookup')
    require([(x['host'], x['nonce']) for x in queries] == [('www.baidu.com', 0x7270), ('www.youtube.com', 0x7271)], 'real application named queries')
    require([(x['host'], x['nonce']) for x in replies] == [(x['host'], x['nonce']) for x in queries], 'exact matching DNS answers')
    require(queries[0]['target'] == DNS1 and queries[1]['target'] == (DNS2 if scenario == 't2' else DNS1), 'application follows current DHCP DNS server')
    for query, reply in zip(queries, replies):
        require(query['flags'] == 0x0100 and reply['flags'] == 0x8180
                and query['source'] == reply['target'] == ADDRESS
                and reply['source'] == query['target'] and query['ordinal'] < reply['ordinal'],
                'DNS answer reverses the exact selected query peer after its request')
    first = messages[:4]
    require([(x['direction'], x['kind']) for x in first] == [('TX', 1), ('RX', 2), ('TX', 3), ('RX', 5)], 'initial real DORA')
    xid = first[0]['xid']; require(all(x['xid'] == xid for x in first), 'one initial DORA xid')
    require(all(a['ordinal'] < b['ordinal'] for a, b in zip(first, first[1:])), 'initial DORA independent backend causal order')
    require(first[1]['source'] == first[1]['options'].get(54) == SERVER1
            and first[2]['options'].get(54) == SERVER1 and first[2]['options'].get(50) == ADDRESS,
            'initial request selects the exact offered server and address')
    acks = [x for x in messages if x['direction'] == 'RX' and x['kind'] == 5]
    require(len(acks) == 2 and all(x['yiaddr'] == ADDRESS for x in acks), 'two actual same-address applied ACKs')
    for i, ack in enumerate(acks):
        expected = (10, 3, 6) if i == 0 else (40, 25, 35)
        require(tuple(int.from_bytes(ack['options'][key], 'big') for key in (51, 58, 59)) == expected, 'wire lease duration/T1/T2 exact')
        server = SERVER2 if i == 1 and scenario == 't2' else SERVER1
        require(ack['source'] == ack['options'].get(54) == server
                and ack['target'] in (BROADCAST, ADDRESS), 'ACK comes from the selected current server to the guest')
    renewals = [x for x in messages if x['direction'] == 'TX' and x['kind'] == 3 and 50 not in x['options']]
    require(renewals and all(x['source'] == ADDRESS and x['ciaddr'] == ADDRESS and x['xid'] == xid + 1 for x in renewals), 'renewal carries old bound address and new xid')
    require(renewals[0]['target'] == SERVER1, 'T1 request is server unicast')
    require(acks[0]['ordinal'] < queries[0]['ordinal'] < renewals[0]['ordinal'], 'first DNS query uses the original applied lease before renewal')
    require(acks[1]['ordinal'] < queries[1]['ordinal'], 'replacement ACK precedes the recovered application query')
    if scenario in ('t1', 't2'):
        require(acks[1]['xid'] == xid + 1, 'renewal ACK belongs to the current renewal transaction')
        target = SERVER1 if scenario == 't1' else BROADCAST
        require(any(request['target'] == target and request['ordinal'] < acks[1]['ordinal']
                    for request in renewals), 'renewal ACK follows the matching unicast or rebind request')
    if scenario in ('t2', 'expiry'):
        require(any(x['target'] == BROADCAST for x in renewals), 'T2 request is broadcast')
    if scenario == 't2':
        require(acks[1]['options'][54] == SERVER2 and acks[1]['options'][6] == DNS2, 'T2 accepts exact new server and DNS')
    naks = [x for x in messages if x['direction'] == 'RX' and x['kind'] == 6]
    require(len(naks) == (1 if scenario == 'nak' else 0), 'explicit NAK versus every non-NAK scenario')
    if scenario in ('nak', 'expiry'):
        discovers = [x for x in messages if x['direction'] == 'TX' and x['kind'] == 1]
        require(len(discovers) == 2 and discovers[-1]['xid'] == xid + 2, 'loss recovery uses fresh DORA xid')
        require(acks[-1]['xid'] == xid + 2, 'recovered ACK does not revive old transaction')
        recovery = [x for x in messages if x['xid'] == xid + 2]
        require([(x['direction'], x['kind']) for x in recovery] == [('TX', 1), ('RX', 2), ('TX', 3), ('RX', 5)]
                and all(a['ordinal'] < b['ordinal'] for a, b in zip(recovery, recovery[1:])),
                'recovery is a complete causally ordered fresh DORA')
        require(recovery[1]['source'] == recovery[1]['options'].get(54) == SERVER1
                and recovery[2]['options'].get(54) == SERVER1 and recovery[2]['options'].get(50) == ADDRESS,
                'recovery request selects the current offered server and address')
        if scenario == 'nak':
            nak = naks[0]
            require(nak['xid'] == xid + 1 and nak['source'] == nak['options'].get(54) == SERVER1
                    and nak['target'] in (BROADCAST, ADDRESS) and nak['yiaddr'] == bytes(4),
                    'NAK belongs to the active renewal and selected server')
            require(renewals[0]['ordinal'] < nak['ordinal'] < recovery[0]['ordinal'],
                    'NAK follows its renewal request and precedes fresh recovery')
    require('NETD_RENEWAL_ACCEPTANCE_OK scenario=' + scenario in out and 'NETD_RENEWAL_ERROR' not in out, 'complete application lifecycle')
    return dict(scenario=scenario, frames=len(frames), dhcp_messages=len(messages), dns_queries=2,
                original_generation=generation, replacement_generation=newer,
                actual_deadlines_ms=[obtained, renew, rebind, expires], replacement_obtained_ms=replaced_at,
                driver_records=len(records), wire_sha256=hashlib.sha256(''.join(m[2] for m in frames).encode()).hexdigest())


def controls(out, scenario, backend, *, detailed=False):
    """Semantics are mutated on real captures; frame mutations keep checksums."""
    original = verify(out, scenario, backend)
    changes = {}
    changes['missing-renewing-record'] = (re.sub(r'^netd state=renewing[^\n]*\n', '', out, flags=re.M), backend)
    changes['reused-publication-generation'] = (re.sub(
        r'(NETD_RENEWAL_RECOVERED generation=)[0-9]+',
        lambda m: m[1] + str(original['original_generation']), out), backend)
    obtained, renew, rebind, expires = original['actual_deadlines_ms']
    changes['scaled-T1-deadline'] = (out.replace('renew=' + str(renew), 'renew=' + str(obtained + 2999)), backend)
    records = list(RECORD.finditer(out)); start = int(records[0][5]); last = records[-1]
    changed = out[:last.start()] + last[0].replace('tick=' + last[2], 'tick=' + str(start + 2299), 1) + out[last.end():]
    changes['early-daemon-stop'] = (changed, backend)
    second = records[1]
    changed = out[:second.start()] + second[0].replace('service_ms=' + second[3], 'service_ms=0', 1) + out[second.end():]
    changes['service-clock-reversal'] = (changed, backend)
    truncated = copy.deepcopy(backend); truncated.pop()
    changes['missing-independent-frame'] = (out, truncated)
    frames = list(FRAME.finditer(out))
    dns_query = next(m for m in frames if m[1] == 'TX' and packet(bytes.fromhex(m[2])) is not None
                     and packet(bytes.fromhex(m[2]))['first'] == 53000)
    answer = next(m for m in frames if m[1] == 'RX' and packet(bytes.fromhex(m[2])) is not None
                  and packet(bytes.fromhex(m[2]))['first'] == 53)
    def frame_change(name, match, mutate):
        raw = bytearray.fromhex(match[2]); mutate(raw)
        size = int.from_bytes(raw[38:40], 'big')
        raw[40:42] = bytes(2)
        pseudo = raw[26:34] + struct.pack('!BBH', 0, 17, size)
        raw[40:42] = (checksum(bytes(pseudo + raw[34:34 + size])) or 65535).to_bytes(2, 'big')
        raw[24:26] = bytes(2); raw[24:26] = checksum(bytes(raw[14:34])).to_bytes(2, 'big')
        require(packet(bytes(raw)) is not None, 'mutant retains valid independent IPv4 and UDP checksums')
        encoded = raw.hex(); changed_backend = copy.deepcopy(backend)
        positions = [i for i, event in enumerate(changed_backend)
                     if event['direction'] == match[1] and event['hex'] == match[2]]
        require(len(positions) == 1, 'mutation selects one exact actual backend frame')
        ordinal = positions[0]
        changed_backend[ordinal]['hex'] = encoded
        changes[name] = (out[:match.start(2)] + encoded + out[match.end(2):], changed_backend)
    frame_change('revoked-socket-emits-valid-frame', dns_query, lambda b: b.__setitem__(slice(34, 36), (53001).to_bytes(2, 'big')))
    frame_change('wrong-DNS-answer-valid-checksums', answer, lambda b: b.__setitem__(-1, 81))
    if scenario in ('nak', 'expiry'):
        changes['missing-loss-withdrawal'] = (re.sub(r'^NETD_RENEWAL_WITHDRAWN[^\n]*\n', '', out, flags=re.M), backend)
    if scenario == 't2':
        recovered_query = [m for m in frames if m[1] == 'TX' and packet(bytes.fromhex(m[2])) is not None
                           and packet(bytes.fromhex(m[2]))['first'] == 53000][-1]
        frame_change('old-DNS-server-valid-checksums', recovered_query, lambda b: b.__setitem__(slice(30, 34), DNS1))
    def dhcp_frame(match):
        value = packet(bytes.fromhex(match[2]))
        return dhcp(value['payload'], match[1]) if value is not None and value['first'] in (67, 68) else None
    ack = [m for m in frames if m[1] == 'RX' and (item := dhcp_frame(m)) is not None and item['kind'] == 5][-1]
    frame_change('replacement-ACK-wrong-xid-valid-checksums', ack,
                 lambda b: b.__setitem__(slice(46, 50), (int.from_bytes(b[46:50], 'big') + 99).to_bytes(4, 'big')))
    def server_change(raw):
        # Source and option remain mutually consistent: the selected-server
        # gate must reject this change, rather than a checksum/parser gate.
        selected = SERVER1 if raw[26:30] == SERVER2 else SERVER2
        raw[26:30] = selected
        at = 42 + 240
        while at < len(raw):
            code = raw[at]; at += 1
            if code == 0:
                continue
            require(code != 255, 'actual server option before DHCP END')
            width = raw[at]; at += 1
            if code == 54:
                require(width == 4, 'actual fixed-width server option')
                raw[at:at + 4] = selected; return
            at += width
        raise AssertionError('actual DHCP server option exists')
    frame_change('replacement-ACK-wrong-server-valid-checksums', ack, server_change)
    frame_change('DNS-answer-wrong-source-valid-checksums', answer,
                 lambda b: b.__setitem__(slice(26, 30), bytes((10, 0, 2, 99))))
    frame_change('DNS-answer-wrong-target-valid-checksums', answer,
                 lambda b: b.__setitem__(slice(30, 34), bytes((10, 0, 2, 99))))
    request = [m for m in frames if m[1] == 'TX' and (item := dhcp_frame(m)) is not None
               and item['kind'] == 3 and item['xid'] == dhcp_frame(ack)['xid']][-1]
    changed = out.replace(ack[0] + chr(10), '', 1)
    position = changed.index(request[0])
    changed = changed[:position] + ack[0] + chr(10) + changed[position:]
    events = copy.deepcopy(backend)
    positions = [i for i, event in enumerate(events) if event['direction'] == 'RX' and event['hex'] == ack[2]]
    require(len(positions) == 1, 'one actual replacement ACK for ordering control')
    moved = events.pop(positions[0])
    before = next(i for i, event in enumerate(events) if event['direction'] == 'TX' and event['hex'] == request[2])
    events.insert(before, moved)
    elapsed = [event['elapsed_ns'] for event in backend]
    for ordinal, event in enumerate(events):
        event['ordinal'], event['elapsed_ns'] = ordinal, elapsed[ordinal]
    changes['replacement-ACK-before-request-consistent-records'] = changed, events
    if scenario == 'nak':
        nak = next(m for m in frames if m[1] == 'RX' and (item := dhcp_frame(m)) is not None and item['kind'] == 6)
        frame_change('NAK-wrong-xid-valid-checksums', nak,
                     lambda b: b.__setitem__(slice(46, 50), (int.from_bytes(b[46:50], 'big') + 99).to_bytes(4, 'big')))
        frame_change('NAK-wrong-server-valid-checksums', nak, server_change)
    rejected, details = [], []
    for name, (candidate, events) in sorted(changes.items()):
        require(candidate != out or events != backend, 'nonempty actual capture mutation')
        try:
            verify(candidate, scenario, events)
        except (AssertionError, ValueError, KeyError, IndexError, struct.error) as error:
            rejected.append(name)
            details.append(dict(name=name, error=type(error).__name__, reason=str(error)))
        else:
            raise AssertionError('independent wire verifier accepted ' + name)
    return dict(rejected=rejected, details=details) if detailed else rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('observation', type=Path)
    args = parser.parse_args(); value = json.loads(args.observation.read_text(encoding='utf-8'))
    result = verify(value['run']['stdout'], value['scenario'], value['backend_events'])
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
