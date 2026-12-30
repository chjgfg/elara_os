"""Independent full-frame, DAD/ND, command-status and real-owner ping6 replay."""
from __future__ import annotations
import copy
import re
import struct

LOCAL = bytes.fromhex('20010db8000000000000000000000001')
TARGET = bytes.fromhex('20010db8000000000000000000000002')
MAC = bytes.fromhex('020000000001')
PEER = bytes.fromhex('020000000063')
PAYLOAD = bytes.fromhex('456c6172612049434d507636204563686f21')
CANONICAL = '2001:0db8:0000:0000:0000:0000:0000:0002'
MODES = ('allowed', 'no-echo6-grant', 'ND-ok-drop-Echo-Reply', 'valid-checksum-wrong-payload')
OWNER = r'IoOwner \{ pid: Pid\(([0-9]+)\), task: TaskKey \{ namespace: ([0-9]+), slot: ([0-9]+), generation: ([0-9]+) \} \}'
LITERALS = ('2001:db8::2', '2001:0DB8:0000:0000:0000:0000:0000:0002',
            '2001:db8:0:0::2', '2001:0db8:0:0:0:0:0:2')


def require(ok, gate):
    if not ok:
        raise AssertionError(gate)


def checksum(raw):
    total = 0
    for at in range(0, len(raw), 2):
        total += (raw[at] << 8) | (raw[at + 1] if at + 1 < len(raw) else 0)
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def ipv6(raw, direction):
    require(len(raw) >= 62 and raw[12:14] == bytes.fromhex('86dd'), 'ping6-wire-ethernet')
    first, size, protocol, hop, source, target = struct.unpack_from('!IHBB16s16s', raw, 14)
    body = raw[54:]
    require(first == 0x60000000 and size == len(body) and protocol == 58
        and checksum(source + target + struct.pack('!I3xB', len(body), 58) + body) == 0,
        'ping6-wire-ipv6-checksum')
    require(body[1] == 0, 'ping6-wire-code-zero')
    return dict(raw=raw, direction=direction, hop=hop, source=source, target=target, body=body)


def echo(packet, *, local=LOCAL):
    raw, body, incoming = packet['raw'], packet['body'], packet['direction'] == 'RX'
    require(len(raw) == 80 and packet['hop'] == 64 and len(body) == 26
        and raw[:12] == (MAC + PEER if incoming else PEER + MAC)
        and packet['source'] == (TARGET if incoming else local)
        and packet['target'] == (local if incoming else TARGET)
        and body[0] == (129 if incoming else 128), 'ping6-wire-Echo-tuple')
    identifier, sequence = struct.unpack_from('!HH', body, 4)
    require(identifier > 0 and sequence == 1, 'ping6-wire-kernel-id-and-sequence')
    return dict(raw=raw, identifier=identifier, sequence=sequence, payload=body[8:])


def interval(raw, name):
    begin, end = 'PING6_' + name + '_BEGIN\n', 'PING6_' + name + '_END\n'
    require(raw.count(begin) == raw.count(end) == 1, 'ping6-wire-one-command-interval:' + name)
    return raw.split(begin, 1)[1].split(end, 1)[0]


def status_control(raw, name, expected, replacement):
    """Mutate the unique status inside its interval, preserving UART prompts."""
    text = interval(raw, name)
    require(type(expected) is int and type(replacement) is int
        and expected >= 0 and replacement >= 0 and expected != replacement,
        'ping6-wire-status-control-values')
    require(re.findall(r'^[0-9]+$', text, re.M) == [str(expected)],
        'ping6-wire-one-original-status:' + name)
    changed, count = re.subn(r'^[0-9]+$', str(replacement), text, flags=re.M)
    require(count == 1 and changed != text, 'ping6-wire-effective-status-control:' + name)
    begin, end = 'PING6_' + name + '_BEGIN\n', 'PING6_' + name + '_END\n'
    return raw.replace(begin + text + end, begin + changed + end, 1)


def command_guard(raw, mode):
    require(mode in MODES, 'ping6-wire-known-mode')
    if mode == 'no-echo6-grant':
        text = interval(raw, 'DAD_WAIT')
        require(re.findall(r'^[0-9]+$', text, re.M) == ['0'] and 'JOB_WAIT_READY\n' in text,
            'ping6-wire-denied-original-sleep-completed')
    for name in ('COUNT', 'ADDRESS'):
        text = interval(raw, 'REJECT_' + name)
        require(re.findall(r'^[0-9]+$', text, re.M) == ['2']
            and '1 packets transmitted, 1 received' not in text
            and not any(len(bytes.fromhex(h)) == 80 for h in
                re.findall(r'^EXTERNAL_NIC_TX hex=([0-9a-f]+)$', text, re.M)),
            'ping6-wire-usage-before-Echo:' + name)
    count = 4 if mode == 'allowed' else 1
    status = {'allowed': 0, 'no-echo6-grant': 1, 'ND-ok-drop-Echo-Reply': 28,
              'valid-checksum-wrong-payload': 1}[mode]
    require(re.findall(r'^PING6_COMMAND_([0-9]+)_BEGIN$', raw, re.M) == list(map(str, range(count))),
        'ping6-wire-command-roster')
    for index in range(count):
        text = interval(raw, 'COMMAND_' + str(index))
        require(re.findall(r'^[0-9]+$', text, re.M) == [str(status)], 'ping6-wire-exact-command-status')
        if mode == 'allowed':
            require(re.findall(r'^PING6 (.+)$', text, re.M) ==
                [LITERALS[index] + ' (' + CANONICAL + ')'], 'ping6-wire-real-command-target')
            require(len(re.findall(r'^18 bytes from ' + re.escape(CANONICAL)
                + r': icmp_seq=1 elapsed_ticks=[0-9]+$', text, re.M)) == 1
                and text.count('1 packets transmitted, 1 received\n') == 1
                and 'ping6: ' not in text, 'ping6-wire-command-success')
        else:
            require('1 packets transmitted, 1 received' not in text
                and '18 bytes from ' not in text and not re.findall(r'^PING6 (.+)$', text, re.M)
                and 'ping6: ' in text,
                'ping6-wire-error-cannot-look-successful')
            if mode == 'ND-ok-drop-Echo-Reply':
                require('ping6: timeout\n' in text, 'ping6-wire-actual-timeout')
            if mode == 'valid-checksum-wrong-payload':
                require('ping6: Echo payload mismatch\n' in text, 'ping6-wire-actual-payload-mismatch')
            if mode == 'no-echo6-grant':
                require('ping6: ICMPv6 capability denied or unavailable\n' in text,
                    'ping6-wire-actual-capability-denial')
    grant = 'PING6_GRANT echo6=denied inherited=true' if mode == 'no-echo6-grant' else (
        'PING6_GRANT peer=2001:db8::2 prefix=128 read=true write=true initial=true inherited=true')
    require(re.findall(r'^PING6_GRANT .+$', raw, re.M) == [grant], 'ping6-wire-initial-exact-authority')
    return dict(commands=count, status=status)


def baseline_guard(raw, streams):
    """Independently decode default seeded EDNS and the no-OPT A response."""
    address, dns = bytes((10, 0, 2, 15)), bytes((10, 0, 2, 3))
    question = bytes.fromhex('0377777705626169647503636f6d0000010001')
    packets = {'TX': [], 'RX': []}
    arp = {'TX': [], 'RX': []}
    for direction in packets:
        for frame in streams[direction]:
            if frame[12:14] == bytes.fromhex('86dd'):
                continue
            if frame[12:14] == bytes.fromhex('0806'):
                incoming = direction == 'RX'
                expected = (MAC + PEER + bytes.fromhex('08060001080006040002') + PEER + dns + MAC + address) if incoming else (
                    bytes((255,)) * 6 + MAC + bytes.fromhex('08060001080006040001') + MAC + address + bytes(6) + dns)
                require(frame == expected + bytes(60 - len(expected)), 'ping6-wire-baseline-DNS-ARP')
                arp[direction].append(frame)
                continue
            incoming = direction == 'RX'
            require(len(frame) == (89 if incoming else 84) and frame[:12] == (MAC + PEER if incoming else PEER + MAC)
                and frame[12:14] == bytes.fromhex('0800') and frame[14] == 0x45 and frame[23] == 17
                and frame[26:30] == (dns if incoming else address) and frame[30:34] == (address if incoming else dns)
                and frame[20:22] == (bytes(2) if incoming else bytes.fromhex('4000'))
                and frame[22] == 64 and checksum(frame[14:34]) == 0,
                'ping6-wire-baseline-IPv4')
            size = int.from_bytes(frame[38:40], 'big')
            require(int.from_bytes(frame[16:18], 'big') == len(frame) - 14 and size == len(frame) - 34
                and frame[34:38] == (bytes.fromhex('0035cf08') if incoming else bytes.fromhex('cf080035'))
                and int.from_bytes(frame[40:42], 'big') > 0
                and checksum(frame[26:34] + struct.pack('!BBH', 0, 17, size) + frame[34:]) == 0,
                'ping6-wire-baseline-UDP53-checksum')
            body = frame[42:]
            expected = bytes.fromhex('81800001000100000000') + question + bytes.fromhex('c00c000100010000000a00040a000250') if incoming else (
                bytes.fromhex('01000001000000000001') + question + bytes.fromhex('00002904d0000000000000'))
            require(body[2:] == expected, 'ping6-wire-baseline-exact-A-payload')
            packets[direction].append(body)
    require(len(arp['TX']) == len(arp['RX']) == 1 and len(packets['TX']) == len(packets['RX']) == 4,
        'ping6-wire-baseline-four-real-DNS-exchanges')
    require([p[:2] for p in packets['TX']] == [p[:2] for p in packets['RX']], 'ping6-wire-baseline-DNS-identifiers')
    for index in range(4):
        text = interval(raw, 'BASELINE_DNS_' + str(index))
        require(re.findall(r'^[0-9]+$', text, re.M) == ['0']
            and text.count('10.0.2.80 www.baidu.com\n') == 1, 'ping6-wire-baseline-real-getent-status')
    totals = {direction: sum(len(f) for f in streams[direction] if f[12:14] != bytes.fromhex('86dd')) for direction in streams}
    require(totals == {'TX': 396, 'RX': 416}, 'ping6-wire-baseline-full-wire-budget')
    return dict(DNS_requests=4, DNS_replies=4, ARP_requests=1, ARP_replies=1, full_wire_bytes=totals,
        original_udp53_policy=True, original_Runtime=True, query_edns_udp_payload=1232,
        query_dnssec_ok=False, response_opt=False, plain_query_downgrades=0)


def verify(raw, events, mode):
    require(isinstance(raw, str) and isinstance(events, list) and mode in MODES, 'ping6-wire-input')
    commands = command_guard(raw, mode)
    require([e['ordinal'] for e in events] == list(range(len(events)))
        and all(set(e) == {'ordinal', 'elapsed_ns', 'direction', 'hex'} and e['direction'] in ('TX', 'RX')
            and type(e['elapsed_ns']) is int and e['elapsed_ns'] >= 0 for e in events)
        and all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(events, events[1:])),
        'ping6-wire-backend-order')
    streams, all_frames, provenance = {}, {}, {}
    for direction in ('TX', 'RX'):
        logged = list(re.finditer(r'^EXTERNAL_NIC_' + direction + r' hex=([0-9a-f]+)$', raw, re.M))
        observed = [e for e in events if e['direction'] == direction]
        require(len(logged) == raw.count('EXTERNAL_NIC_' + direction + ' hex=')
            and [m[1] for m in logged] == [e['hex'] for e in observed],
            'ping6-wire-backend-uart:' + direction)
        all_frames[direction] = [bytes.fromhex(e['hex']) for e in observed]
        streams[direction] = [ipv6(frame, direction) for frame in all_frames[direction] if frame[12:14] == bytes.fromhex('86dd')]
        for match, event in zip(logged, observed):
            frame = bytes.fromhex(event['hex'])
            require(frame not in provenance or frame[12:14] != bytes.fromhex('86dd'), 'ping6-wire-unique-complete-frame')
            provenance[frame] = (match.start(), event['ordinal'])
    baseline = baseline_guard(raw, all_frames)
    dads, solicitations, advertisements, requests, replies = [], [], [], [], []
    for direction in ('TX', 'RX'):
        for packet in streams[direction]:
            body, frame = packet['body'], packet['raw']
            if body[0] in (128, 129):
                (requests if direction == 'TX' else replies).append(echo(packet))
                continue
            require(packet['hop'] == 255 and len(body) in (24, 32), 'ping6-wire-only-Echo-and-ND')
            subject = body[8:24]
            if direction == 'TX':
                require(body[0] == 135 and body[4:8] == bytes(4) and frame[6:12] == MAC
                    and packet['target'] == bytes.fromhex('ff0200000000000000000001ff') + subject[-3:]
                    and frame[:6] == bytes.fromhex('3333ff') + subject[-3:], 'ping6-wire-NS-multicast')
                if packet['source'] == bytes(16):
                    require(subject == LOCAL and len(body) == 24, 'ping6-wire-DAD-without-option')
                    dads.append(frame)
                else:
                    require(packet['source'] == LOCAL and subject == TARGET
                        and body[24:] == bytes((1, 1)) + MAC, 'ping6-wire-real-neighbor-NS')
                    solicitations.append(frame)
            else:
                require(frame[:12] == MAC + PEER and packet['source'] == TARGET and packet['target'] == LOCAL
                    and body[0] == 136 and subject == TARGET and body[4:8] == bytes((0x60, 0, 0, 0))
                    and body[24:] == bytes((2, 1)) + PEER, 'ping6-wire-real-solicited-NA')
                advertisements.append(frame)
    denied, timeout = mode == 'no-echo6-grant', mode == 'ND-ok-drop-Echo-Reply'
    expected_requests = 0 if denied else 4 if mode == 'allowed' else 1
    expected_replies = 0 if denied or timeout else expected_requests
    require(len(dads) == 1 and len(solicitations) == len(advertisements) == (0 if denied else 1),
        'ping6-wire-complete-DAD-ND-roster')
    require(len(requests) == expected_requests and len(replies) == expected_replies
        and len({r['identifier'] for r in requests}) == expected_requests,
        'ping6-wire-exact-Echo-roster')
    queued = list(re.finditer(r'^PING6_DAD state=ProbeQueued now_ms=([0-9]+)$', raw, re.M))
    waiting = list(re.finditer(r'^PING6_DAD state=Waiting [{] until: ([0-9]+) [}] now_ms=([0-9]+)$', raw, re.M))
    preferred = list(re.finditer(r'^PING6_DAD state=Preferred now_ms=([0-9]+)$', raw, re.M))
    require(len(queued) == len(waiting) == len(preferred) == 1, 'ping6-wire-real-DAD-lifecycle')
    until, anchor = map(int, waiting[0].groups())
    require(until == anchor + 1000 and int(queued[0][1]) <= anchor and int(preferred[0][1]) >= until
        and provenance[dads[0]][0] < waiting[0].start() < preferred[0].start(),
        'ping6-wire-conservative-DAD-wait')
    if not denied:
        ns, na = solicitations[0], advertisements[0]
        require(all(a < b < c for a, b, c in zip(provenance[ns], provenance[na], provenance[requests[0]['raw']]))
            and preferred[0].start() < provenance[ns][0], 'ping6-wire-NA-before-Echo')
    for request in requests:
        require(request['payload'] == PAYLOAD, 'ping6-wire-real-command-request-payload')
        matched = [r for r in replies if r['identifier'] == request['identifier']
            and r['sequence'] == request['sequence']]
        require(len(matched) == (0 if timeout else 1), 'ping6-wire-one-exact-id-sequence-reply')
        for response in matched:
            expected = PAYLOAD[:-1] + bytes((PAYLOAD[-1] ^ 1,)) if mode == 'valid-checksum-wrong-payload' else PAYLOAD
            require(response['payload'] == expected, 'ping6-wire-reply-exact-mode-payload')
            require(all(a < b for a, b in zip(provenance[request['raw']], provenance[response['raw']])),
                'ping6-wire-request-before-reply')
    tx = re.findall(r'^PING6_TX bytes=([0-9]+) object=([0-9]+) owner=(' + OWNER
        + r') worker=(' + OWNER + r')$', raw, re.M)
    rx = re.findall(r'^PING6_RX bytes=([0-9]+) owner=(' + OWNER + r') worker=(' + OWNER
        + r') attr=(.*?) result=(.*?)$', raw, re.M)
    require(len(tx) == expected_requests and len(rx) == expected_replies, 'ping6-wire-real-owner-callback-roster')
    owners = {}
    for request, row in zip(requests, tx):
        size, obj, owner, worker = int(row[0]), int(row[1]), row[2], row[7]
        require(size == 80 and obj > 0 and owner != worker and int(row[3]) > 0
            and int(row[4]) > 0 and int(row[6]) > 0 and int(row[8]) > 0
            and int(row[9]) > 0 and int(row[11]) > 0, 'ping6-wire-full-TX-child-owner')
        owners[request['identifier']] = (obj, owner)
    for response, row in zip(replies, rx):
        size, owner, worker, attr, result = int(row[0]), row[1], row[6], row[11], row[12]
        obj, expected_owner = owners[response['identifier']]
        require(size == 80 and owner == expected_owner and owner != worker
            and attr.startswith('Echo6 { object: ' + str(obj) + ',')
            and ('identifier: ' + str(response['identifier']) + ', sequence: 1,') in attr
            and 'owner: ' + owner in attr and result.startswith('Processed {')
            and 'charged: 80' in result, 'ping6-wire-full-RX-reader-charge')
    require(re.findall(r'^PING6_PROBE_DONE requests=([0-9]+) replies=([0-9]+) original_runtime=true$', raw, re.M)
        == [(str(expected_requests), str(expected_replies))], 'ping6-wire-probe-completion')
    return dict(mode=mode, commands=commands, baseline=baseline, DAD=1, NS=len(solicitations), NA=len(advertisements),
        requests=expected_requests, replies=expected_replies, tx_wire_bytes=80 * expected_requests,
        rx_wire_bytes=80 * expected_replies, identifiers=[r['identifier'] for r in requests])


def controls(raw, events, mode):
    verify(raw, events, mode)
    cases = [('status', status_control(raw, 'COMMAND_0', 0, 28),
              'ping6-wire-exact-command-status')] if mode == 'allowed' else []
    if mode != 'no-echo6-grant':
        cases += [('TX-full-wire', raw.replace('PING6_TX bytes=80', 'PING6_TX bytes=18', 1),
                   'ping6-wire-full-TX-child-owner')]
    if mode in ('allowed', 'valid-checksum-wrong-payload'):
        cases += [('RX-reader-charge', raw.replace('PING6_RX bytes=80', 'PING6_RX bytes=18', 1),
                   'ping6-wire-full-RX-reader-charge')]
    cases += [('DAD-wait', raw.replace('state=Waiting { until: ', 'state=Waiting { until: 9', 1),
               'ping6-wire-conservative-DAD-wait')]
    rejected = []
    for name, changed, gate in cases:
        require(changed != raw, 'ping6-wire-effective-control:' + name)
        try:
            verify(changed, events, mode)
        except AssertionError as error:
            require(str(error) == gate, 'ping6-wire-designated-control:' + name + ':' + str(error))
            rejected.append(dict(name=name, gate=gate))
        else:
            raise AssertionError('ping6-wire-accepted-control:' + name)
    modified = copy.deepcopy(events)
    modified[0]['hex'] = modified[0]['hex'][:-2] + 'ff'
    try:
        verify(raw, modified, mode)
    except AssertionError as error:
        require(str(error) == 'ping6-wire-backend-uart:TX', 'ping6-wire-designated-backend-control')
        rejected.append(dict(name='backend-uart-bijection', gate=str(error)))
    else:
        raise AssertionError('ping6-wire-accepted-backend-control')
    return rejected
