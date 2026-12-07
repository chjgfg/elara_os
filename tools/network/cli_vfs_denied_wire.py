"""Independent public-CLI VFS refusal and unrelated UDP wire evidence.

All full-lifecycle and restored-success invariants run before the separately
named VFS expectation.  The delivered independent DNS/TCP byte oracles remain
the authority for checksums, HTTP bytes and both FIN acknowledgements; no
production parser or VM execution supplies these verification decisions.
"""
from __future__ import annotations
import copy
import re
import dhcp_shell_nss_wire as fixed
import netd_renewal_wire as raw

require = raw.require
PEER = bytes.fromhex('020000000063')
HTTP = bytes((10, 0, 2, 80))
PAYLOAD = b'P' * 160
DENIED = 'net: dns error=10\n'
CASES = (('LITERAL', '/bin/getent hosts 10.0.2.80', '10.0.2.80 10.0.2.80\n'),
         ('LOCAL', '/bin/getent hosts local.elara', '203.0.113.9 local.elara\n'),
         ('HTTP', '/bin/curl -i --http1.1 http://www.youtube.com/chunked', None))
ROSTER = tuple(case[0] for case in CASES) + ('ECHO',)


def command_list():
    values = ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status',
              'echo NET_SHELL_MEMORY_END', 'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN',
              '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END']
    commands = [(name, command) for name, command, _ in CASES] + [('ECHO', '/bin/net_vfs_echo')]
    for name, command in commands:
        values += ['echo VFS_CLI_' + name + '_BEGIN', command, 'status',
                   'echo VFS_CLI_' + name + '_END']
    return values


def segment(out, name):
    require(name in ROSTER, 'known public VFS command window')
    begin = list(re.finditer(r'^VFS_CLI_' + name + r'_BEGIN\n', out, re.M))
    end = list(re.finditer(r'^VFS_CLI_' + name + r'_END\n', out, re.M))
    require(len(begin) == len(end) == 1, 'unique actual VFS command window: ' + name)
    require(begin[0].end() < end[0].start(), 'ordered actual VFS command window: ' + name)
    window = dict(begin=begin[0].end(), end=end[0].start())
    return out[window['begin']:window['end']], window


def _clean(part):
    return re.sub(r'^(?:shell>|foreground=[0-9]+|EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+)\n',
                  '', part, flags=re.M)


def _windows(out, restored):
    require(tuple(re.findall(r'^VFS_CLI_([A-Z]+)_BEGIN$', out, re.M)) == ROSTER
            == tuple(re.findall(r'^VFS_CLI_([A-Z]+)_END$', out, re.M)),
            'exact three public CLI and independent echo command roster')
    require(out.count('VFS_CLI_') == 2 * len(ROSTER), 'complete VFS command boundary records')
    windows, children, previous = {}, [], -1
    for name in ROSTER:
        part, window = segment(out, name)
        require(previous < window['begin'] < window['end'], 'nonoverlapping ordered VFS commands')
        previous = window['end']; windows[name] = window
        child = re.findall(r'^foreground=([0-9]+)$', part, re.M)
        require(len(child) == 1 and int(child[0]) > 0, 'one actual foreground child: ' + name)
        children.append(int(child[0]))
        require(re.findall(r'^[0-9]+$', part, re.M)
                == ['0' if restored or name == 'ECHO' else '1'],
                'exact actual VFS command status: ' + name)
        if name in ('LITERAL', 'LOCAL') or (not restored and name != 'ECHO'):
            require(not list(raw.FRAME.finditer(part)), 'public CLI emits zero NIC frames: ' + name)
        if not restored and name != 'ECHO':
            # Exact permission text is intentionally the final named predicate.
            require(not re.search(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ', part, re.M)
                    and 'ELARA_CHUNKED_BODY' not in part and 'HTTP/1.1 200' not in part
                    and 'net: exec error=' not in part,
                    'refused public CLI fabricates no answer/body or exec failure: ' + name)
    require(len(children) == len(set(children)), 'four distinct actual VFS foreground children')
    return windows, children


def _arp(frame, direction, name):
    require(len(frame) == 60 and not any(frame[42:]), 'exact padded VFS ARP frame')
    body = frame[14:42]
    if direction == 'TX':
        require(frame[:6] == bytes((255,)) * 6 and frame[6:12] == raw.MAC
                and body[:8] == bytes.fromhex('0001080006040001')
                and body[8:14] == raw.MAC and body[14:18] == raw.ADDRESS
                and body[18:24] == bytes(6), 'exact private VFS ARP request')
        target = body[24:28]
    else:
        require(frame[:6] == raw.MAC and frame[6:12] == PEER
                and body[:8] == bytes.fromhex('0001080006040002')
                and body[8:14] == PEER and body[18:24] == raw.MAC
                and body[24:28] == raw.ADDRESS, 'exact private VFS ARP response')
        target = body[14:18]
    require(target in ((raw.DNS1, HTTP) if name == 'HTTP' else (raw.DNS1,)),
            'ARP belongs only to the current explicitly granted private peer')
    return target


def _echo_guard(out, window, echoes):
    part = out[window['begin']:window['end']]
    expected = ('VFS_ECHO_BEGIN\n'
                'VFS_ECHO_ROUND round=1 sent=160 received=160\n'
                'VFS_ECHO_ROUND round=2 sent=160 received=160\n'
                'VFS_ECHO_CLOSE status=0\nVFS_ECHO_OK\n0\n')
    require(_clean(part) == expected, 'two complete real UDP rounds and successful actual close/status')
    require(len(echoes) == 4 and [v['direction'] for v in echoes] == ['TX', 'RX', 'TX', 'RX']
            and all(a['ordinal'] < b['ordinal'] for a, b in zip(echoes, echoes[1:])),
            'exactly two independently causal UDP echo request/reply pairs')
    begin = window['begin'] + part.index('VFS_ECHO_BEGIN\n') + len('VFS_ECHO_BEGIN\n')
    finish = [window['begin'] + part.index('VFS_ECHO_ROUND round=' + str(i)) for i in (1, 2)]
    require(all(begin <= window['begin'] + m.start() < finish[1] for m in raw.FRAME.finditer(part)),
            'all independent echo NIC traffic precedes completed rounds and close')
    for index in (0, 1):
        tx, rx = echoes[2 * index:2 * index + 2]
        require(begin <= tx['offset'] < rx['offset'] < finish[index],
                'each actual echo reply precedes its own completed-round record')
        begin = finish[index]
    return dict(rounds=2, payload_bytes=160, tx_bytes=404, rx_bytes=404, close_status=0)


def invariant_guard(out, backend, rows, restored=False):
    """Check full raw evidence before applying the separate VFS business expectation."""
    require(type(restored) is bool, 'explicit VFS restored-mode boolean')
    windows, children = _windows(out, restored)
    frames = list(raw.FRAME.finditer(out))
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=') + out.count('EXTERNAL_NIC_RX hex='),
            'every original VFS NIC record is complete')
    require([v['ordinal'] for v in backend] == list(range(len(backend)))
            and all(v['direction'] in ('TX', 'RX') and type(v['elapsed_ns']) is int
                    and v['elapsed_ns'] >= 0 for v in backend)
            and all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(backend, backend[1:])),
            'complete independent VFS backend causal ordering')
    for direction in ('TX', 'RX'):
        require([m[2] for m in frames if m[1] == direction]
                == [v['hex'] for v in backend if v['direction'] == direction],
                'exact backend and original VFS NIC bytes: ' + direction)
    # Materialize each direction: generator closures must not capture final d.
    ordinals = {d: iter([v['ordinal'] for v in backend if v['direction'] == d]) for d in ('TX', 'RX')}
    echoes, dns, packets, arp, totals = [], [], [], [], dict(TX=0, RX=0)
    for match in frames:
        direction, encoded = match.groups(); frame = bytes.fromhex(encoded)
        require(60 <= len(frame) <= 1514, 'bounded complete VFS Ethernet frame')
        totals[direction] += len(frame)
        ordinal = next(ordinals[direction])
        owned = [name for name, w in windows.items() if w['begin'] < match.start() < w['end']]
        require(len(owned) == 1 and owned[0] in (('HTTP', 'ECHO') if restored else ('ECHO',)),
                'every VFS NIC frame belongs to its declared actual command')
        name = owned[0]
        require((frame[6:12] == raw.MAC and frame[:6] in (PEER, bytes((255,)) * 6))
                if direction == 'TX' else frame[:6] == raw.MAC and frame[6:12] == PEER,
                'exact complete private VFS Ethernet endpoint')
        if frame[12:14] == bytes.fromhex('0806'):
            arp.append(dict(direction=direction, target=_arp(frame, direction, name), ordinal=ordinal, name=name))
            continue
        value = fixed.tcp.packet(frame)
        if value is not None:
            require(restored and name == 'HTTP', 'TCP belongs only to restored actual HTTP command')
            value.update(direction=direction, ordinal=ordinal, offset=match.start()); packets.append(value)
            continue
        value = raw.packet(frame)
        require(value is not None, 'all non-ARP/TCP VFS frames are complete UDP')
        require((value['source'], value['target'], value['first'], value['second'])
                == ((raw.ADDRESS, raw.DNS1, 53000, 53) if direction == 'TX'
                    else (raw.DNS1, raw.ADDRESS, 53, 53000)),
                'exact unchanged granted VFS UDP tuple')
        value.update(direction=direction, ordinal=ordinal, offset=match.start())
        if name == 'ECHO':
            require(len(frame) == 202 and value['payload'] == PAYLOAD, 'exact independent P160 VFS echo bytes')
            echoes.append(value)
        else:
            require(restored and name == 'HTTP', 'DNS exists only inside restored actual curl')
            message = raw.dns(value['payload']); value.update(message); dns.append(value)
    pending = {}
    for item in sorted(arp, key=lambda v: v['ordinal']):
        key = (item['name'], item['target'])
        if item['direction'] == 'TX':
            require(key not in pending, 'one outstanding private VFS ARP question')
            pending[key] = item['ordinal']
        else:
            require(key in pending and pending.pop(key) < item['ordinal'], 'actual ARP reply follows its own request')
    require(not pending, 'all private VFS ARP requests receive a real reply')
    echo = _echo_guard(out, windows['ECHO'], echoes)
    exchange = None
    if restored:
        for name, _, expected in CASES:
            if expected is not None:
                require(_clean(segment(out, name)[0]) == expected + '0\n',
                        'restored public CLI prints exact successful answer: ' + name)
        require(len(dns) == 2 and [v['direction'] for v in dns] == ['TX', 'RX'],
                'restored curl performs exactly one real DNS query/reply')
        query, reply = dns
        fixed.dns_question_guard(query, 'www.youtube.com')
        require(query['ordinal'] < reply['ordinal'] and query['offset'] < reply['offset']
                and (query['nonce'], query['host'], query['flags'], reply['flags'])
                    == (reply['nonce'], reply['host'], 0x100, 0x8180)
                and reply['payload'][12:len(query['payload'])] == query['payload'][12:],
                'restored DNS response preserves the original question and causal transaction')
        require(packets and all(p['ordinal'] > reply['ordinal'] for p in packets),
                'restored complete HTTP exchange follows its real DNS answer')
        exchange = fixed.http_verify(out, windows['HTTP'], rows, packets)
    else:
        require(not dns and not packets and not rows, 'denied full boot has no DNS/TCP or HTTP backend request')
    lifecycle = re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$', out, re.M)
    require(out.count('EXTERNAL_NETWORK_LIFECYCLE ') == len(lifecycle) == 1
            and list(map(int, lifecycle[0][:2])) == [totals['TX'], totals['RX']]
            and min(totals.values()) > 240 and int(lifecycle[0][3]) > 0,
            'original zero-reference IRQ lifecycle has exact complete VFS wire byte accounting')
    return dict(restored=restored, commands=3, command_children=children, frames=len(frames),
                dns_queries=len(dns) // 2, http_requests=len(rows), echo=echo,
                tx_bytes=totals['TX'], rx_bytes=totals['RX'], http=exchange)


def vfs_denied_expectation(out):
    """Final named business predicate; restored success must fail only here."""
    for name, _, _ in CASES:
        if _clean(segment(out, name)[0]) != DENIED + '1\n':
            raise AssertionError('VFS_DENIED_EXPECTATION')
    return dict(predicate='VFS_DENIED_EXPECTATION', commands=3, dns_error=10, statuses=[1, 1, 1])


def controls(out, backend, rows, restored=False):
    """Tamper actual evidence, preserving unrelated gates where applicable."""
    invariant_guard(out, backend, rows, restored)
    rejected = []
    part, window = segment(out, 'LITERAL')
    wrong = re.sub(r'^0$' if restored else r'^1$', '1' if restored else '0', part, count=1, flags=re.M)
    candidates = [('real-child-status', out[:window['begin']] + wrong + out[window['end']:]),
                  ('second-echo-round', out.replace('VFS_ECHO_ROUND round=2 sent=160 received=160\n', '', 1)),
                  ('actual-echo-close', out.replace('VFS_ECHO_CLOSE status=0', 'VFS_ECHO_CLOSE status=1', 1)),
                  ('echo-received-length', out.replace('round=2 sent=160 received=160', 'round=2 sent=160 received=159', 1))]
    for name, changed in candidates:
        require(changed != out, 'actual VFS evidence mutation: ' + name)
        try:
            invariant_guard(changed, backend, rows, restored)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError('accepted altered VFS invariant: ' + name)
    # Swap one real request/reply in the independently captured causal ledger.
    # Directional bytes and timestamps remain unchanged, so the echo semantic
    # ordering gate, rather than a checksum/byte mismatch, must reject it.
    _, echo_window = segment(out, 'ECHO')
    direction_events = {d: iter([v['ordinal'] for v in backend if v['direction'] == d])
                        for d in ('TX', 'RX')}
    positions = []
    for match in raw.FRAME.finditer(out):
        index = next(direction_events[match[1]])
        if echo_window['begin'] < match.start() < echo_window['end']:
            frame = bytes.fromhex(match[2])
            if frame[12:14] == bytes.fromhex('0800'):
                positions.append(index)
    require(len(positions) == 4, 'four actual UDP events for independent causal mutation')
    changed = copy.deepcopy(backend); first, last = positions[:2]
    changed[first], changed[last] = changed[last], changed[first]
    for index in (first, last):
        changed[index]['ordinal'] = backend[index]['ordinal']
        changed[index]['elapsed_ns'] = backend[index]['elapsed_ns']
    try:
        invariant_guard(out, changed, rows, restored)
    except AssertionError as error:
        require(str(error) == 'exactly two independently causal UDP echo request/reply pairs',
                'echo backend mutation reaches its exact causal gate')
        rejected.append('independent-echo-backend-causality')
    else:
        raise AssertionError('accepted echo reply before its real request')
    if restored:
        try:
            vfs_denied_expectation(out)
        except AssertionError as error:
            require(str(error) == 'VFS_DENIED_EXPECTATION', 'restored control has exact named VFS failure')
            rejected.append('permission-restored-only-named-business-failure')
        else:
            raise AssertionError('restored real public CLI incorrectly satisfies VFS refusal')
        part, _ = segment(out, 'HTTP')
        rejected += ['http-close:' + name for name in fixed.http.closing_wire_controls(
            part, lambda value: fixed.http_verify(value, dict(begin=0, end=len(value)), rows, None),
            local_port=rows[0]['source_port'])]
    else:
        vfs_denied_expectation(out)
        for name, _, _ in CASES:
            part, window = segment(out, name)
            altered = part.replace(DENIED, 'net: dns error=8\n', 1)
            changed = out[:window['begin']] + altered + out[window['end']:]
            invariant_guard(changed, backend, rows, False)
            try:
                vfs_denied_expectation(changed)
            except AssertionError as error:
                require(str(error) == 'VFS_DENIED_EXPECTATION', 'wrong permission text reaches exact final VFS predicate')
                rejected.append('exact-vfs-permission10-required:' + name)
            else:
                raise AssertionError('wrong VFS IO8 accepted as permission10: ' + name)
    return rejected
