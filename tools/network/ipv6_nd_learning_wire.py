"""Independent raw UART/backend replay of RA / NS and no-SLLA route control."""
import copy
import re
import ipv6_nud_wire as nud
import ping6_wire as p

require = p.require
ROUTER = bytes.fromhex('fe800000000000000000000000000063')
ALL = bytes.fromhex('ff020000000000000000000000000001')


def verify(raw, events, mode):
    require(mode in ('ra', 'ns', 'bare'), 'learning-mode')
    sample = nud.sampled(raw)
    p.command_guard(raw, 'allowed')
    logged = nud.ordered(raw, events)
    streams = {'TX': [], 'RX': []}
    rows = []
    for match, event in zip(logged, events):
        frame = bytes.fromhex(event['hex']); direction = event['direction']
        streams[direction].append(frame)
        if frame[12:14] != bytes.fromhex('86dd'):
            continue
        ip = p.ipv6(frame, direction); body = ip['body']
        rows.append(dict(packet=ip, ordinal=event['ordinal'], position=match.start(), direction=direction))
        if body[0] in (128, 129):
            require(p.echo(ip)['payload'] == p.PAYLOAD, 'learning-Echo-payload')
    p.baseline_guard(raw, streams)
    prefix = [('TX', 135)] + ([('RX', 135), ('TX', 136)] if mode == 'ns' else []) + [('RX', 134)]
    pair = [('TX', 128), ('RX', 129)]
    probe = [('TX', 135), ('RX', 136)]
    expected = prefix + (probe + pair*4 if mode == 'bare' else pair + probe + pair*3)
    require([(r['direction'], r['packet']['body'][0]) for r in rows] == expected, 'learning-exact-resolution-order')
    tx, rx = [[r for r in rows if r['packet']['body'][0] == kind] for kind in (128, 129)]
    nud.owners(raw, tx, rx)

    def nd(index, src, dst, eth, fields, gate):
        ip = rows[index]['packet']
        require(ip['raw'][:12] == eth and ip['source'] == src and ip['target'] == dst and ip['hop'] == 255
                and ip['body'][4:] == fields, gate)
    group = bytes.fromhex('ff0200000000000000000001ff')
    multi = bytes.fromhex('3333ff')
    nd(0, bytes(16), group+p.LOCAL[-3:], multi+p.LOCAL[-3:]+p.MAC, bytes(4)+p.LOCAL, 'learning-DAD')
    wait = list(re.finditer(r'^PING6_DAD state=Waiting \{ until: (\d+) \} now_ms=(\d+)$', raw, re.M))
    ready = list(re.finditer(r'^PING6_DAD state=Preferred now_ms=(\d+)$', raw, re.M))
    require(len(wait) == len(ready) == 1 and int(wait[0][1]) == int(wait[0][2])+1000 <= int(ready[0][1])
            and rows[0]['position'] < wait[0].start() < ready[0].start() < rows[1]['position'], 'learning-after-DAD')
    if mode == 'ns':
        nd(1, ROUTER, p.LOCAL, p.MAC+p.PEER, bytes(4)+p.LOCAL+bytes((1, 1))+p.PEER, 'learning-source-NS')
        nd(2, p.LOCAL, ROUTER, p.PEER+p.MAC, bytes.fromhex('60000000')+p.LOCAL+bytes((2, 1))+p.MAC, 'learning-solicited-NA')
    ra = len(prefix)-1
    begin, end = 'ND_PAUSE_0_BEGIN\n', 'ND_PAUSE_0_END\n'
    require(raw.count(begin) == raw.count(end) == 1 and
            raw.index('NET_SHELL_MEMORY_OVERRIDE_END\n') < raw.index(begin) < rows[1]['position']
            <= rows[ra]['position'] < raw.index(end) < raw.index('PING6_COMMAND_0_BEGIN\n'),
            'learning-network-window')
    nd(ra, ROUTER, ALL, bytes.fromhex('333300000001')+p.PEER,
       bytes.fromhex('0000012c')+bytes(8)+(bytes((1, 1))+p.PEER if mode == 'ra' else b''), 'learning-ra-option')
    bare = mode == 'bare'
    ix = ra + (1 if bare else 3)
    nd(ix, p.LOCAL, group+ROUTER[-3:] if bare else ROUTER, (multi+ROUTER[-3:] if bare else p.PEER)+p.MAC,
       bytes(4)+ROUTER+bytes((1, 1))+p.MAC, 'learning-next-hop-not-peer')
    nd(ix+1, ROUTER, p.LOCAL, p.MAC+p.PEER, bytes.fromhex('e0000000')+ROUTER+bytes((2, 1))+p.PEER, 'learning-router-confirmation')
    states = list(re.finditer(r'^NUD_NEIGHBOR now_ms=(\d+) snapshot=(.*)$', raw, re.M))
    require([m[2] for m in states[:2]] == ['ResolutionOnly', 'Absent'] and
            all(int(a[1]) <= int(b[1]) for a, b in zip(states, states[1:])), 'learning-initial-cache')
    def cached(state, router='true'):
        return 'Cached { mac: Mac([2, 0, 0, 0, 0, 99]), state: '+state+', router: '+router+' }'
    def deadline(m, name):
        found = re.search(name+r' \{ until: (\d+) \}', m[2])
        require(found and m[2] == cached(found[0]), 'learning-confirmation-state')
        return int(found[1])
    require(len(states) == {'ra': 7, 'ns': 8, 'bare': 5}[mode], 'learning-observation-roster')
    if mode == 'ns':
        require(states[2][2] == cached('Stale', 'false') and rows[1]['position'] < states[2].start() < rows[ra]['position'],
                'learning-host-before-RA')
    if bare:
        require(states[2][2] == 'Incomplete(Queued { accepted: 0 })' and
                states[3][2] == 'Incomplete(Waiting { accepted: 1, retry_at: '+str(int(states[3][1])+1000)+' })' and
                rows[ra]['position'] < states[2].start() < rows[ix]['position'] < states[3].start() < rows[ix+1]['position'],
                'learning-bare-requires-multicast')
    else:
        stale, delay, queued, waiting = states[-5:-1]
        require(stale[2] == cached('Stale') and rows[ra]['position'] < stale.start() < raw.index('PING6_COMMAND_0_BEGIN\n')
                < delay.start() < tx[0]['position'], 'learning-first-use-stale-router')
        until = deadline(delay, 'Delay')
        require(0 <= int(delay[1])+5000-until <= 100 and int(queued[1]) >= until and
                queued[2] == cached('Probe { accepted: 0, phase: Queued }') and
                waiting[2] == cached('Probe { accepted: 1, phase: Waiting { retry_at: '+str(int(waiting[1])+1000)+' } }') and
                rx[0]['position'] < queued.start() < rows[ix]['position'] < waiting.start() < rows[ix+1]['position'],
                'learning-delay-accepted')
    require(rows[ix+1]['position'] < states[-1].start() < tx[0 if bare else 1]['position'] and
            0 <= int(states[-1][1])+sample['reachable_ms']-deadline(states[-1], 'Reachable') <= 100, 'learning-only-NA-confirms')
    return dict(mode=mode, sample=sample, DAD=1, RA=1, ingress_NS=int(mode == 'ns'),
                multicast_NS=int(bare), unicast_NS=int(not bare), Echo=4, DNS=4, original_owner=True)


def controls(raw, events, mode):
    verify(raw, events, mode)
    cases = []

    def change(old, new, reason):
        require(old in raw and old != new, 'learning-control-effective')
        cases.append((raw.replace(old, new, 1), events, reason))

    def change_mac(kind, direction, reason):
        # Preserve both the UART/backend bijection and the full ICMP checksum.
        mutated = copy.deepcopy(events)
        row, = [r for r in mutated if r['direction'] == direction and r['hex'][24:28] == '86dd'
                and bytes.fromhex(r['hex'])[54] == kind]
        old = row['hex']; data = bytearray.fromhex(old)
        data[11 if direction == 'RX' else 5] ^= 1
        row['hex'] = data.hex()
        cases.append((raw.replace(old, row['hex'], 1), mutated, reason))

    change_mac(134, 'RX', 'learning-ra-option')
    change('ND_PAUSE_0_BEGIN', 'ND_PAUSE_0_HIDDEN', 'learning-network-window')
    change_mac(136, 'RX', 'learning-router-confirmation')
    change('PING6_RX bytes=80', 'PING6_RX bytes=18', 'nud-wire-original-owner-charge')
    change('state: Reachable { until:', 'state: Stale { until:', 'learning-confirmation-state')
    if mode == 'bare':
        change('Incomplete(Queued { accepted: 0', 'Incomplete(Queued { accepted: 1', 'learning-bare-requires-multicast')
    else:
        change('Stale, router: true', 'Stale, router: false', 'learning-first-use-stale-router')
        change('Probe { accepted: 0', 'Probe { accepted: 1', 'learning-delay-accepted')
    if mode == 'ns':
        change('Stale, router: false', 'Stale, router: true', 'learning-host-before-RA')
        change_mac(135, 'RX', 'learning-source-NS')
        change_mac(136, 'TX', 'learning-solicited-NA')
    rejected = []
    for text, observed, reason in cases:
        try:
            verify(text, observed, mode)
        except AssertionError as error:
            require(str(error) == reason, 'learning-wrong-gate:'+reason+':'+str(error))
            rejected.append(reason)
        else:
            raise AssertionError('learning-control-accepted:'+reason)
    return rejected
