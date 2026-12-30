"""Independent replay of the RS worker, physical handoffs and Ring3 traffic."""
import re
import ipv6_nud_wire as nud
import ping6_wire as p

require = p.require
ROUTER = bytes.fromhex('fe800000000000000000000000000063')
ROUTERS = bytes.fromhex('ff020000000000000000000000000002')
ALL = bytes.fromhex('ff020000000000000000000000000001')
# Solicitation number -> advertised default lifetime (seconds).
MODES = {'first': {1: 300}, 'zero': {1: 0, 2: 300}, 'expire': {1: 1, 2: 300}, 'loss': {4: 300}}


def verify(raw, events, mode):
    expected = MODES[mode]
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
        ip = p.ipv6(frame, direction)
        rows.append(dict(packet=ip, position=match.start(), ordinal=event['ordinal'],
                         kind=(direction, ip['body'][0])))
        if ip['body'][0] in (128, 129):
            require(p.echo(ip)['payload'] == p.PAYLOAD, 'rs-echo-payload')
    p.baseline_guard(raw, streams)
    prefix = [('TX', 135)]
    for i in range(1, max(expected)+1):
        prefix.append(('TX', 133))
        if i in expected:
            prefix.append(('RX', 134))
    pair = [('TX', 128), ('RX', 129)]
    require([r['kind'] for r in rows] == prefix + pair + [('TX', 135), ('RX', 136)] + pair*3,
            'rs-exact-control-and-data-order')
    tx, rx = [[r for r in rows if r['kind'][1] == k] for k in (128, 129)]
    nud.owners(raw, tx, rx)

    def check(row, src, dst, mac, fields, gate):
        ip = row['packet']
        require(ip['raw'][:12] == mac and ip['source'] == src and ip['target'] == dst
                and ip['hop'] == 255 and ip['body'][4:] == fields, gate)
    check(rows[0], bytes(16), bytes.fromhex('ff0200000000000000000001ff000001'),
          bytes.fromhex('3333ff000001')+p.MAC, bytes(4)+p.LOCAL, 'rs-dad-frame')
    check(rows[len(prefix)+2], p.LOCAL, ROUTER, p.PEER+p.MAC, bytes(4)+ROUTER+bytes((1, 1))+p.MAC, 'rs-router-probe')
    check(rows[len(prefix)+3], ROUTER, p.LOCAL, p.MAC+p.PEER,
          bytes.fromhex('e0000000')+ROUTER+bytes((2, 1))+p.PEER, 'rs-router-confirmation')
    wait = list(re.finditer(r'^PING6_DAD state=Waiting \{ until: (\d+) \} now_ms=(\d+)$', raw, re.M))
    ready = list(re.finditer(r'^PING6_DAD state=Preferred now_ms=(\d+)$', raw, re.M))
    require(len(wait) == len(ready) == 1 and int(wait[0][2])+1000 == int(wait[0][1]) <= int(ready[0][1])
            and rows[0]['position'] < wait[0].start() < ready[0].start() < rows[1]['position'], 'rs-dad-before-router')
    for name in ('DISCOVERY', 'NUD'):
        begin, end = 'RS_'+name+'_BEGIN\n', 'RS_'+name+'_END\n'
        require(raw.count(begin) == raw.count(end) == 1, 'rs-sleep-roster')
        part = raw.split(begin)[1].split(end)[0]
        require('JOB_WAIT_READY\n' in part and re.findall(r'^[0-9]+$', part, re.M) == ['0'], 'rs-sleep-complete')
    require(rows[len(prefix)-1]['position'] < raw.index('RS_DISCOVERY_END\n') < raw.index('NET_SHELL_MEMORY_BEGIN\n')
            < raw.index('NET_SHELL_MEMORY_OVERRIDE_END\n') < tx[0]['position'], 'rs-quiet-memory-window')
    states = list(re.finditer(r'^RS_STATE now_ms=(\d+) state=(.+?) charged=(\d+) completed=(\d+) reads=(\d+) '
                              r'instance=(\d+) generation=(\d+) object=(\d+)$', raw, re.M))
    accepted = list(re.finditer(r'^RS_ACCEPTED now_ms=(\d+) charged=(\d+) worker=('+p.OWNER+r')$', raw, re.M))
    require(len(accepted) == raw.count('RS_ACCEPTED ') == max(expected) and 'RS_DEFERRED' not in raw and
            len(states) == raw.count('RS_STATE ') and all(int(a[1]) <= int(b[1]) for a,b in zip(states, states[1:])),
            'rs-worker-roster')
    worker, = set(re.findall(r'^PING6_TX .* worker=(.+)$', raw, re.M))
    ingress = list(re.finditer(r'^RS_RA now_ms=(\d+) charged=78 worker=('+p.OWNER+r')$', raw, re.M))
    require(len(ingress) == raw.count('RS_RA ') == len(expected) and all(m[2] == worker for m in ingress), 'rs-ra-ingress')
    admitted = iter(ingress)
    identity, = re.findall(r'^ENTROPY_SOURCE .* instance=(\d+) generation=(\d+) object=(\d+)$', raw, re.M)
    for state in states:
        charge = ('176', '56', '1') if state[2].startswith('Waiting ') else ('0','0','0')
        require(state.groups()[2:5] == charge and state.groups()[5:] == identity, 'rs-source-and-charge')
    require(states[0][2] == 'AwaitingAddress' and states[0].start() < ready[0].start() < states[1].start(), 'rs-ready-gate')
    index = 1
    intervals = []
    cursor = 1
    count = 0
    last = 0
    for number, ack in enumerate(accepted, 1):
        current, queued, following = states[index:index+3]
        timing = re.fullmatch(r'Waiting \{ accepted: (\d+), retry_at: (\d+) \}', current[2])
        require(timing and int(timing[1]) == count and queued[2] == 'Queued { accepted: '+str(count)+' }'
                and int(timing[2]) <= int(queued[1]) <= int(ack[1]), 'rs-deadline-before-handoff')
        if number == 1:
            require(int(ready[0][1]) == int(current[1]) and 0 <= int(timing[2])-int(current[1]) <= 1000, 'rs-initial-jitter')
        wire = rows[cursor]; cursor += 1
        check(wire, p.LOCAL, ROUTERS, bytes.fromhex('333300000002')+p.MAC,
              bytes(4)+bytes((1, 1))+p.MAC, 'rs-multicast-slla')
        require(queued.start() < wire['position'] < ack.start() < following.start() and ack[2] == '70'
                and ack[3] == worker and int(ack[1]) <= int(following[1]), 'rs-original-control-owner')
        count += 1
        next_wait = re.fullmatch(r'Waiting \{ accepted: (\d+), retry_at: (\d+) \}', following[2])
        require(next_wait and int(next_wait[1]) == count, 'rs-accepted-count')
        delay = int(next_wait[2])-int(following[1]); intervals.append(delay)
        low, high = (last*2-last//10, last*2+last//10) if last else (3600, 4400)
        require(low <= delay <= high, 'rs-randomized-backoff')
        last = delay; index += 2
        if number not in expected:
            continue
        lifetime = expected[number]
        response = rows[cursor]; cursor += 1
        check(response, ROUTER, ALL, bytes.fromhex('333300000001')+p.PEER,
              bytes(2)+lifetime.to_bytes(2, 'big')+bytes(8)+bytes((1, 1))+p.PEER, 'rs-ra-lifetime')
        arrival = next(admitted)
        require(following.start() < arrival.start() < response['position'] < states[index+1].start(), 'rs-peer-after-accepted')
        if lifetime:
            index += 1
            require(states[index][2] == 'RouterReceived { accepted: '+str(count)+' }', 'rs-stop-only-live')
        if lifetime == 1:
            restart = states[index+1]
            again = re.fullmatch(r'Waiting \{ accepted: 0, retry_at: (\d+) \}', restart[2])
            require(again and 1000 <= int(restart[1])-int(arrival[1]) <= 1100
                    and 3600 <= int(again[1])-int(restart[1]) <= 4400, 'rs-expiry-restart')
            index += 1; count = 0; last = int(again[1])-int(restart[1])
    require(index+1 == len(states) and states[-1].start() < tx[0]['position'], 'rs-no-extra-solicitations')
    return dict(mode=mode, RS=max(expected), RA=len(expected), intervals=intervals,
                DAD=1, Echo=4, DNS=4, sample=sample, original_owner=True)


def controls(raw, events, mode):
    import copy
    verify(raw, events, mode)
    cases = []

    def change(old, new, gate):
        require(old in raw and new != old, 'rs-effective-control')
        cases.append((raw.replace(old, new, 1), events, gate))

    def ethernet(kind, direction, gate):
        mutated = copy.deepcopy(events)
        row = next(r for r in mutated if r['direction'] == direction and r['hex'][24:28] == '86dd'
                   and bytes.fromhex(r['hex'])[54] == kind)
        old = row['hex']; data = bytearray.fromhex(old)
        data[5 if direction == 'TX' else 11] ^= 1
        row['hex'] = data.hex()
        cases.append((raw.replace(old, row['hex'], 1), mutated, gate))

    ethernet(133, 'TX', 'rs-multicast-slla')
    ethernet(134, 'RX', 'rs-ra-lifetime')
    first = re.search(r'^RS_STATE .*?Waiting .*?charged=176 .+$', raw, re.M)[0]
    change(first, first.replace('charged=176', 'charged=175'), 'rs-source-and-charge')
    change('charged=70 worker=', 'charged=69 worker=', 'rs-original-control-owner')
    change('Queued { accepted: 0 } charged=', 'Queued { accepted: 1 } charged=', 'rs-deadline-before-handoff')
    change('Waiting { accepted: 1, retry_at: ', 'Waiting { accepted: 1, retry_at: 9', 'rs-randomized-backoff')
    change('PING6_RX bytes=80', 'PING6_RX bytes=18', 'nud-wire-original-owner-charge')
    change('RS_RA now_ms=', 'RS_HIDDEN now_ms=', 'rs-ra-ingress')
    change('RouterReceived { accepted:', 'RouterReceived { wrong:', 'rs-stop-only-live')
    if mode == 'expire':
        entry = re.search(r'^RS_RA now_ms=(\d+).*$', raw, re.M)
        change(entry[0], entry[0].replace('now_ms='+entry[1], 'now_ms='+str(int(entry[1])-1000)), 'rs-expiry-restart')
    rejected = []
    for text, observed, reason in cases:
        try:
            verify(text, observed, mode)
        except AssertionError as error:
            require(str(error) == reason, 'rs-wrong-gate:'+reason+':'+str(error))
            rejected.append(reason)
        else:
            raise AssertionError('rs-control-accepted:'+reason)
    return rejected
