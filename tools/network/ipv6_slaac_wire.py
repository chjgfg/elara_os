"""Replay private autonomous address acquisition from UART and peer bytes."""
import re
import struct
import ipv6_nud_wire as nud
import ping6_wire as p

require = p.require
LINK = bytes.fromhex('fe800000000000000000000000000001')
ROUTER = bytes.fromhex('fe800000000000000000000000000063')
ALL = bytes.fromhex('ff020000000000000000000000000001')
ROUTERS = ALL[:-1] + bytes((2,))
PREFIX = bytes.fromhex('20010db8000100000000000000000000')
GLOBAL = PREFIX[:8] + bytes(7) + bytes((17,))
MODES = {'acquire': 1, 'duplicate': 2, 'reacquire': 2, 'prefix': 2}


def retained_router(raw, source, retired, solicit, ingress, rs_position):
    snapshots = list(re.finditer(r'^SLAAC_RS_ROUTES now_ms=(\d+) snapshot=(.+)$', raw, re.M))
    empty = 'Enabled { routers: [None, None], prefixes: [None, None, None, None] }'
    until = int(ingress[0][1]) + 300_000
    router = 'Some(LearnedRouter6 { address: Ipv6('+str(list(ROUTER))+'), lifetime: Until('+str(until)+') })'
    require(len(snapshots) == raw.count('SLAAC_RS_ROUTES ') == 2 and snapshots[0][2] == empty
            and snapshots[1][2] == empty.replace('None', router, 1)
            and all(s[1] == a[1] and s.start() < a.start() for s,a in zip(snapshots,solicit))
            and rs_position < snapshots[1].start() < solicit[1].start() < ingress[1].start()
            and int(solicit[1][1]) < until, 'prefix-live-default')
    timing = list(re.finditer(r'^RS_STATE now_ms=(\d+) state=Waiting \{ accepted: 0, retry_at: (\d+) \} '
                              r'charged=176 completed=56 reads=1 instance=(\d+) generation=(\d+) object=(\d+)$', raw, re.M))
    require(len(timing) == 2 and timing[1].groups()[2:] == source and 'RS_DEFERRED' not in raw,
            'prefix-worker-entropy')
    wait = timing[1]
    queued = list(re.finditer(r'^RS_STATE now_ms=(\d+) state=Queued \{ accepted: 0 \} charged=0 completed=0 reads=0 ', raw, re.M))
    require(len(queued) == 2 and retired.start() < wait.start() < queued[1].start() < rs_position
            and int(retired[1]) <= int(wait[1]) and 3600 <= int(wait[2])-int(wait[1]) <= 4400
            and int(wait[2]) <= int(queued[1][1]) <= int(solicit[1][1]), 'prefix-fresh-backoff')
    return until


def verify(raw, events, mode):
    count = MODES[mode]
    sample = nud.sampled(raw)
    p.command_guard(raw, 'allowed')
    streams = {'TX': [], 'RX': []}
    rows = []
    for match, event in zip(nud.ordered(raw, events), events):
        frame = bytes.fromhex(event['hex']); direction = event['direction']
        streams[direction].append(frame)
        if frame[12:14] == bytes.fromhex('86dd'):
            ip = p.ipv6(frame, direction)
            rows.append(dict(packet=ip, position=match.start(), ordinal=event['ordinal'], kind=(direction, ip['body'][0])))
    p.baseline_guard(raw, streams)
    prefix = [('TX', 135)]
    for epoch in range(1, count+1):
        prefix += [('TX', 133), ('RX', 134), ('TX', 135)]
        if mode == 'duplicate' and epoch == 1:
            prefix.append(('RX', 135))
    pair = [('TX', 128), ('RX', 129)]
    require([r['kind'] for r in rows] == prefix + pair + [('TX', 135), ('RX', 136)] + 3*pair,
            'slaac-control-before-data')
    tx, rx = [[r for r in rows if r['kind'][1] == k] for k in (128, 129)]
    for row in tx+rx:
        require(p.echo(row['packet'], local=GLOBAL)['payload'] == p.PAYLOAD, 'slaac-payload')
    nud.owners(raw, tx, rx, local=GLOBAL)
    worker, = set(re.findall(r'^PING6_TX .* worker=(.+)$', raw, re.M))

    def check(row, macs, src, dst, fields, gate):
        ip = row['packet']
        require(ip['raw'][:12] == macs and ip['source'] == src and ip['target'] == dst
                and ip['hop'] == 255 and ip['body'][4:] == fields, gate)

    def dad(row, target, mac):
        check(row, bytes.fromhex('3333ff')+target[-3:]+mac, bytes(16),
              bytes.fromhex('ff0200000000000000000001ff')+target[-3:], bytes(4)+target, 'slaac-dad-exact')

    dad(rows[0], LINK, p.MAC)
    check(rows[len(prefix)+2], p.PEER+p.MAC, LINK, ROUTER, bytes(4)+ROUTER+bytes((1,1))+p.MAC, 'slaac-nud-source')
    check(rows[len(prefix)+3], p.MAC+p.PEER, ROUTER, LINK,
          bytes.fromhex('e0000000')+ROUTER+bytes((2,1))+p.PEER, 'slaac-nud-response')
    for marker in ('WAIT', 'NUD'):
        a, b = 'SLAAC_'+marker+'_BEGIN\n', 'SLAAC_'+marker+'_END\n'
        require(raw.count(a) == raw.count(b) == 1 and raw.index(a) < raw.index(b), 'slaac-sleep-roster')
        body = raw.split(a)[1].split(b)[0]
        require('JOB_WAIT_READY\n' in body and re.findall(r'^[0-9]+$', body, re.M) == ['0'], 'slaac-sleep')
    source, = re.findall(r'^ENTROPY_SOURCE .* instance=(\d+) generation=(\d+) object=(\d+)$', raw, re.M)
    start = list(re.finditer(r'^SLAAC_START now_ms=(\d+) delay_ms=(\d+) charged=176 completed=56 reads=1 '
                             r'instance=(\d+) generation=(\d+) object=(\d+)$', raw, re.M))
    require(len(start) == raw.count('SLAAC_START ') == 1 and start[0].groups()[2:] == source
            and 0 <= int(start[0][2]) <= 1000 and 'SLAAC_DEFERRED' not in raw, 'slaac-entropy')
    jitter = int(start[0][2])

    def charge(label, cost, total):
        matches = list(re.finditer('^'+label+r' now_ms=(\d+) charged='+str(cost)+' worker='+re.escape(worker)+'$', raw, re.M))
        require(len(matches) == raw.count(label+' ') == total, 'slaac-charge-'+label)
        return matches

    accepted = charge('SLAAC_DAD_ACCEPTED', 78, count+1)
    solicit = charge('RS_ACCEPTED', 70, count)
    ra = charge('RS_RA', 110, count)
    conflict = charge('SLAAC_CONFLICT', 78, int(mode == 'duplicate'))
    wait, = re.finditer(r'^PING6_DAD state=Waiting \{ until: (\d+) \} now_ms=(\d+)$', raw, re.M)
    ready, = re.finditer(r'^PING6_DAD state=Preferred now_ms=(\d+)$', raw, re.M)
    require(rows[0]['position'] < accepted[0].start() < wait.start() < ready.start() < start[0].start() < rows[1]['position']
            and int(accepted[0][1]) <= int(wait[2]) and int(wait[2])+1000 == int(wait[1]) <= int(ready[1]) == int(start[0][1]),
            'slaac-link-dad')
    states = list(re.finditer(r'^SLAAC_STATE now_ms=(\d+) data=(\w+) state=(.+)$', raw, re.M))
    require(len(states) == raw.count('SLAAC_STATE ') and states and states[0].groups()[1:] == ('Inactive','AwaitingPrefix')
            and start[0].start() < states[0].start() < rows[1]['position']
            and all(int(a[1]) <= int(b[1]) for a,b in zip(states,states[1:])), 'slaac-state-roster')
    cursor = 1
    trace = []
    for epoch in range(1, count+1):
        rs, advert, probe = rows[cursor:cursor+3]; cursor += 3
        ingress = ra[epoch-1]; origin = int(ingress[1]); ack = accepted[epoch]
        valid, preferred = (5,3) if epoch < count else (300,180)
        check(rs, bytes.fromhex('333300000002')+p.MAC, LINK, ROUTERS, bytes(4)+bytes((1,1))+p.MAC, 'slaac-rs')
        check(advert, bytes.fromhex('333300000001')+p.PEER, ROUTER, ALL,
              bytes(2)+(300 if mode == 'prefix' else valid).to_bytes(2,'big')+bytes(8)+bytes((1,1))+p.PEER+bytes.fromhex('03044040')
              +struct.pack('!III',valid,preferred,0)+PREFIX, 'slaac-prefix-lifetimes')
        dad(probe, GLOBAL, p.MAC)
        require(rs['position'] < solicit[epoch-1].start() < ingress.start() < advert['position'] < probe['position'] < ack.start()
                and int(solicit[epoch-1][1]) <= origin and origin+jitter <= int(ack[1]), 'slaac-admission-order')
        duplicate = mode == 'duplicate' and epoch == 1
        if duplicate:
            dad(rows[cursor], GLOBAL, p.PEER)
            require(ack.start() < conflict[0].start() < rows[cursor]['position'], 'slaac-conflict-admission')
            cursor += 1
        group = [m for m in states if advert['position'] < m.start() < rows[cursor]['position']]
        trace.extend(group)
        preferred_at, valid_at = origin+preferred*1000, origin+valid*1000
        addr = 'slot: Autonomous, generation: '+str(epoch)+', address: Ipv6('+str(list(GLOBAL))+')'
        times = 'prefix: Ipv6('+str(list(PREFIX))+'), preferred: Until('+str(preferred_at)+'), valid: Until('+str(valid_at)+')'
        require(all(addr in m[3] and (times in m[3] or m[3].startswith('Retired ')) for m in group), 'slaac-exact-epoch')
        if group and 'ProbeNeeded' in group[0][3]:
            initial = group.pop(0)
            require(initial[2] == 'Inactive' and initial[3].endswith('ProbeNeeded { not_before: '+str(origin+jitter)+' } }')
                    and origin <= int(initial[1]) < origin+jitter, 'slaac-delay')
        require(len(group) >= 3 and group[0][3].endswith('dad: ProbeQueued }') and group[0][2] == 'Inactive'
                and group[0].start() < probe['position'] and origin+jitter <= int(group[0][1]) <= int(ack[1]), 'slaac-queued')
        waiting = group[1]; until = int(waiting[1])+1000
        require(ack.start() < waiting.start() and int(ack[1]) <= int(waiting[1]) and waiting[2] == 'Inactive'
                and waiting[3].endswith('dad: Waiting { until: '+str(until)+' } }'), 'slaac-accepted-wait')
        if duplicate:
            require(len(group) == 4 and waiting.start() < conflict[0].start() < group[2].start()
                    and int(waiting[1]) <= int(conflict[0][1]) <= int(group[2][1]) < until
                    and group[2][2] == 'Inactive' and group[2][3].startswith('Duplicate('), 'slaac-duplicate')
        else:
            require(len(group) == (6 if epoch < count else 4) and group[2][2] == 'Activated' and group[3][2] == 'Retained'
                    and all(m[3].startswith('CandidatePreferred(') and until <= int(m[1]) < preferred_at for m in group[2:4]),
                    'slaac-activation')
            if epoch < count:
                require(group[-2][2] == 'Retained' and group[-2][3].startswith('CandidateDeprecated(')
                        and preferred_at <= int(group[-2][1]) < valid_at, 'slaac-deprecated')
        if epoch < count:
            require(group[-1][2] == 'Inactive' and group[-1][3].startswith('Retired {')
                    and group[-1][3].endswith('reason: ValidLifetimeExpired }')
                    and valid_at <= int(group[-1][1]) <= int(solicit[epoch][1])-3600, 'slaac-retired')
            if mode == 'prefix':
                router_until = retained_router(raw, source, group[-1], solicit, ra, rows[cursor]['position'])
    require(trace == states[1:] and states[-1].start() < raw.index('SLAAC_WAIT_END\n') < raw.index('NET_SHELL_MEMORY_BEGIN\n')
            < raw.index('NET_SHELL_MEMORY_OVERRIDE_END\n') < tx[0]['position'], 'slaac-complete-states')
    sent = list(re.finditer(r'^SLAAC_ECHO now_ms=(\d+) source='+re.escape('Ipv6('+str(list(GLOBAL))+')')+' generation='+str(count)+'$', raw, re.M))
    require(len(sent) == raw.count('SLAAC_ECHO ') == 4 and all(a['position'] < m.start() < b['position']
            and int(states[-1][1]) <= int(m[1]) < preferred_at for a,m,b in zip(tx,sent,rx)), 'slaac-echo-generation')
    echo_bindings = re.findall(r'^PING6_RX .* binding: Echo6Binding \{ address: AddressId6 \{ (.+?) \}, epoch: (\d+) \}, peer: (.+?), identifier: .*$', raw, re.M)
    require(len(echo_bindings) == 4 and all(binding.endswith(', '+addr) and binding in states[-1][3]
            and link == '1' and peer == 'Ipv6('+str(list(p.TARGET))+')' for binding, link, peer in echo_bindings),
            'slaac-rx-binding')
    summary = dict(mode=mode, RS=count, RA=count, DAD=count+1, duplicate=len(conflict), Echo=4, DNS=4,
                   sample=sample, jitter=jitter, active_generation=count, original_owner=True)
    if mode == 'prefix':
        summary.update(router_until=router_until, refresh_accepted=int(solicit[1][1]))
    return summary


def controls(raw, events, mode):
    """Mutate both wire copies together; repair ICMPv6 checksums for semantic tests."""
    import copy
    verify(raw, events, mode)
    cases = []

    def replace(old, new, gate):
        require(old in raw and new != old, 'slaac-effective-mutation')
        cases.append((raw.replace(old, new, 1), events, gate))

    def flip(direction, kind, offset, gate, occurrence=0):
        mutated = copy.deepcopy(events)
        event = [e for e in mutated if e['direction'] == direction and e['hex'][24:28] == '86dd'
                 and bytes.fromhex(e['hex'])[54] == kind][occurrence]
        old = event['hex']; frame = bytearray.fromhex(old)
        frame[offset] ^= 1
        frame[56:58] = bytes(2)
        value = p.checksum(frame[22:54] + struct.pack('!I3xB',len(frame)-54,58) + frame[54:])
        frame[56:58] = value.to_bytes(2, 'big'); event['hex'] = frame.hex()
        cases.append((raw.replace(old, event['hex'], 1), mutated, gate))

    flip('TX', 133, 37, 'slaac-rs')
    flip('RX', 134, 81, 'slaac-prefix-lifetimes')  # PIO flags
    flip('RX', 134, 85, 'slaac-prefix-lifetimes')  # valid
    flip('RX', 134, 89, 'slaac-prefix-lifetimes')  # preferred
    flip('TX', 135, 77, 'slaac-dad-exact', 1)
    flip('TX', 128, 37, 'ping6-wire-Echo-tuple')
    start = re.search(r'^SLAAC_START .+$', raw, re.M)[0]
    replace(start, start.replace('charged=176','charged=175'), 'slaac-entropy')
    replace('SLAAC_DAD_ACCEPTED now_ms=', 'DAD_HIDDEN now_ms=', 'slaac-charge-SLAAC_DAD_ACCEPTED')
    replace('dad: Waiting { until: ', 'dad: Waiting { until: 9', 'slaac-accepted-wait')
    replace('data=Activated ', 'data=Inactive ', 'slaac-activation')
    replace('SLAAC_ECHO now_ms=', 'HIDDEN_ECHO now_ms=', 'slaac-echo-generation')
    reply = re.search(r'^PING6_RX .+$', raw, re.M)[0]
    replace(reply, reply.replace('slot: Autonomous, generation: ', 'slot: Autonomous, generation: 9'), 'slaac-rx-binding')
    if mode != 'acquire':
        replace('reason: ValidLifetimeExpired', 'reason: PolicyChanged', 'slaac-retired')
    if mode in ('reacquire', 'prefix'):
        replace('state=CandidateDeprecated(', 'state=CandidatePreferred(', 'slaac-deprecated')
    if mode == 'prefix':
        flip('RX', 134, 61, 'slaac-prefix-lifetimes')
        snapshot = re.findall(r'^SLAAC_RS_ROUTES .+$', raw, re.M)[1]
        replace(snapshot, snapshot.replace('Until(', 'Until(9'), 'prefix-live-default')
        replace(snapshot, snapshot.split('snapshot=')[0]+'snapshot=Enabled { routers: [None, None], prefixes: [None, None, None, None] }', 'prefix-live-default')
        refresh = re.findall(r'^RS_STATE .*?Waiting \{ accepted: 0, .+$', raw, re.M)[1]
        replace(refresh, refresh.replace('charged=176', 'charged=175'), 'prefix-worker-entropy')
        replace(refresh, refresh.replace('retry_at: ', 'retry_at: 9'), 'prefix-fresh-backoff')
    if mode == 'duplicate':
        replace('state=Duplicate(', 'state=CandidatePreferred(', 'slaac-duplicate')
    rejected = []
    for changed, observed, gate in cases:
        try:
            verify(changed, observed, mode)
        except AssertionError as error:
            require(str(error) == gate, 'slaac-wrong-gate:'+gate+':'+str(error))
            rejected.append(gate)
        else:
            raise AssertionError('slaac-control-accepted:'+gate)
    return rejected
