"""Read-only NUD replay, independent of the peer and guest state transitions."""
from __future__ import annotations
import re
import copy
import ping6_wire as p

require = p.require


def sampled(raw):
    found = re.findall(r'^NUD_TIMERS installed=true reachable_ms=(\d+) retransmit_ms=1000 now_ms=(\d+) instance=(\d+) generation=(\d+) object=(\d+) virtualized=true charged=(\d+) completed=(\d+) reads=(\d+) original_worker=true$', raw, re.M)
    require(len(found) == 1 and 'NUD_TIMERS installed=false' not in raw, 'nud-wire-one-sample')
    reachable, now, instance, generation, obj, charged, completed, reads = map(int, found[0])
    require(15000 <= reachable <= 45000 and 1 <= reads <= 4
            and charged == 176 * reads and completed == 56 * reads, 'nud-wire-sample-charge')
    source = re.findall(r'^ENTROPY_SOURCE source=rdseed quality=hardware-seed supported=true virtualized=true instance=(\d+) generation=(\d+) object=(\d+)$', raw, re.M)
    require(source == [(str(instance), str(generation), str(obj))], 'nud-wire-original-source')
    return dict(reachable_ms=reachable, sampled_at=now, reads=reads)


def ordered(raw, events):
    require([e['ordinal'] for e in events] == list(range(len(events)))
            and all(set(e) == {'ordinal', 'direction', 'elapsed_ns', 'hex'}
                    and e['direction'] in ('TX', 'RX') and type(e['elapsed_ns']) is int
                    and e['elapsed_ns'] >= 0 for e in events)
            and all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(events, events[1:])),
            'nud-wire-bounded-ordered-backend')
    logged = list(re.finditer(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$', raw, re.M))
    require(len(logged) == raw.count('EXTERNAL_NIC_TX hex=') + raw.count('EXTERNAL_NIC_RX hex=')
            and [(m[1], m[2]) for m in logged] == [(e['direction'], e['hex']) for e in events],
            'nud-wire-complete-ordered-uart-bijection')
    return logged


def frames(raw, events):
    logged = ordered(raw, events)
    rows, all_frames = [], {'TX': [], 'RX': []}
    for match, event in zip(logged, events):
        frame = bytes.fromhex(event['hex']); direction = event['direction']
        all_frames[direction].append(frame)
        if frame[12:14] != bytes.fromhex('86dd'):
            continue
        packet = p.ipv6(frame, direction); body = packet['body']
        kind = 'echo' if body[0] in (128, 129) else 'nd'
        if kind == 'echo':
            item = p.echo(packet)
            require(item['payload'] == p.PAYLOAD, 'nud-wire-unchanged-Echo-payload')
        else:
            require(packet['hop'] == 255 and len(body) in (24, 32), 'nud-wire-ND-hop-size')
            if direction == 'RX':
                require(len(body) == 32 and frame[:12] == p.MAC + p.PEER
                        and packet['source'] == p.TARGET and packet['target'] == p.LOCAL
                        and body[:2] == bytes((136, 0)) and body[4:] ==
                        bytes((0x60, 0, 0, 0)) + p.TARGET + bytes((2, 1)) + p.PEER,
                        'nud-wire-solicited-override-NA')
                kind = 'na'
            else:
                require(frame[6:12] == p.MAC and body[0] == 135 and body[4:8] == bytes(4),
                        'nud-wire-NS-fields')
                subject = body[8:24]
                if packet['source'] == bytes(16):
                    require(subject == p.LOCAL and len(body) == 24, 'nud-wire-DAD-no-option')
                    kind = 'dad'
                else:
                    require(packet['source'] == p.LOCAL and subject == p.TARGET
                            and body[24:] == bytes((1, 1)) + p.MAC, 'nud-wire-NS-local-target')
                    kind = 'unicast' if frame[:6] == p.PEER else 'multicast'
                if kind == 'unicast':
                    require(packet['target'] == p.TARGET, 'nud-wire-genuine-unicast-target')
                else:
                    require(packet['target'] == bytes.fromhex('ff0200000000000000000001ff') + subject[-3:]
                            and frame[:6] == bytes.fromhex('3333ff') + subject[-3:],
                            'nud-wire-solicited-node-multicast')
        rows.append(dict(kind=kind, direction=direction, packet=packet, position=match.start(), ordinal=event['ordinal']))
    p.baseline_guard(raw, all_frames)
    return rows


def owners(raw, tx, rx, *, local=p.LOCAL):
    sends = re.findall(r'^PING6_TX bytes=(\d+) object=(\d+) owner=(' + p.OWNER + r') worker=(' + p.OWNER + r')$', raw, re.M)
    receives = re.findall(r'^PING6_RX bytes=(\d+) owner=(' + p.OWNER + r') worker=(' + p.OWNER + r') attr=(.*?) result=(.*?)$', raw, re.M)
    require(len(sends) == len(receives) == 4, 'nud-wire-four-owner-callbacks')
    for request, response, send, receive in zip(tx, rx, sends, receives):
        a, b = p.echo(request['packet'], local=local), p.echo(response['packet'], local=local)
        require(a['identifier'] == b['identifier'] and request['ordinal'] < response['ordinal']
                and send[0] == receive[0] == '80' and int(send[1]) > 0
                and send[2] == receive[1] and send[7] == receive[6] and send[2] != send[7]
                and all(int(send[i]) > 0 for i in (3, 4, 6, 8, 9, 11))
                and receive[11].startswith('Echo6 { object: ' + send[1] + ',')
                and ('identifier: ' + str(a['identifier']) + ', sequence: 1,') in receive[11]
                and 'owner: ' + send[2] in receive[11] and receive[12].startswith('Processed {')
                and 'charged: 80' in receive[12], 'nud-wire-original-owner-charge')
    require(len({p.echo(row['packet'], local=local)['identifier'] for row in tx}) == 4
            and re.findall(r'^PING6_PROBE_DONE requests=(\d+) replies=(\d+) original_runtime=true$', raw, re.M)
            == [('4', '4')], 'nud-wire-four-independent-completed-requests')


def verify(raw, events, mode):
    require(mode in ('confirm', 'fail'), 'nud-wire-mode')
    sample = sampled(raw); p.command_guard(raw, 'allowed')
    for index in (1, 2, 3):
        begin, end = 'NUD_WAIT_'+str(index)+'_BEGIN\n', 'NUD_WAIT_'+str(index)+'_END\n'
        require(raw.count(begin) == raw.count(end) == 1, 'nud-wire-real-sleep-roster')
        part = raw.split(begin, 1)[1].split(end, 1)[0]
        require(re.findall(r'^[0-9]+$', part, re.M) == ['0'] and 'JOB_WAIT_READY\n' in part,
                'nud-wire-real-sleep-completed')
    rows = frames(raw, events)
    def select(kind, direction='TX'):
        return [r for r in rows if r['kind'] == kind and r['direction'] == direction]
    dad, multicast, unicast, na = select('dad'), select('multicast'), select('unicast'), select('na', 'RX')
    tx, rx = select('echo'), select('echo', 'RX'); owners(raw, tx, rx)
    require(len(dad) == 1 and len(multicast) == (1 if mode == 'confirm' else 2)
            and len(unicast) == (1 if mode == 'confirm' else 3) and len(na) == 2, 'nud-wire-exact-ND-roster')
    require(dad[0]['ordinal'] < multicast[0]['ordinal'] < na[0]['ordinal'] < tx[0]['ordinal']
            < tx[1]['ordinal'] < unicast[0]['ordinal'], 'nud-wire-initial-resolution-passive-stale-delay')
    dad_wait = list(re.finditer(r'^PING6_DAD state=Waiting \{ until: (\d+) \} now_ms=(\d+)$', raw, re.M))
    preferred = list(re.finditer(r'^PING6_DAD state=Preferred now_ms=(\d+)$', raw, re.M))
    require(len(dad_wait) == len(preferred) == 1
            and int(dad_wait[0][1]) == int(dad_wait[0][2]) + 1000
            and int(preferred[0][1]) >= int(dad_wait[0][1])
            and dad[0]['position'] < dad_wait[0].start() < preferred[0].start() < multicast[0]['position'],
            'nud-wire-original-full-DAD-wait')
    state = list(re.finditer(r'^NUD_NEIGHBOR now_ms=(\d+) snapshot=(.*)$', raw, re.M))
    require(state and all(int(a[1]) <= int(b[1]) for a, b in zip(state, state[1:])), 'nud-wire-monotonic-neighbor-observation')
    reachable = [m for m in state if 'state: Reachable { until:' in m[2]]
    stale = [m for m in state if 'state: Stale' in m[2]]
    delay = [m for m in state if 'state: Delay { until:' in m[2]]
    require(len(reachable) == 2 and len(stale) == len(delay) == 1, 'nud-wire-observed-lifecycle-roster')
    until = int(re.search(r'Reachable \{ until: (\d+)', reachable[0][2])[1])
    require(0 <= int(reachable[0][1]) + sample['reachable_ms'] - until <= 100
            and int(stale[0][1]) >= until and reachable[0].start() < stale[0].start() < delay[0].start(),
            'nud-wire-sampled-expiry-no-Echo-confirmation')
    delay_until = int(re.search(r'Delay \{ until: (\d+)', delay[0][2])[1])
    require(0 <= int(delay[0][1]) + 5000 - delay_until <= 100
            and delay[0].start() < unicast[0]['position'], 'nud-wire-full-five-second-delay')
    waiting = [m for m in state if 'state: Probe {' in m[2] and 'Waiting' in m[2]]
    queued = [m for m in state if 'state: Probe {' in m[2] and 'phase: Queued' in m[2]]
    require([int(re.search(r'accepted: (\d+)', m[2])[1]) for m in waiting] == list(range(1, len(unicast) + 1)),
            'nud-wire-exact-Accepted-probe-count')
    require(len(queued) == len(unicast) and [int(re.search(r'accepted: (\d+)', m[2])[1]) for m in queued]
            == list(range(len(unicast))), 'nud-wire-queue-is-not-Accepted')
    previous_retry = delay_until
    for packet, observation, enqueue in zip(unicast, waiting, queued):
        now = int(observation[1]); retry = int(re.search(r'retry_at: (\d+)', observation[2])[1])
        require(int(enqueue[1]) >= previous_retry and now >= int(enqueue[1]) and retry == now + 1000
                and enqueue.start() < packet['position'] < observation.start(),
                'nud-wire-Accepted-full-retransmit-interval')
        previous_retry = retry
    if mode == 'confirm':
        require(unicast[0]['ordinal'] < na[1]['ordinal'] < tx[2]['ordinal']
                and unicast[0]['position'] < reachable[1].start() < tx[2]['position'],
                'nud-wire-unicast-NA-confirms-cache')
    else:
        absent = [m for m in state if m[2] == 'Absent' and m.start() > waiting[-1].start()]
        require(len(absent) == 1 and int(absent[0][1]) >= previous_retry
                # Data remains usable throughout PROBE, including the final
                # accepted probe's full wait. Shell scheduling need not place
                # the send before that last NS. Prove its actual live state.
                and unicast[0]['ordinal'] < tx[2]['ordinal']
                and delay[0].start() < tx[2]['position'] < absent[0].start()
                and 'state: Probe {' in [m for m in state if m.start() < tx[2]['position']][-1][2]
                and waiting[-1].start() < absent[0].start() < multicast[1]['position']
                and unicast[-1]['ordinal'] < multicast[1]['ordinal'] < na[1]['ordinal'] < tx[3]['ordinal'],
                'nud-wire-data-survives-PROBE-final-wait-new-resolution')
    return dict(mode=mode, sample=sample, DAD=1, multicast_NS=len(multicast), unicast_NS=len(unicast),
                NA=2, Echo=4, DNS=4, lifecycle_observations=len(state), original_owner=True, full_nud=False)


def controls(raw, events, mode):
    """Every mutation must fail its designated semantic gate, not an exception."""
    verify(raw, events, mode)
    def replace(old, new):
        require(old in raw and old != new, 'nud-wire-control-effective')
        return raw.replace(old, new, 1)
    source = re.search(r'^NUD_TIMERS installed=true .*$', raw, re.M)[0]
    charged = re.search(r'charged=(\d+)', source)[0]
    cases = [
        ('source-identity', replace(source, re.sub(r'object=\d+', 'object=0', source)), events, 'nud-wire-original-source'),
        ('sample-charge', replace(source, source.replace(charged, 'charged=0')), events, 'nud-wire-sample-charge'),
        ('read-owner', replace('PING6_RX bytes=80', 'PING6_RX bytes=18'), events, 'nud-wire-original-owner-charge'),
        ('command-status', p.status_control(raw, 'COMMAND_0', 0, 28), events, 'ping6-wire-exact-command-status'),
        ('Accepted-count', replace('accepted: 1, phase: Waiting', 'accepted: 0, phase: Waiting'), events, 'nud-wire-exact-Accepted-probe-count'),
        ('queue-not-Accepted', replace('accepted: 0, phase: Queued', 'accepted: 1, phase: Queued'), events, 'nud-wire-queue-is-not-Accepted'),
        ('passive-stale', replace('state: Stale,', 'state: Hidden,'), events, 'nud-wire-observed-lifecycle-roster'),
        ('full-sleep', replace('NUD_WAIT_1_BEGIN\n', 'NUD_WAIT_1_HIDDEN\n'), events, 'nud-wire-real-sleep-roster'),
    ]
    changed = copy.deepcopy(events); changed[0]['hex'] = changed[0]['hex'][:-2] + 'ff'
    cases.append(('backend-uart', raw, changed, 'nud-wire-complete-ordered-uart-bijection'))
    if mode == 'fail':
        absent = list(re.finditer(r'^NUD_NEIGHBOR now_ms=\d+ snapshot=Absent\n', raw, re.M))[-1][0]
        cases.append(('final-wait-retirement', replace(absent, ''), events,
                      'nud-wire-data-survives-PROBE-final-wait-new-resolution'))
    rejected = []
    for name, text, observed, gate in cases:
        try: verify(text, observed, mode)
        except AssertionError as error:
            require(str(error) == gate, 'nud-wire-control-wrong-gate:'+name+':'+str(error))
            rejected.append(dict(name=name, gate=gate))
        else: raise AssertionError('nud-wire-control-accepted:'+name)
    return rejected
