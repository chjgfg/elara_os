"""Replay netd op17 from the original Manager, NIC UART and private Ethernet bytes."""
import copy
import re
import struct
from ipaddress import IPv6Address
import config_ring3_wire as ipv4
import netd_renewal_wire as dhcp
from netd_renewal_wire import checksum, require

MAC = bytes.fromhex('020000000001')
PEER = bytes.fromhex('020000000063')
LINK, ROUTER, PREFIX, GLOBAL, ALL, ROUTERS = [IPv6Address(a).packed for a in
    ('fe80::1', 'fe80::63', '2001:db8:1::', '2001:db8:1::11', 'ff02::1', 'ff02::2')]
FRAME = re.compile(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n')
U64_MAX = 2**64 - 1


def ipv6_frame(raw, ordinal):
    src, dst, body = raw[22:38], raw[38:54], raw[54:]
    require(raw[14:22] == struct.pack('!IHBB', 6 << 28, len(body), 58, 255) and
            checksum(src+dst+struct.pack('!II', len(body), 58)+body) == 0, 'managed ICMPv6 checksum and envelope')
    require(raw[:6] == b'\x33\x33'+dst[-4:] and body[1] == 0, 'managed multicast destination and code')
    if ordinal in (2, 5, 8):
        preferred, valid = (3, 5) if ordinal == 2 else (180, 300)
        require(raw[6:12] == PEER and src == ROUTER and dst == ALL and body[0] == 134 and
                body[4:] == struct.pack('!BBHII', 0, 0, 300, 0, 0)+b'\x01\x01'+PEER+
                struct.pack('!BBBBIII', 3, 4, 64, 0x40, valid, preferred, 0)+PREFIX, 'managed RA router and autonomous lifetimes')
    elif ordinal in (1, 4, 7):
        require(raw[6:12] == MAC and src == LINK and dst == ROUTERS and body[0] == 133 and
                body[4:] == bytes(4)+b'\x01\x01'+MAC, 'managed RS after control DAD')
    else:
        target = GLOBAL if ordinal else LINK
        require(raw[6:12] == MAC and src == bytes(16) and dst == IPv6Address('ff02::1:ff00:0').packed[:13]+target[-3:]
                and body[0] == 135 and body[4:] == bytes(4)+target, 'managed DAD probe target')


def ethernet(output, events, denied):
    frames = FRAME.findall(output)
    count = 0 if denied else 19
    require(len(frames) == len(events) == output.count('EXTERNAL_NIC_') == count and
            all(e['ordinal'] == i and e['direction'] in ('TX', 'RX') and
                e['elapsed_ns'] >= (events[i-1]['elapsed_ns'] if i else 0) for i, e in enumerate(events)), 'managed complete wire roster')
    sizes = []
    for direction in ('TX', 'RX'):
        packets = [h for d, h in frames if d == direction]
        require(packets == [e['hex'] for e in events if e['direction'] == direction], 'managed UART and peer agreement')
        sizes.append(sum(len(bytes.fromhex(h)) for h in packets))
    totals = re.findall(r'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+) dropped=0 irq=(\d+)', output)
    require(len(totals) == 1 and list(map(int, totals[0][:2])) == sizes and (denied or int(totals[0][2]) > 0), 'managed balanced NIC resources and accounting')
    if denied:
        return
    for ordered in (frames, [(e['direction'], e['hex']) for e in events]):
        v6 = [(d, bytes.fromhex(h)) for d, h in ordered if h[24:28] == '86dd']
        require([d for d, _ in v6] == ['TX']+['TX', 'RX', 'TX']*3, 'managed ordered IPv6 exchanges')
        exchange = [(d, h) for d, h in ordered if h[24:28] != '86dd']
        v4 = ''.join('EXTERNAL_NIC_'+d+' hex='+h+'\n' for d, h in exchange[:5])
        require(ipv4._exchange(v4) == dict(xid=0x454c0001, duration_seconds=40, renew_seconds=25, rebind_seconds=35,
                dhcp_frames=4, probe_frames=1, frames=5), 'managed single DORA and ARP')
        renewal(exchange[5:])
    for i, (_, packet) in enumerate(v6):
        ipv6_frame(packet, i)


def renewal(frames):
    require([d for d, _ in frames] == ['TX', 'RX', 'TX', 'RX'], 'managed ordered T1')
    arp, reply, request, ack = [bytes.fromhex(h) for _, h in frames]
    header = bytes.fromhex('080600010800060400')
    server, address = dhcp.SERVER1, dhcp.ADDRESS
    require(arp == b'\xff'*6+MAC+header+b'\x01'+MAC+address+bytes(6)+server+bytes(18) and
            reply == MAC+PEER+header+b'\x02'+PEER+server+MAC+address+bytes(18), 'managed exact T1 ARP')
    first, second = dhcp.packet(request), dhcp.packet(ack)
    tx, rx = dhcp.dhcp(first['payload'], 'TX'), dhcp.dhcp(second['payload'], 'RX')
    require(request[:12] == PEER+MAC and ack[:12] == b'\xff'*6+PEER and first['source'] == tx['ciaddr'] == address == rx['yiaddr'] and
            first['target'] == second['source'] == rx['options'][54] == server and second['target'] == dhcp.BROADCAST and
            (first['first'], first['second'], second['first'], second['second']) == (68, 67, 67, 68) and
            tx['kind'] == 3 and rx['kind'] == 5 and tx['xid'] == rx['xid'] == 0x454c0002 and not {50, 54}.intersection(tx['options']) and
            [int.from_bytes(rx['options'][n], 'big') for n in (51,58,59)] == [40,25,35], 'managed unicast renewal and exact ACK')


def numbers(pattern, data):
    return [tuple(map(int, item.groups())) for item in re.finditer(pattern, data, re.M)]


def activation(records, init_pid, init_slot, namespace, abi, stop):
    tx = numbers(r'^NETD_IPV6_TX kind=(\d+) tick=(\d+) charged=(\d+) worker=IoOwner { pid: Pid\((\d+)\), task: TaskKey { namespace: (\d+), slot: (\d+), generation: (\d+) } }$', records)
    require(len(tx) == records.count('NETD_IPV6_TX') == 7 and len({t[3:] for t in tx}) == 1 and
            tx[0][3:6] == (init_pid, namespace, init_slot) and tx[0][-1] > 0 and
            [(t[0], t[2]) for t in tx] == [(135, 78)]+[(133, 70), (135, 78)]*3, 'managed init worker and accepted charges')
    ticks = [row[1]*10 for row in tx]
    require(ticks == sorted(ticks) and abi[0] <= ticks[0] < ticks[4] < stop[0] <= abi[1] <= ticks[5] < ticks[6] < stop[1], 'managed wire belongs to live requests')
    steps = [(int(t)*10, value) for t, value in re.findall(r'^NETD_IPV6_STEP tick=(\d+) result=Ok\((.*)\)$', records, re.M)]
    require(len(steps) == records.count('NETD_IPV6_STEP') and all(a[0] <= b[0] for a, b in zip(steps, steps[1:])), 'managed original clock and successful steps')
    require(all(('charged: 176, completed: 56, reads: 1' in v or 'charged: 0, completed: 0, reads: 0' in v)
                and 'Failed' not in v for _, v in steps if 'Report {' in v), 'managed draw settlement')
    timers = numbers(r'NeighborTimers\(Report { outcome: Installed { timers: Timers { reachable_ms: (\d+), retransmit_ms: 1000, sampling: Sampled { parameters: Parameters { base_ms: 30000, retransmit_ms: 1000 }, sampled_at: (\d+), refresh_at: (\d+) } }, identity: Identity { instance: (\d+), generation: (\d+), object: (\d+) }, virtualized: true }, charged: 176, completed: 56, reads: 1 }\)', records)
    require(len(timers) == 1 and 15000 <= timers[0][0] <= 45000 and abi[0] <= timers[0][1] <= ticks[0] and
            timers[0][2] == timers[0][1]+7200000 and [timers[0][3:]] == numbers(
                r'ENTROPY_SOURCE source=rdseed quality=hardware-seed supported=true virtualized=true instance=(\d+) generation=(\d+) object=(\d+)', records), 'managed original ERS1 and sampled NUD timers')
    policies = numbers(r'^NETD_IPV6_STEP tick=(\d+) result=Ok\(Policy\(Report { outcome: SlaacStarted { initial_delay_ms: (\d+) }, charged: 176, completed: 56, reads: 1 }\)\)$', records)
    require(len(policies) == 2 and all(delay <= 1000 for _, delay in policies) and
            abi[1] <= policies[1][0]*10 <= ticks[5], 'managed control DAD and paid policy draws')
    # ProbeSubmitted becomes Waiting at the next poll, not at TX acceptance.
    wait = [(now, v) for now, v in steps if v.startswith('ControlDad(Waiting')]
    require(len(wait) == 1 and ticks[0] <= wait[0][0] and wait[0][0]+1000 <= policies[0][0]*10 <= ticks[1] and
            wait[0][1] == 'ControlDad(Waiting { until: '+str(wait[0][0]+1000)+' })', 'managed control DAD clock')
    active = []
    for i in range(3):
        rs, dad = ticks[1+i*2:3+i*2]
        identity = 'slot: Autonomous, generation: '+str(i+1)+', address: Ipv6('+str(list(GLOBAL))+')'
        epoch = [(now, v) for now, v in steps if identity in v]
        lifetimes = {entry for _, v in epoch for entry in numbers(r'preferred: Until\((\d+)\), valid: Until\((\d+)\)', v)}
        require(len(lifetimes) == 1, 'managed consistent lifetime records')
        preferred, valid = lifetimes.pop()
        received = preferred - (3000 if not i else 180000)
        require(rs <= received <= dad and valid-received == (5000 if not i else 300000) and
                all('prefix: Ipv6('+str(list(PREFIX))+')' in v and 'RouterReceived { accepted: 1 }' in v
                    for _, v in epoch if 'Until(' in v), 'managed candidate prefix and deadlines')
        delay = policies[int(i == 2)][1]
        wait = [(now, v) for now, v in epoch if 'dad: Waiting' in v]
        require(any('dad: ProbeQueued' in v and received+delay <= now <= dad for now, v in epoch) and
                len(wait) == 1 and wait[0][0] >= dad and 'dad: Waiting { until: '+str(wait[0][0]+1000)+' }' in wait[0][1],
                'managed candidate accepted DAD deadline')
        changes = [now for now, v in epoch if 'data: Activated' in v and 'state: CandidatePreferred(' in v]
        require(len(changes) == 1 and wait[0][0]+1000 <= changes[0] < min(stop[int(i == 2)], preferred) and
                any('data: Retained' in v and now >= changes[0] for now, v in epoch), 'managed activation follows DAD')
        active.append(changes[0])
        if not i:
            require(any('state: CandidateDeprecated(' in v and 'data: Retained' in v and preferred <= now < valid for now, v in epoch)
                    and any('reason: ValidLifetimeExpired' in v and 'data: Inactive' in v and valid <= now <= ticks[3] for now, v in epoch)
                    and ticks[3] < received+300000, 'managed preferred valid expiry and rediscovery')
        if i == 1:
            require(any('reason: PolicyChanged' in v and 'data: Inactive' in v and abi[1] <= now <= ticks[5] for now, v in epoch), 'managed old epoch retired on restart')
    require(records.count('data: Activated') == 3, 'managed exactly three activations')
    return active


def verify(guest, denied, commands, scenarios):
    run = guest['run']; output = run['output']
    require(run['exit'] == 33 and not guest['errors'] and 'FAIL ' not in output and 'SERVICE_INIT_FAIL' not in output and
            re.findall(r'^PASS (\S+)', output, re.M) == scenarios, 'managed original pre-init roster and exit')
    for marker in ('ELARA_USER_BOOT', 'SMP_ONLINE cpus=2', 'DATA_CREATED', 'SERVICE_BOOT_EPOCH 1',
                   'SERVICE_INIT_RING3_RUNNING', 'SERVICE_RESOURCES_BALANCED', 'SERVICE_INIT_COMPLETE',
                   'EXTERNAL_DMA_RECLAIM pages=3', 'USER_ACCEPTANCE_OK'):
        require(output.count(marker+'\n') == 1, 'managed boot markers and DMA reclaim')
    require(len(numbers(r'^SERVICE_ACCEPTANCE_OK tasks=0 pages=([1-9]\d*) fd=0 ipc=0 device=0 timers=0$', output)) == 1,
            'managed final service resources')
    ethernet(output, guest['events'], denied)
    # User init writes a token at a time. Only remove complete kernel records.
    records = ''.join(re.findall(r'(?:NETD_|ENTROPY_SOURCE )[^\n]+\n', output))
    init = re.sub(r'(?:NETD_|EXTERNAL_NIC_)[^\n]+\n', '', output)
    require(re.findall(r'^SERVICE_COMMAND (.+)$', init, re.M) == [' '.join(s.split()[:2]) for s in commands.splitlines()],
            'managed exact init operations')
    [(owner, slot)] = numbers(r'^SERVICE_INIT_BOUND pid=(\d+) task=(\d+)$', init)
    lives = 1 if denied else 2
    generations = [2**32+i+1 for i in range(lives)]
    granted = numbers(r'^NETD_GRANT pid=(\d+) slot=(\d+) task_generation=(\d+) runtime=(\d+) generation=(\d+) dhcp_only='+str(denied).lower()+'$', records)
    pids = [g[0] for g in granted]
    require(len(granted) == records.count('NETD_GRANT ') == lives and [g[4] for g in granted] == generations and
            owner not in pids and len(set(pids)) == len({g[1:4] for g in granted}) == lives and
            len({g[3] for g in granted}) == 1 and all(g[2] and g[3] for g in granted), 'managed unique original TaskKeys and generations')
    require(numbers(r'^NETD_IPV6_GRANT pid=(\d+) generation=(\d+) enabled='+str(not denied).lower()+' query=false$', records)
            == list(zip(pids, generations)) and records.count('NETD_IPV6_GRANT ') == lives,
            'managed grant bound to actual netd without query')
    require(numbers(r'^NETD_IPV6_REVOKED pid=(\d+) router=disabled$', records) == [(p,) for p in pids] and
            all(records.index(f'NETD_IPV6_GRANT pid={p} ') < records.index(f'NETD_IPV6_REVOKED pid={p} ') <
                (records.index(f'NETD_IPV6_GRANT pid={pids[i+1]} ') if i+1 < lives else len(records)) for i, p in enumerate(pids)),
            'managed old grant and router revoked before replacement')
    results = numbers(r'^NETD_IPV6_ABI pid=(\d+) tick=(\d+) result=(-?\d+) charged=(\d+) completed=(\d+)$', records)
    require(len(results) == records.count('NETD_IPV6_ABI ') == lives and [row[0] for row in results] == pids and
            all(row[2:] == ((-13, 256, 0) if denied else (256, 256, 256)) for row in results), 'managed real op17 result and charge')
    states = [(name, *map(int, fields)) for name, *fields in re.findall(
        r'^NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)$', records, re.M)]
    require(len(states) == records.count('NETD_SUPERVISION ') and all(a[2] <= b[2] for a, b in zip(states, states[1:])), 'managed state clock')
    starts = [s for s in states if s[0] == 'Starting']
    require([s[1] for s in starts] == generations and all(s[2] <= results[i][1] < s[3] == s[2]+200 and s[4] == i
            for i, s in enumerate(starts)), 'managed admission inside actual start window')
    backoff = [s for s in states if s[0] == 'Backoff']
    require([s[3]-s[2] for s in backoff] == ([] if denied else [20]) and all(
        s[1] == generations[i] and s[4] == i+1 and starts[i+1][2] >= s[3] for i, s in enumerate(backoff)), 'managed exact restart backoff')
    statuses = numbers(r'^SERVICE_STATUS netd phase=(\d+) generation=(\d+) pid=(\d+) task=(\d+) restarts=(\d+) deadline=(\d+) exit=(\d+) failure=(\d+) owner=(\d+) cause=(\d+)$', init)
    summary = dict(grants=0 if denied else lives, denials=lives if denied else 0, wire_frames=len(guest['events']),
                   backoff_ticks=[s[3]-s[2] for s in backoff], netd_pids=pids, op17_charged=256*lives, op17_completed=0 if denied else 512)
    if denied:
        require('NETD_LEASE ' not in records and 'NETD_POLICY ' not in records and 'NETD_IPV6_TX ' not in records and
                [s[0] for s in states] == ['Dormant','Queued','Starting','Stopping','Failed','Stopped'] and states[-2][-1] == 105 and 'SERVICE_FAILURE_EXPLAINED' in init and
                all(s == 'Ok(Idle)' for s in re.findall(r'NETD_IPV6_STEP tick=\d+ result=(.*)', records)) and
                len(statuses) == 1 and statuses[0][:9] == (8, generations[-1], 0, U64_MAX, 0, 0, 79, 105, owner), 'managed denied never ready and exits 79')
        return summary
    require([s[0] for s in states] == ['Dormant','Queued','Starting','Ready','Stopping','Backoff','Starting','Ready','Stopping','Stopped']
            and all(s[-1] == 0 for s in states), 'managed full Manager lifecycle')
    require(numbers(r'^NETD_POLICY generation=(\d+) delay=0 retry=4000 attempts=4 probe=1000 decline=10000 metric=100$', records)
            == [(generation,) for generation in generations], 'managed policy on each live root')
    ready, stopped = [[s for s in states if s[0] == name] for name in ('Ready', 'Stopping')]
    require(all(r[1] == stopped[i][1] == generations[i] and results[i][1] <= r[2] < starts[i][3] and
                stopped[i][2] >= r[2]+[1600,1200][i] for i, r in enumerate(ready)), 'managed two live service intervals')
    require([s[:9] for s in statuses] == [(3, generations[i], pids[i], granted[i][1], i, 0, [U64_MAX, 0x300000009][i], 0, owner)
                for i in range(2)]+[(7, generations[1], 0, U64_MAX, 1, 0, 0x30000000f, 0, owner)] and
            numbers(r'^SERVICE_TASK_ID runtime=(\d+) slot=(\d+) generation=(\d+)$', init) ==
                [(g[3], g[1], g[2]) for g in granted]+[(0, U64_MAX, 0)], 'managed init observes actual tasks fault restart and stop')
    leases = numbers(r'^NETD_LEASE generation=(\d+) pid=(\d+) xid=(\d+) obtained=(\d+) address=10\.0\.2\.15 tick=(\d+)$', records)
    require(len(leases) == records.count('NETD_LEASE ') == 3 and leases[0][3] == leases[1][3] > 0 and
            all(row[:3] == (generations[i], pids[i], 0x454c0001) and ready[i][2] <= row[4] < stopped[i][2]
                and row[3] <= row[4]*10 < row[3]+25000 for i, row in enumerate(leases[:2])), 'managed original DHCP lease retained')
    require(leases[2][:3] == (generations[1], pids[1], 0x454c0002) and
            25000 <= leases[2][3]-leases[0][3] < 35000 and leases[2][3] <= leases[2][4]*10 < stopped[1][2]*10, 'managed applied T1 lease')
    active = activation(records, owner, slot, granted[0][3], [r[1]*10 for r in results], [s[2]*10 for s in stopped])
    return dict(summary, activated_ms=active, lease_obtained_ms=leases[0][3], renewed_ms=leases[2][3], xid=leases[0][2], dad=4, rs=3, ra=3)


def controls(guest, denied, commands, scenarios):
    cases = []
    output = guest['run']['output']
    def change(old, new, reason):
        sample = copy.deepcopy(guest)
        require(old in output, 'managed control input '+reason)
        sample['run']['output'] = output.replace(old, new, 1)
        cases.append((sample, reason))
    change('PASS unified_boot_pool', 'OMIT unified_boot_pool', 'managed original pre-init roster and exit')
    change('EXTERNAL_DMA_RECLAIM pages=3', 'EXTERNAL_DMA_RECLAIM pages=2', 'managed boot markers and DMA reclaim')
    change('SERVICE_COMMAND ', 'OMITTED_COMMAND ', 'managed exact init operations')
    change('charged=256 completed=', 'charged=255 completed=', 'managed real op17 result and charge')
    change('router=disabled', 'router=enabled', 'managed old grant and router revoked before replacement')
    change('query=false', 'query=true', 'managed grant bound to actual netd without query')
    if denied:
        change('exit=79', 'exit=0', 'managed denied never ready and exits 79')
        change('result=-13 charged=', 'result=256 charged=', 'managed real op17 result and charge')
        sample = copy.deepcopy(guest); sample['events'].append({})
        cases.append((sample, 'managed complete wire roster'))
    else:
        change('generation=4294967298 dhcp_only=', 'generation=4294967297 dhcp_only=', 'managed unique original TaskKeys and generations')
        change('charged=78 worker=', 'charged=77 worker=', 'managed init worker and accepted charges')
        change('charged: 176, completed: 56', 'charged: 176, completed: 0', 'managed draw settlement')
        change('state: CandidateDeprecated(', 'state: CandidatePreferred(', 'managed preferred valid expiry and rediscovery')
        change('data: Activated', 'data: Inactive', 'managed activation follows DAD')
        change('exit=12884901897', 'exit=0', 'managed init observes actual tasks fault restart and stop')
        change('xid=1162608641', 'xid=1162608642', 'managed original DHCP lease retained')
        change('xid=1162608642', 'xid=1162608641', 'managed applied T1 lease')
        lifetime = re.search(r'valid: Until\((\d+)\)', output)
        change(lifetime[0], 'valid: Until(0)', 'managed consistent lifetime records')
        old = re.search(r'phase=Backoff .*?deadline=\d+', output)[0]
        change(old, old.rsplit('=', 1)[0]+'=0', 'managed exact restart backoff')
        for both in (False, True):
            sample = copy.deepcopy(guest)
            event = next(e for e in sample['events'] if e['hex'][24:28] == '86dd' and e['direction'] == 'RX')
            old = event['hex']; packet = bytearray.fromhex(old); packet[62] ^= 1; event['hex'] = packet.hex()
            if both: sample['run']['output'] = output.replace(old, event['hex'], 1)
            cases.append((sample, 'managed ICMPv6 checksum and envelope' if both else 'managed UART and peer agreement'))
    for changed, reason in cases:
        try:
            verify(changed, denied, commands, scenarios)
        except AssertionError as err:
            require(str(err) == reason, 'managed wrong rejection: '+str(err)+' for '+reason)
        else:
            raise AssertionError('managed accepted invalid case: '+reason)
    return len(cases)
