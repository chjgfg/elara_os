"""Independent Ethernet/IPv6/TCP and original-reader cost evidence oracle."""
from __future__ import annotations
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import nic_acceptance as n
import tcp6_ring3_wire as previous

TX = r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$'
RX = r'^TCP6_RX_WIRE index=([01]) hex=([0-9a-f]+)$'
RECORD = (r'^TCP6_RX_FRAME index=([01]) bytes=(\d+) charged=(\d+) '
          r'kind=(data|ack|control) class=(creator|inherited|control) '
          r'task=(\d+) creator=(\d+) reader=(\d+)$')
CHARGE = (r'^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) '
          r'task=(\d+) charged=(\d+) detail=(.+)$')
POLL = (r'^TCP6_RX_POLL index=([01]) received=(\d+) pending=(\d+) '
        r'established=([01]) local_fin=([01]) peer_fin=([01])$')
FIN_TX = r'^TCP6_RX_FIN_TX index=([01]) seq=(\d+) ack=(\d+)$'
OWNER = (r'IoOwner \{ pid: Pid\((\d+)\), task: TaskKey \{ namespace: (\d+), '
         r'slot: (\d+), generation: (\d+) \} \}')


def tx_identities(out):
    """Pair actual accepted TX with its returned typed charge before any RX claim."""
    frames = list(re.finditer(TX, out, re.M))
    charges = list(re.finditer(CHARGE, out, re.M))
    n.require(frames and len(frames) == len(charges), 'TCP6 each accepted TX has exactly one real charge')
    result, creators, by_slot = [], [None, None], {}
    for offset, (frame, charge) in enumerate(zip(frames, charges)):
        side, raw = int(frame[1]), bytes.fromhex(frame[2])
        index, category, task, charged, detail = charge.groups()
        task = int(task)
        n.require(frame.end() < charge.start()
                  and (offset+1 == len(frames) or charge.end() < frames[offset+1].start())
                  and int(index) == side and int(charged) == len(raw),
                  'TCP6 exact ordered TX charge, interface and bytes')
        owner = re.search(r'owner: '+OWNER+r' \}$', detail)
        n.require(owner is not None and detail.startswith(category.title()+' {'),
                  'TCP6 TX typed returned owner and class')
        identity = tuple(map(int, owner.groups()))
        n.require(identity[2] == task and 0 <= task < 16 and all(identity[i] > 0 for i in [0, 1, 3]),
                  'TCP6 TX printed task equals full original IoOwner')
        n.require(task not in by_slot or by_slot[task] == identity, 'TCP6 stable full original TX task identity')
        by_slot[task] = identity
        if category == 'control':
            n.require(re.fullmatch(r'Control \{ reason: .+, owner: '+OWNER+r' \}', detail),
                      'TCP6 TX explicit typed control reason')
            n.require(creators[side] in [None, identity], 'TCP6 stable side original worker identity')
            creators[side] = identity
            kind, object_id = None, None
        else:
            typed = re.fullmatch(category.title()+r' \{ object: (\d+), kind: (Stream|Listener), owner: '+OWNER+r' \}', detail)
            n.require(typed is not None and int(typed[1]) > 0, 'TCP6 TX exact original stream or listener description')
            object_id, kind = int(typed[1]), typed[2]
        result.append(dict(side=side, frame=raw, at=frame.start(), end=charge.end(),
                           category=category, task=task, owner=identity, kind=kind, object=object_id))
    n.require(all(owner is not None for owner in creators) and creators[0] != creators[1]
              and creators[0][2] != creators[1][2], 'TCP6 two independently witnessed original creator tasks')
    inherited, stream_objects = set(), [set(), set()]
    for record in result:
        side, raw, category = record['side'], record['frame'], record['category']
        n.require(len(raw) >= 74 and raw[12:14] == b'\x86\xdd', 'TCP6 bounded actual TX identity frame')
        if category == 'creator':
            n.require(record['owner'] == creators[side], 'TCP6 TX creator equals original side owner')
        elif category == 'inherited':
            n.require(side == 0 and record['owner'] not in creators
                      and record['task'] not in [owner[2] for owner in creators],
                      'TCP6 TX inherited child differs from both original creators')
            inherited.add(record['owner'])
        if raw[20] == 58:
            n.require(category == 'control', 'TCP6 ND TX uses independently witnessed original control owner')
        elif raw[20] == 6:
            header = (raw[66] >> 4)*4
            payload = len(raw)-54-header
            if payload > 0:
                n.require(category == ('inherited' if side == 0 else 'creator') and record['kind'] == 'Stream',
                          'TCP6 real request/reply TX uses exact original readable writer')
                stream_objects[side].add(record['object'])
        else:
            raise AssertionError('TCP6 TX exact IPv6 protocol')
    n.require(len(inherited) == 1 and all(len(objects) == 1 for objects in stream_objects)
              and stream_objects[0].isdisjoint(stream_objects[1]),
              'TCP6 actual child and two distinct stable stream TX descriptions')
    return result, creators


def stages_and_readers(out, transmissions, creators):
    """Replay each actual transport poll from prior raw FIFO, not RX class labels."""
    def packet(raw):
        if raw[20] != 6:
            return None
        return dict(seq=struct.unpack_from('!I', raw, 58)[0],
                    ack=struct.unpack_from('!I', raw, 62)[0],
                    flags=struct.unpack_from('!H', raw, 66)[0] & 511,
                    payload=len(raw)-54-(raw[66] >> 4)*4)

    incoming, records = list(re.finditer(RX, out, re.M)), list(re.finditer(RECORD, out, re.M))
    n.require(len(incoming) == len(records), 'TCP6 complete ordered RX identity records')
    events = []
    for tx in transmissions:
        events += [(tx['at'], 'tx', tx), (tx['end'], 'charge', tx)]
    for offset, (raw, record) in enumerate(zip(incoming, records)):
        n.require(raw.end() < record.start() and not out[raw.end():record.start()].strip()
                  and (offset+1 == len(incoming) or record.end() < incoming[offset+1].start()),
                  'TCP6 raw RX is immediately followed by its unique original charge')
        events.append((raw.start(), 'rx', (raw, record)))
    events += [(match.start(), 'poll', match) for match in re.finditer(POLL, out, re.M)]
    events += [(match.start(), 'fin', match) for match in re.finditer(FIN_TX, out, re.M)]
    queues, readers, syn = [[], []], list(creators), [None, None]
    established, local_fin, peer_fin = [False, False], [False, False], [False, False]
    expected_fin, observed_fin, polled, stable_ack = [None, None], [False, False], [0, 0], 0
    for _, event, value in sorted(events, key=lambda item: item[0]):
        if event in ['tx', 'charge']:
            side, raw = value['side'], value['frame']
            decoded = packet(raw)
            if event == 'charge':
                if decoded is not None and value['category'] != 'control':
                    readers[side] = value['owner']
                continue
            if decoded is not None:
                if decoded['flags'] & 2:
                    n.require(syn[side] is None, 'TCP6 unique raw TX SYN per side')
                    syn[side] = decoded['seq']
                if decoded['flags'] & 1:
                    n.require(not local_fin[side], 'TCP6 unique raw TX local FIN per side')
                    local_fin[side] = True
                    expected_fin[side] = (decoded['seq'], decoded['ack'])
            continue
        if event == 'fin':
            side, seq, ack = map(int, value.groups())
            n.require(local_fin[side] and not observed_fin[side] and expected_fin[side] == (seq, ack),
                      'TCP6 FIN stage marker follows the exact real accepted local FIN')
            observed_fin[side] = True
            continue
        if event == 'poll':
            side, received, pending, was_established, was_local_fin, was_peer_fin = map(int, value.groups())
            n.require(0 < received <= len(queues[side]), 'TCP6 actual poll consumes only prior queued raw TCP frames')
            for decoded in queues[side][:received]:
                if side == 0 and decoded['flags'] == 0x12:
                    n.require(syn[0] is not None and syn[1] == decoded['seq']
                              and decoded['ack'] == (syn[0]+1) & 0xffffffff,
                              'TCP6 client Established follows consumed exact SYN ACK')
                    established[side] = True
                elif side == 1 and not established[side] and decoded['flags'] == 0x10:
                    n.require(all(seq is not None for seq in syn)
                              and decoded['seq'] == (syn[0]+1) & 0xffffffff
                              and decoded['ack'] == (syn[1]+1) & 0xffffffff,
                              'TCP6 server Established follows consumed exact third ACK')
                    established[side] = True
                if decoded['flags'] & 1:
                    peer_fin[side] = True
            del queues[side][:received]
            polled[side] += received
            n.require((pending, was_established, was_local_fin, was_peer_fin)
                      == (len(queues[side]), int(established[side]), int(local_fin[side]), int(peer_fin[side])),
                      'TCP6 actual poll phase equals independently consumed raw queue')
            continue
        raw, record = value
        side, frame = int(raw[1]), bytes.fromhex(raw[2])
        _, _, _, kind, category, task, creator, reader = record.groups()
        task, creator, reader = map(int, (task, creator, reader))
        n.require(creator == creators[side][2] and reader == readers[side][2],
                  'TCP6 RX creator and reader equal prior independently witnessed TX identities')
        decoded = packet(frame)
        eligible = (decoded is not None and established[side] and not local_fin[side] and not peer_fin[side]
                    and decoded['flags'] in [0x10, 0x18])
        if eligible:
            n.require(category == ('creator' if readers[side] == creators[side] else 'inherited')
                      and task == reader and kind == ('data' if decoded['payload'] else 'ack'),
                      'TCP6 every raw polled Established data and pure ACK uses its actual reader')
            stable_ack += int(not decoded['payload'])
        else:
            n.require(category == 'control' and task == creators[1-side][2],
                      'TCP6 handshake close and ND use the exact opposite original worker')
        if decoded is not None:
            queues[side].append(decoded)
    n.require(all(established) and all(local_fin) and all(peer_fin) and all(observed_fin) and all(polled)
              and all(not queue for queue in queues) and stable_ack > 0,
              'TCP6 real consumed per-side lifecycle and Established standalone ACK')
    return dict(creators=[owner[2] for owner in creators], poll_received=polled,
                pending=[len(queue) for queue in queues], established_ack_frames=stable_ack)


def wire(out):
    require = n.require
    transmissions, creators = tx_identities(out)
    tx = [(int(i), bytes.fromhex(data)) for i, data in re.findall(TX, out, re.M)]
    incoming = [(int(i), bytes.fromhex(data)) for i, data in re.findall(RX, out, re.M)]
    records = re.findall(RECORD, out, re.M)
    require(len(tx) == len(incoming) == len(records) and len(tx) >= 12,
            'complete actual TCP6 TX/RX/cost records')
    require(Counter((1-i, frame) for i, frame in tx) == Counter(incoming),
            'each accepted wire frame reaches exactly the opposite original NIC')
    totals, counts = Counter(), Counter()
    data, acks, syn, fin = [{}, {}], [[], []], [[], []], [[], []]
    dad_offsets = [None, None]
    first_tcp = min((item['at'] for item in transmissions if item['frame'][20] == 6), default=len(out))
    dad, ns, na = [0, 0], [0, 0], [0, 0]
    first_reply, last_request, last_reply = len(out), 0, 0
    matches = list(re.finditer(RX, out, re.M))
    for (index, frame), record, match in zip(incoming, records, matches):
        at, length, charged, kind, category, task, creator, reader = record
        require((int(at), int(length), int(charged)) == (index, len(frame), len(frame)),
                'exact entire actual TCP6 frame charge')
        source = 1-index
        own, peer = previous.address(source), previous.address(index)
        mac, other = bytes([2, 0, 0, 0, 0, source+1]), bytes([2, 0, 0, 0, 0, index+1])
        require(74 <= len(frame) <= 1514 and frame[6:12] == mac and frame[12:14] == b'\x86\xdd',
                'TCP6 exact Ethernet source and protocol')
        version, length6, protocol, hop, src, dst = struct.unpack_from('!IHBB16s16s', frame, 14)
        require(version == 0x60000000 and len(frame) == 54+length6,
                'TCP6 exact unfragmented IPv6 length')
        body = frame[54:]
        require(n.checksum(src+dst+struct.pack('!I3xB', length6, protocol)+body) == 0,
                'TCP6 independent pseudo-header checksum')
        if protocol == 58:
            require(category == kind == 'control' and task != reader,
                    'IPv6 neighbor control stays original worker-owned')
            require(hop == 255 and len(body) >= 24 and body[1] == 0, 'TCP6 exact ND hop and code')
            target = body[8:24]
            if body[0] == 135:
                require(dst == bytes.fromhex('ff0200000000000000000001ff')+target[-3:]
                        and frame[:6] == b'\x33\x33\xff'+target[-3:] and body[4:8] == bytes(4),
                        'TCP6 exact neighbor solicitation mapping')
                if src == bytes(16):
                    require(target == own and len(body) == 24, 'TCP6 exact DAD without source option')
                    dad[source] += 1
                    dad_offsets[source] = next(item['at'] for item in transmissions
                                               if item['side'] == source and item['frame'] == frame)
                else:
                    require(src == own and target == peer and body[24:] == bytes([1, 1])+mac,
                            'TCP6 exact neighbor solicitation peer')
                    ns[source] += 1
            else:
                require(body[0] == 136 and src == target == own and dst == peer
                        and frame[:6] == other and body[4:8] == b'\x60\0\0\0'
                        and body[24:] == bytes([2, 1])+mac, 'TCP6 exact neighbor advertisement')
                na[source] += 1
            totals['control_bytes'] += len(frame)
            continue
        require(protocol == 6 and hop == 64 and src == own and dst == peer and frame[:6] == other,
                'TCP6 complete scoped addresses')
        require(len(body) >= 20, 'TCP6 bounded transport header')
        sport, dport, seq, ack, ctl, _, _, urgent = struct.unpack_from('!HHIIHHHH', body)
        require((sport, dport) == (23000+source, 23000+index), 'TCP6 exact authorized four tuple')
        header, flags = (ctl >> 12)*4, ctl & 511
        require(20 <= header <= len(body) and not flags & 4 and not urgent,
                'TCP6 bounded options and no reset')
        payload = body[header:]
        if flags & 2:
            require(category == kind == 'control' and not payload, 'TCP6 SYN stays worker-owned')
            syn[source].append((seq, match.start(), ack, bool(flags & 16)))
        if flags & 1:
            require(category == kind == 'control' and not payload, 'TCP6 FIN stays worker-owned')
            fin[source].append((seq, match.start()))
        if flags & 16:
            acks[source].append((ack, match.start(), bool(payload), flags))
        for offset, byte in enumerate(payload):
            position = (seq+bool(flags & 2)+offset) & 0xffffffff
            require(position not in data[source] or data[source][position] == byte,
                    'TCP6 repeated sequence has identical bytes')
            data[source][position] = byte
        if category != 'control':
            require(task == reader and flags in [0x10, 0x18]
                    and kind == ('data' if payload else 'ack'), 'TCP6 exact eligible reader and data/ACK class')
            require((category == 'creator' and task == creator and index == 1)
                    or (category == 'inherited' and task != creator and index == 0),
                    'TCP6 real creator versus fork/exec inherited reader')
            counts[kind+'_frames'] += 1
            counts[category+'_frames'] += 1
            totals[kind+'_bytes'] += len(frame)
            totals[category+'_bytes'] += len(frame)
        else:
            require(task != reader, 'TCP6 separate original worker task')
            totals['control_bytes'] += len(frame)
        if payload:
            require(category != 'control' and len(payload) <= 128,
                    'all actual Established TCP6 payload bytes use readable task')
            if source:
                first_reply = min(first_reply, match.start())
                last_reply = max(last_reply, match.start())
            else:
                last_request = max(last_request, match.start())
    ownership = stages_and_readers(out, transmissions, creators)
    require(dad == [1, 1] and all(ns) and all(na), 'TCP6 actual DAD and bidirectional ND')
    for side in [0, 1]:
        queued = re.findall(r'RING3_TCP6_DAD index='+str(side)+r' state=ProbeQueued now_ms=(\d+)', out)
        waiting = list(re.finditer(r'RING3_TCP6_DAD index='+str(side)+r' state=Waiting [{] until: (\d+) [}] now_ms=(\d+)', out))
        preferred = list(re.finditer(r'RING3_TCP6_DAD index='+str(side)+r' state=Preferred now_ms=(\d+)', out))
        require(len(queued) == len(waiting) == len(preferred) == 1, 'TCP6 unique DAD lifecycle')
        until, handoff = map(int, waiting[0].groups())
        require(until == handoff+1000 and int(queued[0]) <= handoff and int(preferred[0][1]) >= until
                and dad_offsets[side] < waiting[0].start() < preferred[0].start() < first_tcp,
                'TCP6 DAD full second after actual handoff')
    for side, expected in enumerate([previous.REQUEST, previous.REPLY]):
        require(len(syn[side]) == len(fin[side]) == 1, 'TCP6 one actual SYN and FIN per side')
        initial = (syn[side][0][0]+1) & 0xffffffff
        require(data[side] == {(initial+i) & 0xffffffff: b for i, b in enumerate(expected)}
                and fin[side][0][0] == (initial+len(expected)) & 0xffffffff,
                'TCP6 exact binary stream and FIN sequence')
    for side in [0, 1]:
        end, position = fin[side][0]
        require(any(ack == (end+1) & 0xffffffff and at > position for ack, at, _, _ in acks[1-side]),
                'TCP6 actual opposite ACK after each FIN')
    require(syn[0][0][1] < syn[1][0][1] and syn[1][0][3]
            and syn[1][0][2] == (syn[0][0][0]+1) & 0xffffffff
            and any(ack == (syn[1][0][0]+1) & 0xffffffff and at > syn[1][0][1] for ack, at, _, _ in acks[0]),
            'TCP6 actual three-way handshake')
    first_fin = min(fin[0][0][1], fin[1][0][1])
    require(last_request < first_reply <= last_reply < first_fin, 'TCP6 both payloads precede all FINs')
    require(any(at > last_reply and at < first_fin and not payload and flags == 0x10
                for _, at, payload, flags in acks[0]), 'TCP6 standalone reply ACK while both Established')
    for kind in ['data', 'ack']:
        waits = re.findall(r'^TCP6_RX_WAIT kind='+kind+r' index=([01]) bytes=(\d+) preserved=1$', out, re.M)
        retries = re.findall(r'^TCP6_RX_RETRY kind='+kind+r' index=([01]) bytes=(\d+) preserved=1$', out, re.M)
        require(len(waits) == len(retries) == 1 and waits == retries,
                'TCP6 one real same-frame Wait/Retry '+kind)
    require(counts['data_frames'] >= 3 and counts['ack_frames'] >= 1
            and counts['creator_frames'] > 0 and counts['inherited_frames'] > 0,
            'TCP6 data and ACK charged to both original reader kinds')
    total = sum(len(frame) for _, frame in incoming)
    require(totals['data_bytes']+totals['ack_bytes']+totals['control_bytes'] == total
            and totals['creator_bytes']+totals['inherited_bytes'] == totals['data_bytes']+totals['ack_bytes'],
            'TCP6 wire byte accounting partitions exactly once')
    result = re.findall(r'^TCP6_RX_RESULT (.+)$', out, re.M)
    require(len(result) == 1, 'TCP6 one final cost result')
    fields = dict(re.findall(r'(\w+)=(\d+)', result[0]))
    expected = {**dict(counts), **dict(totals)}
    require(fields == {key: str(value) for key, value in dict(expected, data_wait=1, ack_wait=1).items()},
            'TCP6 kernel counters match independent real wire')
    require(f'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx={total} rx={total}' in out,
            'TCP6 zero leaked original tasks/references/sockets')
    for marker in ['POLICY_OK side=0', 'POLICY_OK side=1', 'EXEC_CLOEXEC_OK', 'FORK_EXEC_OK',
                   'PARTIAL_WRITE first=128 total=256', 'CLIENT_OK request=256 reply=15 eof=true chunks=3',
                   'SERVER_OK reply=15 before_eof=true']:
        require(out.count('RING3_TCP6_'+marker+'\n') == 1, 'TCP6 actual Ring3 assertion '+marker)
    ready = re.findall(r'^RING3_TCP6_LISTEN_READY$', out, re.M)
    require(len(ready) == 1 and out.index('RING3_TCP6_LISTEN_READY') < first_tcp, 'TCP6 real readiness before SYN')
    return dict(frames=len(incoming), wire_bytes=total, counters=expected,
                request_bytes=256, reply_bytes=15, wait_retry=['data', 'ack'],
                actual_fork_exec=True, final_actors=0, final_sockets=0, final_references=0,
                ownership=ownership)


def controls(out):
    """Mutations must be rejected by the exact designated wire/account gate."""
    cases = []
    match = next(m for m in re.finditer(RX, out, re.M)
                 if bytes.fromhex(m[2])[20] == 6 and len(bytes.fromhex(m[2])) > 74)
    # Change matching TX and RX bytes together so checksum validation, rather
    # than only multiset equality, must detect the forged wire observation.
    raw = bytes.fromhex(match[2])
    broken = bytearray(raw)
    broken[-1] ^= 1
    cases.append(('checksum', out.replace(raw.hex(), broken.hex()), 'TCP6 independent pseudo-header checksum'))
    record = next(re.finditer(RECORD, out, re.M))
    changed = out[:record.start(3)]+str(int(record[3])+1)+out[record.end(3):]
    cases.append(('charge', changed, 'exact entire actual TCP6 frame charge'))
    wait = re.search(r'^TCP6_RX_WAIT kind=ack .+\n', out, re.M)
    n.require(wait, 'actual ACK budget Wait exists for oracle control')
    cases.append(('ack-wait', out[:wait.start()]+out[wait.end():], 'TCP6 one real same-frame Wait/Retry ack'))
    inherited = next(m for m in re.finditer(RECORD, out, re.M) if m[5] == 'inherited')
    changed = out[:inherited.start(6)]+inherited[7]+out[inherited.end(6):]
    cases.append(('inherited-reader', changed, 'TCP6 exact eligible reader and data/ACK class'))
    records = list(re.finditer(RECORD, out, re.M))
    used = {int(match[group]) for match in records for group in [6, 7, 8]}
    forged = str(next(task for task in range(16) if task not in used))

    def fields(match, changes):
        line = match[0]
        for group, replacement in sorted(changes.items(), reverse=True):
            start, end = match.start(group)-match.start(), match.end(group)-match.start()
            line = line[:start]+replacement+line[end:]
        return out[:match.start()]+line+out[match.end():]

    cases.append(('paired-reader-forgery', fields(inherited, {6: forged, 8: forged}),
                  'TCP6 RX creator and reader equal prior independently witnessed TX identities'))
    control = next(match for match in records if match[5] == 'control')
    cases.append(('wrong-original-worker', fields(control, {6: forged}),
                  'TCP6 handshake close and ND use the exact opposite original worker'))
    ack = next(match for match in records if match[4] == 'ack' and match[5] != 'control')
    _, creators = tx_identities(out)
    changed = fields(ack, {4: 'control', 5: 'control', 6: str(creators[1-int(ack[1])][2])})
    # Also reconcile the aggregate report: the raw stage gate must reject
    # reclassification even when every published accounting sum is forged.
    result = re.search(r'^TCP6_RX_RESULT (.+)$', changed, re.M)
    n.require(result, 'actual TCP6 counters exist for ACK reclassification control')
    counters = {key: int(value) for key, value in re.findall(r'(\w+)=(\d+)', result[1])}
    for prefix in ['ack', ack[5]]:
        counters[prefix+'_frames'] -= 1
        counters[prefix+'_bytes'] -= int(ack[2])
    counters['control_bytes'] += int(ack[2])
    changed = changed[:result.start(1)]+' '.join(key+'='+str(value) for key, value in counters.items())+changed[result.end(1):]
    cases.append(('established-ack-reclassified', changed,
                  'TCP6 every raw polled Established data and pure ACK uses its actual reader'))
    charge = next(re.finditer(CHARGE, out, re.M))
    changed = out[:charge.start(4)]+str(int(charge[4])+1)+out[charge.end(4):]
    cases.append(('tx-charge', changed, 'TCP6 exact ordered TX charge, interface and bytes'))
    changed = out[:charge.start(3)]+forged+out[charge.end(3):]
    cases.append(('tx-full-owner', changed, 'TCP6 TX printed task equals full original IoOwner'))
    poll = next(re.finditer(POLL, out, re.M))
    changed = out[:poll.start(3)]+str(int(poll[3])+1)+out[poll.end(3):]
    cases.append(('poll-raw-stage', changed, 'TCP6 actual poll phase equals independently consumed raw queue'))
    results = []
    for name, changed, reason in cases:
        n.require(changed != out, 'wire control actually changes '+name)
        try:
            wire(changed)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated oracle rejection '+name+': '+str(error))
            results.append(dict(name=name, rejected=reason))
        else:
            raise AssertionError('wire oracle accepted '+name)
    return results


def added_identities():
    core = 'network::tcp::channels::ingress::tests6::'
    runtime = 'network_runtime::tests::socket_tests::tcp6_rx_tests::'
    names = [core+name for name in [
        'tcp6_ingress_read_only_data_and_ack_bind_exact_established_channel',
        'tcp6_ingress_rejects_identity_epoch_and_address_generation',
        'tcp6_ingress_full_tuple_and_cross_family_do_not_alias',
        'tcp6_ingress_duplicate_pending_and_closing_stay_control',
        'tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
        'tcp6_ingress_filter_link_and_nonlocal_destination_keep_worker_fallback',
    ]]
    names += [core+'addresses::'+name for name in [
        'tcp6_ingress_revoked_ipv4_sibling_does_not_hide_healthy_flow_before_or_after_poll',
        'tcp6_ingress_deprecated_valid_established_address_remains_usable',
        'tcp6_ingress_real_slaac_retirement_and_same_bytes_new_generation_reject_old_binding',
        'tcp6_ingress_expired_slaac_address_has_no_candidate_or_binding',
        'tcp6_ingress_matching_socket_requires_exact_address_metadata',
        'tcp6_ingress_ethernet_mac_static_dad_and_mtu_reuse_delivery_gates',
    ]]
    names += [runtime+name for name in [
        'established_tcp6_pure_ack_wait_preserves_full_protocol_state_and_retransmit_cost',
        'established_tcp6_duplicate_payload_is_wire_charged_but_never_redelivered',
        'established_tcp6_preview_rejects_wrong_tuple_checksum_and_malformed_header',
        'established_tcp6_syn_fin_rst_and_missing_ack_remain_worker_owned',
        'established_tcp6_write_only_description_never_selects_a_task_reader',
        'tcp6_fin_wait_stage_remains_worker_owned_even_for_an_exact_readable_tuple',
        'established_tcp6_missing_frame_budget_never_charges_or_advances_protocol',
        'established_tcp6_dup_fork_and_creator_exit_reselect_live_readable_holder',
        'established_tcp6_revoke_and_foreign_runtime_cannot_reuse_socket_owner',
        'established_tcp6_data_owner_wait_keeps_original_frame_and_charges_exactly_once',
        'established_tcp6_description_guards_fail_closed_without_guessing_a_reader',
        'established_tcp6_exhausted_worker_does_not_block_the_readers_original_credit',
        'established_tcp6_extensions_truncation_and_fragments_remain_worker_owned',
    ]]
    n.require(len(names) == len(set(names)) == 25, 'twenty-five fixed new TCP6 identities')
    return sorted(names)


def mechanism_cases():
    core = 'network::tcp::channels::ingress::tests6::'
    runtime = 'network_runtime::tests::socket_tests::tcp6_rx_tests::'
    preview = 'src/network/engine/ingress/ipv6.rs'
    pool = 'src/network/tcp/channels/ingress/ipv6.rs'
    flags = 'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {'
    parse = ('TcpRepr::parse(\n            &packet,\n            &source,\n            &destination,\n'
             '            &ChecksumCapabilities::default(),\n        )\n        .map_err(|_| PacketError::Tcp)?;')
    description = ('if d.references == 0\n            || !d.read\n'
                   '            || d.policy.protocol != Protocol::Tcp6\n'
                   '            || !matches!(d.access, TcpAccess::Allowed)\n'
                   '            || !d.policy.allows_endpoint6(ingress.peer())\n'
                   '            || !(d.policy.local[0]..=d.policy.local[1]).contains(&ingress.local().port)\n'
                   '            || !matches!(self.stream_peer_access(d), Ok(TcpAccess::Allowed))\n        {')
    cases = [
        ('tcp6-dispatch', 'src/network_runtime/sockets/mod.rs',
         'return self.tcp6_rx_attribution(runtime, ingress, control);',
         'if bytes.is_empty() { return self.tcp6_rx_attribution(runtime, ingress, control); }',
         runtime+'established_tcp6_data_owner_wait_keeps_original_frame_and_charges_exactly_once',
         'TCP RX must wait for its readable socket task, not borrow worker credit'),
        ('ack-preview', preview, flags, 'if packet.payload().is_empty() { return Ok(None); }\n        '+flags,
         runtime+'established_tcp6_pure_ack_wait_preserves_full_protocol_state_and_retransmit_cost',
         'RxAttribution::Stream6'),
        ('actual-runtime-charge', 'src/network_runtime/sockets/mod.rs',
         'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();',
         'let charged_owner = owner;',
         runtime+'established_tcp6_data_owner_wait_keeps_original_frame_and_charges_exactly_once',
         'TCP RX must wait for its readable socket task, not borrow worker credit'),
        ('peer-tuple', pool, '|| socket.remote_endpoint().map(Peer::from) != Some(peer)',
         '|| { let _ = peer; false }', core+'tcp6_ingress_full_tuple_and_cross_family_do_not_alias',
         'TCP6 RX complete port tuple'),
        ('transport-epoch', pool, '|| ingress.epoch != self.transport.lease.epoch',
         '|| { let _ = ingress.epoch; false }', core+'tcp6_ingress_rejects_identity_epoch_and_address_generation',
         'TCP6 RX transport epoch'),
        ('exact-address-metadata', pool, 'if entry.ipv6_address != Some(ingress.address) {',
         'if false && entry.ipv6_address != Some(ingress.address) {',
         core+'addresses::tcp6_ingress_matching_socket_requires_exact_address_metadata',
         'TCP6 RX matching tuple still requires exact address metadata'),
        ('unique-established', pool, 'if found.is_some() {', 'if false && found.is_some() {',
         core+'tcp6_ingress_duplicate_pending_and_closing_stay_control',
         'TCP6 RX duplicate metadata cannot select first match'),
        ('established-state', pool, 'Slot::Active(id) if socket.state() == State::Established => {',
         'Slot::Active(id) if { let _ = socket.state(); true } => {',
         core+'tcp6_ingress_duplicate_pending_and_closing_stay_control',
         'TCP6 RX closing state retains worker'),
        ('tcp-options', preview, parse, 'let _ = (&source, &destination);',
         core+'tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
         'TCP6 RX complete options parser'),
        ('tcp-wire-validation', 'src/network/ipv6/wire.rs',
         'if transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 {',
         'if false && transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 {',
         core+'tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
         'TCP6 RX checksum must validate'),
        ('tcp-control-flags', preview, flags,
         'if false && (packet.syn() || packet.fin() || packet.rst() || !packet.ack()) {',
         core+'tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
         'TCP6 RX control flags retain worker'),
        ('deprecated-valid-binding', pool,
         '.tcp_binding6(self.transport.lease, ingress.address, false)',
         '.tcp_binding6(self.transport.lease, ingress.address, true)',
         core+'addresses::tcp6_ingress_deprecated_valid_established_address_remains_usable',
         'TCP6 RX deprecated but valid established address'),
        ('unrelated-retired-sibling', pool, 'let entry = self.transport.identity_entry(network, id)?;',
         'let entry = self.transport.entry(network, id)?;',
         core+'addresses::tcp6_ingress_revoked_ipv4_sibling_does_not_hide_healthy_flow_before_or_after_poll',
         'TCP6 RX unrelated revoked IPv4 binding before poll'),
        ('description-eligibility', 'src/network_runtime/sockets/tcp_rx/mod.rs', description,
         description.replace('if d.references', 'if false && (d.references', 1).replace('\n        {', ')\n        {'),
         runtime+'established_tcp6_description_guards_fail_closed_without_guessing_a_reader',
         'TCP6 description gate 0 must retain explicit worker ownership'),
        ('owned-read-reference', 'src/user_runtime/sockets/ownership/mod.rs',
         'handle.read\n                    } else {', 'handle.read || handle.write\n                    } else {',
         'user_runtime::tests::service_tests::socket_tests::ownership_tests::only_owned_authorized_network_references_can_supply_a_task',
         'RX ownership requires a live owned read reference'),
    ]
    result = [dict(zip(('name', 'file', 'old', 'new', 'test', 'assertion'), case)) for case in cases]
    # The filter and preview share wire6::tcp; TcpRepr independently checks it
    # again. Disable only those checksum gates, preserving the options parser.
    checksum = next(case for case in result if case['name'] == 'tcp-wire-validation')
    checksum['additional_changes'] = [dict(
        file=preview, old='&ChecksumCapabilities::default(),',
        new='&{ let mut caps = ChecksumCapabilities::default(); caps.tcp = smoltcp::phy::Checksum::None; caps },')]
    return result


def canonical(value):
    return json.loads(json.dumps(value))


def audit_native(value, source):
    import tcp6_rx_mainline as m
    require = n.require
    require(value['schema'] == m.SCHEMA+'.native' and value['status'] == 'native_development_passed'
            and value['source'] == source and value['baseline'] == m.prior(), 'native current source and prior')
    base = set(value['baseline']['identities'])
    names = m.native_base.executed_names(value['shared']['run']['output'])
    require(names == value['identities'] == m.native_base.listed_names(value['shared']['listing']['output'])
            and base < set(names) and value['added'] == sorted(set(names)-base),
            'all committed original test identities retained and run')
    require(set(value['added']) == set(added_identities()), 'exact separately reviewed TCP6 new test identities')
    shared, identity = value['shared'], value['dependency']
    require(m.native_base.dependency_identity(value['dependency_build']) == identity, 'actual pinned native dependency')
    flags = m.native_base.dependency_flags(identity)
    binary = m.ROOT/shared['artifact']['path']
    require(shared['artifact'] == m.ref(binary)
            and shared['build']['command'] == list(map(str, m.rust_command(m.ROOT/'src/network_runtime/harness.rs', binary, flags)))
            and shared['run']['command'] == [str(binary), '--test-threads=1']
            and shared['listing']['command'] == [str(binary), '--list']
            and all(shared[k]['exit'] == 0 for k in ['build', 'run', 'listing'])
            and f'{len(names)} passed; 0 failed; 0 ignored;' in shared['run']['output'],
            'complete strictly compiled shared harness')
    require(len(value['no_std']) == 3, 'three no_std builds')
    for index, item in enumerate(value['no_std']):
        dest = m.ROOT/item['artifact']['path']
        require(item['artifact'] == m.ref(dest) and item['build']['exit'] == 0
                and item['build']['command'] == list(map(str, m.rust_command(
                    m.ROOT/m.native_base.NO_STD[index], dest, flags if index < 2 else [], library=True))),
                'actual no_std source command and artifact')
    sources, c_cases = list(m.native_base.c_sources()), list(m.native_base.mechanism_cases())
    require(len(value['c_native']) == len(sources) == 11 and len(value['c_controls']) == len(c_cases) == 25,
            'retained eleven C suites and twenty-five C mechanism controls')
    for record, (name, text, marker) in zip(value['c_native'], sources):
        dest = m.ROOT/record['artifact']['path']
        require(record['name'] == name and record['marker'] == marker
                and re.fullmatch(marker+r'\r?\n?', record['run']['output'])
                and record['build']['exit'] == record['run']['exit'] == 0
                and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and dest.name == name+'.exe' and record['artifact'] == m.ref(dest)
                and record['build']['command'] == list(map(str, m.native_base.c_command(m.rx.ZIG, dest)))
                and record['run']['command'] == [str(dest)], 'exact retained C business suite')
    for record, (case, text) in zip(value['c_controls'], c_cases):
        dest = m.ROOT/record['artifact']['path']
        require(record['case'] == case and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and record['build']['exit'] == 0 and record['run']['exit'] == 1
                and re.fullmatch(m.native_base.control_failure(case), record['run']['output'])
                and dest.name == 'without-'+case['name']+'.exe' and record['artifact'] == m.ref(dest)
                and record['build']['command'] == list(map(str, m.native_base.c_command(m.rx.ZIG, dest)))
                and record['run']['command'] == [str(dest)], 'strict compiled retained C control')
    require(value['formatting']['exit'] == 0
            and value['formatting']['command'] == list(map(str, m.format_command())),
            'strict exact scoped Rust formatting command')
    require(value['clippy']['exit'] == value['diff_check']['exit'] == 0
            and value['diff_check']['command'] == ['git', '-c', 'core.safecrlf=false', '-c',
                'core.whitespace=cr-at-eol', 'diff', '--check']
            and value['clippy']['command'] == list(map(str, ['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                '--target-dir', m.build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'])),
            'strict offline locked Clippy and difference check')


def audit_control(record, tree, flags, case):
    import tcp6_rx_mainline as m
    changed = dict(tree)
    for edit in [case, *case.get('additional_changes', [])]:
        n.require(changed[edit['file']].count(edit['old']) == 1, 'one real control authority anchor')
        changed[edit['file']] = changed[edit['file']].replace(edit['old'], edit['new'], 1)
    expanded = m.closure.inline(changed)
    binary = m.ROOT/record['artifact']['path']
    n.require(record['case'] == case and record['build']['exit'] == 0
              and record['source_sha256'] == hashlib.sha256(expanded.encode()).hexdigest()
              and record['artifact'] == m.ref(binary)
              and record['build']['command'] == list(map(str, m.rust_command('-', binary, flags))),
              'strict full-harness compiled designated native candidate')
    run = record['run']
    n.require(run['exit'] == 101 and run['command'] == [str(binary), case['test'], '--exact', '--nocapture']
              and case['test'] in run['output'] and case['assertion'] in run['output']
              and '0 passed; 1 failed' in run['output'], 'designated native business assertion failure')


def audit_controls(value, source, native):
    import tcp6_rx_mainline as m
    n.require(value['source'] == source and len(value['results']) == len(mechanism_cases()), 'same-source native controls')
    tree = m.closure.source_tree()
    flags = m.native_base.dependency_flags(native['dependency'])
    for record, case in zip(value['results'], mechanism_cases()):
        audit_control(record, tree, flags, case)


def audit_guest(value, directory, source):
    import tcp6_rx_mainline as m
    import rx_mainline_evidence as evidence
    require = n.require
    kind = value['kind']
    selected = (m.guest_oracle(value.get('wire_semantics', 'legacy_established_v1'))
                if kind.startswith('tcp6') and kind != 'tcp6-original' else None)
    features, mode, cpu, failure = m.settings(kind)
    require(value['schema'] == m.SCHEMA+'.guest' and value['source'] == source
            and value['features'] == features and value['windows_network_changes'] == value['public_connections'] == 0,
            'guest exact frozen source and private scope')
    result, build = value['result'], value['build']
    require(result['mode'] == mode and result['cpu'] == cpu and result['failure'] == failure
            and result['kernel_sha256'] == m.sha(directory/'kernel.bin')
            == build.get('kernel_sha256', build.get('artifact', {}).get('sha256'))
            and build['app_sha256'] == m.sha(directory/'app/x86_64-unknown-none/release/elara-user-fixture')
            and value['elf_layout'] == m.s.entry_layout(directory/'kernel.elf'), 'compiled and executed guest artifact identities')
    root = directory/'source' if failure else m.ROOT
    for stage in ['build', 'clippy']:
        command = ['cargo', stage, '--offline', '--locked', '--manifest-path', root/'src/user_runtime/baremetal/Cargo.toml',
                   '--release', '--target', 'x86_64-unknown-none', '--target-dir', m.build_cache.CACHE_ROOT/'kernel',
                   '--features', ','.join(features)]
        if stage == 'clippy':
            command += ['--', '-D', 'warnings']
        require(build[stage]['exit_code'] == 0 and build[stage]['command'] == list(map(str, command)),
                'complete strict exact-feature guest '+stage+' command')
    if not failure:
        require(build['source'] == m.s.u.snapshot() and build['features'] == features, 'build source and feature record')
    else:
        case = next(c for c in mechanism_cases() if c['name'] == ('ack-preview' if 'ack' in kind else 'tcp6-dispatch'))
        require(m.read(directory/'mutation.json') == case, 'exact designated hardware gate')
        evidence.mutant_guard(directory, case['file'], case['old'], case['new'])
    require(len(value['raw']) == len(result['runs']) == (1 if failure else 2), 'complete fresh guest boot count')
    app = m.builder(kind)
    scenarios = app.SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1, m.s.u.ASYNC)
    marker = (m.old6.EXTRA if kind == 'tcp6-original' else m.MARKER) if kind.startswith('tcp6') else {
        'tcp4': m.rx.tcp.MARKER, 'udp6': m.rx.udp.MARKER, 'udp4': m.rx.tcp.rx.MARKER}[kind]
    extras = [*m.s.u.EXTRA, marker]
    require(result['scenarios'] == scenarios and result['extra'] == extras, 'all original guest scenarios retained')
    for index, (raw, run) in enumerate(zip(value['raw'], result['runs'])):
        require(set(raw) == {'command', 'exit_code', 'stdout', 'seconds', 'uart_commands', 'uart_controls'}
                and raw == {key: run[key] for key in raw}, 'raw VM record exactly matches parsed run')
        require(evidence.options(raw['command'], '-cpu') == [cpu], 'exact guest CPU path')
        normalized = copy.deepcopy(raw)
        normalized['command'][normalized['command'].index('-cpu')+1] = 'max'
        evidence.vm_guard(normalized, directory)
        text = raw['stdout']
        if failure:
            require(value['status'] == 'designated_failure' and raw['exit_code'] == 35
                    and failure in text and 'FAIL ' in text and 'USER_ACCEPTANCE_OK' not in text,
                    'compiled actual designated hardware assertion failure')
            continue
        if selected is not None:
            semantics = value.get('wire_semantics', 'legacy_established_v1')
            if semantics == 'legacy_established_v1':
                require('TCP6_RX_SEMANTICS' not in text,
                        'legacy TCP6 evidence cannot hide current wire semantics')
            else:
                require(re.findall(r'^TCP6_RX_SEMANTICS (.+)$', text, re.M)
                        == ['phase_exact_v2']
                        and text.count('TCP6_RX_SEMANTICS') == 1,
                        'current TCP6 receipt and raw semantics agree exactly')
        require(value['status'] == 'development_guest_passed' and raw['exit_code'] == 33
                and 'USER_ACCEPTANCE_OK' in text and not app.kernel_failed(text)
                and raw['uart_commands'] == app.UART_COMMANDS
                and raw['uart_controls'] == list(range(len(app.UART_EVENTS))), 'complete actual successful Ring3 and Shell')
        passes = re.findall(r'^PASS (\S+)', text, re.M)
        require([p for p in passes if p not in extras] == scenarios and all(passes.count(p) == 1 for p in extras),
                'all original Ring3/DMA/IRQ scenarios each once')
        for witness in ['DEVICE_ASYNC_SUBMITTED 2', 'DEVICE_ASYNC_COMPLETED 2 irq=',
                        'CONTEXT_MODE '+('xsave-avx' if cpu == 'max' else 'fxsave-sse'),
                        'DATA_CREATED' if index == 0 else 'DATA_RETAINED']:
            require(witness in text, 'original guest witness '+witness)
        expected = (m.old6.oracle.wire(text) if kind == 'tcp6-original' else
                    dict(wire=selected.wire(text), controls=selected.controls(text))) if kind.startswith('tcp6') else {
                        'tcp4': lambda: m.rx.tcp.wire(text),
                        'udp6': lambda: dict(udp6_rx=m.rx.udp.wire(text), oracle_controls=m.rx.udp.oracle_controls(text)),
                        'udp4': lambda: m.rx.tcp.rx.wire(text)}[kind]()
        require(canonical(expected) == run['independent_wire']['socket']
                and canonical(m.s.u.wire(text, mode)) == run['independent_wire']['raw_irq'], 'independent actual wire replay')
    evidence.archive_guard(value, directory)
    require(value['artifacts'] == m.artifacts(directory) and value['build'] == m.read(directory/'kernel-build.json')
            and value['raw'] == m.read(directory/'raw-guests.json'), 'all guest raw and final artifact bytes')


def audit(value, output):
    import tcp6_rx_mainline as m
    require = n.require
    require(value['schema'] == m.SCHEMA and value['status'] == 'milestone_passed', 'formal bounded TCP6 milestone')
    source = m.snapshot()
    require(value['source'] == source and value['baseline'] == m.prior(), 'formal exact current source and baseline')
    require(value['not_verified'] == m.LIMITS and value['windows_network_changes'] == value['public_connections'] == 0
            and value['counts'] == dict(shared=1069+len(added_identities()), retained=1069, added=len(added_identities()),
                no_std=3, c_suites=11, c_controls=25, rust_controls=len(mechanism_cases()),
                guest_boots=14, successful_boots=12, designated_failures=2, fresh_boots_on_replay=0),
            'precise bounded milestone counts and limitations')
    audit_native(value['native'], source)
    audit_controls(value['controls'], source, value['native'])
    require(set(value['guests']) == set(m.KINDS), 'eight exact guest groups')
    for kind in m.KINDS:
        require(value['guests'][kind]['kind'] == kind, 'exact guest group kind')
        audit_guest(value['guests'][kind], output/kind, source)
    require(value['native'] == m.read(output/'native/native.json')
            and value['controls'] == m.read(output/'controls/controls.json')
            and all(value['guests'][kind] == m.read(output/kind/'guest.json') for kind in m.KINDS),
            'formal embedded stage records match actual source files')
    require(value['artifacts'] == m.artifacts(output), 'complete current-batch artifact size and SHA manifest')


def receipt_controls(value, output):
    mutations = []
    changed = copy.deepcopy(value)
    changed['source']['sha256'] = '0'*64
    mutations.append(('source', changed, 'formal exact current source and baseline'))
    changed = copy.deepcopy(value)
    changed['native']['identities'].pop()
    mutations.append(('original-identities', changed, 'all committed original test identities retained and run'))
    changed = copy.deepcopy(value)
    changed['counts']['successful_boots'] = 11
    mutations.append(('missing-boot', changed, 'precise bounded milestone counts and limitations'))
    changed = copy.deepcopy(value)
    changed['guests']['tcp6-intx']['build']['build']['exit_code'] = 1
    mutations.append(('uncompiled-hardware', changed, 'complete strict exact-feature guest build command'))
    changed = copy.deepcopy(value)
    changed['windows_network_changes'] = 1
    mutations.append(('host-boundary', changed, 'precise bounded milestone counts and limitations'))
    for section, stage, name, reason in [
        ('c_native', 'build', 'c-suite-build-command', 'exact retained C business suite'),
        ('c_native', 'run', 'c-suite-run-command', 'exact retained C business suite'),
        ('c_controls', 'build', 'c-control-build-command', 'strict compiled retained C control'),
        ('c_controls', 'run', 'c-control-run-command', 'strict compiled retained C control'),
    ]:
        changed = copy.deepcopy(value)
        changed['native'][section][0][stage]['command'].append('--forged-command')
        mutations.append((name, changed, reason))
    changed = copy.deepcopy(value)
    changed['native']['formatting']['command'].pop()
    mutations.append(('format-command', changed, 'strict exact scoped Rust formatting command'))
    changed = copy.deepcopy(value)
    changed['native']['diff_check']['command'].pop()
    mutations.append(('diff-command', changed, 'strict offline locked Clippy and difference check'))
    results = []
    for name, changed, reason in mutations:
        try:
            audit(changed, output)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated formal receipt rejection '+name+': '+str(error))
            results.append(dict(name=name, rejected=reason))
        else:
            raise AssertionError('formal receipt accepted '+name)
    return results


def formal(stage, output, receipt):
    import tcp6_rx_mainline as m
    n.require(output.is_dir(), 'existing complete milestone evidence')
    if stage == 'aggregate':
        value = dict(schema=m.SCHEMA, status='milestone_passed', source=m.snapshot(), baseline=m.prior(),
                     not_verified=m.LIMITS, windows_network_changes=0, public_connections=0,
                     native=m.read(output/'native/native.json'), controls=m.read(output/'controls/controls.json'),
                     guests={kind: m.read(output/kind/'guest.json') for kind in m.KINDS},
                     artifacts=m.artifacts(output),
                     counts=dict(shared=1069+len(added_identities()), retained=1069, added=len(added_identities()),
                                 no_std=3, c_suites=11, c_controls=25, rust_controls=len(mechanism_cases()),
                                 guest_boots=14, successful_boots=12, designated_failures=2, fresh_boots_on_replay=0))
        audit(value, output)
        value['receipt_controls'] = receipt_controls(value, output)
        n.require(receipt and receipt.resolve().parent == (m.ROOT/'docs').resolve() and not receipt.exists(),
                  'new formal receipt under docs')
        m.save(receipt, value)
    else:
        n.require(receipt and receipt.is_file(), 'existing formal receipt')
        value = m.read(receipt)
    audit(value, output)
    n.require(value['receipt_controls'] == receipt_controls(value, output)
              and len(value['receipt_controls']) == 11, 'eleven actual receipt controls replayed')
    print('TCP6_RX_MAINLINE_RECEIPT_OK shared='+str(value['counts']['shared'])
          +' retained=1069 guest_boots=14 success=12 designated_failures=2 fresh_boots=0 windows_network_changes=0', flush=True)
