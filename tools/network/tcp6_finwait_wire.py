"""Independent phase-exact TCP6 half-close wire, Pool-state and actual-owner oracle."""
from __future__ import annotations
from collections import Counter
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

# The physical wire and actual Runtime admission witnesses are independent of
# preview class labels. Historical TCP6 RX tools remain immutable.
sys.dont_write_bytecode = True
SCHEMA = 'elara.tcp6-finwait-wire.v1'

class _Checks:
    @staticmethod
    def require(value, message):
        if not value:
            raise AssertionError(message)

    @staticmethod
    def checksum(data):
        if len(data) % 2:
            data += bytes(1)
        total = sum(struct.unpack('!'+'H'*(len(data)//2), data))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        return total ^ 65535


class _Previous:
    REQUEST = bytes(i ^ 0x5a for i in range(256))
    REPLY = b'reply after EOF'

    @staticmethod
    def address(side):
        return bytes.fromhex('20010db8000000000000000000000000')[:-1] + bytes([side+1])


n, previous = _Checks(), _Previous()

TX = r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$'
RX = r'^TCP6_RX_WIRE index=([01]) hex=([0-9a-f]+)$'
RECORD = (r'^TCP6_RX_FRAME index=([01]) bytes=(\d+) charged=(\d+) '
          r'kind=(data|ack|fin|fin_ack|halfclosed_data|control) class=(creator|inherited|control) '
          r'task=(\d+) creator=(\d+) reader=(\d+)$')
CHARGE = (r'^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) '
          r'task=(\d+) charged=(\d+) detail=(.+)$')
POLL = (r'^TCP6_RX_POLL index=([01]) received=(\d+) pending=(\d+) '
        r'established=([01]) local_fin=([01]) peer_fin=([01])$')
FIN_TX = r'^TCP6_RX_FIN_TX index=([01]) seq=(\d+) ack=(\d+)$'
OWNER = (r'IoOwner \{ pid: Pid\((\d+)\), task: TaskKey \{ namespace: (\d+), '
         r'slot: (\d+), generation: (\d+) \} \}')


STATES = ('Closed', 'Listen', 'SynSent', 'SynReceived', 'Established', 'FinWait1',
          'FinWait2', 'CloseWait', 'Closing', 'LastAck', 'TimeWait')
HALF_PHASE = (r'^TCP6_HALF_RX_PHASE index=([01]) object=(\d+) state=([A-Za-z][A-Za-z0-9]*) '
    r'bytes=(\d+) hash=(\d+) reader=(.+)$')
HALF_CHARGE = (r'^TCP6_HALF_RX_CHARGE index=([01]) object=(\d+) state=([A-Za-z][A-Za-z0-9]*) '
               r'bytes=(\d+) charged=(\d+) hash=(\d+) task=(\d+) owner='+OWNER+r'$')
HALF_WAIT = (r'^TCP6_HALF_RX_WAIT index=([01]) object=(\d+) state=([A-Za-z][A-Za-z0-9]*) '
             r'bytes=(\d+) hash=(\d+) preserved=1 witness=0$')
HALF_POLL = (r'^TCP6_HALF_RX_POLL index=([01]) object=(\d+) state=([A-Za-z][A-Za-z0-9]*) '
             r'received=(\d+) pending=(\d+)$')
HALF_UNBOUND = (r'^TCP6_HALF_RX_UNBOUND index=([01]) reason=NoPublishedStreamObject '
                r'bytes=(\d+) hash=(\d+)$')
HALF_POLL_UNBOUND = (r'^TCP6_HALF_RX_POLL_UNBOUND index=([01]) reason=NoPublishedStreamObject '
                     r'received=(\d+) pending=(\d+)$')
HALF_DIRECTION = r'^RING3_TCP6_HALF_DIRECTION first=(server|client) closer=(inherited|creator)$'
HALF_READY = r'^RING3_TCP6_HALF_FIN_ACK_READY side=([01])$'
HALF_DATA_READ = r'^RING3_TCP6_HALF_DATA_READ side=([01]) bytes=(15|128) (reply|request)=(15|256) chunks=(3|13)$'
HALF_DATA_SENT = r'^RING3_TCP6_HALF_DATA_SENT side=([01]) bytes=(15|128)$'


def frame_kind(state, decoded, half_profile):
    base = 'fin' if decoded['flags'] == 0x11 else 'data' if decoded['payload'] else 'ack'
    if half_profile and state == 'FinWait1' and base == 'ack':
        return 'fin_ack'
    if half_profile and state == 'FinWait2' and base == 'data':
        return 'halfclosed_data'
    return base


def eligible(state, decoded):
    if decoded is None:
        return False
    flags, payload = decoded['flags'], decoded['payload']
    if state == 'Established':
        return (flags in (0x10, 0x18) or (flags == 0x11 and payload == 0))
    if state == 'FinWait1':
        return flags == 0x10 and payload == 0
    if state == 'FinWait2':
        return flags in (0x10, 0x18) and payload > 0
    return False


def profile_of(out):
    return ('finwait' if re.search(HALF_DIRECTION, out, re.M) else
            'fin' if re.search(DIRECTION, out, re.M) else 'established')


def tx_identities(out, complete=True):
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
    n.require(len(inherited) == 1 and (not complete or all(len(objects) == 1 for objects in stream_objects))
              and stream_objects[0].isdisjoint(stream_objects[1]),
              'TCP6 actual child and two distinct stable stream TX descriptions')
    return result, creators


def stages_and_readers(out, transmissions, creators):
    """Replay the original FIFO, then compare actual Pool state and Complete owner."""
    incoming, records = list(re.finditer(RX, out, re.M)), list(re.finditer(RECORD, out, re.M))
    n.require(len(incoming) == len(records), 'TCP6 complete ordered RX identity records')
    actual = actual_admissions(out)
    events = []
    for tx in transmissions:
        events += [(tx['at'], 'tx', tx), (tx['end'], 'charge', tx)]
    for offset, (raw, record) in enumerate(zip(incoming, records)):
        n.require(raw.end() < record.start() and not out[raw.end():record.start()].strip()
                  and (offset+1 == len(incoming) or record.end() < incoming[offset+1].start()),
                  'TCP6 raw RX is immediately followed by its unique original charge')
        events.append((raw.start(), 'rx', (raw, record)))
    events += [(m.start(), 'poll', m) for m in re.finditer(POLL, out, re.M)]
    events += [(m.start(), 'fin', m) for m in re.finditer(FIN_TX, out, re.M)]
    half_polls = list(re.finditer(HALF_POLL, out, re.M))
    n.require(out.count('TCP6_HALF_RX_POLL ') == len(half_polls), 'TCP6 every actual Pool poll has an exact shape')
    paired_polls, paired_unbound_polls = set(), set()
    unbound_polls = list(re.finditer(HALF_POLL_UNBOUND, out, re.M))
    n.require(out.count('TCP6_HALF_RX_POLL_UNBOUND ') == len(unbound_polls), 'TCP6 every unpublished-object poll has exact typed fallback')
    published_objects = [set(), set()]
    queues, readers, syn = [[], []], list(creators), [None, None]
    established, local_fin, peer_fin = [False, False], [False, False], [False, False]
    local_end, local_acked, passive = [None, None], [False, False], [False, False]
    expected_fin, observed_fin, polled, stable_ack = [None, None], [False, False], [0, 0], 0
    fin_poll, ack_poll, half_reads = [[], []], [[], []], []
    phases = Counter()
    objects = [set(), set()]
    for tx in transmissions:
        if tx['kind'] == 'Stream' and tx['object'] is not None:
            objects[tx['side']].add(tx['object'])
    def state(side):
        if local_fin[side]:
            if passive[side]:
                return 'Closed' if local_acked[side] else 'LastAck'
            if peer_fin[side]:
                return 'TimeWait' if local_acked[side] else 'Closing'
            return 'FinWait2' if local_acked[side] else 'FinWait1'
        if peer_fin[side]:
            return 'CloseWait'
        if established[side]:
            return 'Established'
        if side == 0:
            return 'SynSent' if syn[0] is not None else 'Closed'
        return 'SynReceived' if syn[1] is not None else 'Listen'
    for _, event, value in sorted(events, key=lambda item: item[0]):
        if event in ('tx', 'charge'):
            side, raw = value['side'], value['frame']
            decoded = tcp_frame(raw)
            if event == 'charge':
                if decoded is not None and value['category'] != 'control':
                    readers[side] = value['owner']
                    if value['kind'] == 'Stream':
                        published_objects[side].add(value['object'])
                continue
            if decoded is not None:
                if decoded['flags'] & 2:
                    n.require(syn[side] is None, 'TCP6 unique raw TX SYN per side')
                    syn[side] = decoded['seq']
                if decoded['flags'] & 1:
                    n.require(not local_fin[side], 'TCP6 unique raw TX local FIN per side')
                    passive[side] = peer_fin[side]
                    local_fin[side] = True
                    local_end[side] = (decoded['seq']+1) & 0xffffffff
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
                    fin_poll[side].append(value.start())
                if decoded['flags'] & 16:
                    ack_poll[side].append((decoded['ack'], value.start()))
                    if local_end[side] is not None and decoded['ack'] == local_end[side]:
                        local_acked[side] = True
            del queues[side][:received]
            polled[side] += received
            n.require((pending, was_established, was_local_fin, was_peer_fin)
                      == (len(queues[side]), int(established[side]), int(local_fin[side]), int(peer_fin[side])),
                      'TCP6 actual poll phase equals independently consumed raw queue')
            # The additional marker is emitted from the same original poll call.
            peers = [m for m in half_polls if m.start() > value.end()
                     and int(m[1]) == side and int(m[4]) == received and int(m[5]) == pending
                      and not any(int(p[1]) == side for p in re.finditer(POLL, out[value.end():m.start()], re.M))]
            if not peers:
                missing = [m for m in unbound_polls if m.start() > value.end()
                           and tuple(map(int,m.groups())) == (side,received,pending)
                            and not any(int(p[1]) == side for p in re.finditer(POLL, out[value.end():m.start()], re.M))]
                n.require(not published_objects[side] and missing
                          and missing[0].start() not in paired_unbound_polls,
                          'TCP6 one actual Pool state witness follows its original FIFO poll')
                paired_unbound_polls.add(missing[0].start())
                continue
            n.require(peers[0].start() not in paired_polls,
                      'TCP6 one actual Pool state witness follows its original FIFO poll')
            actual_poll = peers[0]
            n.require(actual_poll[3] == state(side), 'TCP6 actual Pool state equals independently consumed FIFO phase')
            n.require(int(actual_poll[2]) in published_objects[side],
                      'TCP6 actual poll state belongs to previously published original stream object')
            paired_polls.add(actual_poll.start())
            continue
        raw, record = value
        side, frame = int(raw[1]), bytes.fromhex(raw[2])
        _, _, _, kind, category, task, creator, reader = record.groups()
        task, creator, reader = map(int, (task, creator, reader))
        n.require(creator == creators[side][2] and reader == readers[side][2],
                  'TCP6 RX creator and reader equal prior independently witnessed TX identities')
        decoded, witness = tcp_frame(frame), actual[raw.start()]
        phase = state(side)
        n.require((witness['state'] is None and witness['unbound'] and not published_objects[side]
                   and phase not in ('FinWait1','FinWait2')) or witness['state'] == phase,
                  'TCP6 pre-ingest actual Pool state equals independent raw FIFO phase')
        if witness['state'] is not None:
            n.require(int(witness['object']) in published_objects[side],
                      'TCP6 exact reader state belongs to original stream object')
        if witness['phase_reader'] is not None:
            n.require(witness['phase_reader'] == readers[side],
                      'TCP6 pre-ingest readable owner equals prior original TX identity')
        selected = eligible(phase, decoded)
        if selected:
            n.require(category == ('creator' if readers[side] == creators[side] else 'inherited')
                      and task == reader and kind == frame_kind(phase, decoded, profile_of(out) == 'finwait'),
                      'TCP6 every raw polled Established data and pure ACK uses its actual reader')
            if witness['state'] is not None:
                n.require(int(witness['object']) in objects[side], 'TCP6 exact reader state belongs to original stream object')
            stable_ack += int(kind == 'ack' and phase == 'Established')
            phases[phase+'/'+kind] += 1
        else:
            n.require(category == 'control' and task == creators[1-side][2],
                      'TCP6 handshake close and ND use the exact opposite original worker')
        expected_owner = readers[side] if selected else creators[1-side]
        n.require(witness['owner'] == expected_owner,
                  'TCP6 FIN actual Complete owner equals independently witnessed full owner')
        n.require(task == witness['owner'][2], 'TCP6 FIN FRAME task equals actual callback task')
        if phase in ('FinWait1', 'FinWait2') and selected:
            half_reads.append(dict(side=side, phase=phase, kind=kind, raw_at=raw.start(),
                                   hash=frame_hash(frame), bytes=len(frame), object=witness['object'],
                                   owner=witness['owner'], callback_at=witness['at'],
                                   callback_end=witness['end']))
        if decoded is not None:
            queues[side].append(decoded)
    n.require(all(established) and all(local_fin) and all(peer_fin) and all(observed_fin) and all(polled)
              and all(not queue for queue in queues) and stable_ack > 0,
              'TCP6 real consumed per-side lifecycle and Established standalone ACK')
    n.require(len(paired_polls) == len(half_polls) and len(paired_unbound_polls) == len(unbound_polls),
              'TCP6 all actual Pool poll witnesses pair to consumed original FIFO')
    return dict(creators=[owner[2] for owner in creators], poll_received=polled,
                pending=[len(queue) for queue in queues], established_ack_frames=stable_ack,
                fin_poll=fin_poll, ack_poll=ack_poll, actual_callbacks=len(actual),
                reader_phases=dict(phases), half_reads=half_reads,
                state_poll_witnesses=len(paired_polls), unpublished_poll_witnesses=len(paired_unbound_polls))


def wire(out, expected_direction=None, profile=None):
    require = n.require
    profile = profile_of(out) if profile is None else profile
    require(profile in ('established', 'fin', 'finwait'), 'TCP6 explicit phase-aware acceptance profile')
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
        header, flags = (ctl >> 12)*4, ctl & 0xfff
        require(20 <= header <= len(body) and not flags & 4 and not urgent,
                'TCP6 bounded options and no reset')
        payload = body[header:]
        if flags & 2:
            require(category == kind == 'control' and not payload, 'TCP6 SYN stays worker-owned')
            syn[source].append((seq, match.start(), ack, bool(flags & 16)))
        if flags & 1:
            require(flags == 0x11 and not payload, 'TCP6 FIN exact empty FIN ACK control bits')
            fin[source].append((seq, match.start()))
        if flags & 16:
            acks[source].append((ack, match.start(), bool(payload), flags))
        for offset, byte in enumerate(payload):
            position = (seq+bool(flags & 2)+offset) & 0xffffffff
            require(position not in data[source] or data[source][position] == byte,
                    'TCP6 repeated sequence has identical bytes')
            data[source][position] = byte
        if category != 'control':
            require(task == reader and flags in [0x10, 0x18, 0x11]
                    and kind in (('fin',) if flags == 0x11 else ('data','halfclosed_data') if payload else ('ack','fin_ack')),
                    'TCP6 exact eligible reader and data/ACK class')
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
    if profile != 'finwait':
        require(last_request < first_reply <= last_reply < first_fin, 'TCP6 both payloads precede all FINs')
        require(any(at > last_reply and at < first_fin and not payload and flags == 0x10
                    for _, at, payload, flags in acks[0]), 'TCP6 standalone reply ACK while both Established')
    wait_kinds = ['data', 'ack'] + ([] if profile == 'established' else ['fin'])
    if profile == 'finwait':
        wait_kinds += ['fin_ack', 'halfclosed_data']
    for kind in wait_kinds:
        waits = re.findall(r'^TCP6_RX_WAIT kind='+kind+r' index=([01]) bytes=(\d+) preserved=1$', out, re.M)
        retries = re.findall(r'^TCP6_RX_RETRY kind='+kind+r' index=([01]) bytes=(\d+) preserved=1$', out, re.M)
        require(len(waits) == len(retries) == 1 and waits == retries,
                'TCP6 one real same-frame Wait/Retry '+kind)
    require(counts['data_frames']+counts.get('halfclosed_data_frames',0) >= 3 and counts['ack_frames'] >= 1
            and counts['creator_frames'] > 0 and counts['inherited_frames'] > 0,
            'TCP6 data and ACK charged to both original reader kinds')
    total = sum(len(frame) for _, frame in incoming)
    reader_bytes = sum(totals.get(k+'_bytes',0) for k in ['data','ack','fin','fin_ack','halfclosed_data'])
    require(reader_bytes+totals['control_bytes'] == total
            and totals['creator_bytes']+totals['inherited_bytes'] == reader_bytes,
            'TCP6 wire byte accounting partitions exactly once')
    prefix = 'TCP6_RX_RESULT' if profile == 'established' else 'TCP6_FIN_RX_RESULT'
    result = re.findall(r'^'+prefix+r' (.+)$', out, re.M)
    require(len(result) == 1, 'TCP6 one final cost result')
    fields = dict(re.findall(r'(\w+)=(\d+)', result[0]))
    expected = {**dict(counts), **dict(totals)}
    printed = {key:value for key,value in expected.items()
               if not key.startswith(('fin_ack_', 'halfclosed_data_'))}
    require(fields == {key: str(value) for key, value in dict(printed, **{k+'_wait': 1 for k in wait_kinds}).items()},
            'TCP6 kernel counters match independent real wire')
    require(f'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx={total} rx={total}' in out,
            'TCP6 zero leaked original tasks/references/sockets')
    markers = ['POLICY_OK side=0', 'POLICY_OK side=1', 'EXEC_CLOEXEC_OK', 'FORK_EXEC_OK',
               'PARTIAL_WRITE first=128 total=256', 'CLIENT_OK request=256 reply=15 eof=true chunks=3']
    markers += (['SERVER_EOF request=256 chunks=13'] if profile == 'finwait' else
                ['SERVER_OK reply=15 before_eof=true'])
    for marker in markers:
        require(out.count('RING3_TCP6_'+marker+'\n') == 1, 'TCP6 actual Ring3 assertion '+marker)
    ready = re.findall(r'^RING3_TCP6_LISTEN_READY$', out, re.M)
    require(len(ready) == 1 and out.index('RING3_TCP6_LISTEN_READY') < first_tcp, 'TCP6 real readiness before SYN')
    fin_evidence = (half_contract(out, transmissions, ownership) if profile == 'finwait' else
                    fin_contract(out, transmissions, ownership) if profile == 'fin' else None)
    require(expected_direction in (None, 'inherited', 'creator')
            and (expected_direction is None or fin_evidence is not None
                 and fin_evidence['direction'] == expected_direction),
            'TCP6 FIN exact requested acceptance direction')
    if profile != 'established':
        require(counts['fin_frames'] == 1, 'TCP6 exactly one reader-owned first FIN')
    return dict(frames=len(incoming), wire_bytes=total, counters=expected,
                fin=fin_evidence,
                profile=profile, request_bytes=256, reply_bytes=15, wait_retry=wait_kinds,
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
    result = re.search(r'^TCP6_FIN_RX_RESULT (.+)$', changed, re.M)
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
    return (results + (fin_controls(out) if profile_of(out) == 'fin' else half_controls(out))
            + phase_controls(out) + publication_controls(out))


ACTUAL = (r'^TCP6_FIN_RX_CHARGE index=([01]) bytes=(\d+) charged=(\d+) '
          r'hash=(\d+) task=(\d+) owner='+OWNER+r'$')
FIN_WAIT = r'^TCP6_FIN_RX_WAIT index=([01]) bytes=(\d+) hash=(\d+) preserved=1 witness=0$'
DIRECTION = r'^RING3_TCP6_FIN_DIRECTION first=(server|client) receiver=(inherited|creator)$'
READY = r'^RING3_TCP6_FIN_ACK_READY side=([01])$'
TAIL = r'^RING3_TCP6_TAIL_READ side=([01]) bytes=3 hex=([0-9a-f]{6})$'
EOF = r'^RING3_TCP6_FIN_EOF side=([01])$'
DONE = (r'^TCP6_FIN_RX_DONE direction=(inherited|creator) fin_index=([01]) '
        r'fin_frames=1 fin_wait=1 actual_owner=1 pending=0$')


def frame_hash(raw):
    value = 0xcbf29ce484222325
    for byte in raw:
        value = ((value ^ byte) * 0x100000001b3) & ((1 << 64)-1)
    return value


def legacy_actual_admissions(out):
    raw = list(re.finditer(RX, out, re.M))
    witnesses = list(re.finditer(ACTUAL, out, re.M))
    n.require(out.count('TCP6_FIN_RX_CHARGE ') == len(witnesses),
              'TCP6 FIN every Complete witness has one exact valid shape')
    n.require(len(raw) == len(witnesses), 'TCP6 FIN exactly one real Complete witness for each successful RX')
    result, previous_raw = {}, -1
    for packet, witness in zip(raw, witnesses):
        side, length, charged, fingerprint, task, pid, namespace, slot, generation = map(int, witness.groups())
        data = bytes.fromhex(packet[2])
        n.require(previous_raw < witness.start() < witness.end() < packet.start(),
                  'TCP6 FIN actual callback precedes only its own successful raw RX')
        n.require(side == int(packet[1]) and length == charged == len(data)
                  and fingerprint == frame_hash(data),
                  'TCP6 FIN Complete wire length charge and raw fingerprint')
        n.require(task == slot and all(value > 0 for value in (pid, namespace, generation))
                  and 0 <= slot < 16, 'TCP6 FIN callback complete IoOwner identity')
        result[packet.start()] = dict(owner=(pid, namespace, slot, generation),
                                     at=witness.start(), end=witness.end(), match=witness)
        previous_raw = packet.end()
    return result


def actual_admissions(out):
    """Original all-frame Complete is primary; typed state is scoped to live streams."""
    raw = list(re.finditer(RX, out, re.M))
    primary = legacy_actual_admissions(out)
    witnesses = list(re.finditer(HALF_CHARGE, out, re.M))
    phases = list(re.finditer(HALF_PHASE, out, re.M))
    unbound = list(re.finditer(HALF_UNBOUND, out, re.M))
    n.require(out.count('TCP6_HALF_RX_UNBOUND ') == len(unbound),
              'TCP6 every unpublished-object frame has exact typed fallback')
    n.require(out.count('TCP6_HALF_RX_CHARGE ') == len(witnesses),
              'TCP6 every actual Complete has exact phase object and full owner')
    n.require(out.count('TCP6_HALF_RX_PHASE ') == len(phases), 'TCP6 every pre-ingest Pool state has exact shape')
    n.require('TCP6_HALF_RX_STATE_ERROR' not in out and 'TCP6_HALF_RX_POLL_ERROR' not in out,
              'TCP6 original stream state query cannot silently fail')
    used, used_unbound, previous_raw = set(), set(), -1
    for packet in raw:
        record = primary[packet.start()]
        record.update(state=None, object=None, half_match=None, phase_match=None, phase_reader=None, unbound=False)
        paired = [w for w in witnesses if previous_raw < w.start() < packet.start()]
        absent = [m for m in unbound if previous_raw < m.start() < packet.start()]
        n.require(len(paired) <= 1, 'TCP6 at most one actual stream phase Complete for each raw frame')
        if paired:
            n.require(not absent, 'TCP6 live stream frame cannot retain an unpublished-object fallback')
            witness = paired[0]
            side, object_id, state, length, charged, fingerprint, task, pid, namespace, slot, generation = witness.groups()
            side, object_id, length, charged, fingerprint, task, pid, namespace, slot, generation = map(
                int, (side, object_id, length, charged, fingerprint, task, pid, namespace, slot, generation))
            data = bytes.fromhex(packet[2])
            n.require(side == int(packet[1]) and length == charged == len(data) and fingerprint == frame_hash(data),
                      'TCP6 actual Complete whole-frame cost and fingerprint')
            n.require(object_id > 0 and state in STATES and task == slot
                      and all(v > 0 for v in (pid, namespace, generation)) and 0 <= slot < 16,
                      'TCP6 actual Complete has valid state object and full IoOwner')
            prior = [m for m in phases if previous_raw < m.start() < witness.start() and int(m[1]) == side]
            n.require(prior, 'TCP6 actual Complete retains original pre-ingest Pool state witness')
            phase = prior[-1]
            n.require((int(phase[2]), phase[3], int(phase[4]), int(phase[5]))
                      == (object_id, state, length, fingerprint), 'TCP6 actual Complete matches its exact pre-ingest state and frame')
            reader = re.fullmatch(OWNER, phase[6])
            n.require(reader is not None, 'TCP6 pre-ingest state retains full actual readable IoOwner')
            n.require(not re.search(POLL, out[phase.end():packet.start()], re.M),
                      'TCP6 phase is observed before ingest without an intervening original poll')
            n.require(record['owner'] == (pid, namespace, slot, generation),
                      'TCP6 FIN actual Complete owner equals independently witnessed full owner')
            record.update(state=state, object=object_id, half_match=witness,
                          phase_match=phase, phase_reader=tuple(map(int, reader.groups())))
            used.add(witness.start())
        else:
            n.require(len(absent) == 1 and absent[0].end() < record['at']
                      and tuple(map(int,absent[0].groups()))
                      == (int(packet[1]),len(bytes.fromhex(packet[2])),frame_hash(bytes.fromhex(packet[2]))),
                      'TCP6 unpublished stream state has exact pre-ingest raw-frame fallback')
            used_unbound.add(absent[0].start())
            record['unbound'] = True
        previous_raw = packet.end()
    n.require(len(used) == len(witnesses), 'TCP6 every actual stream phase Complete pairs to its successful raw frame')
    n.require(len(used_unbound) == len(unbound),
              'TCP6 every unpublished-object fallback pairs to its successful raw frame')
    waits = list(re.finditer(HALF_WAIT,out,re.M))
    n.require(out.count('TCP6_HALF_RX_WAIT ') == len(waits), 'TCP6 every actual Wait has exact typed shape')
    for wait in waits:
        half = profile_of(out) == 'finwait' and wait[3] in ('FinWait1','FinWait2')
        charge_reason = ('TCP6 half-close Wait has zero admission then one actual reader charge '+wait[3]
                         if half else 'TCP6 actual Wait precedes its unique successful Complete')
        exact_reason = ('TCP6 half-close Wait Retry retains exact phase object and raw frame '+wait[3]
                        if half else 'TCP6 actual Wait retains exact state and pending raw frame')
        following = [m for m in raw if m.start()>wait.end() and m[1] == wait[1]]
        n.require(following, charge_reason)
        record = primary[following[0].start()]
        n.require(wait.end() < record['at'], charge_reason)
        data = bytes.fromhex(following[0][2])
        key = (wait[1],str(record['object']),record['state'],str(len(data)),str(frame_hash(data)))
        n.require(wait[3] in STATES and wait.groups() == key, exact_reason)
        observed = [m for m in phases if m.start()<wait.start() and m[1] == wait[1]]
        owner = re.fullmatch(OWNER,observed[-1][6]) if observed else None
        n.require(observed and observed[-1].groups()[:5] == key and owner is not None
                  and tuple(map(int,owner.groups())) == record['phase_reader'],
                  'TCP6 actual Wait retains its exact original pre-ingest state and readable owner')
    return primary


def tcp_frame(raw):
    if len(raw) < 74 or raw[20] != 6:
        return None
    ctl = struct.unpack_from('!H', raw, 66)[0]
    return dict(seq=struct.unpack_from('!I', raw, 58)[0],
                ack=struct.unpack_from('!I', raw, 62)[0],
                flags=ctl & 0xfff, payload=len(raw)-54-(ctl >> 12)*4)


def one(pattern, out, reason):
    found = list(re.finditer(pattern, out, re.M))
    n.require(len(found) == 1, reason)
    return found[0]


def fin_contract(out, transmissions, ownership):
    direction = one(DIRECTION, out, 'TCP6 FIN exactly one literal first-close direction')
    name, receiver_class = direction.groups()
    receiver = 0 if receiver_class == 'inherited' else 1
    sender = 1-receiver
    n.require(name == ('server' if sender == 1 else 'client'), 'TCP6 FIN directional sender and original reader')
    actual = actual_admissions(out)
    all_fins = [(item, tcp_frame(item['frame'])) for item in transmissions
                if tcp_frame(item['frame']) is not None and tcp_frame(item['frame'])['flags'] & 1]
    n.require(len(all_fins) == 2, 'TCP6 FIN exactly two accepted physical FIN transmissions')
    (first, first_packet), (second, second_packet) = sorted(all_fins, key=lambda pair: pair[0]['at'])
    n.require(first['side'] == sender and second['side'] == receiver
              and first_packet['flags'] == second_packet['flags'] == 0x11,
              'TCP6 FIN actual asymmetric first and second shutdown')
    incoming = list(re.finditer(RX, out, re.M))
    first_rx = [item for item in incoming if int(item[1]) == receiver
                and bytes.fromhex(item[2]) == first['frame']]
    n.require(len(first_rx) == 1, 'TCP6 FIN first physical raw frame delivered once')
    raw = first_rx[0]
    wait = one(FIN_WAIT, out, 'TCP6 FIN one real hash-witness-zero budget Wait')
    generic_wait = one(r'^TCP6_RX_WAIT kind=fin index=([01]) bytes=(\d+) preserved=1$', out,
                       'TCP6 one real same-frame Wait/Retry fin')
    retry = one(r'^TCP6_RX_RETRY kind=fin index=([01]) bytes=(\d+) preserved=1$', out,
                'TCP6 one real same-frame Wait/Retry fin')
    n.require(tuple(map(int, wait.groups())) == (receiver, len(first['frame']), frame_hash(first['frame']))
              and tuple(map(int, generic_wait.groups())) == tuple(map(int, retry.groups()))
              == (receiver, len(first['frame'])), 'TCP6 FIN Wait Retry retain independently hashed identical raw frame')
    admission = actual[raw.start()]
    n.require(wait.end() < admission['at'] and generic_wait.end() < admission['at']
              and admission['end'] < retry.start() < retry.end() < raw.start(),
              'TCP6 FIN Wait zero witness then actual Complete then Retry then successful RX')
    ready = one(READY, out, 'TCP6 FIN one strict acknowledged readiness witness')
    tail = one(TAIL, out, 'TCP6 FIN one exact three-byte original tail read')
    eof = one(EOF, out, 'TCP6 FIN one real receive zero after tail')
    done = one(DONE, out, 'TCP6 FIN one complete final owner and no-pending witness')
    n.require(int(ready[1]) == sender and int(tail[1]) == int(eof[1]) == receiver
              and done[1] == receiver_class and int(done[2]) == receiver,
              'TCP6 FIN syscall stages retain exact initiator and reader')
    expected = previous.REPLY if receiver == 0 else previous.REQUEST
    n.require(tail[2] == expected[-3:].hex(), 'TCP6 FIN actual tail literal equals independently rebuilt original stream')
    fin_polls = ownership['fin_poll'][receiver]
    n.require(len(fin_polls) == 1 and raw.end() < fin_polls[0],
              'TCP6 FIN first EOF state follows original raw FIFO poll consumption')
    ack_end = (first_packet['seq']+1) & 0xffffffff
    ack_txs = [item for item in transmissions if item['side'] == receiver
               and (pkt := tcp_frame(item['frame'])) is not None and pkt['flags'] == 0x10
               and pkt['payload'] == 0 and pkt['ack'] == ack_end
               and fin_polls[0] < item['at'] < ready.start()]
    n.require(ack_txs and any(ack == ack_end and min(t['at'] for t in ack_txs) < at < ready.start()
                            for ack, at in ownership['ack_poll'][sender]),
              'TCP6 FIN actual opposite ACK is polled before strict readiness')
    n.require(direction.end() < first['at'] < raw.start() < fin_polls[0]
              < ready.start() < tail.start() < eof.start() < second['at'] < done.start(),
              'TCP6 FIN strict ACK readiness tail EOF second FIN order')
    final_end = (second_packet['seq']+1) & 0xffffffff
    final_acks = [item for item in transmissions if item['side'] == sender
                  and (pkt := tcp_frame(item['frame'])) is not None and pkt['flags'] == 0x10
                  and pkt['payload'] == 0 and pkt['ack'] == final_end
                  and second['at'] < item['at'] < done.start()]
    n.require(final_acks and any(ack == final_end
                               and min(t['at'] for t in final_acks) < at < done.start()
                               for ack, at in ownership['ack_poll'][receiver]),
              'TCP6 FIN final opposite ACK is polled before complete DONE')
    return dict(direction=receiver_class, fin_index=receiver,
                first_fin_sequence=first_packet['seq'], second_fin_sequence=second_packet['seq'],
                tail_hex=tail[2], first_fin_wait_hash=int(wait[3]),
                actual_owner=list(admission['owner']), exact_owner_callback=True,
                fin_frames=1, fin_wait=1, pending=0, final_ack_polled=True)


def half_contract(out, transmissions, ownership):
    direction = one(HALF_DIRECTION, out, 'TCP6 half-close exactly one literal closer direction')
    first_name, category = direction.groups()
    closer = 0 if category == 'inherited' else 1
    peer = 1-closer
    n.require(first_name == ('client' if closer == 0 else 'server'),
              'TCP6 half-close literal direction equals actual original reader kind')
    fins = [(item, tcp_frame(item['frame'])) for item in transmissions
            if (packet := tcp_frame(item['frame'])) is not None and packet['flags'] & 1]
    n.require(len(fins) == 2, 'TCP6 half-close retains exactly two actual FINs')
    (first, first_packet), (last, last_packet) = sorted(fins, key=lambda pair: pair[0]['at'])
    n.require(first['side'] == closer and last['side'] == peer,
              'TCP6 half-close actual FIN order equals selected closer')
    ready = one(HALF_READY, out, 'TCP6 half-close one strict original FIN acknowledged witness')
    read = one(HALF_DATA_READ, out, 'TCP6 half-close one complete binary short-read witness')
    sent = one(HALF_DATA_SENT, out, 'TCP6 half-close one complete post-FIN send witness')
    tail = one(TAIL, out, 'TCP6 FIN one exact three-byte original tail read')
    eof = one(EOF, out, 'TCP6 FIN one real receive zero after tail')
    final_eof = one(r'^RING3_TCP6_HALF_LAST_EOF side=([01])$', out,
                    'TCP6 half-close one final EOF after opposite FIN')
    barriers = {}
    for event, side in [('Q_sent', closer), ('Q_received', peer), ('R_sent', closer), ('R_received', peer)]:
        barriers[event] = one(r'^RING3_TCP6_HALF_BARRIER side='+str(side)+' event='+event+'$', out,
                              'TCP6 half-close exact real IPC barrier '+event)
    n.require(int(ready[1]) == int(read[1]) == int(final_eof[1]) == closer
              and int(sent[1]) == int(tail[1]) == int(eof[1]) == peer,
              'TCP6 half-close syscall witnesses belong to exact closer and peer')
    amount, stream, total, chunks = (15, 'reply', 15, 3) if closer == 0 else (128, 'request', 256, 13)
    n.require((int(read[2]), read[3], int(read[4]), int(read[5])) == (amount, stream, total, chunks)
              and int(sent[2]) == amount, 'TCP6 half-close exact original remaining binary stream and read chunk')
    expected = previous.REPLY if peer == 0 else previous.REQUEST
    n.require(tail[2] == expected[-3:].hex(), 'TCP6 FIN actual tail literal equals independently rebuilt original stream')
    raw = list(re.finditer(RX, out, re.M))
    first_rx = [m for m in raw if int(m[1]) == peer and bytes.fromhex(m[2]) == first['frame']]
    n.require(len(first_rx) == 1, 'TCP6 FIN first physical raw frame delivered once')
    first_raw = first_rx[0]
    first_wait = one(FIN_WAIT, out, 'TCP6 FIN one real hash-witness-zero budget Wait')
    n.require(tuple(map(int, first_wait.groups())) == (peer, len(first['frame']), frame_hash(first['frame'])),
              'TCP6 FIN Wait Retry retain independently hashed identical raw frame')
    actual = actual_admissions(out)
    first_admission = actual[first_raw.start()]
    n.require(first_wait.end() < first_admission['at'] < first_raw.start(),
              'TCP6 FIN Wait zero witness then actual Complete then Retry then successful RX')
    fin_polls = ownership['fin_poll'][peer]
    n.require(len(fin_polls) == 1 and first_raw.end() < fin_polls[0],
              'TCP6 FIN first EOF state follows original raw FIFO poll consumption')
    fin_end = (first_packet['seq']+1) & 0xffffffff
    ack_tx = [item for item in transmissions if item['side'] == peer
              and (packet := tcp_frame(item['frame'])) is not None and packet['flags'] == 0x10
              and packet['payload'] == 0 and packet['ack'] == fin_end and fin_polls[0] < item['at'] < ready.start()]
    ack_polled = [at for ack, at in ownership['ack_poll'][closer] if ack == fin_end
                  and ack_tx and min(tx['at'] for tx in ack_tx) < at < ready.start()]
    n.require(ack_tx and ack_polled, 'TCP6 half-close exact FIN ACK is consumed by original poll before strict readiness')
    received = []
    for match in raw:
        packet = tcp_frame(bytes.fromhex(match[2]))
        if int(match[1]) == closer and packet is not None and packet['payload']:
            received.append((match, packet))
    post = [(match, packet) for match, packet in received if first['at'] < match.start()]
    n.require(post and sum(packet['payload'] for _, packet in post) == amount,
              'TCP6 half-close exact remaining payload appears after first FIN')
    # IPC writes may wake the peer before the sender's trace. Only same-process
    # marker order is asserted; cross-process ordering uses real raw/FIFO proof.
    n.require(direction.end() < first['at'] < first_raw.start() < fin_polls[0]
              and max(ack_polled) < ready.start() < barriers['Q_sent'].start() < read.start()
              < barriers['R_sent'].start() < final_eof.start()
              and barriers['Q_received'].start() < tail.start() < eof.start() < sent.start()
              < barriers['R_received'].start() < last['at']
              and max(ack_polled) < min(match.start() for match, _ in post)
              and max(match.end() for match, _ in post) < read.start() < last['at'],
              'TCP6 half-close original FIN ACK poll Q remaining data read R second FIN order')
    half_reads = ownership['half_reads']
    done = one(r'^TCP6_HALF_RX_DONE closer=(inherited|creator) fin_ack_frames=(\d+) fin_ack_bytes=(\d+) '
               r'halfclosed_data_frames=(\d+) halfclosed_data_bytes=(\d+) fin_ack_wait=1 halfclosed_data_wait=1 '
               r'actual_state=1 actual_owner=1 pending=0$', out, 'TCP6 half-close one exact final complete witness')
    n.require(done[1] == category and last['at'] < final_eof.start() < done.start(),
              'TCP6 half-close final EOF precedes complete DONE')
    results = []
    for state, kind, label in [('FinWait1', 'fin_ack', 'fin_ack'), ('FinWait2', 'halfclosed_data', 'halfclosed_data')]:
        selected = [item for item in half_reads if item['side'] == closer and item['phase'] == state and item['kind'] == kind]
        n.require(selected, 'TCP6 half-close actual reader Complete in exact '+state+'/'+kind)
        wait = one(r'^TCP6_RX_WAIT kind='+label+r' index=([01]) bytes=(\d+) preserved=1$', out,
                   'TCP6 one real same-frame Wait/Retry '+label)
        retry = one(r'^TCP6_RX_RETRY kind='+label+r' index=([01]) bytes=(\d+) preserved=1$', out,
                    'TCP6 one real same-frame Wait/Retry '+label)
        hashes = [m for m in re.finditer(HALF_WAIT, out, re.M) if m[3] == state]
        n.require(hashes, 'TCP6 half-close actual hash and witness-zero budget Wait '+state)
        hashed = hashes[0]
        chosen = [item for item in selected if (closer, item['object'], state, item['bytes'], item['hash'])
                  == (int(hashed[1]), int(hashed[2]), hashed[3], int(hashed[4]), int(hashed[5]))]
        n.require(len(chosen) == 1
                  and all(m.groups() == hashed.groups() for m in hashes)
                  and tuple(map(int, wait.groups())) == tuple(map(int, retry.groups()))
                  == (closer, chosen[0]['bytes']), 'TCP6 half-close Wait Retry retains exact phase object and raw frame '+state)
        item = chosen[0]
        n.require(wait.end() < item['callback_at'] and hashed.end() < item['callback_at']
                  and all(m.end() < item['callback_at'] for m in hashes)
                  and item['callback_end'] < retry.start() < retry.end() < item['raw_at'],
                  'TCP6 half-close Wait has zero admission then one actual reader charge '+state)
        for observed in hashes:
            before = [m for m in re.finditer(HALF_PHASE, out[:observed.start()], re.M)
                      if int(m[1]) == closer]
            prior_owner = re.fullmatch(OWNER,before[-1][6]) if before else None
            n.require(before and prior_owner is not None and before[-1].groups()[:5] == observed.groups()
                      and tuple(map(int,prior_owner.groups())) == item['owner'],
                      'TCP6 half-close repeated Wait retains exact prior phase and actual reader '+state)
        if state == 'FinWait1':
            frame = next(m for m in raw if m.start() == item['raw_at'])
            n.require(tcp_frame(bytes.fromhex(frame[2]))['ack'] == fin_end,
                      'TCP6 half-close FinWait1 reader Wait exercises exact local FIN ACK')
        results.append(dict(phase=state, kind=kind, bytes=item['bytes'], frame_hash=item['hash'],
                            object=item['object'], owner=list(item['owner']), wait_retry_once=True))
    last_end = (last_packet['seq']+1) & 0xffffffff
    last_ack = [item for item in transmissions if item['side'] == closer
                and (packet := tcp_frame(item['frame'])) is not None and packet['flags'] == 0x10
                and packet['payload'] == 0 and packet['ack'] == last_end and last['at'] < item['at']]
    n.require(last_ack and any(ack == last_end and min(t['at'] for t in last_ack) < at < done.start()
                              for ack, at in ownership['ack_poll'][peer]),
              'TCP6 FIN final opposite ACK is polled before complete DONE')
    n.require(tuple(map(int,done.groups()[1:])) == (
                  sum(item['kind']=='fin_ack' for item in half_reads),
                  sum(item['bytes'] for item in half_reads if item['kind']=='fin_ack'),
                  sum(item['kind']=='halfclosed_data' for item in half_reads),
                  sum(item['bytes'] for item in half_reads if item['kind']=='halfclosed_data')),
              'TCP6 half-close new phase counters equal actual original wire and owners')
    return dict(direction=category, closer=closer, first_fin_sequence=first_packet['seq'],
                second_fin_sequence=last_packet['seq'], tail_hex=tail[2],
                remaining_payload=amount, exact_owner_callback=True, phases=results,
                fin_frames=1, fin_wait=1, pending=0, final_ack_polled=True)


def changed_groups(out, match, replacements):
    text = match[0]
    for group, value in sorted(replacements.items(), reverse=True):
        start, end = match.start(group)-match.start(), match.end(group)-match.start()
        text = text[:start]+str(value)+text[end:]
    return out[:match.start()]+text+out[match.end():]


def fin_controls(out):
    # Designated reasons remain unaccepted until replayed against actual FIN logs.
    _, creators = tx_identities(out)
    direction = one(DIRECTION, out, 'TCP6 FIN control original direction')
    receiver = 0 if direction[2] == 'inherited' else 1
    raw = next(m for m in re.finditer(RX, out, re.M)
               if int(m[1]) == receiver and (pkt := tcp_frame(bytes.fromhex(m[2]))) is not None
               and pkt['flags'] == 0x11)
    admission = actual_admissions(out)[raw.start()]['match']
    worker = creators[1-receiver]
    cases = []
    cases.append(('fin-actual-owner-worker', changed_groups(out, admission,
                  {5: worker[2], 6: worker[0], 7: worker[1], 8: worker[2], 9: worker[3]}),
                  'TCP6 FIN actual Complete owner equals independently witnessed full owner'))
    cases.append(('fin-actual-owner-generation', changed_groups(out, admission, {9: int(admission[9])+1}),
                  'TCP6 FIN actual Complete owner equals independently witnessed full owner'))
    cases.append(('fin-missing-complete', out[:admission.start()]+out[admission.end():],
                  'TCP6 FIN exactly one real Complete witness for each successful RX'))
    cases.append(('fin-duplicate-complete', out[:admission.start()]+admission[0]+'\n'+out[admission.start():],
                  'TCP6 FIN exactly one real Complete witness for each successful RX'))
    cases.append(('fin-callback-fingerprint', changed_groups(out, admission, {4: int(admission[4])+1}),
                  'TCP6 FIN Complete wire length charge and raw fingerprint'))
    wait = one(FIN_WAIT, out, 'TCP6 FIN control original Wait')
    cases.append(('fin-wait-missing', out[:wait.start()]+out[wait.end():],
                  'TCP6 FIN one real hash-witness-zero budget Wait'))
    cases.append(('fin-wait-different-frame', changed_groups(out, wait, {3: int(wait[3])+1}),
                  'TCP6 FIN Wait Retry retain independently hashed identical raw frame'))
    tail = one(TAIL, out, 'TCP6 FIN control original tail')
    wrong = '000000' if tail[2] != '000000' else 'ffffff'
    cases.append(('fin-tail-literal', changed_groups(out, tail, {2: wrong}),
                  'TCP6 FIN actual tail literal equals independently rebuilt original stream'))
    eof = one(EOF, out, 'TCP6 FIN control original EOF')
    moved = out[:tail.start()]+eof[0]+'\n'+out[tail.start():eof.start()]+out[eof.end():]
    cases.append(('fin-eof-before-tail', moved, 'TCP6 FIN strict ACK readiness tail EOF second FIN order'))
    ready = one(READY, out, 'TCP6 FIN control original readiness')
    moved = out[:raw.start()]+ready[0]+chr(10)+out[raw.start():ready.start()]+out[ready.end():]
    cases.append(('fin-ready-before-actual-ack', moved,
                  'TCP6 FIN actual opposite ACK is polled before strict readiness'))
    fin_txs = sorted((item for item in tx_identities(out)[0]
                      if (pkt := tcp_frame(item['frame'])) is not None and pkt['flags'] & 1),
                     key=lambda item: item['at'])
    after_second = fin_txs[1]['end']
    moved = out[:eof.start()]+out[eof.end():after_second]+chr(10)+eof[0]+out[after_second:]
    cases.append(('fin-eof-after-second-fin', moved,
                  'TCP6 FIN strict ACK readiness tail EOF second FIN order'))
    results = []
    for name, changed, reason in cases:
        n.require(changed != out, 'FIN wire mutation changes '+name)
        try:
            wire(changed)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated FIN oracle rejection '+name+': '+str(error))
            results.append(dict(name=name, rejected=reason))
        else:
            raise AssertionError('FIN wire oracle accepted '+name)
    fingerprint = next(result for result in results if result['name'] == 'fin-callback-fingerprint')
    fingerprint['low_twelve_flag_controls'] = fin_flag_controls(out, raw, admission)
    return results


def mutate_spans(out, edits):
    for match, groups in sorted(edits, key=lambda item: item[0].start(), reverse=True):
        out = changed_groups(out, match, groups)
    return out


def reject_mutations(out, cases, label):
    results = []
    for name, candidate, reason in cases:
        n.require(candidate != out, label+' control really changes '+name)
        try:
            wire(candidate)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated '+label+' rejection '+name+': '+str(error))
            results.append(dict(name=name, rejected=reason))
        else:
            raise AssertionError(label+' oracle accepted '+name)
    return results


def phase_controls(out):
    actual = actual_admissions(out)
    packets = list(re.finditer(RX, out, re.M))
    first = next((m for m in packets if actual[m.start()]['state'] == 'FinWait1'
                  and (p := tcp_frame(bytes.fromhex(m[2]))) is not None
                  and p['flags'] == 0x10 and p['payload'] == 0), None)
    n.require(first is not None, 'TCP6 actual FinWait1 ACK exists for independent state controls')
    witness = actual[first.start()]
    half, pre = witness['half_match'], witness['phase_match']
    prior = max((m.end() for m in packets if m.end() < half.start()), default=-1)
    phases = [m for m in re.finditer(HALF_PHASE, out, re.M) if prior < m.start() < half.start()]
    waits = [m for m in re.finditer(HALF_WAIT,out,re.M) if prior < m.start() < half.start()]
    forged_state = mutate_spans(out, [(half, {3: 'FinWait2'}),
                                      *[(m, {3: 'FinWait2'}) for m in [*phases,*waits]]])
    forged_object = mutate_spans(out, [(half, {2: int(half[2])+100000}),
                                      *[(m, {2: int(m[2])+100000}) for m in [*phases,*waits]]])
    forged_reader = mutate_spans(out, [(m, {6: re.sub(r'generation: (\d+)',
                        lambda x: 'generation: '+str(int(x[1])+1), m[6])}) for m in phases])
    cases = [
        ('phase-before-original-ack-poll', forged_state,
         'TCP6 pre-ingest actual Pool state equals independent raw FIFO phase'),
        ('phase-wrong-stream-object', forged_object,
         'TCP6 exact reader state belongs to original stream object'),
        ('phase-reader-full-generation', forged_reader,
         'TCP6 pre-ingest readable owner equals prior original TX identity'),
    ]
    # Omit precisely the poll which consumed the actual local FIN ACK, together
    # with its corroborating state marker. The independent FIFO must keep FW1.
    decoded = tcp_frame(bytes.fromhex(first[2]))
    polls = [m for m in re.finditer(POLL, out, re.M) if m.start() > first.end() and m[1] == first[1]]
    n.require(polls, 'TCP6 exact local FIN ACK has an original poll control')
    poll = polls[0]
    following = [m for m in re.finditer(HALF_POLL, out, re.M) if m.start() > poll.end() and m[1] == poll[1]]
    n.require(following, 'TCP6 exact FIN ACK poll has actual state witness')
    missing_poll = out
    for item in sorted([poll, following[0]], key=lambda m: m.start(), reverse=True):
        missing_poll = missing_poll[:item.start()]+missing_poll[item.end():]
    cases.append(('missing-original-fin-ack-fifo-consumption', missing_poll,
                  'TCP6 pre-ingest actual Pool state equals independent raw FIFO phase'))
    results = reject_mutations(out, cases, 'phase')
    established_wait = next(m for m in re.finditer(HALF_WAIT,out,re.M) if m[3] == 'Established')
    original_phase = [m for m in re.finditer(HALF_PHASE,out[:established_wait.start()],re.M)
                      if m[1] == established_wait[1]][-1]
    results[0]['all_state_wait_controls'] = reject_mutations(out, [
        ('established-wait-wrong-raw-hash', changed_groups(out,established_wait,{5:int(established_wait[5])+1}),
         'TCP6 actual Wait retains exact state and pending raw frame'),
        ('established-wait-without-pending-raw', out+'\n'+established_wait[0]+'\n',
         'TCP6 actual Wait precedes its unique successful Complete'),
        ('established-wait-wrong-original-phase', changed_groups(out,original_phase,{2:int(original_phase[2])+100000}),
         'TCP6 actual Wait retains its exact original pre-ingest state and readable owner'),
    ], 'all-state-wait')
    return results


def publication_controls(out):
    """Future stream descriptions cannot justify earlier state observations."""
    actual = actual_admissions(out)
    transmissions, creators = tx_identities(out)
    raw = next(re.finditer(RX, out, re.M))
    absent = one(HALF_UNBOUND, out[:raw.start()], 'TCP6 first raw has one unpublished-object control')
    side = int(raw[1])
    future = next(item for item in transmissions if item['side'] == side and item['kind'] == 'Stream')
    n.require(raw.start() < future['at'], 'TCP6 publication control uses an actual future stream object')
    owner = creators[side]
    reader = (f'IoOwner {{ pid: Pid({owner[0]}), task: TaskKey {{ namespace: {owner[1]}, '
              f'slot: {owner[2]}, generation: {owner[3]} }} }}')
    state = 'Closed' if side == 0 else 'Listen'
    phase = (f'TCP6_HALF_RX_PHASE index={side} object={future["object"]} state={state} '
             f'bytes={absent[2]} hash={absent[3]} reader={reader}')
    primary = actual[raw.start()]['match']
    charge = primary[0].replace(f'TCP6_FIN_RX_CHARGE index={side}',
              f'TCP6_HALF_RX_CHARGE index={side} object={future["object"]} state={state}', 1)
    early = out[:raw.start()]+charge+'\n'+out[raw.start():]
    early = early[:absent.start()]+phase+early[absent.end():]
    live = next(item for item in actual.values() if item['state'] is not None)
    extra = (f'TCP6_HALF_RX_UNBOUND index={live["half_match"][1]} reason=NoPublishedStreamObject '
             f'bytes={live["half_match"][4]} hash={live["half_match"][6]}\n')
    with_live = out[:live['phase_match'].start()]+extra+out[live['phase_match'].start():]
    poll = next(re.finditer(HALF_POLL_UNBOUND, out, re.M))
    poll_side = int(poll[1])
    next_object = next(item['object'] for item in transmissions
                       if item['side'] == poll_side and item['kind'] == 'Stream')
    own_syn = any(item['side'] == poll_side and item['at'] < poll.start()
                  and (packet := tcp_frame(item['frame'])) is not None and packet['flags'] & 2
                  for item in transmissions)
    poll_state = ('SynSent' if own_syn else 'Closed') if poll_side == 0 else ('SynReceived' if own_syn else 'Listen')
    forged_poll = (f'TCP6_HALF_RX_POLL index={poll_side} object={next_object} state={poll_state} '
                   f'received={poll[2]} pending={poll[3]}')
    early_poll = out[:poll.start()]+forged_poll+out[poll.end():]
    return reject_mutations(out, [
        ('live-object-before-original-stream-tx', early,
         'TCP6 exact reader state belongs to original stream object'),
        ('poll-object-before-original-stream-tx', early_poll,
         'TCP6 actual poll state belongs to previously published original stream object'),
        ('live-frame-retains-unbound', with_live,
         'TCP6 live stream frame cannot retain an unpublished-object fallback'),
        ('unbound-without-successful-raw-frame', out+'\n'+absent[0]+'\n',
         'TCP6 every unpublished-object fallback pairs to its successful raw frame'),
    ], 'publication')


def half_controls(out):
    """New lifecycle mutations supplement the retained twenty-one FIN gates."""
    actual = actual_admissions(out)
    packets = list(re.finditer(RX, out, re.M))
    cases, repeated = [], {}
    for state, label in [('FinWait1', 'fin_ack'), ('FinWait2', 'halfclosed_data')]:
        raw = next(m for m in packets if actual[m.start()]['state'] == state
                   and eligible(state, tcp_frame(bytes.fromhex(m[2]))))
        record = actual[raw.start()]
        half, old = record['half_match'], record['match']
        cases.append((label+'-actual-owner-generation', mutate_spans(out,
                      [(half, {11: int(half[11])+1}), (old, {9: int(old[9])+1})]),
                      'TCP6 FIN actual Complete owner equals independently witnessed full owner'))
        wait = one(r'^TCP6_RX_WAIT kind='+label+r' .+$', out, 'TCP6 original half-close wait '+label)
        retry = one(r'^TCP6_RX_RETRY kind='+label+r' .+$', out, 'TCP6 original half-close retry '+label)
        cases.append((label+'-missing-wait', out[:wait.start()]+out[wait.end():],
                      'TCP6 one real same-frame Wait/Retry '+label))
        cases.append((label+'-missing-retry', out[:retry.start()]+out[retry.end():],
                      'TCP6 one real same-frame Wait/Retry '+label))
        hashed_waits = list(re.finditer(r'^TCP6_HALF_RX_WAIT index=([01]) object=(\d+) state='+state+
                           r' bytes=(\d+) hash=(\d+) preserved=1 witness=0$', out, re.M))
        n.require(hashed_waits, 'TCP6 original half-close hashed wait '+label)
        hashed = hashed_waits[0]
        cases.append((label+'-wait-different-frame', changed_groups(out, hashed, {4: int(hashed[4])+1}),
                      'TCP6 half-close Wait Retry retains exact phase object and raw frame '+state))
        repeated[label] = [(label+'-repeated-wait-different-frame-'+str(offset+2),
                            changed_groups(out, item, {4: int(item[4])+1}),
                            'TCP6 half-close Wait Retry retains exact phase object and raw frame '+state)
                           for offset,item in enumerate(hashed_waits[1:])]
        repeated[label].append((label+'-wait-after-actual-complete', out+'\n'+hashed[0]+'\n',
                                'TCP6 half-close Wait has zero admission then one actual reader charge '+state))
    tail = one(TAIL, out, 'TCP6 half-close original tail control')
    cases.append(('half-tail-literal', changed_groups(out, tail, {2: '000000'}),
                  'TCP6 FIN actual tail literal equals independently rebuilt original stream'))
    ready = one(HALF_READY, out, 'TCP6 half-close original strict ready control')
    direction = one(HALF_DIRECTION, out, 'TCP6 half-close original direction control')
    cases.append(('half-ready-before-fin-ack-poll', out[:direction.end()]+'\n'+ready[0]+
                  out[direction.end():ready.start()]+out[ready.end():],
                  'TCP6 half-close exact FIN ACK is consumed by original poll before strict readiness'))
    eof = one(EOF, out, 'TCP6 half-close original EOF control')
    cases.append(('half-eof-before-tail', out[:tail.start()]+eof[0]+'\n'+
                  out[tail.start():eof.start()]+out[eof.end():],
                  'TCP6 half-close original FIN ACK poll Q remaining data read R second FIN order'))
    read = one(HALF_DATA_READ, out, 'TCP6 half-close original data-read control')
    cases.append(('half-read-wrong-remaining-bytes', changed_groups(out, read, {2: '128' if read[2]=='15' else '15'}),
                  'TCP6 half-close exact original remaining binary stream and read chunk'))
    for marker in ['Q_received', 'R_received']:
        barrier = one(r'^RING3_TCP6_HALF_BARRIER side=([01]) event='+marker+'$', out,
                      'TCP6 half-close original IPC '+marker)
        cases.append(('half-missing-'+marker, out[:barrier.start()]+out[barrier.end():],
                      'TCP6 half-close exact real IPC barrier '+marker))
    done = one(r'^TCP6_HALF_RX_DONE .+$', out, 'TCP6 half-close original final DONE control')
    final_eof = one(r'^RING3_TCP6_HALF_LAST_EOF side=([01])$', out, 'TCP6 half-close original final EOF control')
    # Keep DONE after final EOF, but move the original final ACK poll behind it.
    fins = [item for item in tx_identities(out)[0]
            if (packet := tcp_frame(item['frame'])) is not None and packet['flags'] & 1]
    last_fin = sorted(fins,key=lambda item:item['at'])[-1]
    last_side = last_fin['side']
    last_end = (tcp_frame(last_fin['frame'])['seq']+1)&0xffffffff
    ack_raw = next(m for m in re.finditer(RX,out,re.M) if int(m[1])==last_side
                   and (packet:=tcp_frame(bytes.fromhex(m[2]))) is not None
                   and packet['flags']==0x10 and packet['payload']==0 and packet['ack']==last_end
                   and m.start()>last_fin['at'])
    poll = next(m for m in re.finditer(POLL,out,re.M) if m.start()>ack_raw.end() and int(m[1])==last_side)
    observed = next(m for m in re.finditer(HALF_POLL,out,re.M)
                    if m.start()>poll.end() and int(m[1])==last_side)
    n.require(observed.end() < done.start(), 'TCP6 final ACK control retains original paired poll before DONE')
    moved = out[:done.end()]+'\n'+poll[0]+'\n'+observed[0]+out[done.end():]
    for item in sorted([poll,observed],key=lambda m:m.start(),reverse=True):
        moved = moved[:item.start()]+moved[item.end():]
    cases.append(('half-done-before-final-original-ack-poll', moved,
                  'TCP6 FIN final opposite ACK is polled before complete DONE'))
    results = reject_mutations(out, cases, 'half-close')
    for label, extra in repeated.items():
        record = next(item for item in results if item['name'] == label+'-wait-different-frame')
        record['repeated_wait_hash_controls'] = reject_mutations(out, extra, 'repeated-half-close-wait')
    return results


def fin_flag_controls(out, raw, admission):
    """Reject each NS/reserved flag even with a valid checksum and raw hash."""
    original = bytes.fromhex(raw[2])
    n.require(out.count(original.hex()) == 2, 'FIN flag variants replace exact original TX and RX')
    results = []
    for name, bit in [('ns', 1), ('reserved-9', 2), ('reserved-10', 4), ('reserved-11', 8)]:
        changed_frame = bytearray(original)
        changed_frame[66] |= bit
        changed_frame[70:72] = bytes(2)
        pseudo = changed_frame[22:54]+struct.pack('!I3xB', len(changed_frame)-54, 6)
        changed_frame[70:72] = struct.pack('!H', n.checksum(pseudo+changed_frame[54:]))
        changed_frame = bytes(changed_frame)
        decoded = tcp_frame(changed_frame)
        n.require(decoded['flags'] == 0x11 | (bit << 8)
                  and n.checksum(pseudo+changed_frame[54:]) == 0,
                  'FIN NS reserved variant has independently valid checksum and exact low twelve flags')
        current = actual_admissions(out)[raw.start()]
        fingerprint = frame_hash(changed_frame)
        wait = one(FIN_WAIT, out, 'FIN flag variant original Wait')
        previous_raw = max((m.end() for m in re.finditer(RX,out,re.M) if m.end()<raw.start()),default=-1)
        phase_key = (raw[1],str(current['object']),current['state'],str(len(original)),str(frame_hash(original)))
        phases = [m for m in re.finditer(HALF_PHASE,out,re.M)
                  if previous_raw<m.start()<raw.start() and m.groups()[:5] == phase_key]
        waits = [m for m in re.finditer(HALF_WAIT,out,re.M)
                 if previous_raw<m.start()<raw.start() and m.groups() == phase_key]
        n.require(phases and waits, 'FIN flag control preserves all exact original phase and Wait observations')
        changed = mutate_spans(out.replace(original.hex(), changed_frame.hex()),
                  [(admission,{4:fingerprint}),(wait,{3:fingerprint}),
                   (current['half_match'],{6:fingerprint}),
                   *[(m,{5:fingerprint}) for m in phases],*[(m,{5:fingerprint}) for m in waits]])
        actual_admissions(changed)
        reason = 'TCP6 FIN exact empty FIN ACK control bits'
        try:
            wire(changed)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated FIN flag rejection '+name+': '+str(error))
            results.append(dict(name=name, low_twelve=decoded['flags'], valid_checksum=True,
                                actual_callback_hash_reconciled=True, rejected=reason))
        else:
            raise AssertionError('FIN wire accepted NS reserved flag '+name)
    return results




def canonical(value):
    return json.loads(json.dumps(value))


def audit_fin_failure(out):
    """Demand the real worker admission of the independently visible first FIN."""
    transmissions, creators = tx_identities(out)
    direction = one(DIRECTION, out, 'FIN negative exact direction')
    n.require(direction.groups() == ('server', 'inherited'), 'FIN negatives use the inherited receiver')
    fins = [(item, tcp_frame(item['frame'])) for item in transmissions
            if tcp_frame(item['frame']) is not None and tcp_frame(item['frame'])['flags'] & 1]
    n.require(len(fins) == 1, 'FIN negative has exactly one actual first FIN TX')
    first, decoded = fins[0]
    raw = first['frame']
    n.require(first['side'] == 1 and decoded['flags'] == 0x11 and decoded['payload'] == 0
              and raw[6:12] == bytes([2, 0, 0, 0, 0, 2])
              and raw[:6] == bytes([2, 0, 0, 0, 0, 1])
              and raw[12:14] == bytes.fromhex('86dd'), 'FIN negative exact real Ethernet FIN ACK')
    version, length, protocol, hop, src, dst = struct.unpack_from('!IHBB16s16s', raw, 14)
    n.require(version == 0x60000000 and len(raw) == 54+length and protocol == 6 and hop == 64
              and src == previous.address(1) and dst == previous.address(0)
              and n.checksum(src+dst+struct.pack('!I3xB', length, protocol)+raw[54:]) == 0,
              'FIN negative valid independent IPv6 TCP checksum and tuple')
    sport, dport = struct.unpack_from('!HH', raw, 54)
    n.require((sport, dport) == (23001, 23000), 'FIN negative original authorized ports')
    sender_syn = [tcp_frame(item['frame']) for item in transmissions if item['side'] == 1
                  and tcp_frame(item['frame']) is not None and tcp_frame(item['frame'])['flags'] & 2]
    n.require(len(sender_syn) == 1
              and decoded['seq'] == (sender_syn[0]['seq']+1+len(previous.REPLY)) & 0xffffffff,
              'FIN negative sequence is original reply stream end')
    incoming = list(re.finditer(RX, out, re.M))
    witnesses = list(re.finditer(ACTUAL, out, re.M))
    n.require(out.count('TCP6_FIN_RX_CHARGE ') == len(witnesses)
              and len(witnesses) == len(incoming)+1, 'FIN negative has one actual unconsumed admission')
    witness = witnesses[-1]
    side, size, charged, fingerprint, task, pid, namespace, slot, generation = map(int, witness.groups())
    owner = (pid, namespace, slot, generation)
    readable = [item['owner'] for item in transmissions if item['side'] == 0
                and item['category'] != 'control' and item['at'] < first['at']
                and tcp_frame(item['frame']) is not None]
    n.require(readable and owner == creators[1] and owner != readable[-1]
              and task == owner[2] and side == 0 and size == charged == len(raw)
              and fingerprint == frame_hash(raw) and first['end'] < witness.start(),
              'FIN negative actual Complete charges independently witnessed worker instead of reader')
    legacy_actual_admissions(out[:witness.start()]+out[witness.end():])
    n.require(not any((item := tcp_frame(bytes.fromhex(match[2]))) is not None
                      and item['flags'] & 1 for match in incoming),
              'FIN negative fails before first FIN is consumed')
    for kind in ('data', 'ack'):
        n.require(len(re.findall('TCP6_RX_WAIT kind='+kind+' ', out)) == 1
                  and len(re.findall('TCP6_RX_RETRY kind='+kind+' ', out)) == 1,
                  'FIN negative retains successful original data ACK budget controls')
    n.require('TCP6_RX_INJECTED_MUST_WAIT kind=fin' in out
              and 'TCP6_RX_WAIT kind=fin ' not in out and 'RING3_TCP6_FIN_EOF ' not in out,
              'FIN negative reaches only the designated actual must-wait assertion')

def marker(kind):
    import tcp6_finwait_mainline as m
    if kind == 'tcp6-original':
        return m.old6.EXTRA
    return m.MARKER if kind.startswith('tcp6-finwait') else m.fin_legacy.MARKER


def socket_evidence(out, kind):
    import tcp6_finwait_mainline as m
    if kind == 'tcp6-original':
        return m.old6.oracle.wire(out)
    direction = ('creator' if kind.endswith('-creator') else 'inherited')
    return dict(wire=wire(out, direction), controls=controls(out))


def audit_half_failure(out, kind):
    """Audit real worker Complete on the precise not-yet-consumed target frame."""
    phase = 'FinWait1' if 'finwait1-' in kind else 'FinWait2'
    label = 'fin_ack' if phase == 'FinWait1' else 'halfclosed_data'
    transmissions, creators = tx_identities(out, complete=False)
    direction = one(HALF_DIRECTION, out, 'TCP6 half-close negative exact direction')
    n.require(direction.groups() == ('client', 'inherited'), 'TCP6 half-close negatives use inherited first closer')
    fins = [item for item in transmissions if (pkt := tcp_frame(item['frame'])) is not None and pkt['flags'] & 1]
    n.require(len(fins) == 1 and fins[0]['side'] == 0, 'TCP6 half-close negative has one actual client first FIN')
    first = fins[0]
    first_packet = tcp_frame(first['frame'])
    fin_end = (first_packet['seq']+1) & 0xffffffff
    incoming = list(re.finditer(RX, out, re.M))
    callbacks = list(re.finditer(ACTUAL, out, re.M))
    n.require(len(callbacks) == len(incoming)+1, 'TCP6 half-close negative one actual unconsumed Complete')
    last = callbacks[-1]
    side, length, charged, fingerprint, task, pid, namespace, slot, generation = map(int, last.groups())
    owner = (pid, namespace, slot, generation)
    candidates = [item for item in transmissions if item['side'] == 1
                  and len(item['frame']) == length and frame_hash(item['frame']) == fingerprint
                  and item['end'] < last.start()]
    n.require(candidates, 'TCP6 half-close negative Complete identifies an original accepted physical TX')
    target = candidates[-1]
    raw, packet = target['frame'], tcp_frame(target['frame'])
    n.require(side == 0 and length == charged == len(raw) and owner == creators[1]
              and task == slot == owner[2] and packet is not None and eligible(phase, packet),
              'TCP6 half-close negative actual Complete charges original worker for exact phase shape')
    # Validate tuple and checksum independently even though the failing frame was
    # never published as a successful RX by the guest.
    n.require(raw[:6] == bytes([2,0,0,0,0,1]) and raw[6:12] == bytes([2,0,0,0,0,2])
              and raw[12:14] == bytes.fromhex('86dd'), 'TCP6 half-close negative exact Ethernet original NIC pair')
    version, size, protocol, hop, src, dst = struct.unpack_from('!IHBB16s16s', raw, 14)
    n.require(version == 0x60000000 and len(raw) == 54+size and protocol == 6 and hop == 64
              and src == previous.address(1) and dst == previous.address(0)
              and struct.unpack_from('!HH', raw, 54) == (23001,23000)
              and n.checksum(src+dst+struct.pack('!I3xB', size, protocol)+raw[54:]) == 0,
              'TCP6 half-close negative valid original IPv6 TCP checksum and tuple')
    # Replay only actual FIFO consumption up to failure. Enqueue and preview
    # never acknowledge a FIN and cannot advance this reconstruction.
    queues, ack_consumed, first_consumed = [[], []], False, False
    events = [(m.start(), 'rx', m) for m in incoming]
    events += [(m.start(), 'poll', m) for m in re.finditer(POLL, out, re.M)]
    for _, event, match in sorted(events):
        index = int(match[1])
        if event == 'rx':
            data = bytes.fromhex(match[2])
            decoded = tcp_frame(data)
            if decoded is not None:
                queues[index].append((data, decoded))
        else:
            received, pending = int(match[2]), int(match[3])
            n.require(0 < received <= len(queues[index]), 'TCP6 half-close negative original FIFO bounds')
            for data, decoded in queues[index][:received]:
                first_consumed |= index == 1 and data == first['frame']
                ack_consumed |= index == 0 and decoded['flags'] == 0x10 and decoded['payload'] == 0 and decoded['ack'] == fin_end
            del queues[index][:received]
            n.require(pending == len(queues[index]), 'TCP6 half-close negative original FIFO pending')
    n.require(first_consumed and ack_consumed == (phase == 'FinWait2')
              and (phase != 'FinWait1' or packet['ack'] == fin_end),
              'TCP6 half-close negative exact live phase follows original FIN ACK consumption')
    half = list(re.finditer(HALF_CHARGE, out, re.M))
    n.require(half, 'TCP6 half-close negative retains actual typed state callback')
    witness = half[-1]
    n.require((int(witness[1]), witness[3], int(witness[4]), int(witness[5]), int(witness[6]))
              == (0, phase, length, charged, fingerprint)
              and tuple(map(int, witness.groups()[7:])) == owner,
              'TCP6 half-close negative corroborates actual phase object full worker Complete')
    before = list(re.finditer(HALF_PHASE, out[:witness.start()], re.M))
    n.require(before and before[-1][3] == phase and int(before[-1][2]) == int(witness[2])
              and int(before[-1][4]) == length and int(before[-1][5]) == fingerprint,
              'TCP6 half-close negative preserves precise original pre-ingest phase and frame')
    reader = re.fullmatch(OWNER, before[-1][6])
    own_txs = [item for item in transmissions if item['side'] == 0 and item['category'] == 'inherited']
    n.require(reader and own_txs and tuple(map(int,reader.groups())) == own_txs[-1]['owner']
              and owner != own_txs[-1]['owner'], 'TCP6 half-close negative actual worker differs from live inherited reader')
    legacy_actual_admissions(out[:last.start()]+out[last.end():])
    n.require('TCP6_RX_INJECTED_MUST_WAIT kind='+label in out
              and 'TCP6_RX_WAIT kind='+label+' ' not in out and 'TCP6_RX_RETRY kind='+label+' ' not in out,
              'TCP6 half-close negative reaches exact actual must-wait assertion')


def audit_native(value, source):
    import tcp6_finwait_mainline as m
    m.audit_native(value, source)

def audit_control(record, tree, flags, case):
    import tcp6_finwait_mainline as m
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
              and case.get('secondary_assertion', '') in run['output']
              and '0 passed; 1 failed' in run['output'], 'designated native business assertion failure')

def audit_controls(value, source, native):
    import tcp6_finwait_mainline as m
    n.require(value['source'] == source and len(value['results']) == len(m.cases()), 'same-source native controls')
    tree = m.closure.source_tree()
    flags = m.native_base.dependency_flags(native['dependency'])
    for record, case in zip(value['results'], m.cases()):
        audit_control(record, tree, flags, case)

def audit_guest(value, directory, source):
    import tcp6_finwait_mainline as m
    import rx_mainline_evidence as evidence
    require = n.require
    kind = value['kind']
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
        case = m.guest_case(kind)
        require(m.read(directory/'mutation.json') == case, 'exact designated hardware gate')
        evidence.mutant_guard(directory, case['file'], case['old'], case['new'])
    require(len(value['raw']) == len(result['runs']) == (1 if failure else 2), 'complete fresh guest boot count')
    app = m.builder(kind)
    scenarios = app.SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1, m.s.u.ASYNC)
    scenario_marker = marker(kind) if kind.startswith('tcp6') else {
        'tcp4': m.rx.tcp.MARKER, 'udp6': m.rx.udp.MARKER, 'udp4': m.rx.tcp.rx.MARKER}[kind]
    extras = [*m.s.u.EXTRA, scenario_marker]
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
            if kind in ('tcp6-fin-preview-control', 'tcp6-fin-charge-control'):
                audit_fin_failure(text)
            elif kind.startswith('tcp6-finwait'):
                audit_half_failure(text, kind)
            continue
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
        expected = socket_evidence(text, kind) if kind.startswith('tcp6') else {
            'tcp4': lambda: m.rx.tcp.wire(text),
            'udp6': lambda: dict(udp6_rx=m.rx.udp.wire(text), oracle_controls=m.rx.udp.oracle_controls(text)),
            'udp4': lambda: m.rx.tcp.rx.wire(text)}[kind]()
        require(canonical(expected) == run['independent_wire']['socket']
                and canonical(m.s.u.wire(text, mode)) == run['independent_wire']['raw_irq'], 'independent actual wire replay')
    evidence.archive_guard(value, directory)
    require(value['artifacts'] == m.artifacts(directory) and value['build'] == m.read(directory/'kernel-build.json')
            and value['raw'] == m.read(directory/'raw-guests.json'), 'all guest raw and final artifact bytes')


def milestone_counts():
    import tcp6_finwait_mainline as m
    success = sum(2 for kind in m.KINDS if m.settings(kind)[3] is None)
    failures = sum(1 for kind in m.KINDS if m.settings(kind)[3] is not None)
    return dict(shared=1115+len(m.ADDED_RUST), retained=1115, added=len(m.ADDED_RUST),
                no_std=3, c_suites=len(m.c_suites()), c_controls=len(m.c_controls()), rust_controls=len(m.cases()),
                guest_boots=success+failures, successful_boots=success, designated_failures=failures, fresh_boots_on_replay=0)


def audit(value, output):
    import tcp6_finwait_mainline as m
    require = n.require
    require(value['schema'] == m.SCHEMA and value['status'] == 'milestone_passed',
            'formal bounded exact-phase half-close TCP6 milestone')
    source = m.snapshot()
    require(value['source'] == source and value['baseline'] == m.prior(),
            'formal exact current source and baseline')
    require(value['not_verified'] == m.LIMITS
            and value['windows_network_changes'] == value['public_connections'] == 0
            and value['counts'] == milestone_counts(), 'precise bounded milestone counts and limitations')
    frozen = m.frozen(output)
    require(frozen['source'] == source, 'formal exact frozen ZIP source and protected Shell')
    audit_native(value['native'], source)
    audit_controls(value['controls'], source, value['native'])
    require(set(value['guests']) == set(m.KINDS) and len(m.KINDS) == 16, 'sixteen exact phase FIN and retained guest groups')
    boots = successful = designated = 0
    for kind in m.KINDS:
        guest = value['guests'][kind]
        require(guest['kind'] == kind, 'exact guest group kind')
        audit_guest(guest, output/kind, source)
        count = len(guest['raw'])
        boots += count
        if m.settings(kind)[3] is None:
            successful += count
        else:
            designated += count
    require((boots, successful, designated) == (24, 16, 8), 'all twenty-four actual guest boots retained')
    require(value['native'] == m.read(output/'native/native.json')
            and value['controls'] == m.read(output/'controls/controls.json')
            and all(value['guests'][kind] == m.read(output/kind/'guest.json') for kind in m.KINDS),
            'formal embedded stage records match actual source files')
    require(value['artifacts'] == m.artifacts(output), 'complete current-batch artifact size and SHA manifest')


def receipt_controls(value, output):
    mutations = []
    def changed(name, reason):
        candidate = copy.deepcopy(value)
        mutations.append((name, candidate, reason))
        return candidate
    changed('source', 'formal exact current source and baseline')['source']['sha256'] = '0'*64
    changed('original-identities', 'native exact retained and added identities')['native']['identities'].pop()
    changed('missing-boot', 'precise bounded milestone counts and limitations')['counts']['successful_boots'] = 11
    changed('uncompiled-hardware', 'complete strict exact-feature guest build command')[
        'guests']['tcp6-fin-inherited']['build']['build']['exit_code'] = 1
    changed('host-boundary', 'precise bounded milestone counts and limitations')['windows_network_changes'] = 1
    for section, stage, name, reason in [
        ('c_native', 'build', 'c-suite-build-command', 'exact compiled C business source command and artifact'),
        ('c_native', 'run', 'c-suite-run-command', 'exact compiled C business source command and artifact'),
        ('c_controls', 'build', 'c-control-build-command', 'exact compiled designated C mechanism failure'),
        ('c_controls', 'run', 'c-control-run-command', 'exact compiled designated C mechanism failure'),
    ]:
        changed(name, reason)['native'][section][0][stage]['command'].append('--forged-command')
    changed('format-command', 'scoped strict Rust formatting')['native']['formatting']['command'].pop()
    changed('diff-command', 'strict Clippy and diff commands')['native']['diff_check']['command'].pop()
    changed('missing-fin-creator-group', 'sixteen exact phase FIN and retained guest groups')['guests'].pop('tcp6-fin-creator')
    changed('missing-fin-control-group', 'sixteen exact phase FIN and retained guest groups')['guests'].pop('tcp6-fin-charge-control')
    changed('fin-failure-as-success', 'compiled actual designated hardware assertion failure')[
        'guests']['tcp6-fin-preview-control']['status'] = 'development_guest_passed'
    changed('creator-direction-feature', 'guest exact frozen source and private scope')[
        'guests']['tcp6-fin-creator']['features'] = ['network-tcp6-fin-rx-probe']
    changed('missing-half-inherited-group', 'sixteen exact phase FIN and retained guest groups')['guests'].pop('tcp6-finwait-inherited')
    changed('missing-half-creator-group', 'sixteen exact phase FIN and retained guest groups')['guests'].pop('tcp6-finwait-creator')
    changed('missing-fw1-charge-control', 'sixteen exact phase FIN and retained guest groups')['guests'].pop('tcp6-finwait1-charge-control')
    changed('missing-fw2-charge-control', 'sixteen exact phase FIN and retained guest groups')['guests'].pop('tcp6-finwait2-charge-control')
    changed('half-creator-exact-feature', 'guest exact frozen source and private scope')[
        'guests']['tcp6-finwait-creator']['features'] = ['network-tcp6-finwait-rx-probe']
    changed('half-failure-as-success', 'compiled actual designated hardware assertion failure')[
        'guests']['tcp6-finwait2-preview-control']['status'] = 'development_guest_passed'
    results = []
    total = len(mutations)
    for name, candidate, reason in mutations:
        print('TCP6_RECEIPT_CONTROL_BEGIN name='+name+' passed='+str(len(results))+'/'+str(total), flush=True)
        try:
            audit(candidate, output)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated formal receipt rejection '+name+': '+str(error))
            results.append(dict(name=name, rejected=reason))
            print('TCP6_RECEIPT_CONTROL_OK name='+name+' passed='+str(len(results))+'/'+str(total), flush=True)
        else:
            raise AssertionError('formal receipt accepted '+name)
    print('TCP6_RECEIPT_CONTROLS_OK passed='+str(len(results))+'/'+str(total), flush=True)
    return results


def formal(stage, output, receipt):
    import tcp6_finwait_mainline as m
    output = Path(output)
    receipt = Path(receipt) if receipt is not None else None
    n.require(stage in ('aggregate', 'verify'), 'explicit formal aggregate or verify stage')
    n.require(output.is_dir(), 'existing complete milestone evidence')
    if stage == 'aggregate':
        n.require(receipt and receipt.resolve().parent == (m.ROOT/'docs').resolve() and not receipt.exists(),
                  'new formal receipt under docs')
        value = dict(schema=m.SCHEMA, status='milestone_passed', source=m.snapshot(), baseline=m.prior(),
                     not_verified=m.LIMITS, windows_network_changes=0, public_connections=0,
                     native=m.read(output/'native/native.json'), controls=m.read(output/'controls/controls.json'),
                     guests={kind: m.read(output/kind/'guest.json') for kind in m.KINDS},
                     artifacts=m.artifacts(output), counts=milestone_counts())
        audit(value, output)
        value['receipt_controls'] = receipt_controls(value, output)
        m.save(receipt, value)
    else:
        n.require(receipt and receipt.is_file(), 'existing formal receipt')
        value = m.read(receipt)
    audit(value, output)
    n.require(value['receipt_controls'] == receipt_controls(value, output)
              and len(value['receipt_controls']) == 21, 'twenty-one actual receipt controls replayed')
    print('TCP6_FINWAIT_MAINLINE_RECEIPT_OK shared='+str(value['counts']['shared'])
          +' retained=1115 added='+str(value['counts']['added'])
          +' guest_boots=24 success=16 designated_failures=8 fresh_boots=0 windows_network_changes=0', flush=True)
    return value


def self_test():
    """Input-policy unit checks only; these are not guest or formal evidence."""
    checked, admitted = 0, Counter()
    allowed = {'Established': {(0x10,0),(0x10,1),(0x18,0),(0x18,1),(0x11,0)},
               'FinWait1': {(0x10,0)}, 'FinWait2': {(0x10,1),(0x18,1)}}
    for state in STATES:
        for flags in range(4096):
            for payload in (0,1):
                actual = eligible(state, dict(flags=flags, payload=payload))
                n.require(actual == ((flags,payload) in allowed.get(state,set())),
                          'TCP6 exact low-twelve-bit independent phase matrix')
                checked += 1
                if actual:
                    admitted[state] += 1
    n.require(checked == 90112 and dict(admitted) == {'Established':5,'FinWait1':1,'FinWait2':2},
              'TCP6 exact exhaustive phase policy cardinality')
    n.require(frame_hash(b'') == 0xcbf29ce484222325 and frame_hash(b'abc') == 0xe71fa2190541574b,
              'TCP6 independent known FNV-1a wire fingerprint vectors')
    return dict(status='input_policy_self_test_passed', matrix_shapes=checked,
                allowed_shapes=dict(admitted), guest_boots=0, formal_stages=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--self-test', action='store_true')
    source.add_argument('--stdout', type=Path, help='Replay a saved UTF-8 UART log; no compilation or VM launch.')
    source.add_argument('--raw-json', type=Path, help='Replay one saved raw run or a raw-guests JSON list.')
    source.add_argument('--stage', choices=['aggregate', 'verify'])
    parser.add_argument('--direction', choices=['inherited', 'creator'])
    parser.add_argument('--run-index', type=int)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    if args.self_test:
        n.require(all(v is None for v in (args.output,args.receipt,args.direction,args.run_index)),
                  'self test does not publish or consume formal evidence')
        print(json.dumps(self_test(), sort_keys=True), flush=True)
        return
    if args.stage:
        n.require(args.output is not None and args.receipt is not None
                  and args.direction is None and args.run_index is None, 'formal stage exact arguments')
        formal(args.stage, args.output, args.receipt)
        return
    n.require(args.output is None and args.receipt is None, 'wire replay cannot publish formal receipt')
    if args.stdout is not None:
        n.require(args.stdout.is_file() and args.run_index is None, 'existing saved UART file')
        text = args.stdout.read_text(encoding='utf-8')
    else:
        n.require(args.raw_json.is_file(), 'existing saved raw JSON file')
        raw = json.loads(args.raw_json.read_text(encoding='utf-8'))
        if isinstance(raw, dict) and 'raw' in raw:
            raw = raw['raw']
        if isinstance(raw, list):
            index = 0 if args.run_index is None else args.run_index
            n.require(0 <= index < len(raw), 'existing raw run index')
            raw = raw[index]
        else:
            n.require(args.run_index is None, 'single raw run has no index')
        n.require(isinstance(raw, dict) and isinstance(raw.get('stdout'), str), 'raw record contains actual UART text')
        text = raw['stdout']
    value = dict(schema=SCHEMA, status='recorded_wire_replay_passed', evidence_scope='recorded_uart_only',
                 wire=wire(text, args.direction), controls=controls(text))
    n.require(len(value['controls']) == (33 if profile_of(text) == 'finwait' else 29),
              'retained wire gates and exact phase controls replayed')
    print(json.dumps(value, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
