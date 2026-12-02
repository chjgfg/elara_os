"""Independent Ethernet/IPv6/TCP oracle for real Ring3 UART traces."""
import re
import struct
import nic_acceptance as n

FRAMES = r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$'
REQUEST = bytes(i ^ 0x5a for i in range(256))
REPLY = b'reply after EOF'


def address(side):
    return bytes.fromhex('20010db8000000000000000000000000')[:-1] + bytes([side + 1])


def wire(out):
    frames = list(re.finditer(FRAMES, out, re.M))
    n.require(bool(frames), 'actual TCP6 hardware frames')
    dads, ns, na = [0, 0], [0, 0], [0, 0]
    dad_offsets, syn, fin = [None, None], [[], []], [[], []]
    streams, acks, segments = [{}, {}], [[], []], [0, 0]
    total, first_tcp, first_reply = 0, len(out), len(out)
    for match in frames:
        side, frame = int(match[1]), bytes.fromhex(match[2])
        own, peer = address(side), address(1-side)
        mac = bytes([2, 0, 0, 0, 0, side+1])
        other = bytes([2, 0, 0, 0, 0, 2-side])
        total += len(frame)
        n.require(74 <= len(frame) <= 1514 and frame[6:12] == mac and frame[12:14] == b'\x86\xdd',
                  'exact TCP6 Ethernet source and protocol')
        first, length, protocol, hop, source, destination = struct.unpack_from('!IHBB16s16s', frame, 14)
        n.require(first == 0x60000000 and len(frame) == 54+length, 'exact unfragmented TCP6 IPv6 length')
        body = frame[54:]
        pseudo = source+destination+struct.pack('!I3xB', length, protocol)
        n.require(n.checksum(pseudo+body) == 0, 'independent TCP6 pseudo-header checksum')
        if protocol == 58:
            n.require(hop == 255 and len(body) >= 24 and body[1] == 0, 'TCP6 ND hop limit and code')
            target = body[8:24]
            if body[0] == 135:
                multicast = bytes.fromhex('ff0200000000000000000001ff')+target[-3:]
                n.require(destination == multicast and frame[:6] == b'\x33\x33\xff'+target[-3:]
                          and body[4:8] == bytes(4), 'TCP6 exact solicited-node mapping')
                if source == bytes(16):
                    n.require(target == own and len(body) == 24, 'TCP6 DAD target without source option')
                    dads[side] += 1
                    dad_offsets[side] = match.start()
                else:
                    n.require(source == own and target == peer and body[24:] == bytes([1, 1])+mac,
                              'TCP6 exact neighbor solicitation')
                    ns[side] += 1
            else:
                n.require(body[0] == 136 and source == target == own and destination == peer
                          and frame[:6] == other and body[4:8] == b'\x60\0\0\0'
                          and body[24:] == bytes([2, 1])+mac, 'TCP6 exact solicited neighbor advertisement')
                na[side] += 1
            continue
        first_tcp = min(first_tcp, match.start())
        n.require(protocol == 6 and hop == 64 and source == own and destination == peer and frame[:6] == other,
                  'TCP6 complete scoped wire addresses')
        n.require(len(body) >= 20, 'TCP6 complete transport header')
        sport, dport, seq, ack, control, _, _, urgent = struct.unpack_from('!HHIIHHHH', body)
        n.require((sport, dport) == (23000+side, 23001-side), 'TCP6 exact authorized wire ports')
        header, flags = (control >> 12)*4, control & 511
        n.require(20 <= header <= len(body) and not flags & 4 and not urgent, 'TCP6 header bounds without reset')
        if flags & 2:
            syn[side].append((seq, match.start(), ack, bool(flags & 16)))
        if flags & 16:
            acks[side].append((ack, match.start()))
        payload = body[header:]
        for offset, byte in enumerate(payload):
            at = (seq+bool(flags & 2)+offset) & 0xffffffff
            n.require(at not in streams[side] or streams[side][at] == byte, 'TCP6 no conflicting retransmission bytes')
            streams[side][at] = byte
        if payload:
            segments[side] += 1
            n.require(len(payload) <= 128, 'TCP6 original caller buffer bounds each segment')
            if side:
                first_reply = min(first_reply, match.start())
        if flags & 1:
            fin[side].append(((seq+len(payload)) & 0xffffffff, match.start()))
    n.require(dads == [1, 1] and all(ns) and all(na), 'TCP6 both actual DAD and bidirectional ND')
    for side in [0, 1]:
        queued = re.findall(r'RING3_TCP6_DAD index='+str(side)+r' state=ProbeQueued now_ms=(\d+)', out)
        waiting = list(re.finditer(r'RING3_TCP6_DAD index='+str(side)+r' state=Waiting [{] until: (\d+) [}] now_ms=(\d+)', out))
        preferred = list(re.finditer(r'RING3_TCP6_DAD index='+str(side)+r' state=Preferred now_ms=(\d+)', out))
        n.require(len(queued) == len(waiting) == len(preferred) == 1, 'TCP6 unique actual DAD lifecycle')
        until, handoff = map(int, waiting[0].groups())
        n.require(until == handoff+1000 and int(queued[0]) <= handoff and int(preferred[0][1]) >= until
                  and dad_offsets[side] < waiting[0].start() < preferred[0].start() < first_tcp,
                  'TCP6 one second DAD wait after actual backend handoff')
    for side, expected in enumerate([REQUEST, REPLY]):
        n.require(len(syn[side]) == len(fin[side]) == 1, 'TCP6 one actual SYN and FIN per side')
        initial = (syn[side][0][0]+1) & 0xffffffff
        wanted = {(initial+i) & 0xffffffff: byte for i, byte in enumerate(expected)}
        n.require(streams[side] == wanted and fin[side][0][0] == (initial+len(expected)) & 0xffffffff,
                  'TCP6 exact binary stream and FIN sequence')
    # Validate both stream structures before ACKs: a removed server FIN may
    # also carry the sole ACK of the client FIN. Keep the primary cause exact.
    for side in [0, 1]:
        end, position = fin[side][0]
        n.require(any(ack == (end+1) & 0xffffffff and at > position for ack, at in acks[1-side]),
                  'TCP6 actual opposite direction ACK after each FIN')
    n.require(syn[0][0][1] < syn[1][0][1] and syn[1][0][3]
              and syn[1][0][2] == (syn[0][0][0]+1) & 0xffffffff
              and any(ack == (syn[1][0][0]+1) & 0xffffffff and at > syn[1][0][1] for ack, at in acks[0]),
              'TCP6 actual three-way handshake')
    ready = list(re.finditer(r'^RING3_TCP6_LISTEN_READY$', out, re.M))
    n.require(len(ready) == 1 and ready[0].start() < first_tcp, 'TCP6 actual listen readiness before SYN')
    eof = list(re.finditer(r'^RING3_TCP6_SERVER_EOF request=256 chunks=13$', out, re.M))
    n.require(len(eof) == 1 and fin[0][0][1] < eof[0].start() < first_reply, 'TCP6 reply really follows peer EOF')
    markers = ['POLICY_OK side=0', 'POLICY_OK side=1', 'EXEC_CLOEXEC_OK', 'FORK_EXEC_OK',
               'PARTIAL_WRITE first=128 total=256', 'CLIENT_OK request=256 reply=15 eof=true chunks=3',
               'SERVER_OK reply=15 after_eof=true']
    for marker in markers:
        n.require(out.count('RING3_TCP6_'+marker+'\n') == 1, 'TCP6 actual Ring3 assertion: '+marker)
    n.require(segments[0] >= 2 and segments[1] >= 1, 'TCP6 actual segmented request and reply')
    life = re.findall(r'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+)', out)
    n.require(len(life) == 1 and tuple(map(int, life[0])) == (total, total), 'TCP6 reclaimed references and exact wire totals')
    return {'frames':len(frames), 'wire_bytes':total, 'dad':dads, 'ns':ns, 'na':na,
            'request_bytes':256, 'reply_bytes':15, 'data_segments':segments, 'fin_acks':[True, True],
            'actual_fork_exec_cloexec':True, 'final_actors':0, 'final_sockets':0, 'final_references':0,
            'backend':'real_ring3_virtio_private_hub'}


def repaired(frame):
    frame[70:72] = b'\0\0'
    pseudo = frame[22:54]+struct.pack('!I3xB', len(frame)-54, 6)
    frame[70:72] = struct.pack('!H', n.checksum(pseudo+frame[54:]))
    return frame.hex()


def controls(out):
    frames = list(re.finditer(FRAMES, out, re.M))
    target = next(m for m in frames if bytes.fromhex(m[2])[20] == 6
                  and len(bytes.fromhex(m[2])) > 54+(bytes.fromhex(m[2])[66] >> 4)*4)
    raw = bytes.fromhex(target[2])
    cases = []
    for name, reason in [('checksum', 'independent TCP6 pseudo-header checksum'),
                         ('valid-payload', 'TCP6 exact binary stream and FIN sequence'),
                         ('valid-port', 'TCP6 exact authorized wire ports')]:
        frame = bytearray(raw)
        frame[55 if name == 'valid-port' else 54+(frame[66] >> 4)*4] ^= 1
        encoded = frame.hex() if name == 'checksum' else repaired(frame)
        cases.append((name, out[:target.start(2)]+encoded+out[target.end(2):], reason))
    early = re.search(r'(RING3_TCP6_DAD index=0 state=Preferred now_ms=)(\d+)', out)
    cases.append(('early-dad', out[:early.start(2)]+'0'+out[early.end(2):],
                  'TCP6 one second DAD wait after actual backend handoff'))
    server_fin = next(m for m in frames if m[1] == '1' and bytes.fromhex(m[2])[20] == 6 and bytes.fromhex(m[2])[67] & 1)
    cases.append(('missing-server-fin', out[:server_fin.start()]+out[server_fin.end():],
                  'TCP6 one actual SYN and FIN per side'))
    client_fin = next(m for m in frames if m[1] == '0' and bytes.fromhex(m[2])[20] == 6 and bytes.fromhex(m[2])[67] & 1)
    frame = bytes.fromhex(client_fin[2])
    end = (struct.unpack_from('!I', frame, 58)[0]+len(frame)-54-(frame[66] >> 4)*4+1) & 0xffffffff
    def wrong_ack(match):
        frame = bytearray.fromhex(match[2])
        if match[1] == '1' and frame[20] == 6 and frame[67] & 16 and struct.unpack_from('!I', frame, 62)[0] == end:
            struct.pack_into('!I', frame, 62, (end-1) & 0xffffffff)
            return match[0][:match.start(2)-match.start()]+repaired(frame)
        return match[0]
    cases.append(('missing-fin-ack', re.sub(FRAMES, wrong_ack, out, flags=re.M),
                  'TCP6 actual opposite direction ACK after each FIN'))
    cases.append(('missing-readiness', out.replace('RING3_TCP6_LISTEN_READY\n', ''),
                  'TCP6 actual listen readiness before SYN'))
    results = []
    for name, changed, reason in cases:
        n.require(changed != out, 'TCP6 independent oracle control really changes bytes: '+name)
        try:
            wire(changed)
        except AssertionError as error:
            n.require(str(error) == reason, 'TCP6 designated independent oracle rejection: '+name+': '+str(error))
            results.append({'name':name, 'rejected':reason})
        else:
            raise AssertionError('TCP6 independent oracle accepted '+name)
    return results
