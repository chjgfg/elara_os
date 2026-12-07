"""Independent Python oracle for the public-API static TCP6 Ethernet probe."""
import re
import struct
import nic_acceptance as n

REQUEST = b'reliable TCP\0request'
REPLY = b'reply after EOF'


def address(side):
    return bytes.fromhex('20010db8000000000000000000000000')[:-1]+bytes([side+1])


def oracle(output):
    frames = re.findall(r'^TCP6_FRAME time=(\d+) hex=([0-9a-f]+)$', output, re.M)
    n.require(bool(frames), 'actual TCP6 wire trace')
    dads, ns, na = [0, 0], [0, 0], [0, 0]
    syn, fin, streams, acknowledgments = [[], []], [[], []], [{}, {}], [[], []]
    segments = [0, 0]
    for clock, encoded in frames:
        frame = bytes.fromhex(encoded)
        n.require(74 <= len(frame) <= 1514 and frame[12:14] == b'\x86\xdd', 'bounded IPv6 Ethernet frame')
        side = frame[11]-1
        n.require(side in [0, 1], 'known wire source')
        own, peer = address(side), address(1-side)
        mac, other = bytes([2, 0, 0, 0, 0, side+1]), bytes([2, 0, 0, 0, 0, 2-side])
        n.require(frame[6:12] == mac, 'exact Ethernet source')
        first, length, proto, hop, source, destination = struct.unpack_from('!IHBB16s16s', frame, 14)
        n.require(first == 0x60000000 and len(frame) == 54+length, 'exact unfragmented IPv6 length')
        body = frame[54:]
        pseudo = source+destination+struct.pack('!I3xB', length, proto)
        n.require(n.checksum(pseudo+body) == 0, 'independent IPv6 pseudo-header checksum')
        if proto == 58:
            n.require(hop == 255 and len(body) >= 24 and body[1] == 0, 'ND hop and code')
            target = body[8:24]
            if body[0] == 135:
                expected = bytes.fromhex('ff0200000000000000000001ff000000')[:-1]+target[-1:]
                n.require(destination == expected and frame[:6] == b'\x33\x33'+destination[-4:] and body[4:8] == bytes(4), 'exact NS multicast target')
                if source == bytes(16):
                    n.require(int(clock) == 0 and target == own and len(body) == 24, 'actual DAD before use without source option')
                    dads[side] += 1
                else:
                    n.require(source == own and target == peer and body[24:] == bytes([1, 1])+mac and int(clock) >= 1000, 'solicited neighbor resolution after DAD')
                    ns[side] += 1
            else:
                n.require(body[0] == 136 and source == target == own and destination == peer and frame[:6] == other and body[4:8] == b'\x60\0\0\0' and body[24:] == bytes([2, 1])+mac, 'exact solicited NA and option')
                na[side] += 1
            continue
        n.require(proto == 6 and hop == 64 and source == own and destination == peer and frame[:6] == other and int(clock) >= 1000, 'TCP6 scoped source and destination after DAD')
        n.require(len(body) >= 20, 'complete TCP header')
        sport, dport, sequence, ack, control, window, check, urgent = struct.unpack_from('!HHIIHHHH', body)
        n.require((sport, dport) == ((53000, 80) if side == 0 else (80, 53000)), 'exact TCP6 ports')
        header, flags = (control >> 12)*4, control & 511
        n.require(20 <= header <= len(body) and not flags & 4 and not urgent, 'TCP header bounds and no reset')
        if flags & 2:
            syn[side].append(sequence)
        if flags & 16:
            acknowledgments[side].append(ack)
        payload = body[header:]
        for offset, byte in enumerate(payload):
            at = (sequence+bool(flags & 2)+offset) & 0xffffffff
            n.require(at not in streams[side] or streams[side][at] == byte, 'no conflicting retransmission bytes')
            streams[side][at] = byte
        if payload:
            segments[side] += 1
            n.require(len(payload) <= 16, 'original sixteen-byte buffer bounds each segment')
        if flags & 1:
            fin[side].append((sequence+len(payload)) & 0xffffffff)
    n.require(dads == [1, 1] and all(ns) and all(na), 'both actual DAD and two-way ND')
    for side, expected in enumerate([REQUEST, REPLY]):
        n.require(len(syn[side]) == 1 and len(fin[side]) == 1, 'one actual SYN and FIN per side')
        initial = (syn[side][0]+1) & 0xffffffff
        wanted = {(initial+i) & 0xffffffff: byte for i, byte in enumerate(expected)}
        n.require(streams[side] == wanted and fin[side][0] == (initial+len(expected)) & 0xffffffff, 'complete exact binary stream and FIN sequence')
        n.require((fin[side][0]+1) & 0xffffffff in acknowledgments[1-side], 'actual opposite wire ACK includes FIN')
    marker = f'TCP6_CHANNEL_STREAM_OK sent={len(REQUEST)} reply={len(REPLY)} tx_capacity=16 receive_chunks=5,3 both_eof=true stale_rejected=true passive_rearmed=true backend=in_process'
    n.require(marker in output and segments[0] >= 2 and segments[1] >= 1, 'public API partial stream, EOF and reuse assertions')
    return {'frames':len(frames), 'dad':dads, 'ns':ns, 'na':na, 'request_bytes':len(REQUEST),
            'reply_bytes':len(REPLY), 'data_segments':segments, 'fin_acks':[True, True],
            'backend':'in_process_ethernet', 'host_sockets':0}


def controls(output):
    matches = list(re.finditer(r'^TCP6_FRAME time=\d+ hex=([0-9a-f]+)$', output, re.M))
    target = next(m for m in matches if bytes.fromhex(m[1])[20] == 6 and len(bytes.fromhex(m[1])) > 74 and bytes.fromhex(m[1])[67] & 8)
    raw = bytes.fromhex(target[1])
    header = (raw[66] >> 4)*4
    n.require(54+header < len(raw), 'oracle control uses a real nonempty payload')
    rejected = []
    for name in ['checksum', 'valid-checksum-payload', 'valid-checksum-port', 'missing-server-fin']:
        if name == 'missing-server-fin':
            mutated = '\n'.join(line for line in output.splitlines() if not (
                line.startswith('TCP6_FRAME ') and bytes.fromhex(line.split('hex=')[1])[20] == 6
                and bytes.fromhex(line.split('hex=')[1])[11] == 2
                and bytes.fromhex(line.split('hex=')[1])[67] & 1))
        else:
            frame = bytearray(raw)
            frame[54+header if name != 'valid-checksum-port' else 55] ^= 1
            if name != 'checksum':
                frame[70:72] = b'\0\0'
                pseudo = frame[22:54]+struct.pack('!I3xB', len(frame)-54, 6)
                frame[70:72] = struct.pack('!H', n.checksum(pseudo+frame[54:]))
            mutated = output[:target.start(1)]+frame.hex()+output[target.end(1):]
        try:
            oracle(mutated)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError('independent oracle accepted '+name)
    return rejected
