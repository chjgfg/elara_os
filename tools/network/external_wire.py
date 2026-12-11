"""Independent byte decoder for the external Ring3 guest's captured NIC frames."""
from __future__ import annotations
import hashlib
import ipaddress
import re
import struct


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    value = sum(struct.unpack('!'+str(len(data)//2)+'H', data))
    while value >> 16:
        value = (value & 65535)+(value >> 16)
    return (~value) & 65535


def dns_name(data, cursor):
    labels, visited, end = [], set(), None
    for _ in range(128):
        require(cursor < len(data) and cursor not in visited, 'DNS name bounds and acyclic pointers')
        visited.add(cursor)
        length = data[cursor]
        if length & 192 == 192:
            require(cursor+1 < len(data), 'DNS pointer bounds')
            if end is None:
                end = cursor+2
            cursor = ((length & 63) << 8)+data[cursor+1]
            continue
        require(length <= 63 and cursor+1+length <= len(data), 'DNS label bounds')
        cursor += 1
        if not length:
            return b'.'.join(labels).lower(), end if end is not None else cursor
        labels.append(data[cursor:cursor+length])
        cursor += length
    raise AssertionError('DNS name work bound')


def dns_records(query, reply, host):
    require(len(query) >= 12 and len(reply) >= 12 and query[:2] == reply[:2], 'matching DNS transaction')
    require(struct.unpack_from('!H', query, 4)[0] == struct.unpack_from('!H', reply, 4)[0] == 1, 'one original DNS question')
    require(reply[2] & 128 and not reply[2] & 122 and not reply[3] & 15, 'successful nontruncated DNS response')
    name, at = dns_name(query, 12)
    actual, start = dns_name(reply, 12)
    require(name == actual == host.encode('ascii') and query[at:at+4] == reply[start:start+4] == b'\0\1\0\1', 'exact original A/IN question')
    at = start+4
    answers = []
    an, ns, ar = struct.unpack_from('!HHH', reply, 6)
    require(an+ns+ar <= 64, 'bounded DNS records')
    for j in range(an+ns+ar):
        owner, at = dns_name(reply, at)
        require(at+10 <= len(reply), 'DNS RR header')
        kind, klass, ttl, length = struct.unpack_from('!HHIH', reply, at)
        at += 10
        require(at+length <= len(reply), 'DNS RR bytes')
        if j < an and klass == 1:
            if kind == 1:
                require(length == 4, 'DNS A width')
                answers.append((owner, str(ipaddress.IPv4Address(reply[at:at+4])), ttl, False))
            elif kind == 5:
                target, end = dns_name(reply, at)
                require(end == at+length, 'DNS CNAME exact width')
                answers.append((owner, target, ttl, True))
        at += length
    require(at == len(reply), 'DNS no trailing bytes')
    current = name
    for _ in range(8):
        addresses = {record[1] for record in answers if record[0] == current and not record[3]}
        if addresses:
            return addresses
        aliases = {record[1] for record in answers if record[0] == current and record[3]}
        require(len(aliases) == 1, 'one relevant DNS CNAME')
        current = aliases.pop()
    raise AssertionError('bounded DNS CNAME chain')


def join_stream(segments, base):
    result = {}
    for sequence, payload in segments:
        offset = (sequence-base) & 0xffffffff
        require(offset < 65536, 'bounded TCP stream offset')
        for i, byte in enumerate(payload):
            require(offset+i not in result or result[offset+i] == byte, 'consistent TCP retransmission bytes')
            result[offset+i] = byte
    require(result and set(result) == set(range(max(result)+1)), 'complete contiguous observed TCP stream')
    return bytes(result[i] for i in range(len(result)))


def verify(out, host):
    frames = re.findall(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$', out, re.M)
    require(frames, 'real captured NIC frames')
    total = {'TX':0, 'RX':0}
    udp = {'TX':[], 'RX':[]}
    streams = {'TX':[], 'RX':[]}
    bases, peers, fin, syn_ack = {}, set(), set(), {}
    guest_acks = set()
    tcp_packets = 0
    for direction, encoded in frames:
        data = bytes.fromhex(encoded)
        total[direction] += len(data)
        require(len(data) >= 14, 'Ethernet width')
        kind = struct.unpack_from('!H', data, 12)[0]
        if kind == 0x806:
            require(len(data) >= 42, 'ARP frame')
            continue
        require(kind == 0x800, 'IPv4 Ethernet traffic')
        ip = data[14:]
        require(len(ip) >= 20, 'IPv4 minimum width')
        length = struct.unpack_from('!H', ip, 2)[0]
        require(ip[0] == 0x45 and 20 <= length <= len(ip) and checksum(ip[:20]) == 0, 'IPv4 length and header checksum')
        require(struct.unpack_from('!H', ip, 6)[0] & 0x3fff == 0, 'unfragmented observed IPv4 traffic')
        proto, source, destination = ip[9], ip[12:16], ip[16:20]
        payload = ip[20:length]
        pseudo = source+destination+b'\0'+bytes([proto])+struct.pack('!H', len(payload))
        require(checksum(pseudo+payload) == 0, 'transport pseudoheader checksum')
        local, peer = (source, destination) if direction == 'TX' else (destination, source)
        require(local == bytes([10,0,2,15]), 'original guest source and destination')
        a, b = struct.unpack_from('!HH', payload)
        local_port, peer_port = (a,b) if direction == 'TX' else (b,a)
        if proto == 17:
            require(peer == bytes([10,0,2,3]) and (local_port,peer_port) == (53000,53), 'original DNS endpoint policy')
            require(struct.unpack_from('!H', payload, 4)[0] == len(payload), 'UDP exact length')
            udp[direction].append(payload[8:])
            continue
        require(proto == 6 and (local_port,peer_port) == (54000,80), 'original TCP endpoint policy')
        peers.add(str(ipaddress.IPv4Address(peer)))
        tcp_packets += 1
        header = (payload[12] >> 4)*4
        require(20 <= header <= len(payload), 'TCP data offset')
        sequence = struct.unpack_from('!I', payload, 4)[0]
        acknowledgement = struct.unpack_from('!I', payload, 8)[0]
        flags = payload[13]
        require(not flags & 4, 'no TCP reset in accepted external exchange')
        if flags & 2:
            base = (sequence+1) & 0xffffffff
            require(direction not in bases or bases[direction] == base, 'consistent original SYN retransmissions')
            bases[direction] = base
            if direction == 'RX':
                require(flags & 16, 'remote SYN acknowledges original guest SYN')
                syn_ack[direction] = acknowledgement
        if direction == 'TX' and flags & 16:
            guest_acks.add(acknowledgement)
        if flags & 1:
            fin.add(direction)
        if payload[header:]:
            streams[direction].append((sequence, payload[header:]))
    dns_log = re.findall(r'^RING3_NET_DNS_OK host='+re.escape(host)+r' ipv4=(\d+\.\d+\.\d+\.\d+)$', out, re.M)
    require(len(dns_log) == 1 and udp['TX'] and udp['RX'], 'one actual application DNS result and captured exchange')
    addresses = set()
    for response in udp['RX']:
        matching = [query for query in udp['TX'] if query[:2] == response[:2]]
        require(matching, 'DNS response corresponds to emitted guest question')
        addresses |= dns_records(matching[0], response, host)
    require(dns_log[0] in addresses and peers == {dns_log[0]}, 'application and TCP peer use DNS-derived address')
    require(set(bases) == {'TX','RX'} and 'RX' in fin, 'observed real TCP handshake and remote EOF')
    require(syn_ack.get('RX') == bases['TX'] and bases['RX'] in guest_acks, 'both sides acknowledge original TCP handshake')
    request = join_stream(streams['TX'], bases['TX'])
    response = join_stream(streams['RX'], bases['RX'])
    require(request == b'GET /robots.txt HTTP/1.0\r\nHost: '+host.encode('ascii')+b'\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n', 'actual Ring3 HTTP request bytes')
    head, body = response.split(b'\r\n\r\n', 1)
    status_line=head.split(b'\r\n',1)[0]
    require(status_line.startswith((b'HTTP/1.0 ',b'HTTP/1.1 ')), 'actual HTTP response protocol')
    status=int(status_line.split(b' ',2)[1])
    require(200 <= status < 400, 'successful or redirect HTTP response from requested real website')
    location=None
    for line in head.split(b'\r\n')[1:]:
        if line.lower().startswith(b'location:'):
            location=line.split(b':',1)[1].strip().decode('ascii')
    if 300 <= status < 400:
        require(location == 'https://'+host+'/robots.txt', 'observed requested-site HTTPS redirect is explicitly reported')
    else:
        require(b'user-agent' in body.lower(), 'actual robots.txt response body')
    http_log = re.findall(r'^RING3_NET_HTTP_OK status=(\d+) header=(\d+) body=(\d+)$', out, re.M)
    require(http_log == [(str(status),str(len(head)+4),str(len(body)))], 'application lengths match independent reassembly')
    lifecycle = re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+) dropped=(\d+) irq=(\d+)$', out, re.M)
    require(len(lifecycle) == 1 and tuple(map(int,lifecycle[0][:2])) == (total['TX'],total['RX']) and int(lifecycle[0][3]) > 0, 'exact original service accounting, references and IRQs')
    return {'frames':len(frames),'tcp_frames':tcp_packets,'wire_bytes':total,'dns_address':dns_log[0],
            'host':host,'path':'/robots.txt','http_status':status,'https_redirect':location,'header_bytes':len(head)+4,'body_bytes':len(body),
            'response_sha256':hashlib.sha256(response).hexdigest(), 'body_sha256':hashlib.sha256(body).hexdigest(),
            'remote_eof':True,'local_retirement':'AbortUnconfirmed; no claim of peer-confirmed local FIN',
            'scope':'QEMU guest egress through existing host connectivity; observed DNS answer retained verbatim'}


def controls(out, host):
    def corrupt(match):
        frame = bytearray.fromhex(match.group(1))
        frame[-1] ^= 1
        return 'EXTERNAL_NIC_RX hex='+frame.hex()
    # Mutate a real TCP payload byte while retaining its original checksum.
    corrupted = re.sub(r'^EXTERNAL_NIC_RX hex=([0-9a-f]{240,})$', corrupt, out, count=1, flags=re.M)
    cases = {
        'dns-result-substitution': re.sub(r'(RING3_NET_DNS_OK host='+re.escape(host)+r' ipv4=)[^\n]+', r'\g<1>1.2.3.4', out, count=1),
        'http-size-substitution': re.sub(r'(RING3_NET_HTTP_OK status=\d+ header=)\d+', r'\g<1>1', out, count=1),
        'missing-receive-stream': re.sub(r'^EXTERNAL_NIC_RX hex=[0-9a-f]+\n', '', out, flags=re.M),
        'no-captured-transmit': re.sub(r'^EXTERNAL_NIC_TX hex=[0-9a-f]+\n', '', out, flags=re.M),
        'corrupted-receive-checksum': corrupted,
    }
    rejected = []
    for name, changed in cases.items():
        require(changed != out, 'real external wire oracle mutation')
        try:
            verify(changed, host)
        except (AssertionError, ValueError, KeyError):
            rejected.append(name)
        else:
            raise AssertionError('missing external wire oracle: '+name)
    return rejected
