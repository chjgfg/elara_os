"""Independent Ethernet decoder for real getent/curl Shell commands."""
from __future__ import annotations
import hashlib
import ipaddress
import re
import struct
from external_wire import checksum, dns_records, join_stream, require


def segment(out, name):
    start = 'NET_SHELL_'+name+'_BEGIN\n'
    end = 'NET_SHELL_'+name+'_END\n'
    require(out.count(start) == out.count(end) == 1, 'one actual command marker pair: '+name)
    return out.split(start, 1)[1].split(end, 1)[0]


def verify(out, host):
    frames = re.findall(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n', out)
    require(frames, 'actual Shell guest NIC frames')
    windows = {name: re.findall(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n', segment(out, name))
               for name in ['GETENT', 'CURL']}
    require(frames == windows['GETENT']+windows['CURL'], 'all wire belongs to its actual command window')
    totals = {'TX': 0, 'RX': 0}
    queries, answers, addresses = ({name: [] for name in windows} for _ in range(3))
    streams, bases, guest_acks = {'TX': [], 'RX': []}, {}, set()
    peer, remote_fin, syn_ack = None, False, None
    curl_addresses = set()
    for name, direction, encoded in [(name, direction, encoded) for name in windows
                                      for direction, encoded in windows[name]]:
        data = bytes.fromhex(encoded)
        totals[direction] += len(data)
        require(len(data) >= 14, 'Ethernet header')
        kind = struct.unpack_from('!H', data, 12)[0]
        if kind == 0x806:
            require(len(data) >= 42, 'ARP frame bounds')
            continue
        require(kind == 0x800, 'IPv4 frame')
        ip = data[14:]
        require(len(ip) >= 20 and ip[0] == 0x45, 'IPv4 header bounds')
        length = struct.unpack_from('!H', ip, 2)[0]
        require(20 <= length <= len(ip) and checksum(ip[:20]) == 0
                and struct.unpack_from('!H', ip, 6)[0] & 0x3fff == 0, 'complete unfragmented IPv4 checksum')
        protocol, source, target, payload = ip[9], ip[12:16], ip[16:20], ip[20:length]
        require(protocol in (6, 17) and len(payload) >= (20 if protocol == 6 else 8), 'transport bounds')
        pseudo = source+target+b'\0'+bytes([protocol])+struct.pack('!H', len(payload))
        require(checksum(pseudo+payload) == 0, 'actual transport checksum')
        local, remote = (source, target) if direction == 'TX' else (target, source)
        first, second = struct.unpack_from('!HH', payload)
        local_port, remote_port = (first, second) if direction == 'TX' else (second, first)
        require(local == bytes([10, 0, 2, 15]), 'guest static IPv4 identity')
        if protocol == 17:
            require(remote == bytes([10, 0, 2, 3]) and (local_port, remote_port) == (53000, 53)
                    and struct.unpack_from('!H', payload, 4)[0] == len(payload), 'original connected DNS grant')
            dns = payload[8:]
            if direction == 'TX':
                queries[name].append(dns)
            else:
                matching = [q for q in queries[name] if q[:2] == dns[:2]]
                require(matching, 'DNS response follows an emitted guest transaction')
                addresses[name].append(dns_records(matching[-1], dns, host))
                answers[name].append(dns)
            continue
        require(name == 'CURL', 'only the actual curl command emits or receives HTTP')
        require((local_port, remote_port) == (54000, 80), 'original HTTP-only grant')
        actual = str(ipaddress.IPv4Address(remote))
        require(peer is None or peer == actual, 'single actual HTTP peer')
        peer = actual
        header = (payload[12] >> 4)*4
        require(20 <= header <= len(payload), 'TCP header bounds')
        sequence, ack = struct.unpack_from('!II', payload, 4)
        flags = payload[13]
        require(not flags & 4, 'accepted HTTP exchange has no reset')
        if flags & 2:
            base = (sequence+1) & 0xffffffff
            require(direction not in bases or bases[direction] == base, 'consistent TCP SYN sequence')
            bases[direction] = base
            if direction == 'TX':
                require(addresses['CURL'], 'curl DNS completed in its own command before HTTP connect')
                curl_addresses = addresses['CURL'][-1]
            else:
                require(flags & 16, 'remote SYN acknowledges guest')
                syn_ack = ack
        if direction == 'TX' and flags & 16:
            guest_acks.add(ack)
        if direction == 'RX' and flags & 1:
            remote_fin = True
        if payload[header:]:
            streams[direction].append((sequence, payload[header:]))
    require(all(queries[name] and answers[name] for name in windows), 'each command performs its own actual NIC DNS transaction')
    getent = segment(out, 'GETENT')
    resolved = re.findall(r'(?m)^(\d+\.\d+\.\d+\.\d+) '+re.escape(host)+r'$', getent)
    require(len(resolved) == 1 and resolved[0] in addresses['GETENT'][0], 'getent stdout matches its real DNS answer')
    require(peer in curl_addresses, 'curl connects to its own preceding DNS answer')
    require(set(bases) == {'TX', 'RX'} and syn_ack == bases['TX']
            and bases['RX'] in guest_acks and remote_fin, 'real TCP handshake and remote EOF')
    request = join_stream(streams['TX'], bases['TX'])
    expected = b'GET /robots.txt HTTP/1.0\r\nHost: '+host.encode('ascii')+b'\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n'
    require(request == expected, 'curl argv determines actual HTTP request bytes')
    response = join_stream(streams['RX'], bases['RX'])
    head, body = response.split(b'\r\n\r\n', 1)
    status = int(head.split(b' ', 2)[1])
    require(200 <= status < 400, 'real site successful or redirect HTTP response')
    actual_output = segment(out, 'CURL')
    actual_output = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', actual_output)
    require(response.decode('utf-8', errors='replace').replace('\r\n', '\n') in actual_output,
            'curl stdout contains exact independently reassembled HTTP response')
    require(re.search(r'(?m)^0$', getent) and re.search(r'(?m)^0$', actual_output), 'both commands actually exited zero')
    lifecycle = re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+) dropped=(\d+) irq=(\d+)$', out, re.M)
    require(len(lifecycle) == 1 and list(map(int, lifecycle[0][:2])) == [totals['TX'], totals['RX']]
            and int(lifecycle[0][3]) > 0, 'exact original accounting, clean references and real IRQ')
    return {'frames': len(frames), 'wire_bytes': totals, 'dns_transactions': sum(map(len, queries.values())),
            'getent_address': resolved[0], 'http_peer': peer, 'http_status': status,
            'header_bytes': len(head)+4, 'body_bytes': len(body),
            'http_response_sha256': hashlib.sha256(response).hexdigest(),
            'remote_eof': True, 'tls_verified': False}


def controls(out, host):
    traces = re.findall(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', out)
    without = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', out)
    cases = {
        'missing-real-wire': re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', out),
        'substituted-getent-address': re.sub(r'(?m)^\d+\.\d+\.\d+\.\d+ '+re.escape(host)+r'$', '1.2.3.4 '+host, out, count=1),
        'missing-http-stdout': out.replace('HTTP/1.', 'WRONG/1.'),
        'failed-command-status': re.sub(r'(?m)^0$', '1', out),
        'wire-moved-before-command': ''.join(traces)+without,
    }
    rejected = []
    for name, changed in cases.items():
        require(changed != out, 'actual oracle mutation: '+name)
        try:
            verify(changed, host)
        except (AssertionError, ValueError, KeyError):
            rejected.append(name)
        else:
            raise AssertionError('Shell wire oracle accepted: '+name)
    return rejected
