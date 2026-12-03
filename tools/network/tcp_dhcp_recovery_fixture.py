"""Private loopback QEMU Ethernet peer for real DHCP and TCP recovery guests."""
from __future__ import annotations
import struct
import netd_renewal_fixture as old

MAC, PEER = old.MAC, old.PEER
INITIAL, CHANGED = old.ADDRESS, bytes((10, 0, 2, 16))
SERVER, DNS, HTTP = old.FIRST, old.DNS1, bytes((10, 0, 2, 80))
BROADCAST = old.BROADCAST
SCENARIOS = ('nak-same', 'nak-change', 'expiry-same', 'expiry-change')
REQUESTS = {54000: b'tcp-before-loss', 54001: b'tcp-after-recovery'}
RESPONSES = {54000: b'peer-before-loss', 54001: b'peer-after-recovery'}


def tcp(source, target, first, second, sequence, acknowledgement, flags, payload=b'', *, destination=MAC, sender=PEER):
    body = struct.pack('!HHIIBBHHH', first, second, sequence, acknowledgement, 0x50, flags, 4096, 0, 0) + payload
    check = old.checksum(source + target + struct.pack('!BBH', 0, 6, len(body)) + body)
    body = body[:16] + struct.pack('!H', check) + body[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), 0, 0, 64, 6, 0, source, target)
    ip = ip[:10] + struct.pack('!H', old.checksum(ip)) + ip[12:]
    frame = destination + sender + bytes.fromhex('0800') + ip + body
    return frame + bytes(max(0, 60 - len(frame)))


def packet(frame):
    if frame[12:14] != bytes.fromhex('0800'):
        return None
    ip = frame[14:]
    if len(ip) < 20 or ip[0] != 0x45 or old.checksum(ip[:20]) != 0:
        raise AssertionError('independent IPv4 header and checksum')
    total = int.from_bytes(ip[2:4], 'big')
    if not 20 <= total <= len(ip) or int.from_bytes(ip[6:8], 'big') & 0x3fff:
        raise AssertionError('complete unfragmented IPv4 packet')
    if ip[9] != 6:
        return None
    body = ip[20:total]
    if len(body) < 20 or body[12] >> 4 < 5 or body[12] >> 4 > len(body) // 4:
        raise AssertionError('bounded independent TCP header')
    if old.checksum(ip[12:20] + struct.pack('!BBH', 0, 6, len(body)) + body):
        raise AssertionError('independent TCP checksum')
    first, second, seq, ack = struct.unpack_from('!HHII', body)
    return dict(source=ip[12:16], target=ip[16:20], first=first, second=second, seq=seq, ack=ack,
                flags=body[13], payload=body[(body[12] >> 4) * 4:])


class Fixture(old.Fixture):
    def __init__(self, scenario):
        if scenario not in SCENARIOS:
            raise ValueError('unknown private TCP recovery scenario')
        super().__init__('nak' if scenario.startswith('nak') else 'expiry')
        self.case = scenario
        self.replacement = CHANGED if scenario.endswith('change') else INITIAL
        self.address = INITIAL
        self.streams = {}

    def _dhcp(self, message, xid, *, extended=False):
        address = self.replacement if extended else INITIAL
        payload = bytearray(240)
        payload[:4] = bytes((2, 1, 6, 0)); payload[4:8] = xid.to_bytes(4, 'big')
        if message != 6:
            payload[16:20] = address
        payload[28:34] = MAC; payload[236:240] = bytes((99, 130, 83, 99))
        def option(code, value):
            payload.extend(bytes((code, len(value))) + value)
        option(53, bytes((message,))); option(54, SERVER)
        if message != 6:
            option(1, bytes((255, 255, 255, 0))); option(3, SERVER); option(6, DNS)
            for code, value in ((51, 40 if extended else 10), (58, 25 if extended else 3), (59, 35 if extended else 6)):
                option(code, value.to_bytes(4, 'big'))
        payload.append(255); payload.extend(bytes(max(0, 300-len(payload))))
        self._send(old.udp(SERVER, BROADCAST, 67, 68, bytes(payload), bytes((255,))*6))
        if message == 5:
            self.address = address

    def _tcp(self, value):
        port = value['first']
        if port not in REQUESTS or value['second'] != 80 or value['target'] != HTTP:
            raise AssertionError('private fixture exact TCP permission tuple')
        expected = INITIAL if port == 54000 else self.replacement
        if value['source'] != expected or value['source'] != self.address:
            raise AssertionError('TCP never uses retired source address')
        if value['flags'] & 4:
            raise AssertionError('unexpected guest TCP reset')
        if value['flags'] & 2:
            if value['flags'] != 2 or value['payload']:
                raise AssertionError('ordinary empty TCP SYN')
            state = self.streams.setdefault(port, dict(client=value['seq']+1, server=10000+port, received=b'', responded=False, fin=False))
            if value['seq']+1 != state['client']:
                raise AssertionError('new stream retains original handshake sequence')
            self._send(tcp(HTTP, value['source'], 80, port, state['server'], state['client'], 0x12)); return
        if port not in self.streams:
            raise AssertionError('TCP data needs its real SYN')
        state = self.streams[port]
        if not value['flags'] & 16 or value['ack'] < state['server']+1:
            raise AssertionError('guest acknowledges real server SYN')
        payload = value['payload']
        if payload:
            if value['seq'] == state['client']:
                state['received'] += payload; state['client'] += len(payload)
            elif value['seq'] + len(payload) > state['client']:
                raise AssertionError('private peer rejects TCP gaps or overlap')
            expected_payload = REQUESTS[port]
            if not expected_payload.startswith(state['received']):
                raise AssertionError('guest sends exact stage payload, never stale marker')
            if state['received'] == expected_payload and not state['responded']:
                self._send(tcp(HTTP, value['source'], 80, port, state['server']+1, state['client'], 0x18, RESPONSES[port]))
                state['responded'] = True
            else:
                self._send(tcp(HTTP, value['source'], 80, port, state['server']+1+len(RESPONSES[port]) if state['responded'] else state['server']+1, state['client'], 0x10))
        if value['flags'] & 1:
            if port != 54001 or not state['responded'] or value['seq'] != state['client']:
                raise AssertionError('only completed replacement stream may FIN')
            if not state['fin']:
                state['client'] += 1; state['fin'] = True
            self._send(tcp(HTTP, value['source'], 80, port, state['server']+1+len(RESPONSES[port]), state['client'], 0x11))

    def _frame(self, frame):
        if len(frame) < 14 or frame[6:12] != MAC:
            raise AssertionError('private guest Ethernet source')
        self._event('TX', frame)
        if frame[12:14] == bytes.fromhex('0806'):
            body = frame[14:42]
            if len(body) != 28 or body[:8] != bytes.fromhex('0001080006040001'):
                raise AssertionError('only guest ARP request')
            source, target = body[14:18], body[24:28]
            if source == self.address and target in (SERVER, DNS, HTTP):
                reply = MAC+PEER+bytes.fromhex('08060001080006040002')+PEER+target+MAC+source
                self._send(reply+bytes(max(0, 60-len(reply))))
            return
        value = packet(frame)
        if value is not None:
            self._tcp(value); return
        if frame[12:14] != bytes.fromhex('0800') or frame[23] != 17:
            raise AssertionError('private fixture accepts only DHCP, ARP and TCP4')
        first, second, size, _ = struct.unpack_from('!HHHH', frame, 34)
        if (first, second) != (68, 67):
            raise AssertionError('only DHCP UDP accepted')
        payload = frame[42:34+size]; opts = old.options(payload)
        xid = int.from_bytes(payload[4:8], 'big'); message = opts[53]
        if self.initial_xid is None:
            self.initial_xid = xid
        extended = xid != self.initial_xid
        if message == bytes((1,)):
            self._dhcp(2, xid, extended=extended)
        elif message == bytes((3,)) and 50 in opts:
            if opts[50] != (self.replacement if extended else INITIAL):
                raise AssertionError('DHCP requests exact offered replacement')
            self._dhcp(5, xid, extended=extended)
        elif message == bytes((3,)):
            if payload[12:16] != INITIAL or frame[26:30] != INITIAL:
                raise AssertionError('renewal retains original ciaddr')
            if self.scenario == 'nak' and not self.lost:
                self._dhcp(6, xid); self.lost = True
        else:
            raise AssertionError('only DISCOVER/REQUEST on DHCP wire')
