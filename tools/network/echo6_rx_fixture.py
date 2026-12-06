"""Candidate private Ethernet Echo6 fixture; import never opens a socket.

Fixture construction reuses the delivered Echo4 loopback record transport.
This module is preparation only until the original guest/DMA gates are wired.
"""
from __future__ import annotations
import struct
import echo_rx_fixture as transport

MAC, PEER = transport.MAC, transport.PEER
LOCAL = bytes.fromhex('20010db8000000000000000000000001')
TARGET = bytes.fromhex('20010db8000000000000000000000002')
CASES = tuple(range(1, 7)) + tuple(range(11, 23))
require = transport.require
checksum = transport.checksum


def pseudo(source, target, payload):
    return source + target + struct.pack('!I3xB', len(payload), 58) + payload


def frame(source, target, payload, *, flow=0, protocol=58, hop=64, mac=MAC):
    require(len(source) == len(target) == 16 and 0 <= flow < (1 << 20), 'echo6-fixture-ipv6-input')
    header = struct.pack('!IHBB16s16s', 0x60000000 | flow, len(payload), protocol, hop, source, target)
    return mac + PEER + bytes.fromhex('86dd') + header + payload


def reply(request, case):
    require(len(request) == 94 and request[62:66] == b'E6X1' and case in CASES, 'echo6-fixture-original-request')
    require(request[14] >> 4 == 6 and request[20] == 58 and request[22:38] == LOCAL
            and request[38:54] == TARGET and request[54:56] == bytes((128, 0))
            and checksum(pseudo(LOCAL, TARGET, request[54:])) == 0, 'echo6-fixture-original-request-wire')
    body = bytearray(request[54:]); body[0:4] = bytes((129, 0, 0, 0))
    source, target = TARGET, LOCAL
    if case == 11: source = TARGET[:-1] + bytes((3,))
    if case == 12: body[4:6] = ((int.from_bytes(body[4:6], 'big') + 1) & 65535).to_bytes(2, 'big')
    if case == 13: body[6:8] = ((int.from_bytes(body[6:8], 'big') - 1) & 65535).to_bytes(2, 'big')
    if case == 14: body[0] = 128
    if case == 15: body[1] = 1
    if case == 18: target = LOCAL[:-1] + bytes((16,))
    if case == 19: source = TARGET[:-1] + bytes((4,))
    body[2:4] = checksum(pseudo(source, target, bytes(body))).to_bytes(2, 'big')
    if case == 16: body[2] ^= 1
    # A real destination-options header; the current no-extension preview
    # returns NotEcho before a reader can see the enclosed Echo Reply.
    if case == 17:
        return frame(source, target, bytes((58, 0, 1, 4, 0, 0, 0, 0)) + body, flow=0xe6000+case, protocol=60)
    return frame(source, target, bytes(body), flow=0xe6000+case)


class Fixture(transport.Fixture):
    def on_line(self, line):
        for marker, phase, case in (('ECHO6_RX_APP name=dup-received ', 2, 21), ('ECHO6_RX_APP name=write-closed ', 5, 22)):
            if marker in line:
                require(phase in self.requests and case not in self.signals, 'echo6-fixture-one-signal-after-request')
                self.signals.append(case); self.schedule(reply(self.requests[phase], case))

    def _frame(self, raw):
        require(len(raw) >= 62 and raw[6:12] == MAC and raw[12:14] == bytes.fromhex('86dd'), 'echo6-fixture-guest-ethernet')
        self._event('TX', raw)
        first, length, protocol, hop, source, target = struct.unpack_from('!IHBB16s16s', raw, 14)
        require(first == 0x60000000 and len(raw) == 54+length and protocol == 58, 'echo6-fixture-ipv6-header')
        body = raw[54:]
        require(checksum(pseudo(source, target, body)) == 0, 'echo6-fixture-request-checksum')
        if body[0] == 135:
            require(hop == 255 and body[1] == 0 and body[4:8] == bytes(4) and len(body) in (24, 32), 'echo6-fixture-ns-fields')
            subject = body[8:24]
            multicast = bytes.fromhex('ff0200000000000000000001ff') + subject[-3:]
            require(target == multicast and raw[:6] == bytes.fromhex('3333ff') + subject[-3:], 'echo6-fixture-ns-multicast')
            if source == bytes(16):
                require(subject == LOCAL and len(body) == 24, 'echo6-fixture-real-dad-without-option')
                return
            require(source == LOCAL and subject == TARGET and body[24:] == bytes((1, 1)) + MAC, 'echo6-fixture-peer-solicitation')
            na = bytearray(bytes((136, 0, 0, 0, 0x60, 0, 0, 0)) + TARGET + bytes((2, 1)) + PEER)
            na[2:4] = checksum(pseudo(TARGET, LOCAL, bytes(na))).to_bytes(2, 'big')
            self._send(frame(TARGET, LOCAL, bytes(na), hop=255)); return
        require(len(raw) == 94 and source == LOCAL and target == TARGET and hop == 64 and raw[:6] == PEER
                and body[:2] == bytes((128, 0)) and body[8:12] == b'E6X1', 'echo6-fixture-echo-request')
        phase = body[12]
        require(phase in range(1, 7) and phase not in self.requests, 'echo6-fixture-six-distinct-requests')
        self.requests[phase] = raw
        if phase == 1:
            for index, case in enumerate(range(11, 20)): self.schedule(reply(raw, case), .04*(index+1))
            self.schedule(reply(raw, 1), .48)
        elif phase == 2:
            self.schedule(reply(self.requests[1], 20), .03); self.schedule(reply(raw, 2), .09)
        else: self.schedule(reply(raw, phase), .04)


def controls(request):
    """Pure constructor negatives; never constructs Fixture or opens sockets."""
    reply(request, 1); rejected = []
    for name, malformed, case, gate in (
        ('short', request[:-1], 1, 'echo6-fixture-original-request'),
        ('payload', request[:62]+b'BAD!'+request[66:], 1, 'echo6-fixture-original-request'),
        ('case', request, 99, 'echo6-fixture-original-request'),
        ('checksum', request[:-1]+bytes((request[-1]^1,)), 1, 'echo6-fixture-original-request-wire')):
        try: reply(malformed, case)
        except AssertionError as error:
            require(str(error) == gate, 'echo6-fixture-designated-negative:'+name); rejected.append(name)
        else: raise AssertionError('echo6-fixture-accepted-negative:'+name)
    return rejected
