"""Private ping6 peer; only the inherited explicit loopback listener opens sockets."""
from __future__ import annotations
import struct
import echo_rx_fixture as transport

MAC, PEER = transport.MAC, transport.PEER
LOCAL = bytes.fromhex('20010db8000000000000000000000001')
TARGET = bytes.fromhex('20010db8000000000000000000000002')
PAYLOAD = bytes.fromhex('456c6172612049434d507636204563686f21')
MODES = ('allowed', 'no-echo6-grant', 'ND-ok-drop-Echo-Reply', 'valid-checksum-wrong-payload')
require, checksum = transport.require, transport.checksum
ADDRESS4, DNS4 = bytes((10, 0, 2, 15)), bytes((10, 0, 2, 3))
QUESTION = bytes.fromhex('0377777705626169647503636f6d0000010001')


def baseline(raw):
    """Original seeded EDNS UDP53 query; a bounded A reply without OPT."""
    require(len(raw) >= 42 and raw[6:12] == MAC, 'ping6-fixture-baseline-source')
    if raw[12:14] == bytes.fromhex('0806'):
        require(len(raw) == 60 and raw[:6] == bytes((255,)) * 6 and not any(raw[42:])
            and raw[14:22] == bytes.fromhex('0001080006040001') and raw[22:28] == MAC
            and raw[28:32] == ADDRESS4 and raw[32:38] == bytes(6) and raw[38:42] == DNS4,
            'ping6-fixture-baseline-DNS-ARP')
        response = MAC + PEER + bytes.fromhex('08060001080006040002') + PEER + DNS4 + MAC + ADDRESS4
        return 'arp', response + bytes(60 - len(response))
    require(raw[:6] == PEER and raw[12:14] == bytes.fromhex('0800') and raw[14] == 0x45
        and raw[23] == 17 and raw[26:30] == ADDRESS4 and raw[30:34] == DNS4
        and raw[20:22] == bytes.fromhex('4000') and raw[22] == 64
        and checksum(raw[14:34]) == 0, 'ping6-fixture-baseline-IPv4')
    first, second, length, check = struct.unpack_from('!HHHH', raw, 34)
    body = raw[42:]
    require((first, second) == (53000, 53) and length == 8 + len(body) and check > 0
        and len(raw) == 34 + length and int.from_bytes(raw[16:18], 'big') == 20 + length
        and checksum(ADDRESS4 + DNS4 + struct.pack('!BBH', 0, 17, length) + raw[34:]) == 0,
        'ping6-fixture-baseline-UDP53')
    require(len(body) == 42 and body[2:12] == bytes.fromhex('01000001000000000001')
        and body[12:31] == QUESTION and body[31:] == bytes.fromhex('00002904d0000000000000'),
        'ping6-fixture-baseline-exact-EDNS-A-query')
    answer = body[:2] + bytes.fromhex('81800001000100000000') + QUESTION + bytes.fromhex('c00c000100010000000a00040a000250')
    return 'dns', transport.original.udp(DNS4, ADDRESS4, 53, 53000, answer)


def pseudo(source, target, body):
    return source + target + struct.pack('!I3xB', len(body), 58) + body


def frame(source, target, body, *, source_mac=PEER, target_mac=MAC, hop=64):
    require(len(source) == len(target) == 16, 'ping6-fixture-address-size')
    return target_mac + source_mac + bytes.fromhex('86dd') + struct.pack(
        '!IHBB16s16s', 0x60000000, len(body), 58, hop, source, target) + body


def parse_request(raw, *, local=LOCAL):
    require(len(raw) == 80 and raw[:12] == PEER + MAC
        and raw[12:14] == bytes.fromhex('86dd'), 'ping6-fixture-ethernet')
    first, size, protocol, hop, source, target = struct.unpack_from('!IHBB16s16s', raw, 14)
    body = raw[54:]
    require(first == 0x60000000 and size == 26 and protocol == 58 and hop == 64
        and source == local and target == TARGET, 'ping6-fixture-ipv6')
    require(body[:2] == bytes((128, 0)) and checksum(pseudo(source, target, body)) == 0,
        'ping6-fixture-icmp-checksum')
    identifier, sequence = struct.unpack_from('!HH', body, 4)
    require(identifier > 0 and sequence == 1 and body[8:] == PAYLOAD,
        'ping6-fixture-exact-command-payload')
    return identifier, sequence


def reply(raw, mode, *, local=LOCAL):
    require(mode in MODES, 'ping6-fixture-known-mode')
    parse_request(raw, local=local)
    require(mode != 'no-echo6-grant', 'ping6-fixture-denied-no-request')
    if mode == 'ND-ok-drop-Echo-Reply':
        return None
    body = bytearray(raw[54:])
    body[:4] = bytes((129, 0, 0, 0))
    if mode == 'valid-checksum-wrong-payload':
        body[-1] ^= 1
    body[2:4] = checksum(pseudo(TARGET, local, bytes(body))).to_bytes(2, 'big')
    return frame(TARGET, local, bytes(body))


def neighbor(raw, *, dad_target=LOCAL):
    require(len(raw) in (78, 86) and raw[6:12] == MAC
        and raw[12:14] == bytes.fromhex('86dd'), 'ping6-fixture-ND-ethernet')
    first, size, protocol, hop, source, target = struct.unpack_from('!IHBB16s16s', raw, 14)
    body = raw[54:]
    require(first == 0x60000000 and size == len(body) and protocol == 58 and hop == 255
        and body[:2] == bytes((135, 0)) and body[4:8] == bytes(4)
        and checksum(pseudo(source, target, body)) == 0, 'ping6-fixture-ND-fields')
    subject = body[8:24]
    multicast = bytes.fromhex('ff0200000000000000000001ff') + subject[-3:]
    require(target == multicast and raw[:6] == bytes.fromhex('3333ff') + subject[-3:],
        'ping6-fixture-ND-multicast')
    if source == bytes(16):
        require(subject == dad_target and len(body) == 24, 'ping6-fixture-DAD-no-option')
        return 'dad', None
    require(source == LOCAL and subject == TARGET and len(body) == 32
        and body[24:] == bytes((1, 1)) + MAC, 'ping6-fixture-real-peer-NS')
    answer = bytearray(bytes((136, 0, 0, 0, 0x60, 0, 0, 0)) + TARGET + bytes((2, 1)) + PEER)
    answer[2:4] = checksum(pseudo(TARGET, LOCAL, bytes(answer))).to_bytes(2, 'big')
    return 'ns', frame(TARGET, LOCAL, bytes(answer), hop=255)


class Fixture(transport.Fixture):
    def __init__(self, mode='allowed'):
        require(mode in MODES, 'ping6-fixture-known-mode')
        self.mode, self.dads, self.neighbors, self.baseline_dns = mode, 0, 0, 0
        super().__init__()

    def on_line(self, line):
        # The command carries no acceptance actor state in its ordinary payload.
        pass

    def _frame(self, raw):
        self._event('TX', raw)
        if raw[12:14] != bytes.fromhex('86dd'):
            kind, response = baseline(raw)
            if kind == 'dns':
                self.baseline_dns += 1
                require(self.baseline_dns <= 4, 'ping6-fixture-bounded-baseline-DNS')
            self._send(response)
            return
        if len(raw) in (78, 86) and raw[12:14] == bytes.fromhex('86dd'):
            kind, response = neighbor(raw)
            if kind == 'dad':
                self.dads += 1
                require(self.dads == 1, 'ping6-fixture-one-real-DAD')
            else:
                self.neighbors += 1
                require(self.dads == self.neighbors == 1, 'ping6-fixture-ND-after-DAD')
                self._send(response)
            return
        identifier, sequence = parse_request(raw)
        require(self.dads == self.neighbors == 1, 'ping6-fixture-Echo-after-DAD-ND')
        require(identifier not in self.requests and len(self.requests) < 4,
            'ping6-fixture-independent-bounded-identifiers')
        self.requests[identifier] = raw
        response = reply(raw, self.mode)
        if response is not None:
            self.schedule(response, .04)
