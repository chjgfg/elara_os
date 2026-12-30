"""Bounded private NUD peer; never changes guest clocks or neighbor state."""
from __future__ import annotations
import struct
import ping6_fixture as original

MODES = ('confirm', 'fail')
MAC, PEER, LOCAL, TARGET = original.MAC, original.PEER, original.LOCAL, original.TARGET
require = original.require


def unicast(raw):
    require(len(raw) == 86 and raw[:12] == PEER + MAC
            and raw[12:14] == bytes.fromhex('86dd'), 'nud-peer-unicast-ethernet')
    first, size, protocol, hop, source, target = struct.unpack_from('!IHBB16s16s', raw, 14)
    body = raw[54:]
    require((first, size, protocol, hop, source, target) ==
            (0x60000000, 32, 58, 255, LOCAL, TARGET), 'nud-peer-unicast-ipv6')
    require(body[:8] == bytes((135, 0)) + body[2:4] + bytes(4)
            and body[8:] == TARGET + bytes((1, 1)) + MAC
            and original.checksum(original.pseudo(source, target, body)) == 0,
            'nud-peer-unicast-NS')
    answer = bytearray(bytes((136, 0, 0, 0, 0x60, 0, 0, 0)) + TARGET + bytes((2, 1)) + PEER)
    answer[2:4] = original.checksum(original.pseudo(TARGET, LOCAL, answer)).to_bytes(2, 'big')
    return original.frame(TARGET, LOCAL, bytes(answer), hop=255)


class Fixture(original.transport.Fixture):
    def __init__(self, mode):
        require(mode in MODES, 'nud-peer-mode')
        self.mode, self.dads, self.multicast, self.unicast_count, self.dns = mode, 0, 0, 0, 0
        super().__init__()

    def on_line(self, line):
        # No acceptance payload, observation-derived NA, timer or clock rewrite.
        pass

    def _frame(self, raw):
        self._event('TX', raw)
        if raw[12:14] != bytes.fromhex('86dd'):
            kind, response = original.baseline(raw)
            if kind == 'dns':
                self.dns += 1
                require(self.dns <= 4, 'nud-peer-bounded-DNS')
            self._send(response)
            return
        if len(raw) == 86 and raw[:6] == PEER:
            response = unicast(raw)
            self.unicast_count += 1
            require(self.dads == self.multicast == 1 and len(self.requests) in (2, 3)
                    and self.unicast_count <= (1 if self.mode == 'confirm' else 3),
                    'nud-peer-bounded-unicast-order')
            if self.mode == 'confirm':
                self.schedule(response, .04)
            return
        if len(raw) in (78, 86):
            kind, response = original.neighbor(raw)
            if kind == 'dad':
                self.dads += 1
                require(self.dads == 1, 'nud-peer-one-DAD')
            else:
                self.multicast += 1
                require(self.dads == 1 and (self.multicast == 1 and not self.requests
                        or self.mode == 'fail' and self.multicast == 2
                        and self.unicast_count == 3 and len(self.requests) == 3),
                        'nud-peer-new-multicast-after-three-probes')
                self._send(response)
            return
        identifier, _ = original.parse_request(raw)
        require(self.dads == 1 and self.multicast >= 1 and identifier not in self.requests
                and len(self.requests) < 4, 'nud-peer-four-independent-Echo')
        self.requests[identifier] = raw
        self.schedule(original.reply(raw, 'allowed'), .04)
