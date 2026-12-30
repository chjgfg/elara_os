"""The peer speaks only after receiving a real multicast RS from the NIC."""
import ipv6_nd_learning_fixture as learning
import ping6_fixture as p
import ping6_guest

# Each tuple describes the reply lifetime per received RS. None is wire loss.
REPLIES = {'first': (300,), 'zero': (0, 300), 'expire': (1, 300),
           'loss': (None, None, None, 300)}
MODES = tuple(REPLIES)
ROUTERS = bytes.fromhex('ff020000000000000000000000000002')


def commands(mode):
    # The NIC is active from boot. Run the original two memory programs
    # during the quiet interval after discovery, before the first data send.
    ticks = {'first': 350, 'zero': 800, 'expire': 900, 'loss': 3800}[mode]
    lines = ['echo RS_DISCOVERY_BEGIN', 'sleep '+str(ticks), 'status', 'echo RS_DISCOVERY_END']
    lines += ping6_guest.commands('allowed')
    at = lines.index('echo PING6_COMMAND_1_BEGIN')
    lines[at:at] = ['echo RS_NUD_BEGIN', 'sleep 550', 'status', 'echo RS_NUD_END']
    return lines


class Fixture(learning.Fixture):
    def __init__(self, mode):
        super().__init__('ra')
        self.lifetimes = REPLIES[mode]
        self.count = 0

    def on_line(self, line):
        # No UART-based injection, even when the original DAD markers appear.
        pass

    def _frame(self, raw):
        if raw[12:14] != bytes.fromhex('86dd') or raw[54] != 133:
            return super()._frame(raw)
        self._event('TX', raw)
        p.require(self.dad == 1 and not self.requests and self.count < len(self.lifetimes), 'rs-peer-order')
        p.require(len(raw) == 70 and raw[:12] == bytes.fromhex('333300000002')+p.MAC
                  and raw[14:22] == bytes.fromhex('6000000000103aff') and raw[22:54] == p.LOCAL+ROUTERS
                  and raw[55] == 0 and raw[58:] == bytes(4)+bytes((1, 1))+p.MAC
                  and p.checksum(p.pseudo(p.LOCAL, ROUTERS, raw[54:])) == 0, 'rs-peer-valid-request')
        lifetime = self.lifetimes[self.count]
        self.count += 1
        if lifetime is not None:
            body = bytes.fromhex('860000000000')+lifetime.to_bytes(2, 'big')+bytes(8)+bytes((1, 1))+p.PEER
            self.schedule(learning.control(body, learning.ALL, bytes.fromhex('333300000001')), .08)
