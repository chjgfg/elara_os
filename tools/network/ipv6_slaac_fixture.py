"""Private RS responder. No UART injection, address writes or host network changes."""
import struct
import ipv6_nd_learning_fixture as nd
import ipv6_rs_fixture as rs
import ping6_fixture as p
import ping6_guest

LINK = bytes.fromhex('fe800000000000000000000000000001')
PREFIX = bytes.fromhex('20010db800010000') + bytes(8)
GLOBAL = PREFIX[:8] + (17).to_bytes(8, 'big')
MODES = ('acquire', 'reacquire', 'duplicate')
RECOVERY_MODES = (*MODES, 'prefix')


def commands(mode):
    # The second discovery follows address expiry, with or without route loss.
    wait = 600 if mode == 'acquire' else 1600
    lines = ['echo SLAAC_WAIT_BEGIN', 'sleep '+str(wait), 'status', 'echo SLAAC_WAIT_END']
    lines += ping6_guest.commands('allowed')
    at = lines.index('echo PING6_COMMAND_1_BEGIN')
    lines[at:at] = ['echo SLAAC_NUD_BEGIN', 'sleep 550', 'status', 'echo SLAAC_NUD_END']
    return lines


def advertise(short, *, retain_router=False):
    lifetime, valid, preferred = (5, 5, 3) if short else (300, 300, 180)
    if retain_router:
        lifetime = 300
    body = bytes.fromhex('860000000000') + lifetime.to_bytes(2, 'big') + bytes(8)
    body += bytes((1, 1)) + p.PEER
    body += bytes((3, 4, 64, 0x40)) + struct.pack('!III', valid, preferred, 0) + PREFIX
    return nd.control(body, nd.ALL, bytes.fromhex('333300000001'))


class Fixture(p.transport.Fixture):
    def __init__(self, mode):
        p.require(mode in RECOVERY_MODES, 'slaac-profile')
        self.mode = mode
        self.rounds = 1 if mode == 'acquire' else 2
        self.dad = self.rs = self.probes = self.dns = 0
        super().__init__()

    def on_line(self, line):
        pass

    def _frame(self, raw):
        self._event('TX', raw)
        if raw[12:14] != bytes.fromhex('86dd'):
            kind, response = p.baseline(raw)
            self.dns += int(kind == 'dns')
            p.require(self.dns <= 4, 'slaac-bounded-dns')
            self._send(response)
        elif raw[54] == 133:
            p.require(self.rs < self.rounds and self.dad == self.rs+1 and not self.requests,
                      'slaac-solicit-after-DAD')
            p.require(len(raw) == 70 and raw[:12] == bytes.fromhex('333300000002')+p.MAC
                      and raw[14:22] == bytes.fromhex('6000000000103aff') and raw[22:54] == LINK+rs.ROUTERS
                      and raw[55] == 0 and raw[58:] == bytes(4)+bytes((1, 1))+p.MAC
                      and p.checksum(p.pseudo(LINK, rs.ROUTERS, raw[54:])) == 0, 'slaac-rs-source')
            self.rs += 1
            self.schedule(advertise(self.rs < self.rounds, retain_router=self.mode == 'prefix'), .08)
        elif raw[54] == 135 and raw[22:38] == bytes(16):
            target = LINK if self.dad == 0 else GLOBAL
            p.require(self.dad == self.rs and p.neighbor(raw, dad_target=target)[0] == 'dad', 'slaac-fresh-DAD')
            self.dad += 1
            if self.mode == 'duplicate' and self.dad == 2:
                # Simultaneous competing DAD, not a synthetic cache event.
                body = bytearray(bytes((135,)) + bytes(7) + target)
                body[2:4] = p.checksum(p.pseudo(bytes(16), raw[38:54], body)).to_bytes(2, 'big')
                self.schedule(p.frame(bytes(16), raw[38:54], bytes(body), target_mac=raw[:6], hop=255), .04)
        elif raw[54] == 135:
            self.probes += 1
            p.require(self.probes == 1 and len(self.requests) == 1 and raw[22:54] == LINK+nd.ROUTER,
                      'slaac-control-NUD')
            self.schedule(nd.control(bytes.fromhex('88000000e0000000')+nd.ROUTER+bytes((2, 1))+p.PEER, LINK), .04)
        else:
            identifier, _ = p.parse_request(raw, local=GLOBAL)
            p.require(self.dad == self.rounds+1 and identifier not in self.requests and len(self.requests)<4,
                      'slaac-echo-epoch')
            self.requests[identifier] = raw
            self.schedule(p.reply(raw, 'allowed', local=GLOBAL), .04)
