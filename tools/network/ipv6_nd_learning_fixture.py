"""Private link: one router; no guest cache writes, time changes or public traffic."""
import ping6_fixture as p
import ping6_guest

MODES = ('ra', 'ns', 'bare')
ROUTER = bytes.fromhex('fe800000000000000000000000000063')
ALL = bytes.fromhex('ff020000000000000000000000000001')


def commands(mode):
    lines = ping6_guest.commands('allowed')
    for index, ticks in [(0, 200)] + ([(1, 550)] if mode != 'bare' else []):
        at = lines.index('echo PING6_COMMAND_'+str(index)+'_BEGIN')
        lines[at:at] = ['echo ND_PAUSE_'+str(index)+'_BEGIN', 'sleep '+str(ticks),
                        'status', 'echo ND_PAUSE_'+str(index)+'_END']
    return lines


def control(body, destination=p.LOCAL, mac=p.MAC):
    body = bytearray(body)
    body[2:4] = p.checksum(p.pseudo(ROUTER, destination, body)).to_bytes(2, 'big')
    return p.frame(ROUTER, destination, bytes(body), target_mac=mac, hop=255)


def advertisement(option):
    body = bytes.fromhex('860000000000012c') + bytes(8)
    if option:
        body += bytes((1, 1)) + p.PEER
    return control(body, ALL, bytes.fromhex('333300000001'))


class Fixture(p.transport.Fixture):
    def __init__(self, mode):
        p.require(mode in MODES, 'learning-profile')
        self.mode = mode
        self.dad = self.answer = self.probe = self.dns = 0
        self.preferred = self.window = self.sent = False
        super().__init__()

    def on_line(self, line):
        # Either signal can arrive first. The preceding memory probes have a
        # strict no-network contract even if DAD has already completed.
        self.preferred |= 'PING6_DAD state=Preferred ' in line
        self.window |= 'ND_PAUSE_0_BEGIN' in line
        if self.window and self.preferred and not self.sent:
            self.sent = True
            if self.mode == 'ns':
                self.schedule(control(bytes((135,)) + bytes(7) + p.LOCAL + bytes((1, 1)) + p.PEER))
            else:
                self.schedule(advertisement(self.mode == 'ra'))

    def _frame(self, raw):
        self._event('TX', raw)
        if raw[12:14] != bytes.fromhex('86dd'):
            kind, response = p.baseline(raw)
            self.dns += int(kind == 'dns')
            p.require(self.dns <= 4, 'learning-bounded-dns')
            self._send(response)
        elif raw[54] == 135 and raw[22:38] == bytes(16):
            self.dad += 1
            p.require(self.dad == 1 and p.neighbor(raw)[0] == 'dad', 'learning-DAD')
        elif raw[54] == 136:
            self.answer += 1
            p.require(self.mode == 'ns' and self.answer == 1 and not self.requests, 'learning-one-NA')
            # Separate the NS host observation from the router-only update.
            self.schedule(advertisement(False), .06)
        elif raw[54] == 135:
            self.probe += 1
            p.require(self.probe == 1 and raw[62:78] == ROUTER and
                      len(self.requests) == (0 if self.mode == 'bare' else 1), 'learning-NS-order')
            self.schedule(control(bytes.fromhex('88000000e0000000') + ROUTER + bytes((2, 1)) + p.PEER), .04)
        else:
            identifier, _ = p.parse_request(raw)
            p.require(self.dad == 1 and identifier not in self.requests and len(self.requests) < 4,
                      'learning-four-Echo')
            self.requests[identifier] = raw
            self.schedule(p.reply(raw, 'allowed'), .04)
