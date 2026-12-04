"""Private fixed DNS/HTTP fixture plus exactly two explicitly granted UDP echoes.

The sole listener remains the inherited 127.0.0.1 QEMU Ethernet socket.
Only the full declared P*160 datagram takes this branch; every other frame
retains the delivered strict DNS/HTTP fixture and its TCP close semantics.
"""
from __future__ import annotations
import struct
import time
import dhcp_shell_nss_fixture as fixed
import netd_renewal_fixture as private

PAYLOAD = b'P' * 160


class Server(fixed.Server):
    def __init__(self):
        super().__init__('t1')
        self.echo_count = 0
        self.thread.name = 'private-qemu-cli-vfs'

    def _frame(self, frame):
        if not (len(frame) >= 42 and frame[12:14] == bytes.fromhex('0800')
                and frame[23] == 17 and frame[42:] == PAYLOAD):
            super()._frame(frame)
            return
        if (len(frame) != 202 or frame[:6] != private.PEER
                or frame[6:12] != private.MAC or frame[14] != 0x45
                or private.checksum(frame[14:34]) != 0
                or int.from_bytes(frame[16:18], 'big') != 188
                or int.from_bytes(frame[20:22], 'big') & 0x3fff):
            raise AssertionError('exact complete private VFS echo Ethernet/IPv4')
        first, second, size, check = struct.unpack_from('!HHHH', frame, 34)
        if ((frame[26:30], frame[30:34], first, second, size)
                != (private.ADDRESS, private.DNS1, 53000, 53, 168)
                or not check or private.checksum(frame[26:34]
                    + struct.pack('!BBH', 0, 17, size) + frame[34:]) != 0):
            raise AssertionError('exact granted VFS echo tuple/UDP checksum')
        if self.echo_count >= 2:
            raise AssertionError('exactly two private VFS echo requests')
        self.echo_count += 1
        self._event('TX', frame)
        self._send(private.udp(private.DNS1, private.ADDRESS, 53, 53000, PAYLOAD))


def controls():
    """Exercise strict frame branches in memory, opening no listener or VM."""
    import netd_renewal_wire as independent
    def server():
        value = object.__new__(Server)
        value.echo_count, value.events, value.started = 0, [], time.monotonic_ns()
        value._send = lambda frame: value._event('RX', frame)
        return value
    def guest(source=private.ADDRESS, target=private.DNS1, first=53000, second=53, payload=PAYLOAD):
        frame = private.udp(source, target, first, second, payload, private.PEER)
        return frame[:6] + private.MAC + frame[12:]
    def ip_change(frame, at, payload):
        value = bytearray(frame); value[at:at + len(payload)] = payload
        value[24:26] = bytes(2)
        value[24:26] = private.checksum(bytes(value[14:34])).to_bytes(2, 'big')
        return bytes(value)
    baseline = guest(); value = server()
    value._frame(baseline); value._frame(baseline)
    independent.require(value.echo_count == 2 and [v['direction'] for v in value.events]
                        == ['TX', 'RX', 'TX', 'RX'], 'fixture has two actual complete echo branches')
    for event in value.events[1::2]:
        frame = bytes.fromhex(event['hex']); parsed = independent.packet(frame)
        independent.require(len(frame) == 202 and parsed['payload'] == PAYLOAD
                            and (parsed['source'], parsed['target'], parsed['first'], parsed['second'])
                                == (private.DNS1, private.ADDRESS, 53, 53000),
                            'independent checksums and exact reverse fixture echo tuple')
    rejected = []
    cases = [('ethernet-source', baseline[:6] + bytes(6) + baseline[12:]),
             ('ethernet-target', bytes(6) + baseline[6:]),
             ('ipv4-total-length', ip_change(baseline, 16, (187).to_bytes(2, 'big'))),
             ('ipv4-fragment', ip_change(baseline, 20, (0x2000).to_bytes(2, 'big'))),
             ('udp-checksum', baseline[:40] + bytes(2) + baseline[42:]),
             ('udp-source-port', guest(first=53001)), ('udp-target-port', guest(second=54)),
             ('source-address', guest(source=private.FIRST)),
             ('target-address', guest(target=private.DNS2)),
             ('payload-length', guest(payload=PAYLOAD[:-1])),
             ('payload-byte', guest(payload=PAYLOAD[:-1] + b'Q'))]
    for name, frame in cases:
        try:
            server()._frame(frame)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError('private VFS fixture accepted altered ' + name)
    try:
        value._frame(baseline)
    except AssertionError as error:
        independent.require(str(error) == 'exactly two private VFS echo requests', 'third echo reaches exact fixture count gate')
        rejected.append('third-echo')
    else:
        raise AssertionError('private VFS fixture accepted third echo')
    value = server()
    question = bytes.fromhex('1234010000010000000000000377777707796f757475626503636f6d0000010001')
    value._frame(guest(payload=question))
    independent.require(value.echo_count == 0 and len(value.events) == 2
                        and independent.dns(independent.packet(bytes.fromhex(value.events[1]['hex']))['payload'])['host']
                            == 'www.youtube.com', 'ordinary query still uses delivered strict DNS fixture')
    return rejected + ['strict-dns-delegation']
