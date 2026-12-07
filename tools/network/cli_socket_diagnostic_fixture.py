"""Private loopback Ethernet peer for the real ss parent UDP/TCP sockets."""
from __future__ import annotations
import http_ethernet_fixture as http
import netd_renewal_fixture as ethernet
import netd_renewal_wire as udp_wire
import tcp_dhcp_recovery_fixture as tcp
import tcp_port_profile

MAC, PEER, ADDRESS = ethernet.MAC, ethernet.PEER, ethernet.ADDRESS
DNS, HTTP = ethernet.DNS1, http.HTTP
QUERY = bytes.fromhex('5353010000010000000000000377777705626169647503636f6d0000010001')
ANSWER = QUERY[:2] + bytes.fromhex('81800001000100000000') + QUERY[12:] + bytes.fromhex('c00c000100010000000a00040a000250')
REQUEST = b'GET /ss HTTP/1.0\r\nHost: www.baidu.com\r\n\r\n'


class Server(http.Server):
    def __init__(self):
        super().__init__({'/ss': b'X'})
        self.thread.name = 'private-qemu-ss-ethernet'

    def _request(self, state):
        request = state['received']
        if len(request) > len(REQUEST) or not REQUEST.startswith(request):
            raise AssertionError('exact ss fixture HTTP request')
        if request == REQUEST:
            super()._request(state)

    def _frame(self, frame):
        if len(frame) < 14 or frame[6:12] != MAC:
            raise AssertionError('ss fixture Ethernet source')
        if frame[12:14] == bytes.fromhex('0806'):
            self._event('TX', frame)
            body = frame[14:42]
            if (len(frame) != 60 or len(body) != 28 or any(frame[42:])
                    or frame[:6] != bytes((255,))*6
                    or body[:8] != bytes.fromhex('0001080006040001')
                    or body[8:14] != MAC or body[14:18] != ADDRESS
                    or body[18:24] != bytes(6) or body[24:28] not in (DNS, HTTP)):
                raise AssertionError('exact ss private ARP request')
            reply = MAC + PEER + bytes.fromhex('08060001080006040002') + PEER + body[24:28] + MAC + ADDRESS
            self._send(reply + bytes(60-len(reply)))
            return
        value = tcp.packet(frame)
        if value is not None:
            self._event('TX', frame)
            self._tcp(value)
            return
        value = udp_wire.packet(frame)
        if value is not None:
            self._event('TX', frame)
            if ((value['source'], value['target'], value['first'], value['second'])
                    != (ADDRESS, DNS, 53000, 53) or value['payload'] != QUERY):
                raise AssertionError('exact ss real DNS request')
            self._send(ethernet.udp(DNS, ADDRESS, 53, 53000, ANSWER))
            return
        raise AssertionError('ss fixture accepts only ARP UDP4 TCP4')


def controls():
    """Exercise real fixture gates in memory without opening a host listener."""
    instance = object.__new__(Server)
    instance.rows = []
    instance.replies = {'/ss': b'X'}
    instance.streams = {}
    profile = tcp_port_profile.profile()
    instance.first_port, instance.last_port = profile['first'], profile['last']
    instance.chunk_size, instance.retry_seconds = 7, 0.5
    instance._event = lambda *_: None
    sent = []
    instance._send = sent.append
    frame = bytearray(ethernet.udp(ADDRESS, DNS, 53000, 53, QUERY, PEER))
    frame[6:12] = MAC
    instance._frame(bytes(frame))
    assert len(sent) == 1 and udp_wire.packet(sent[0])['payload'] == ANSWER
    port = profile['first']; sbase = 100001 + port
    for seq, ack, flags, data in [(100,0,2,b''),(101,sbase,0x10,b''),(101,sbase,0x18,REQUEST)]:
        instance._frame(tcp.tcp(ADDRESS, HTTP, port, 80, seq, ack, flags, data, destination=PEER, sender=MAC))
    assert instance.rows == [dict(path='/ss', request_hex=REQUEST.hex(), response_hex='58', sent=True)]
    packets = [tcp.packet(f) for f in sent if len(f)>23 and f[23]==6]
    assert [p['flags'] for p in packets] == [0x12,0x10,0x18]
    assert packets[-1]['payload'] == b'X' and not any(p['flags']&1 for p in packets)
    instance._frame(tcp.tcp(ADDRESS, HTTP, port, 80, 101+len(REQUEST), sbase+1, 0x10, destination=PEER, sender=MAC))
    assert instance.streams[port]['handshake'] and instance.streams[port]['pending'] is None
    rejected = []
    for name, changed in [('dns-xid', QUERY.replace(b'\x53\x53', b'\x53\x54', 1)),
                          ('dns-name', QUERY.replace(b'baidu', b'baidv', 1))]:
        altered = bytearray(ethernet.udp(ADDRESS, DNS, 53000, 53, changed, PEER)); altered[6:12] = MAC
        try: instance._frame(bytes(altered))
        except AssertionError as error:
            assert str(error) == 'exact ss real DNS request'; rejected.append(name)
        else: raise AssertionError('accepted fixture mutation '+name)
    try: instance._request(dict(received=REQUEST.replace(b'/ss', b'/sx')))
    except AssertionError as error:
        assert str(error) == 'exact ss fixture HTTP request'; rejected.append('http-request')
    else: raise AssertionError('accepted altered fixture request')
    damaged = bytearray(frame); damaged[42] ^= 1
    try: instance._frame(bytes(damaged))
    except AssertionError: rejected.append('udp-checksum')
    else: raise AssertionError('accepted corrupt fixture UDP checksum')
    return rejected
