"""Private Ethernet peer for the unmodified default manual/DHCP guest.

Only the peer runs here: guest NSS, DNS-bound sockets, TCP and HTTP execute in
Ring3. No host resolver, TLS time approval, TAP or external network is used.
"""
from __future__ import annotations
import struct
import netd_renewal_fixture as old
import tcp_dhcp_recovery_fixture as wire

HTTP = bytes((10, 0, 2, 80))
SOURCES = (old.ADDRESS, bytes((10, 0, 2, 42)), bytes((10, 0, 2, 43)))
BODY = b'ELARA_MANUAL_HTTP_FIXTURE_OK\n'


class Fixture(old.Fixture):
    def __init__(self):
        super().__init__('t1')
        self.streams, self.rows, self.queries = {}, [], []

    def _dhcp(self, message, xid, server=old.FIRST, dns=old.DNS1, *, extended=False):
        payload = bytearray(240)
        payload[:4] = bytes((2, 1, 6, 0)); payload[4:8] = xid.to_bytes(4, 'big')
        payload[16:20] = old.ADDRESS; payload[28:34] = old.MAC
        payload[236:240] = bytes((99, 130, 83, 99))
        for code, value in ((53, bytes((message,))), (54, server),
                (1, bytes((255, 255, 255, 0))), (3, old.FIRST), (6, dns),
                (51, (240).to_bytes(4, 'big')), (58, (180).to_bytes(4, 'big')),
                (59, (210).to_bytes(4, 'big'))):
            payload.extend(bytes((code, len(value)))+value)
        payload.append(255); payload.extend(bytes(max(0, 300-len(payload))))
        self._send(old.udp(server, old.BROADCAST, 67, 68, bytes(payload), old.BROADCAST[:1]*6))

    def _emit(self, value, state, flags, payload=b''):
        self._send(wire.tcp(HTTP, value['source'], 80, value['first'],
            state['server'], state['client'], flags, payload))

    def _tcp(self, value):
        assert value['source'] in SOURCES and value['target'] == HTTP
        assert value['second'] == 80 and 54000 <= value['first'] <= 54001
        assert not value['flags'] & 4, 'unexpected guest TCP reset'
        key = (value['source'], value['first'])
        if value['flags'] & 2:
            assert value['flags'] == 2 and not value['payload']
            previous = self.streams.get(key)
            if previous is not None and value['seq']+1 == previous['origin']:
                assert previous['server'] == previous['syn']+1, 'SYN retry only before response'
                self._send(wire.tcp(HTTP, value['source'], 80, value['first'],
                    previous['syn'], previous['client'], 0x12)); return
            assert previous is None or previous['closed'], 'no live tuple reuse'
            assert len(self.rows) < 4, 'bounded HTTP exchanges'
            state = dict(client=value['seq']+1, origin=value['seq']+1,
                server=100000+len(self.rows)*10000, request=b'', responded=False, closed=False)
            state['syn'] = state['server']; self.streams[key] = state
            self._emit(value, state, 0x12); state['server'] += 1; return
        assert key in self.streams, 'data requires real handshake'
        state = self.streams[key]
        assert value['flags'] & 16 and state['syn'] < value['ack'] <= state['server']
        data = value['payload']
        if data:
            if value['seq'] == state['client']:
                state['request'] += data; state['client'] += len(data)
            else:
                assert value['seq']+len(data) <= state['client'], 'no input gap or overlap'
            assert len(state['request']) <= 1536, 'bounded request'
            if b'\r\n\r\n' in state['request'] and not state['responded']:
                request = state['request']
                assert request.startswith((b'GET /robots.txt HTTP/1.0\r\n', b'GET /robots.txt HTTP/1.1\r\n'))
                assert b'Host: fixture.elara\r\n' in request
                response = b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(BODY)).encode()+b'\r\nConnection: close\r\n\r\n'+BODY
                self._emit(value, state, 0x19, response)
                state['server'] += len(response)+1; state['responded'] = True
                self.rows.append(dict(source=value['source'].hex(), peer=HTTP.hex(),
                    port=value['first'], request_hex=request.hex(), response_hex=response.hex()))
            else:
                self._emit(value, state, 0x10)
        if value['flags'] & 1:
            assert state['responded'], 'close only after HTTP response'
            if not state['closed']:
                assert value['seq']+len(data) == state['client']
                state['client'] += 1; state['closed'] = True
            self._emit(value, state, 0x10)

    def _dns(self, source, target, first, payload):
        assert source in SOURCES and target in (old.DNS1, old.DNS2)
        assert first in (53000, 53001) and payload[2:12] == bytes.fromhex('01000001000000000000')
        at, labels = 12, []
        while at < len(payload) and payload[at]:
            width = payload[at]; at += 1
            assert 0 < width <= 63 and at+width < len(payload)
            labels.append(payload[at:at+width]); at += width
        assert payload[at:] == bytes.fromhex('0000010001')
        name = b'.'.join(labels)
        assert (first, name) in ((53000, b'fixture.elara'), (53001, b'time.txryan.com'))
        self.queries.append(dict(source=source.hex(), target=target.hex(), port=first, name=name.decode('ascii')))
        # Refuse time-name resolution explicitly; do not fake authenticated time.
        answer = first == 53000
        response = payload[:2]+bytes.fromhex('81800001000100000000' if answer else '81830001000000000000')+payload[12:]
        if answer: response += bytes.fromhex('c00c000100010000000a0004')+HTTP
        self._send(old.udp(target, source, 53, first, response))

    def _frame(self, frame):
        assert len(frame) >= 42 and frame[6:12] == old.MAC
        if frame[12:14] == bytes.fromhex('0806'):
            self._event('TX', frame); body = frame[14:42]
            assert body[:8] == bytes.fromhex('0001080006040001')
            source, target = body[14:18], body[24:28]
            if source in SOURCES and target in (old.FIRST, old.DNS1, old.DNS2, HTTP):
                reply = old.MAC+old.PEER+bytes.fromhex('08060001080006040002')+old.PEER+target+old.MAC+source
                self._send(reply+bytes(max(0, 60-len(reply))))
            else: assert source == bytes(4) and target == old.ADDRESS, 'only original DHCP conflict probe'
            return
        value = wire.packet(frame)
        if value is not None:
            self._event('TX', frame); self._tcp(value); return
        assert frame[12:14] == bytes.fromhex('0800') and frame[23] == 17
        source, target = frame[26:30], frame[30:34]
        first, second, size, _ = struct.unpack_from('!HHHH', frame, 34)
        payload = frame[42:34+size]
        if (first, second) == (68, 67):
            # Preserve the original DORA parser and request handling.
            super()._frame(frame); return
        self._event('TX', frame); assert second == 53
        self._dns(source, target, first, payload)
