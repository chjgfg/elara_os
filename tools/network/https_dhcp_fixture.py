"""Bounded TLS server on the existing private raw Ethernet DHCP fixture.

Only the server side decrypts TLS. The real guest remains the HTTPS client.
No TAP, host DNS, external connection or Windows configuration is used.
"""
from __future__ import annotations
import ssl
import struct
import netd_renewal_fixture as old
import tcp_dhcp_recovery_fixture as wire
from https_shell import BODY

SCENARIOS = ('t1', 't2', 'nak-same', 'nak-change', 'expiry-same', 'expiry-change')
HTTP = bytes((10, 0, 2, 80))


class Fixture(old.Fixture):
    def __init__(self, scenario, pem, key):
        if scenario not in SCENARIOS:
            raise ValueError('unknown HTTPS DHCP scenario')
        super().__init__(scenario if scenario in ('t1', 't2') else scenario.split('-')[0])
        self.case = scenario
        self.address = old.ADDRESS
        self.replacement = bytes((10, 0, 2, 16)) if scenario.endswith('change') else old.ADDRESS
        self.streams, self.rows = {}, []
        self.watch = None
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(pem, key)

    def _dhcp(self, message, xid, server=old.FIRST, dns=old.DNS1, *, extended=False):
        address = self.replacement if extended else old.ADDRESS
        payload = bytearray(240)
        payload[:4] = bytes((2, 1, 6, 0)); payload[4:8] = xid.to_bytes(4, 'big')
        if message != 6:
            payload[16:20] = address
        payload[28:34] = old.MAC; payload[236:240] = bytes((99, 130, 83, 99))
        def option(code, value):
            payload.extend(bytes((code, len(value))) + value)
        option(53, bytes((message,))); option(54, server)
        if message != 6:
            option(1, bytes((255, 255, 255, 0))); option(3, old.FIRST); option(6, dns)
            # Ordinary DHCP seconds, deliberately enough time for the first TLS.
            for code, value in ((51, 240 if extended else 90),
                                (58, 180 if extended else 45),
                                (59, 210 if extended else 65)):
                option(code, value.to_bytes(4, 'big'))
        payload.append(255); payload.extend(bytes(max(0, 300-len(payload))))
        self._send(old.udp(server, old.BROADCAST, 67, 68, bytes(payload), bytes((255,))*6))
        if message == 5:
            self.address = address

    def _emit(self, port, state, flags, payload=b''):
        self._send(wire.tcp(HTTP, state['address'], 443, port,
                            state['server'], state['client'], flags, payload))

    def _pump(self, port, state):
        if not state['handshake']:
            try:
                state['tls'].do_handshake(); state['handshake'] = True
            except ssl.SSLWantReadError:
                pass
        if state['handshake'] and not state['responded']:
            try:
                data = state['tls'].read(1536)
                state['request'] += data
                if len(state['request']) > 1536:
                    raise AssertionError('bounded HTTP request')
                if b'\r\n\r\n' in state['request']:
                    request = state['request']
                    if not request.startswith(b'GET /robots.txt HTTP/1.1\r\n') or b'Host: fixture.elara\r\n' not in request:
                        raise AssertionError('real HTTPS hostname/path')
                    response = b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(BODY)).encode()+b'\r\nConnection: close\r\n\r\n'+BODY
                    if state['tls'].write(response) != len(response):
                        raise AssertionError('complete bounded TLS response')
                    state['responded'] = True
                    self.rows.append(dict(port=port, source=state['address'].hex(),
                        request_hex=request.hex(), response_hex=response.hex(), tls=state['tls'].version()))
            except ssl.SSLWantReadError:
                pass
        if state['responded'] and not state['unwrapped']:
            try:
                state['tls'].unwrap(); state['unwrapped'] = True
            except ssl.SSLWantReadError:
                pass
        state['pending'] += state['out'].read()
        if len(state['pending']) > 32768:
            raise AssertionError('bounded server TLS output')
        self._flush(port, state)

    def _flush(self, port, state):
        if state['inflight'] is not None:
            return
        if state['pending']:
            payload = state['pending'][:1200]; state['pending'] = state['pending'][len(payload):]
            self._emit(port, state, 0x18, payload)
            state['inflight'] = state['server'] + len(payload)
            state['server'] += len(payload)
        elif state['unwrapped'] and not state['fin']:
            self._emit(port, state, 0x11)
            state['fin'] = True; state['server'] += 1

    def _tcp(self, value):
        port = value['first']
        if port == 54015 and value['second'] == 80:
            self._watch_tcp(value); return
        if not 54000 <= port <= 54015 or value['second'] != 443 or value['target'] != HTTP:
            raise AssertionError('exact HTTPS transport permission tuple')
        if value['source'] != self.address:
            raise AssertionError('no retired IPv4 source on wire')
        if value['flags'] & 4:
            raise AssertionError('unexpected guest TCP RST')
        if value['flags'] & 2:
            if port in self.streams or len(self.streams) >= 2:
                raise AssertionError('two bounded distinct real TCP handshakes')
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            state = dict(address=value['source'], client=value['seq']+1, server=100000+port,
                tls=self.context.wrap_bio(incoming, outgoing, server_side=True),
                input=incoming, out=outgoing, handshake=False, request=b'', responded=False,
                pending=b'', inflight=None, fin=False, client_fin=False, unwrapped=False)
            self.streams[port] = state
            self._emit(port, state, 0x12); state['server'] += 1
            return
        state = self.streams[port]
        if value['ack'] > state['server']:
            raise AssertionError('TCP ACK beyond server bytes')
        if state['inflight'] is not None and value['ack'] >= state['inflight']:
            state['inflight'] = None
        data = value['payload']
        if data:
            if value['seq'] == state['client']:
                state['client'] += len(data); state['input'].write(data)
            elif value['seq']+len(data) > state['client']:
                raise AssertionError('TCP input gap or overlap')
            self._emit(port, state, 0x10)
            self._pump(port, state)
        if value['flags'] & 1:
            if value['seq']+len(data) != state['client'] or not state['responded']:
                raise AssertionError('FIN after completed HTTPS')
            if not state['client_fin']:
                state['client'] += 1; state['client_fin'] = True
            self._emit(port, state, 0x10)
        self._flush(port, state)

    def _watch_tcp(self, value):
        if value['target'] != HTTP or value['source'] != self.address:
            raise AssertionError('old TCP never emits retired source')
        if value['flags'] & 4:
            raise AssertionError('unexpected old TCP reset')
        if value['flags'] & 2:
            if self.watch is not None:
                raise AssertionError('one original old TCP handshake')
            self.watch = dict(client=value['seq']+1,server=900000,address=value['source'],received=b'',fin=False)
            self._send(wire.tcp(HTTP,value['source'],80,54015,900000,value['seq']+1,0x12))
            self.watch['server'] += 1; return
        state=self.watch
        payload=value['payload']
        if payload:
            if value['seq']==state['client']:
                state['client']+=len(payload);state['received']+=payload
                expected=b'tcp-before-lease-changetcp-after-lease-renewal'
                if not expected.startswith(state['received']):
                    raise AssertionError('exact old TCP stream markers')
                self._send(wire.tcp(HTTP,value['source'],80,54015,state['server'],state['client'],0x18,payload))
                state['server']+=len(payload)
            elif value['seq']+len(payload)>state['client']:
                raise AssertionError('old TCP gaps or overlap')
        if value['flags'] & 1:
            if state['received']!=b'tcp-before-lease-changetcp-after-lease-renewal':
                raise AssertionError('old TCP FIN only after stable renewal')
            if not state['fin']:
                state['client']+=1;state['fin']=True
                self._send(wire.tcp(HTTP,value['source'],80,54015,state['server'],state['client'],0x11))
                state['server']+=1

    def _frame(self, frame):
        if len(frame) < 14 or frame[6:12] != old.MAC:
            raise AssertionError('private guest MAC')
        self._event('TX', frame)
        if frame[12:14] == bytes.fromhex('0806'):
            body = frame[14:42]
            if len(body) != 28 or body[:8] != bytes.fromhex('0001080006040001'):
                raise AssertionError('only ARP requests')
            source, target = body[14:18], body[24:28]
            if source == self.address and target in (old.FIRST, old.SECOND, old.DNS1, old.DNS2, HTTP):
                reply = old.MAC+old.PEER+bytes.fromhex('08060001080006040002')+old.PEER+target+old.MAC+source
                self._send(reply+bytes(max(0, 60-len(reply))))
            return
        value = wire.packet(frame)
        if value is not None:
            self._tcp(value); return
        if frame[12:14] != bytes.fromhex('0800') or frame[23] != 17:
            raise AssertionError('only ARP DHCP DNS TCP4')
        source, target = frame[26:30], frame[30:34]
        first, second, size, _ = struct.unpack_from('!HHHH', frame, 34)
        payload = frame[42:34+size]
        if (first, second) == (68, 67):
            opts = old.options(payload); xid = int.from_bytes(payload[4:8], 'big')
            if self.initial_xid is None:
                self.initial_xid = xid
            extended = xid != self.initial_xid
            if opts[53] == b'\x01':
                self._dhcp(2, xid, extended=extended)
            elif opts[53] == b'\x03' and 50 in opts:
                if opts[50] != (self.replacement if extended else old.ADDRESS):
                    raise AssertionError('requested exact offered address')
                self._dhcp(5, xid, extended=extended)
            elif opts[53] == b'\x03':
                if source != old.ADDRESS or payload[12:16] != old.ADDRESS:
                    raise AssertionError('renew ciaddr retains original lease')
                if self.scenario == 't1' and not self.finished and target == old.FIRST:
                    self._dhcp(5, xid, extended=True); self.finished = True
                elif self.scenario == 't2' and not self.finished and target == old.BROADCAST:
                    self._dhcp(5, xid, old.SECOND, old.DNS2, extended=True); self.finished = True
                elif self.scenario == 'nak' and not self.lost:
                    self._dhcp(6, xid); self.lost = True
            else:
                raise AssertionError('only DHCP DISCOVER/REQUEST')
            return
        if first == 53000 and second == 53 and source == self.address and target in (old.DNS1, old.DNS2):
            question = b'\x07fixture\x05elara\x00\x00\x01\x00\x01'
            if payload[2:12] != bytes.fromhex('01000001000000000000') or payload[12:] != question:
                raise AssertionError('exact fixture A query')
            response = payload[:2]+bytes.fromhex('81800001000100000000')+question
            response += bytes.fromhex('c00c000100010000000a0004')+HTTP
            self._send(old.udp(target, source, 53, first, response)); return
        raise AssertionError('unauthorized UDP tuple')
