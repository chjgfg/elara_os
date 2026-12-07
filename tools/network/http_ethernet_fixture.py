"""Private QEMU Ethernet HTTP peer with real, independently observed TCP close.

The host listener binds only loopback. Replies are supplied by the caller so
the fixture never imports an acceptance runner or changes host networking.
"""
from __future__ import annotations
import socket
import threading
import time

import netd_renewal_fixture as ethernet
import tcp_dhcp_recovery_fixture as transport
import tcp_port_profile

MAC, PEER, ADDRESS = ethernet.MAC, ethernet.PEER, ethernet.ADDRESS
HTTP = bytes((10, 0, 2, 100))
MASK = 0xffffffff


def distance(value, base):
    """Bounded unsigned stream offset, including a sequence-number wrap."""
    return (value - base) & MASK


class Server(ethernet.Fixture):
    def __init__(self, replies, *, chunk_size=7, retry_seconds=0.5):
        if not replies or not all(isinstance(k, str) and isinstance(v, bytes) for k, v in replies.items()):
            raise ValueError('explicit path-to-bytes HTTP replies required')
        if not 1 <= chunk_size <= 1024 or not 0.05 <= retry_seconds <= 5:
            raise ValueError('bounded fixture segment and retransmission interval')
        super().__init__('t1')
        self.replies = dict(replies)
        self.chunk_size, self.retry_seconds = chunk_size, retry_seconds
        self.rows, self.streams = [], {}
        self.stop_response = threading.Event()
        self.done = self.stopped
        self.thread.name = 'private-qemu-http-ethernet'
        profile = tcp_port_profile.profile()
        self.first_port, self.last_port = profile['first'], profile['last']

    def _emit(self, port, state, sequence, flags, payload=b''):
        acknowledgement = (state['client_base'] + len(state['received']) + int(state['client_fin'])) & MASK
        self._send(transport.tcp(HTTP, ADDRESS, 80, port, sequence & MASK, acknowledgement, flags, payload))

    def _reliable(self, port, state, flags, payload=b''):
        sequence = (state['server_base'] + state['next']) & MASK
        self._emit(port, state, sequence, flags, payload)
        width = len(payload) + int(bool(flags & 1))
        state['pending'] = dict(sequence=sequence, flags=flags, payload=payload,
                                end=state['next'] + width, sent=time.monotonic())
        state['next'] += width

    def _request(self, state):
        request = state['received']
        if len(request) > 1536:
            raise AssertionError('bounded complete private HTTP request')
        if b'\r\n\r\n' not in request:
            return
        if not request.endswith(b'\r\n\r\n') or request.count(b'\r\n\r\n') != 1:
            raise AssertionError('one HTTP request per actual TCP stream')
        first = request.split(b'\r\n', 1)[0].split(b' ')
        if len(first) != 3 or first[0] != b'GET' or first[2] not in (b'HTTP/1.0', b'HTTP/1.1'):
            raise AssertionError('real bounded HTTP request line')
        path = first[1].decode('ascii')
        response = self.replies[path]
        row = dict(path=path, request_hex=request.hex(), response_hex=response.hex(), sent=False)
        self.rows.append(row)
        state.update(row=row, response=response, offset=0, next_progress=None)

    def _drive(self, port, state, now):
        if state['reset'] or not state['handshake']:
            return
        pending = state['pending']
        if pending is not None:
            if now - pending['sent'] >= self.retry_seconds:
                self._emit(port, state, pending['sequence'], pending['flags'], pending['payload'])
                pending['sent'] = now
            return
        if state['row'] is None:
            return
        response = state['response']
        if state['offset'] < len(response):
            payload = response[state['offset']:state['offset'] + self.chunk_size]
            self._reliable(port, state, 0x18, payload)
            state['offset'] += len(payload)
            if state['offset'] == len(response):
                state['row']['sent'] = True
                state['next_progress'] = now + 1
            return
        path = state['row']['path']
        if path in ('/robots.txt', '/chunked') and not state['fin_sent']:
            self._reliable(port, state, 0x11)
            state['fin_sent'] = True
        elif path == '/truncated' and not self.stop_response.is_set() and now >= state['next_progress']:
            self._reliable(port, state, 0x18, b'x')
            state['response'] += b'x'
            state['offset'] += 1
            state['row']['response_hex'] = state['response'].hex()
            state['next_progress'] = now + 1

    def _tcp(self, value):
        port, flags, payload = value['first'], value['flags'], value['payload']
        if (value['source'], value['target'], value['second']) != (ADDRESS, HTTP, 80):
            raise AssertionError('exact private static HTTP TCP tuple')
        if not self.first_port <= port <= self.last_port:
            raise AssertionError('HTTP fixture uses the declared bounded CLI TCP interval')
        if flags & 2:
            if flags != 2 or payload:
                raise AssertionError('ordinary empty TCP SYN')
            client_base = (value['seq'] + 1) & MASK
            if port not in self.streams:
                self.streams[port] = dict(client_base=client_base, received=b'', client_fin=False,
                    server_base=100001 + port, next=0, acknowledged=0, pending=None,
                    handshake=False, row=None, fin_sent=False, fin_acked=False, reset=False)
            state = self.streams[port]
            if state['client_base'] != client_base or state['handshake']:
                raise AssertionError('a source port cannot silently become another connection')
            self._emit(port, state, state['server_base'] - 1, 0x12)
            return
        if port not in self.streams:
            raise AssertionError('TCP payload requires its real SYN')
        state = self.streams[port]
        if flags & 4:
            state['reset'] = True
            return
        if not flags & 16:
            raise AssertionError('all established TCP frames acknowledge the peer')
        acknowledged = distance(value['ack'], state['server_base'])
        if acknowledged > state['next']:
            raise AssertionError('TCP cannot acknowledge unsent bytes')
        if not state['handshake']:
            if acknowledged != 0 or value['seq'] != state['client_base']:
                raise AssertionError('actual ACK completes the observed SYN handshake')
            state['handshake'] = True
        state['acknowledged'] = max(state['acknowledged'], acknowledged)
        pending = state['pending']
        if pending is not None and acknowledged >= pending['end']:
            if pending['flags'] & 1:
                state['fin_acked'] = True
            state['pending'] = None
        position = distance(value['seq'], state['client_base'])
        if payload:
            received = state['received']
            if state['client_fin'] or position > len(received):
                raise AssertionError('no request data after FIN or TCP receive gap')
            overlap = min(len(payload), len(received) - position)
            if received[position:position + overlap] != payload[:overlap]:
                raise AssertionError('retransmitted request bytes must be identical')
            if position + len(payload) > len(received):
                if state['row'] is not None:
                    raise AssertionError('no second request on a Connection: close stream')
                state['received'] += payload[overlap:]
                self._request(state)
        if flags & 1:
            if position + len(payload) != len(state['received']):
                raise AssertionError('client FIN follows exactly the received request bytes')
            state['client_fin'] = True
        if payload or flags & 1:
            self._emit(port, state, state['server_base'] + state['next'], 0x10)
        self._drive(port, state, time.monotonic())

    def _frame(self, frame):
        if len(frame) < 14 or frame[6:12] != MAC:
            raise AssertionError('private HTTP Ethernet source identity')
        self._event('TX', frame)
        if frame[12:14] == bytes.fromhex('0806'):
            body = frame[14:42]
            if len(body) != 28 or body[:8] != bytes.fromhex('0001080006040001'):
                raise AssertionError('only ordinary private ARP requests')
            source, target = body[14:18], body[24:28]
            if source != ADDRESS or target not in (HTTP, ethernet.FIRST):
                raise AssertionError('ARP stays inside the declared private static network')
            reply = MAC + PEER + bytes.fromhex('08060001080006040002') + PEER + target + MAC + source
            self._send(reply + bytes(max(0, 60 - len(reply))))
            return
        value = transport.packet(frame)
        if value is None:
            raise AssertionError('private HTTP Ethernet peer accepts only ARP and TCP4')
        self._tcp(value)

    def _serve(self):
        try:
            while not self.stopped.is_set():
                try:
                    self.connection, peer = self.listener.accept()
                    break
                except socket.timeout:
                    continue
            if self.connection is None:
                return
            if peer[0] != '127.0.0.1':
                raise AssertionError('private fixture accepted a non-loopback peer')
            self.connection.settimeout(0.05)
            pending = bytearray()
            while not self.stopped.is_set():
                for port, state in list(self.streams.items()):
                    self._drive(port, state, time.monotonic())
                try:
                    data = self.connection.recv(65536)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    if pending:
                        raise AssertionError('reset interrupted a QEMU Ethernet record')
                    self.peer_closed = 'reset'
                    break
                if not data:
                    self.peer_closed = 'eof'
                    break
                pending.extend(data)
                while len(pending) >= 4:
                    length = int.from_bytes(pending[:4], 'big')
                    if not 14 <= length <= 1514:
                        raise AssertionError('bounded QEMU Ethernet record')
                    if len(pending) < 4 + length:
                        break
                    frame = bytes(pending[4:4 + length])
                    del pending[:4 + length]
                    self._frame(frame)
            if pending and not self.stopped.is_set():
                raise AssertionError('truncated QEMU Ethernet record')
        except OSError as error:
            if not self.stopped.is_set():
                self.errors.append(repr(error))
        except BaseException as error:
            self.errors.append(repr(error))
