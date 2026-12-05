"""Private Ethernet Echo packets; one existing-policy 127.0.0.1 listener."""
from __future__ import annotations
import copy
import socket
import struct
import threading
import time
import netd_renewal_fixture as original

MAC, PEER, ADDRESS = original.MAC, original.PEER, original.ADDRESS
TARGET = bytes((10, 0, 2, 100))
checksum = original.checksum
CASES = tuple(range(1, 7)) + tuple(range(11, 23))


def require(ok, why):
    if not ok: raise AssertionError(why)


def reply(request, case):
    require(len(request) == 74 and request[42:46] == b'ERX1', 'echo-fixture-original-request')
    body = bytearray(request[34:74]); body[0:4] = bytes(4)
    source, target, fragment = TARGET, ADDRESS, 0
    if case == 11: source = bytes((10, 0, 2, 101))
    if case == 12: body[4:6] = ((int.from_bytes(body[4:6], 'big') + 1) & 65535).to_bytes(2, 'big')
    if case == 13: body[6:8] = (int.from_bytes(body[6:8], 'big') - 1).to_bytes(2, 'big')
    if case == 14: body[0] = 13
    if case == 15: body[1] = 1
    if case == 17: fragment = 0x2000
    if case == 18: target = bytes((10, 0, 2, 16))
    if case == 19: source = bytes((10, 0, 2, 102))
    body[2:4] = checksum(bytes(body)).to_bytes(2, 'big')
    if case == 16: body[2] ^= 1
    ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 60, 0xe000 + case, fragment, 64, 1, 0, source, target))
    ip[10:12] = checksum(bytes(ip)).to_bytes(2, 'big')
    return MAC + PEER + b'\x08\x00' + bytes(ip) + bytes(body)


class Fixture:
    def __init__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(('127.0.0.1', 0)); self.listener.listen(1); self.listener.settimeout(.05)
        self.port = self.listener.getsockname()[1]
        self.connection = None; self.peer_closed = None
        self.events, self.errors, self.requests, self.signals = [], [], {}, []
        self.started = time.monotonic_ns(); self.stopped = threading.Event()
        self.lock = threading.Lock(); self.scheduled = []
        self.thread = threading.Thread(target=self._serve, name='private-echo-rx', daemon=True)

    def __enter__(self):
        self.thread.start(); return self

    def __exit__(self, kind, value, trace):
        self.stopped.set()
        if self.connection is not None:
            try: self.connection.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            self.connection.close()
        self.listener.close(); self.thread.join(3)
        require(not self.thread.is_alive(), 'echo-fixture-thread-stopped')

    def _event(self, direction, frame):
        self.events.append(dict(ordinal=len(self.events), direction=direction, elapsed_ns=time.monotonic_ns()-self.started, hex=frame.hex()))

    def _send(self, frame):
        self.connection.sendall(struct.pack('!I', len(frame)) + frame); self._event('RX', frame)

    def schedule(self, frame, delay=0):
        with self.lock: self.scheduled.append((time.monotonic()+delay, frame))

    def on_line(self, line):
        for marker, phase, case in (('ECHO_RX_APP name=dup-received ', 2, 21), ('ECHO_RX_APP name=write-closed ', 5, 22)):
            if marker in line:
                require(phase in self.requests, 'echo-fixture-uart-after-actual-request')
                require(case not in self.signals, 'echo-fixture-one-uart-signal')
                self.signals.append(case); self.schedule(reply(self.requests[phase], case))

    def _frame(self, frame):
        require(len(frame) >= 14 and frame[6:12] == MAC, 'echo-fixture-guest-mac')
        self._event('TX', frame)
        if frame[12:14] == b'\x08\x06':
            body = frame[14:42]
            require(len(body) == 28 and body[:8] == bytes.fromhex('0001080006040001'), 'echo-fixture-arp-request')
            target = body[24:28]
            require(target == TARGET and body[14:18] == ADDRESS, 'echo-fixture-private-arp-tuple')
            raw = MAC+PEER+b'\x08\x06'+bytes.fromhex('0001080006040002')+PEER+target+MAC+ADDRESS
            self._send(raw+bytes(60-len(raw))); return
        require(len(frame) == 74 and frame[12:14] == b'\x08\x00' and frame[14] == 0x45 and frame[23] == 1, 'echo-fixture-request-shape')
        require(frame[26:30] == ADDRESS and frame[30:34] == TARGET and frame[34:36] == b'\x08\x00' and frame[42:46] == b'ERX1', 'echo-fixture-request-tuple')
        require(checksum(frame[14:34]) == checksum(frame[34:]) == 0, 'echo-fixture-request-checksum')
        phase = frame[46]; require(phase in range(1,7) and phase not in self.requests, 'echo-fixture-six-distinct-requests')
        self.requests[phase] = frame
        if phase == 1:
            for index, case in enumerate(range(11,20)): self.schedule(reply(frame,case), .04*(index+1))
            self.schedule(reply(frame,1), .48)
        elif phase == 2:
            self.schedule(reply(self.requests[1],20), .03); self.schedule(reply(frame,2), .09)
        else: self.schedule(reply(frame,phase), .04)

    def _serve(self):
        pending = bytearray()
        try:
            while not self.stopped.is_set():
                try: self.connection, peer = self.listener.accept(); break
                except socket.timeout: continue
            if self.connection is None: return
            require(peer[0] == '127.0.0.1', 'echo-fixture-loopback-peer')
            self.connection.settimeout(.01)
            while not self.stopped.is_set():
                now = time.monotonic()
                with self.lock:
                    ready = sorted((item for item in self.scheduled if item[0] <= now), key=lambda item:item[0])
                    self.scheduled = [item for item in self.scheduled if item[0] > now]
                for _, frame in ready: self._send(frame)
                try: data = self.connection.recv(65536)
                except socket.timeout: continue
                except ConnectionResetError:
                    require(not pending, 'echo-fixture-reset-record'); self.peer_closed='reset'; break
                if not data: self.peer_closed='eof'; break
                pending.extend(data)
                while len(pending) >= 4:
                    length = int.from_bytes(pending[:4],'big'); require(14 <= length <= 1514,'echo-fixture-record-bound')
                    if len(pending) < 4+length: break
                    frame=bytes(pending[4:4+length]); del pending[:4+length]; self._frame(frame)
            require(not pending or self.stopped.is_set(), 'echo-fixture-complete-records')
        except OSError as error:
            if not self.stopped.is_set(): self.errors.append(repr(error))
        except BaseException as error: self.errors.append(repr(error))


def controls():
    """In-memory constructor negatives; never opens a socket or network."""
    request=MAC+PEER+b'\x08\x00'+bytes(20)+b'\x08\x00'+bytes(6)+b'ERX1'+bytes(28)
    require(len(request)==74, 'echo-fixture-modeled-frame-length')
    rejected=[]
    for name, malformed in [('short',request[:-1]),('payload',request[:42]+b'BAD!'+request[46:])]:
        try: reply(malformed,1)
        except AssertionError as error:
            require(str(error)=='echo-fixture-original-request','echo-fixture-designated-control'); rejected.append(name)
        else: raise AssertionError('echo-fixture-accepted-control:'+name)
    return rejected
