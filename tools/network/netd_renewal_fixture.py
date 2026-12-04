"""Private QEMU Ethernet server; one TCP listener on 127.0.0.1 only.

The lease timers are DHCP wire options in ordinary seconds. There is no
production clock scaling, host DHCP client, external connection or TAP.
"""
from __future__ import annotations
import socket
import struct
import threading
import time

MAC = bytes.fromhex('020000000001')
PEER = bytes.fromhex('020000000063')
ADDRESS = bytes((10, 0, 2, 15))
FIRST, SECOND = bytes((10, 0, 2, 2)), bytes((10, 0, 2, 4))
DNS1, DNS2 = bytes((10, 0, 2, 3)), bytes((10, 0, 2, 5))
BROADCAST = bytes((255,)) * 4


def checksum(data):
    data += bytes(len(data) % 2)
    value = sum(struct.unpack('!' + str(len(data) // 2) + 'H', data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def udp(source, target, first, second, payload, destination=MAC):
    size = 8 + len(payload)
    packet = struct.pack('!HHHH', first, second, size, 0) + payload
    check = checksum(source + target + struct.pack('!BBH', 0, 17, size) + packet) or 65535
    packet = packet[:6] + struct.pack('!H', check) + packet[8:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + size, 0, 0, 64, 17, 0, source, target)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    frame = destination + PEER + bytes.fromhex('0800') + ip + packet
    return frame + bytes(max(0, 60 - len(frame)))


def options(payload):
    result, at = {}, 240
    if payload[:4] != bytes((1, 1, 6, 0)) or payload[236:240] != bytes((99, 130, 83, 99)):
        raise AssertionError('fixture received non-DHCP BOOTP')
    while at < len(payload):
        code = payload[at]; at += 1
        if code == 255:
            return result
        if code == 0:
            continue
        size = payload[at]; at += 1
        if code in result or at + size > len(payload):
            raise AssertionError('fixture received invalid DHCP TLV')
        result[code] = payload[at:at + size]; at += size
    raise AssertionError('fixture DHCP lacks END')


def allowed_dns_hosts(profile='default'):
    hosts=(b'www.baidu.com',b'www.youtube.com')
    if profile=='default':return hosts
    if profile=='rootdot253':return hosts+(b'a'*63+b'.'+b'b'*63+b'.'+b'c'*63+b'.'+b'd'*60,)
    if profile=='rootdot254':return hosts+tuple(b'a'*63+b'.'+b'b'*63+b'.'+b'c'*63+b'.'+b'd'*last for last in (60,61))
    raise ValueError('unknown private fixture domain profile')


class Fixture:
    def __init__(self, scenario):
        if scenario not in ('t1', 't2', 'nak', 'expiry'):
            raise ValueError('unknown private DHCP scenario')
        self.scenario = scenario
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(('127.0.0.1', 0)); self.listener.listen(1); self.listener.settimeout(0.25)
        self.port = self.listener.getsockname()[1]
        self.connection = None
        self.peer_closed = None
        self.events, self.errors = [], []
        self.stopped = threading.Event()
        self.started = time.monotonic_ns()
        self.initial_xid, self.acknowledged, self.lost, self.finished = None, set(), False, False
        self.thread = threading.Thread(target=self._serve, name='private-qemu-dhcp', daemon=True)

    def __enter__(self):
        self.thread.start(); return self

    def __exit__(self, kind, value, traceback):
        self.stopped.set()
        if self.connection is not None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
        self.listener.close(); self.thread.join(3)
        if self.thread.is_alive():
            raise AssertionError('private fixture did not stop')

    def _event(self, direction, frame):
        self.events.append(dict(ordinal=len(self.events), direction=direction,
                                elapsed_ns=time.monotonic_ns() - self.started, hex=frame.hex()))

    def _send(self, frame):
        self.connection.sendall(struct.pack('!I', len(frame)) + frame)
        self._event('RX', frame)

    def _dhcp(self, message, xid, server=FIRST, dns=DNS1, *, extended=False):
        payload = bytearray(240)
        payload[:4] = bytes((2, 1, 6, 0)); payload[4:8] = xid.to_bytes(4, 'big')
        if message != 6:
            payload[16:20] = ADDRESS
        payload[28:34] = MAC; payload[236:240] = bytes((99, 130, 83, 99))
        def option(code, value):
            payload.extend(bytes((code, len(value))) + value)
        option(53, bytes((message,))); option(54, server)
        if message != 6:
            option(1, bytes((255, 255, 255, 0))); option(3, FIRST); option(6, dns)
            for code, value in ((51, 40 if extended else 10), (58, 25 if extended else 3), (59, 35 if extended else 6)):
                option(code, value.to_bytes(4, 'big'))
        payload.append(255); payload.extend(bytes(max(0, 300 - len(payload))))
        self._send(udp(server, BROADCAST, 67, 68, bytes(payload), bytes((255,)) * 6))

    def _frame(self, frame):
        if len(frame) < 14 or frame[6:12] != MAC:
            raise AssertionError('private backend guest Ethernet identity')
        self._event('TX', frame)
        if frame[12:14] == bytes.fromhex('0806'):
            body = frame[14:42]
            if len(body) != 28 or body[:8] != bytes.fromhex('0001080006040001'):
                raise AssertionError('private fixture only accepts ARP request')
            target = body[24:28]
            if target in (FIRST, SECOND, DNS1, DNS2) and body[14:18] == ADDRESS:
                reply = MAC + PEER + bytes.fromhex('0806') + bytes.fromhex('0001080006040002')
                reply += PEER + target + MAC + ADDRESS
                self._send(reply + bytes(60 - len(reply)))
            return
        if frame[12:14] != bytes.fromhex('0800') or frame[14] != 0x45 or frame[23] != 17:
            raise AssertionError('private fixture unexpected protocol')
        source, target = frame[26:30], frame[30:34]
        first, second, size, _ = struct.unpack_from('!HHHH', frame, 34)
        payload = frame[42:34 + size]
        if (first, second) == (68, 67):
            opts = options(payload); xid = int.from_bytes(payload[4:8], 'big'); message = opts[53]
            if self.initial_xid is None:
                self.initial_xid = xid
            if message == bytes((1,)):
                self._dhcp(2, xid, extended=xid != self.initial_xid); return
            if message != bytes((3,)):
                raise AssertionError('fixture expected DISCOVER or REQUEST')
            if 50 in opts:
                self._dhcp(5, xid, extended=xid != self.initial_xid)
                self.acknowledged.add(xid); return
            if source != ADDRESS or payload[12:16] != ADDRESS:
                raise AssertionError('renewal must retain bound ciaddr and IP source')
            if self.finished:
                return
            if self.scenario == 't1' and target == FIRST:
                self._dhcp(5, xid, extended=True); self.finished = True
            elif self.scenario == 't2' and target == BROADCAST:
                self._dhcp(5, xid, SECOND, DNS2, extended=True); self.finished = True
            elif self.scenario == 'nak' and not self.lost:
                self._dhcp(6, xid); self.lost = True
            return
        if first == 53000 and second == 53 and source == ADDRESS and target in (DNS1, DNS2):
            if len(payload) < 17 or payload[2:12] != bytes.fromhex('01000001000000000000'):
                raise AssertionError('private fixture expected simple A question')
            at, labels = 12, []
            while payload[at]:
                width = payload[at]; at += 1; labels.append(payload[at:at + width]); at += width
            at += 1
            if b'.'.join(labels) not in allowed_dns_hosts(getattr(self,'domain_profile','default')) or payload[at:] != bytes.fromhex('00010001'):
                raise AssertionError('fixture only answers named A queries')
            response = payload[:2] + bytes.fromhex('81800001000100000000') + payload[12:]
            response += bytes.fromhex('c00c000100010000000a0004') + bytes((10, 0, 2, 80))
            self._send(udp(target, ADDRESS, 53, first, response)); return
        raise AssertionError('private fixture unauthorized guest UDP tuple')

    def _serve(self):
        try:
            while not self.stopped.is_set():
                try:
                    self.connection, peer = self.listener.accept(); break
                except socket.timeout:
                    continue
            if self.connection is None:
                return
            if peer[0] != '127.0.0.1':
                raise AssertionError('private fixture accepted non-loopback peer')
            self.connection.settimeout(0.25); pending = bytearray()
            while not self.stopped.is_set():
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
                    frame = bytes(pending[4:4 + length]); del pending[:4 + length]
                    self._frame(frame)
            if pending and not self.stopped.is_set():
                raise AssertionError('truncated QEMU Ethernet record')
        except OSError as error:
            if not self.stopped.is_set():
                self.errors.append(repr(error))
        except BaseException as error:
            self.errors.append(repr(error))
