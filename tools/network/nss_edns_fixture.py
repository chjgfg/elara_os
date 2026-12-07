"""Development-only DNS53/TCP53 peer for private QEMU Ethernet.

This module is not an acceptance runner. Peer and RecordDecoder perform no
socket or file I/O. LoopbackServer binds only after explicit context entry.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import socket
import struct
import threading
import time

GUEST_MAC = bytes.fromhex('020000000001')
PEER_MAC = bytes.fromhex('020000000063')
GUEST_IP = bytes((10, 0, 2, 15))
SERVERS = (bytes((10, 0, 2, 3)), bytes((10, 0, 2, 5)))
ANSWER = bytes((203, 0, 113, 7))
DECOY = bytes((203, 0, 113, 99))
MASK = 0xffffffff
PROFILES = (
    'edns-udp-large-do', 'edns-do-off', 'edns-no-opt-compatible',
    'wrong-id-then-valid', 'wrong-question-then-valid',
    'badvers-no-files-fallback', 'duplicate-opt-no-files-fallback',
    'bad-version', 'bad-option', 'tc-tcp53-large',
    'dns-nxdomain-files', 'udp-no-answer-deadline',
    'tcp-body-deadline',
)


def require(condition: bool, gate: str) -> None:
    """Reject a malformed development input at its precise gate."""
    if not condition:
        raise AssertionError(gate)


def checksum(raw: bytes) -> int:
    """Compute the Internet checksum without host networking."""
    padded = raw + bytes(len(raw) % 2)
    total = sum(struct.unpack('!' + str(len(padded) // 2) + 'H', padded))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def name_wire(host: str) -> bytes:
    """Encode an ordinary absolute uncompressed ASCII DNS name."""
    labels = host.encode('ascii').split(b'.')
    require(all(1 <= len(label) <= 63 for label in labels), 'label-width')
    raw = b''.join(bytes((len(label),)) + label for label in labels) + b'\0'
    require(len(raw) <= 255, 'qname-width')
    return raw


def read_name(raw: bytes, at: int) -> tuple[str, int]:
    """Read a bounded uncompressed question name; queries use no pointer."""
    begin, labels = at, []
    while True:
        require(at < len(raw), 'complete-question-name')
        size = raw[at]
        at += 1
        if not size:
            require(bool(labels) and at - begin <= 255, 'bounded-qname')
            return b'.'.join(labels).decode('ascii'), at
        require(size <= 63 and at + size <= len(raw), 'question-label')
        label = raw[at:at + size]
        require(all(32 < value < 127 for value in label), 'ascii-question')
        labels.append(label)
        at += size


@dataclass(frozen=True)
class Case:
    """Explicit caller-armed case; IDs may collide across lookups."""
    case_id: str
    profile: str
    host: str = 'www.baidu.com'
    udp_size: int = 1232
    do: bool = True

    def __post_init__(self) -> None:
        """Validate the finite prototype profile and advertised capacity."""
        require(bool(self.case_id) and self.profile in PROFILES, 'known-case')
        require(self.udp_size in (512, 1232), 'explicit-udp-capacity')
        require(self.host == self.host.lower(), 'canonical-case-host')
        name_wire(self.host)
        if self.profile == 'edns-do-off':
            require(not self.do, 'do-off-case-is-explicit')
        if self.profile in ('edns-udp-large-do', 'tc-tcp53-large'):
            require(self.udp_size == 1232, 'large-case-capacity')
        if self.profile == 'edns-udp-large-do':
            require(self.do, 'large-do-case-is-explicit')


@dataclass(frozen=True)
class Query:
    """An observed complete query, including its exact OPT bytes."""
    nonce: int
    question: bytes
    opt: bytes
    raw: bytes


def parse_query(raw: bytes, case: Case) -> Query:
    """Require a complete explicit EDNS A/IN query for the armed case."""
    require(12 <= len(raw) <= 1232, 'bounded-dns-query')
    nonce, flags, qd, an, ns, ar = struct.unpack_from('!6H', raw)
    require((flags, qd, an, ns, ar) == (0x100, 1, 0, 0, 1),
            'explicit-edns-query-header')
    host, at = read_name(raw, 12)
    require(host == case.host, 'complete-question-host')
    require(raw[at:at + 4] == bytes.fromhex('00010001'), 'a-in-question')
    at += 4
    question = raw[12:at]
    require(len(raw) - at == 11 and raw[at] == 0, 'unique-complete-opt')
    kind, capacity, ttl, width = struct.unpack_from('!HHIH', raw, at + 1)
    require((kind, capacity, ttl, width) ==
            (41, case.udp_size, 0x8000 if case.do else 0, 0),
            'exact-query-opt-fields')
    return Query(nonce, question, raw[at:], raw)


def response(query: Query, case: Case, *, tcp: bool = False,
             wrong_id: bool = False, wrong_question: bool = False) -> bytes:
    """Build private replies independently of the production C codec."""
    profile = case.profile
    truncated = ((profile in ('tc-tcp53-large', 'tcp-body-deadline')
                  and not tcp) or wrong_id or wrong_question)
    unsupported = profile in ('badvers-no-files-fallback', 'bad-version')
    nxdomain = profile == 'dns-nxdomain-files'
    answer = ((not truncated and not unsupported and not nxdomain) or
              wrong_id or wrong_question)
    large = profile == 'edns-udp-large-do' or (
        profile == 'tc-tcp53-large' and tcp)
    question = query.question
    if wrong_question:
        question = name_wire('wrong.elara') + bytes.fromhex('00010001')
    records = []
    if answer:
        address = DECOY if wrong_id or wrong_question else ANSWER
        records.append(bytes.fromhex('c00c000100010000000a0004') + address)
    extra = b''
    if large and not truncated:
        text = b'\xff' + b'a' * 255 + b'\xff' + b'b' * 255
        text += bytes((87,)) + b'c' * 87
        require(len(text) == 600, 'exact-600b-txt-rdata')
        extra = b'\xc0\x0c' + struct.pack('!HHIH', 16, 1, 10, 600) + text
    count = 0 if profile == 'edns-no-opt-compatible' else (
        2 if profile == 'duplicate-opt-no-files-fallback' else 1)
    ttl = (0x8000 if case.do else 0)
    ttl |= 0x1000000 if profile == 'badvers-no-files-fallback' else 0
    ttl |= 0x10000 if profile == 'bad-version' else 0
    option = b'\0\1\0' if profile == 'bad-option' else b''
    opt = b'\0' + struct.pack('!HHIH', 41, case.udp_size, ttl, len(option))
    header = struct.pack('!6H', query.nonce ^ int(wrong_id),
                         0x8180 | (0x200 if truncated else 0) |
                         (3 if nxdomain else 0), 1, int(answer), 0,
                         int(bool(extra)) + count)
    result = header + question + b''.join(records) + extra
    result += (opt + option) * count
    require(len(result) <= case.udp_size, 'response-within-advertised-size')
    return result


def ipv4_frame(server: bytes, protocol: int, body: bytes) -> bytes:
    """Wrap one fixture reply using the original private Ethernet tuple."""
    require(server in SERVERS, 'private-vfs-server-only')
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body),
                     0, 0, 64, protocol, 0, server, GUEST_IP)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    raw = GUEST_MAC + PEER_MAC + b'\x08\x00' + ip + body
    return raw + bytes(max(0, 60 - len(raw)))


def udp_reply(server: bytes, port: int, raw: bytes) -> bytes:
    """Emit DNS53 UDP with a nonzero checksum and zero Ethernet padding."""
    body = struct.pack('!HHHH', 53, port, 8 + len(raw), 0) + raw
    pseudo = server + GUEST_IP + struct.pack('!BBH', 0, 17, len(body))
    check = checksum(pseudo + body) or 65535
    return ipv4_frame(server, 17, body[:6] + struct.pack('!H', check) + body[8:])


def tcp_reply(server: bytes, port: int, seq: int, ack: int, flags: int,
              raw: bytes = b'') -> bytes:
    """Emit one checksummed bounded TCP53 segment."""
    body = struct.pack('!HHIIBBHHH', 53, port, seq & MASK, ack & MASK,
                       0x50, flags, 4096, 0, 0) + raw
    pseudo = server + GUEST_IP + struct.pack('!BBH', 0, 6, len(body))
    check = checksum(pseudo + body)
    return ipv4_frame(server, 6, body[:16] + struct.pack('!H', check) + body[18:])


def decode_guest_frame(frame: bytes, server: bytes) -> dict:
    """Validate an entire guest IPv4 frame before DNS/TCP dispatch."""
    require(60 <= len(frame) <= 1514, 'ethernet-size')
    require(frame[:6] == PEER_MAC and frame[6:12] == GUEST_MAC and
            frame[12:14] == b'\x08\x00', 'ipv4-ethernet-identities')
    ip = frame[14:]
    require(ip[0] == 0x45 and checksum(ip[:20]) == 0, 'ipv4-header-checksum')
    total = int.from_bytes(ip[2:4], 'big')
    require(20 <= total <= len(ip), 'ipv4-complete-length')
    require(not any(ip[total:]), 'zero-ethernet-padding')
    require(not int.from_bytes(ip[6:8], 'big') & 0x3fff, 'no-ip-fragments')
    require(ip[12:16] == GUEST_IP and ip[16:20] == server,
            'exact-configured-server-tuple')
    protocol, body = ip[9], ip[20:total]
    require(protocol in (6, 17), 'dns-transport-only')
    require(len(body) >= (20 if protocol == 6 else 8), 'transport-header')
    pseudo = ip[12:20] + struct.pack('!BBH', 0, protocol, len(body))
    require(checksum(pseudo + body) == 0, 'transport-checksum')
    first, second = struct.unpack_from('!HH', body)
    require(second == 53, 'dns53-only')
    if protocol == 17:
        require(first == 53000 and int.from_bytes(body[4:6], 'big') ==
                len(body) and body[6:8] != b'\0\0', 'udp-length-port-checksum')
        return dict(protocol=17, port=first, payload=body[8:])
    width = (body[12] >> 4) * 4
    require(20 <= width <= len(body) and not body[12] & 15, 'tcp-header-width')
    require(not body[13] & ~0x1f and not body[13] & 0x20, 'tcp-flags')
    seq, ack = struct.unpack_from('!II', body, 4)
    return dict(protocol=6, port=first, seq=seq, ack=ack,
                flags=body[13], payload=body[width:])


@dataclass
class Stream:
    """One explicit TCP tuple generation, never silently recycled."""
    case: Case
    query: Query
    client_base: int
    server_base: int
    handshake: bool = False
    received: bytes = b''
    client_fin: bool = False
    next: int = 0
    acknowledged: int = 0
    pending: dict | None = None
    response: bytes | None = None
    offset: int = 0
    segments: list[bytes] = field(default_factory=list)
    fin_sent: bool = False
    fin_acked: bool = False
    reset: bool = False


class Peer:
    """Pure Ethernet/DNS/TCP state machine with explicit case boundaries."""

    def __init__(self, server: bytes, *, tcp_ports: tuple[int, ...],
                 segment_size: int = 127, retry_ns: int = 500_000_000):
        """Set fixed private tuple/capacity limits without opening a socket."""
        require(server in SERVERS, 'private-configured-vfs-server')
        require(tcp_ports and len(tcp_ports) == len(set(tcp_ports)) and
                all(1024 <= port <= 65535 for port in tcp_ports),
                'explicit-finite-tcp-port-roster')
        require(1 <= segment_size <= 512 and 1 <= retry_ns <= 5_000_000_000,
                'bounded-segment-retry')
        self.server = server
        self.tcp_ports = tcp_ports
        self.segment_size = segment_size
        self.retry_ns = retry_ns
        self.case = None
        self.query = None
        self.events = []
        self.rows = []
        self.streams = {}
        self.case_ids = set()
        self.now_ns = 0

    def begin_case(self, case: Case) -> None:
        """Arm a unique case window; identical DNS IDs remain valid."""
        require(case.case_id not in self.case_ids, 'unique-case-marker')
        self.case_ids.add(case.case_id)
        self.case, self.query = case, None

    def _event(self, direction: str, frame: bytes) -> None:
        """Keep a memory simulation trace, never a socket delivery receipt."""
        self.events.append(dict(ordinal=len(self.events), direction=direction,
                                elapsed_ns=self.now_ns, hex=frame.hex(),
                                case_id=self.case.case_id if self.case else None))

    def _emit(self, frame: bytes, replies: list[bytes]) -> None:
        """Append reply bytes and their explicitly simulated raw event."""
        replies.append(frame)
        self._event('RX', frame)

    def _clock(self, now_ns: int) -> None:
        """Require caller monotonic time rather than inventing a deadline."""
        require(now_ns >= self.now_ns, 'monotonic-fixture-time')
        self.now_ns = now_ns

    def _arp(self, frame: bytes, replies: list[bytes]) -> None:
        """Answer only exact zero-padded requests for this VFS server."""
        require(len(frame) == 60 and frame[:6] == b'\xff' * 6 and
                frame[6:12] == GUEST_MAC, 'arp-ethernet-identities')
        body = frame[14:42]
        require(body[:8] == bytes.fromhex('0001080006040001') and
                body[8:14] == GUEST_MAC and body[14:18] == GUEST_IP and
                body[18:24] == bytes(6) and body[24:28] == self.server and
                not any(frame[42:]), 'exact-private-arp-request')
        reply = GUEST_MAC + PEER_MAC + bytes.fromhex('08060001080006040002')
        reply += PEER_MAC + self.server + GUEST_MAC + GUEST_IP
        self._emit(reply + bytes(60 - len(reply)), replies)

    def _udp(self, value: dict, replies: list[bytes]) -> None:
        """Respond to one active EDNS lookup, preserving retransmit identity."""
        require(self.case is not None, 'explicit-case-before-dns')
        query = parse_query(value['payload'], self.case)
        require(self.query is None or query == self.query, 'same-lookup-query')
        self.query = query
        case = self.case
        responses = []
        if case.profile == 'wrong-id-then-valid':
            responses.append(response(query, case, wrong_id=True))
        if case.profile == 'wrong-question-then-valid':
            responses.append(response(query, case, wrong_question=True))
        if case.profile != 'udp-no-answer-deadline':
            responses.append(response(query, case))
        self.rows.append(dict(case_id=case.case_id, transport='udp',
                              query_hex=query.raw.hex(),
                              response_hex=[raw.hex() for raw in responses]))
        for raw in responses:
            self._emit(udp_reply(self.server, value['port'], raw), replies)

    def _tcp_emit(self, port: int, state: Stream, seq: int, flags: int,
                  payload: bytes, replies: list[bytes]) -> None:
        """Emit one segment with the exact observed receive boundary."""
        ack = state.client_base + len(state.received) + int(state.client_fin)
        self._emit(tcp_reply(self.server, port, seq, ack, flags, payload), replies)

    def _send_reliable(self, port: int, state: Stream, flags: int,
                       raw: bytes, replies: list[bytes]) -> None:
        """Keep a single unacknowledged segment for bounded retransmission."""
        seq = (state.server_base + state.next) & MASK
        self._tcp_emit(port, state, seq, flags, raw, replies)
        width = len(raw) + int(bool(flags & 1))
        state.pending = dict(seq=seq, flags=flags, payload=raw,
                             end=state.next + width, sent=self.now_ns, retries=0)
        state.next += width

    def _drive(self, port: int, state: Stream, replies: list[bytes]) -> None:
        """Split prefix and body; partial-body mode never invents success."""
        if state.reset or not state.handshake:
            return
        pending = state.pending
        if pending is not None:
            if self.now_ns - pending['sent'] >= self.retry_ns:
                require(pending['retries'] < 12, 'bounded-peer-retransmissions')
                self._tcp_emit(port, state, pending['seq'], pending['flags'],
                               pending['payload'], replies)
                pending['sent'] = self.now_ns
                pending['retries'] += 1
            return
        if state.response is None:
            return
        limit = len(state.response)
        partial = state.case.profile == 'tcp-body-deadline'
        if partial:
            limit = min(limit, 9)
        if state.offset < limit:
            width = 1 if state.offset < 2 else self.segment_size
            raw = state.response[state.offset:min(limit, state.offset + width)]
            state.offset += len(raw)
            state.segments.append(raw)
            self._send_reliable(port, state, 0x18, raw, replies)
        elif not partial and not state.fin_sent:
            state.fin_sent = True
            self._send_reliable(port, state, 0x11, b'', replies)

    def _tcp_query(self, state: Stream) -> None:
        """Reassemble exactly one length-prefixed query without extra data."""
        raw = state.received
        require(len(raw) <= 1234, 'bounded-tcp-dns-stream')
        if len(raw) < 2:
            return
        width = int.from_bytes(raw[:2], 'big')
        require(12 <= width <= 1232, 'bounded-dns-length-prefix')
        require(len(raw) <= 2 + width, 'one-tcp-dns-message')
        if len(raw) < 2 + width:
            return
        query = parse_query(raw[2:], state.case)
        require(query == state.query,
                'tcp-retains-exact-udp-query-including-opt')
        answer = response(query, state.case, tcp=True)
        state.response = len(answer).to_bytes(2, 'big') + answer
        self.rows.append(dict(case_id=state.case.case_id, transport='tcp',
                              query_hex=query.raw.hex(),
                              response_hex=[answer.hex()]))

    def _tcp(self, value: dict, replies: list[bytes]) -> None:
        """Track handshake, serial offsets, identical overlap, FIN and RST."""
        port, flags = value['port'], value['flags']
        require(port in self.tcp_ports and self.case is not None,
                'explicit-tcp53-port-and-case')
        if flags & 2:
            require(flags == 2 and not value['payload'], 'ordinary-empty-syn')
            require(self.query is not None, 'tcp-after-observed-udp-query')
            base = (value['seq'] + 1) & MASK
            if port not in self.streams:
                self.streams[port] = Stream(self.case, self.query, base,
                                            100001 + port * 16)
            state = self.streams[port]
            require(state.case == self.case and state.client_base == base and
                    not state.reset, 'no-tcp-port-generation-reuse')
            self._tcp_emit(port, state, state.server_base - 1, 0x12, b'', replies)
            return
        require(port in self.streams, 'tcp-requires-real-syn')
        state = self.streams[port]
        if flags & 4:
            state.reset = True
            return
        require(not state.reset and flags & 16, 'established-tcp-ack-required')
        ack = (value['ack'] - state.server_base) & MASK
        require(ack <= state.next, 'cannot-ack-unsent-bytes')
        if not state.handshake:
            require(ack == 0 and value['seq'] == state.client_base,
                    'observed-three-way-handshake')
            state.handshake = True
        state.acknowledged = max(state.acknowledged, ack)
        if state.pending is not None and ack >= state.pending['end']:
            if state.pending['flags'] & 1:
                state.fin_acked = True
            state.pending = None
        position = (value['seq'] - state.client_base) & MASK
        payload = value['payload']
        if not payload and not flags & 1:
            require(position <= len(state.received) + int(state.client_fin),
                    'no-tcp-gap-in-ack')
        if payload:
            require(not state.client_fin and position <= len(state.received),
                    'no-tcp-gap-or-data-after-fin')
            overlap = min(len(payload), len(state.received) - position)
            require(state.received[position:position + overlap] ==
                    payload[:overlap], 'identical-retransmission-overlap')
            if position + len(payload) > len(state.received):
                require(state.response is None, 'no-second-tcp-dns-query')
                state.received += payload[overlap:]
                self._tcp_query(state)
        if flags & 1:
            require(position + len(payload) == len(state.received),
                    'fin-at-exact-request-boundary')
            state.client_fin = True
        if payload or flags & 1:
            self._tcp_emit(port, state, state.server_base + state.next,
                           0x10, b'', replies)
        self._drive(port, state, replies)

    def handle(self, frame: bytes, now_ns: int) -> list[bytes]:
        """Consume one complete frame and return actual reply frames."""
        self._clock(now_ns)
        self._event('TX', frame)
        replies = []
        if frame[12:14] == b'\x08\x06':
            self._arp(frame, replies)
        else:
            value = decode_guest_frame(frame, self.server)
            if value['protocol'] == 17:
                self._udp(value, replies)
            else:
                self._tcp(value, replies)
        return replies

    def poll(self, now_ns: int) -> list[bytes]:
        """Drive private TCP retransmissions without sleeping or networking."""
        self._clock(now_ns)
        replies = []
        for port, state in self.streams.items():
            self._drive(port, state, replies)
        return replies


class RecordDecoder:
    """Bounded four-byte network-endian QEMU socket record decoder."""

    def __init__(self) -> None:
        """Start with no partial record and no file/socket allocation."""
        self.pending = bytearray()

    def feed(self, raw: bytes) -> list[bytes]:
        """Accept arbitrary socket read splits and yield complete records."""
        self.pending.extend(raw)
        require(len(self.pending) <= 131072, 'bounded-socket-record-buffer')
        frames = []
        while len(self.pending) >= 4:
            size = int.from_bytes(self.pending[:4], 'big')
            require(14 <= size <= 1514, 'bounded-qemu-ethernet-record')
            if len(self.pending) < size + 4:
                break
            frames.append(bytes(self.pending[4:4 + size]))
            del self.pending[:4 + size]
        return frames

    def finish(self) -> None:
        """Reject an EOF/reset that truncates a QEMU record."""
        require(not self.pending, 'complete-final-qemu-record')


class LoopbackServer:
    """Optional explicit I/O adapter; never dials or configures a network."""

    def __init__(self, peer: Peer):
        """Prepare a peer adapter without creating or binding sockets."""
        self.peer = peer
        self.listener = None
        self.connection = None
        self.thread = None
        self.port = None
        self.stopped = threading.Event()
        self.errors = []
        self.events = []
        self.peer_closed = None
        self.started_ns = None
        self.lock = threading.RLock()

    def begin_case(self, case: Case) -> None:
        """Serialize future runner case arming with the actual I/O boundary."""
        with self.lock:
            self.peer.begin_case(case)

    def _event(self, direction: str, frame: bytes) -> None:
        """Log actual decoded RX or completed sendall, not peer intent."""
        self.events.append(dict(
            ordinal=len(self.events), direction=direction,
            elapsed_ns=time.monotonic_ns() - self.started_ns, hex=frame.hex(),
            case_id=self.peer.case.case_id if self.peer.case else None))

    def __enter__(self) -> LoopbackServer:
        """Bind one ephemeral listener solely on IPv4 loopback."""
        require(self.listener is None, 'single-explicit-server-start')
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind(('127.0.0.1', 0))
            self.listener.listen(1)
            self.listener.settimeout(0.05)
            self.port = self.listener.getsockname()[1]
            self.started_ns = time.monotonic_ns()
            self.thread = threading.Thread(target=self._serve, daemon=True,
                                           name='private-edns-development')
            self.thread.start()
            return self
        except BaseException:
            self.listener.close()
            self.listener = None
            raise

    def _send(self, frames: list[bytes]) -> None:
        """Send complete QEMU records over the accepted loopback socket."""
        for frame in frames:
            self.connection.sendall(len(frame).to_bytes(4, 'big') + frame)
            self._event('RX', frame)

    def _serve(self) -> None:
        """Use bounded read waits and preserve all errors for the caller."""
        decoder = RecordDecoder()
        try:
            while not self.stopped.is_set() and self.connection is None:
                try:
                    self.connection, address = self.listener.accept()
                    require(address[0] == '127.0.0.1', 'loopback-peer-only')
                    self.connection.settimeout(0.05)
                except socket.timeout:
                    continue
            while not self.stopped.is_set() and self.connection is not None:
                with self.lock:
                    now = time.monotonic_ns() - self.started_ns
                    self._send(self.peer.poll(now))
                try:
                    data = self.connection.recv(65536)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    decoder.finish()
                    self.peer_closed = 'reset'
                    break
                if not data:
                    decoder.finish()
                    self.peer_closed = 'eof'
                    break
                for frame in decoder.feed(data):
                    with self.lock:
                        self._event('TX', frame)
                        now = time.monotonic_ns() - self.started_ns
                        self._send(self.peer.handle(frame, now))
        except OSError as error:
            if not self.stopped.is_set():
                self.errors.append(repr(error))
        except BaseException as error:
            self.errors.append(repr(error))

    def __exit__(self, kind, value, traceback) -> None:
        """Stop only this adapter's sockets/thread and check clean teardown."""
        self.stopped.set()
        if self.connection is not None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
        if self.listener is not None:
            self.listener.close()
        if self.thread is not None:
            self.thread.join(3)
            require(not self.thread.is_alive(), 'private-adapter-thread-stopped')
