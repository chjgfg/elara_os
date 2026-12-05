"""UART marker barrier around the existing private fixture, without eager I/O."""
from pathlib import Path
import importlib.util
import re
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
import nss_edns_fixture as fixture
import nss_edns_wire as wire
SOURCE = Path(fixture.__file__).resolve()
require = fixture.require
CASE_IDS = ('edns-udp-large-do', 'tc-tcp53-large')
HOSTS = ('udp-large.elara.test', 'tcp-large.elara.test')
CASES = tuple(fixture.Case(name, name, host=host, udp_size=1232, do=True)
              for name, host in zip(CASE_IDS, HOSTS))


class MarkerPeer(fixture.Peer):
    """Buffer only a declared next lookup until actual UART BEGIN is read."""
    def __init__(self):
        super().__init__(bytes((10, 0, 2, 3)), tcp_ports=(54000,))
        self.next_index = 0
        self.pending_frames = []
        self.pending_since = None
        self.barriers = []

    def _buffer(self, frame, index, now_ns):
        require(index == self.next_index and index < 2, 'only-next-declared-case-buffered')
        require(len(self.pending_frames) < 4 and sum(len(raw) for raw in self.pending_frames) + len(frame) <= 6056,
                'bounded-unarmed-frame-count-and-bytes')
        if self.pending_since is None:
            self.pending_since = now_ns
        self.pending_frames.append(bytes(frame))
        return []

    def handle(self, frame, now_ns):
        self._clock(now_ns)
        if frame[12:14] == b'\x08\x06':
            # Validate exact ARP through an isolated parser, but publish nothing.
            if self.case is None:
                validation = fixture.Peer(self.server, tcp_ports=(54000,))
                validation.handle(frame, now_ns)
                return self._buffer(frame, 0, now_ns)
        else:
            value = fixture.decode_guest_frame(frame, self.server)
            if value['protocol'] == 17:
                host, _ = fixture.read_name(value['payload'], 12)
                require(host in HOSTS, 'only-preregistered-host-route')
                index = HOSTS.index(host)
                fixture.parse_query(value['payload'], CASES[index])
                if index == self.next_index:
                    return self._buffer(frame, index, now_ns)
                require(self.case == CASES[index] and index + 1 == self.next_index, 'no-late-or-skipped-case-dns')
            else:
                require(self.case == CASES[1], 'tcp-only-after-real-second-begin')
        return super().handle(frame, now_ns)

    def poll(self, now_ns):
        if self.pending_since is not None:
            require(now_ns - self.pending_since <= 5_000_000_000, 'unarmed-frame-marker-deadline')
        return super().poll(now_ns)

    def arm(self, index, now_ns):
        require(index == self.next_index and index < 2, 'real-begin-exact-order')
        self._clock(now_ns)
        self.begin_case(CASES[index])
        buffered = self.pending_frames
        self.pending_frames, self.pending_since = [], None
        self.next_index += 1
        self.barriers.append(dict(index=index, buffered_frames=len(buffered), armed_ns=now_ns))
        replies = []
        for frame in buffered:
            # Actual TX was already recorded by LoopbackServer at recv time.
            # The model must use current time, never a stale receive timestamp.
            replies.extend(super().handle(frame, now_ns))
        return replies


class MarkerServer(fixture.LoopbackServer):
    """Original real adapter owns actual recv/sendall event recording."""
    def __init__(self):
        super().__init__(MarkerPeer())
        self.markers = []

    def __exit__(self, kind, value, traceback):
        try:
            super().__exit__(kind, value, traceback)
        finally:
            # accept can complete between the original None check and stop.
            # Recheck after the original join; never leave that socket owned.
            if self.connection is not None:
                try: self.connection.shutdown(fixture.socket.SHUT_RDWR)
                except OSError: pass
                self.connection.close()
            if self.listener is not None:
                self.listener.close()

    def on_uart_line(self, line):
        text = line.rstrip('\r\n')
        match = re.fullmatch(r'NSS_EDNS (BEGIN|END) case=([^ ]+) index=([01]) values=([^ ]+)', text)
        if match is None:
            return
        kind, name, number, _ = match.groups(); index = int(number)
        require(name == CASE_IDS[index], 'actual-marker-case-index')
        with self.lock:
            require((kind, index) not in {(row['kind'], row['index']) for row in self.markers}, 'unique-real-marker')
            if kind == 'BEGIN':
                require(self.started_ns is not None, 'explicit-adapter-start-before-marker')
                now = time.monotonic_ns() - self.started_ns
                self._send(self.peer.arm(index, now))
            else:
                require(any(row['kind'] == 'BEGIN' and row['index'] == index for row in self.markers), 'end-after-real-begin')
            self.markers.append(dict(kind=kind, index=index, text=text, observed_events=len(self.events)))


def capture_bindings(uart, events):
    """Bind all actual frames by each direction's entire independent stream."""
    require(isinstance(events, list) and len(events) <= 10000, 'whole-event-work-bound')
    require([event['ordinal'] for event in events] == list(range(len(events))), 'whole-original-event-ordinals')
    previous = -1
    for event in events:
        require(event['direction'] in ('TX', 'RX') and isinstance(event['elapsed_ns'], int)
                and event['elapsed_ns'] >= previous, 'whole-original-event-clock-direction')
        previous = event['elapsed_ns']
        require(isinstance(event['hex'], str) and re.fullmatch(r'(?:[0-9a-fA-F]{2})+', event['hex']) is not None, 'whole-original-frame-hex')
    rows = []
    for line_number, line in enumerate(uart.splitlines()):
        if not line.startswith('EXTERNAL_NIC_'):
            continue
        match = re.fullmatch(r'EXTERNAL_NIC_(TX|RX) hex=((?:[0-9a-fA-F]{2})+)', line)
        require(match is not None, 'strict-whole-uart-frame')
        rows.append(dict(direction=match[1], hex=match[2], line=line_number))
    bindings = []
    for direction in ('TX', 'RX'):
        actual = [event for event in events if event['direction'] == direction]
        visible = [row for row in rows if row['direction'] == direction]
        require([bytes.fromhex(row['hex']) for row in actual] ==
                [bytes.fromhex(row['hex']) for row in visible], 'whole-directional-uart-socket-binding')
        bindings.extend(dict(ordinal=event['ordinal'], line=row['line']) for event, row in zip(actual, visible))
    require(len(bindings) == len(events) == len(rows), 'whole-frame-bijection')
    return sorted(bindings, key=lambda row: row['line'])


def cleanup_frames(events, bindings, primary, ordinals):
    """Prove identical data retries and exact empty ACK/FIN/RST at known ends."""
    packets = [wire.decode_frame(events[ordinal]) for ordinal in primary]
    packets = [packet for packet in packets if packet is not None and packet.protocol == 6]
    require(bool(packets), 'cleanup-established-tcp-required')
    streams = {'TX': wire.TcpStream(), 'RX': wire.TcpStream()}
    for packet in packets:
        streams[packet.direction].add(packet)
    sent, received = streams['TX'].complete(), streams['RX'].complete()
    client_end = (streams['TX'].base + len(sent)) & 0xffffffff
    server_end = (streams['RX'].base + len(received)) & 0xffffffff
    first = next(packet for packet in packets if packet.direction == 'TX')
    identity = (first.source, first.destination, first.source_port, first.destination_port)
    known = {bytes.fromhex(events[packet.ordinal]['hex']) for packet in packets
             if packet.direction == 'RX' and packet.payload and packet.flags == 0x18}
    counts = {raw:sum(packet.direction == 'RX' and bytes.fromhex(events[packet.ordinal]['hex']) == raw
                      for packet in packets) for raw in known}
    require(all(count <= 13 for count in counts.values()), 'cleanup-original-retransmit-bound')
    locations = {row['ordinal']: row['line'] for row in bindings}
    fin_seen = streams['RX'].fin is not None
    fin_wire = next((bytes.fromhex(events[packet.ordinal]['hex']) for packet in packets
                     if packet.direction == 'RX' and packet.flags == 0x11), None)
    fin_count = sum(packet.direction == 'RX' and packet.flags == 0x11 for packet in packets)
    require(fin_count <= 13, 'cleanup-original-fin-retransmit-bound')
    if fin_seen:
        require(streams['RX'].fin == len(received), 'cleanup-primary-fin-at-complete-response')
    pending, repeats, classified, reset = [], {}, [], False
    reset_ordinal = None
    for ordinal in sorted(ordinals, key=locations.__getitem__):
        event = events[ordinal]
        packet = wire.decode_frame(event)
        require(packet is not None and packet.protocol == 6, 'cleanup-tcp-only')
        peer = (packet.source, packet.destination, packet.source_port, packet.destination_port)
        expected = identity if packet.direction == 'TX' else (identity[1], identity[0], identity[3], identity[2])
        require(peer == expected, 'cleanup-original-tcp-tuple')
        if packet.direction == 'RX':
            require(not reset or ordinal < reset_ordinal, 'cleanup-after-reset-must-already-be-in-flight')
            require(packet.acknowledgement == client_end, 'cleanup-exact-query-end-ack')
            if packet.payload:
                raw = bytes.fromhex(event['hex'])
                require(raw in known and packet.flags == 0x18, 'cleanup-identical-seen-response-segment')
                repeats[raw] = repeats.get(raw, 0) + 1
                counts[raw] += 1
                require(counts[raw] <= 13, 'cleanup-original-retransmit-bound')
                kind = 'identical-response-retransmission'
            else:
                require(packet.flags == 0x11 and packet.sequence == server_end
                        and packet.acknowledgement == client_end, 'cleanup-exact-response-fin')
                raw = bytes.fromhex(event['hex'])
                if fin_seen:
                    require(raw == fin_wire, 'cleanup-identical-fin-retransmission')
                else:
                    fin_wire = raw
                fin_count += 1
                require(fin_count <= 13, 'cleanup-original-fin-retransmit-bound')
                fin_seen = True
                kind = 'complete-response-fin'
            pending.append(packet)
        else:
            require(not packet.payload and packet.sequence == client_end, 'cleanup-empty-original-client-boundary')
            if packet.flags == 0x10:
                require(not reset and (packet.acknowledgement == server_end or
                        (fin_seen and packet.acknowledgement == ((server_end + 1) & 0xffffffff))), 'cleanup-exact-complete-response-ack')
                acknowledged = (packet.acknowledgement - streams['RX'].base) & 0xffffffff
                pending = [cause for cause in pending if
                    ((cause.sequence - streams['RX'].base) & 0xffffffff) +
                    len(cause.payload) + int(bool(cause.flags & 1)) > acknowledged]
                kind = 'complete-response-fin-ack' if fin_seen else 'complete-response-ack'
            else:
                require(packet.flags == 4 and packet.acknowledgement == 0 and pending, 'cleanup-causal-empty-rst')
                cause = pending.pop(0)
                require(cause.acknowledgement == packet.sequence and cause.ordinal < packet.ordinal
                        and locations[cause.ordinal] < locations[packet.ordinal], 'cleanup-rst-matches-prior-retransmission')
                reset = True
                if reset_ordinal is None:
                    reset_ordinal = ordinal
                kind = 'causal-closed-socket-rst'
        classified.append(dict(ordinal=ordinal, uart_line=locations[ordinal], kind=kind))
    # Both the adapter and UART observe real FIN before its confirming ACK.
    # Check primary and tail together: a future primary FIN is no cause either.
    complete = packets + [wire.decode_frame(events[ordinal]) for ordinal in ordinals]
    fins = [packet for packet in complete if packet.direction == 'RX' and
            packet.flags == 0x11 and not packet.payload and
            packet.sequence == server_end and packet.acknowledgement == client_end]
    for packet in complete:
        if (packet.direction == 'TX' and packet.flags == 0x10 and
                packet.acknowledgement == ((server_end + 1) & 0xffffffff)):
            require(any(cause.ordinal < packet.ordinal and
                        locations[cause.ordinal] < locations[packet.ordinal] for cause in fins),
                    'cleanup-fin-ack-both-observers-causal')
    return dict(ordinals=sorted(ordinals), frames=classified,
                retransmissions=sum(repeats.values()), resets=sum(row['kind'] == 'causal-closed-socket-rst' for row in classified),
                fins=sum(row['kind'] == 'complete-response-fin' for row in classified),
                acks=sum(row['kind'] in ('complete-response-ack', 'complete-response-fin-ack') for row in classified))


def bind_windows(uart, events):
    """Use stage-bounded exact ordinal sets and separately prove all cleanup."""
    lines = uart.splitlines()
    bindings = capture_bindings(uart, events)
    result, assigned, previous_line = [], set(), -1
    for index, name in enumerate(CASE_IDS):
        stages = {}
        for stage in ('BEGIN', 'RESULT', 'END'):
            matches = [(at, line) for at, line in enumerate(lines) if line.startswith(f'NSS_EDNS {stage} case={name} index={index} values=')]
            require(len(matches) == 1, 'unique-complete-real-uart-case-window')
            stages[stage] = matches[0]
        begin, finish, end = stages['BEGIN'], stages['RESULT'], stages['END']
        require(previous_line < begin[0] < finish[0] < end[0], 'ordered-real-business-stages')
        selected = [row for row in bindings if begin[0] < row['line'] < finish[0]]
        ordinals = sorted(row['ordinal'] for row in selected)
        require(ordinals and not assigned.intersection(ordinals), 'nonempty-disjoint-business-ordinal-sets')
        assigned.update(ordinals)
        result.append(dict(index=index, case_id=name, host=HOSTS[index], begin_marker=begin[1],
            end_marker=end[1], first_ordinal=min(ordinals), last_ordinal=max(ordinals),
            event_ordinals=ordinals, result_line=finish[0]))
        previous_line = end[0]
    remainder = sorted(set(range(len(events))) - assigned)
    locations = {row['ordinal']: row['line'] for row in bindings}
    require(all(locations[ordinal] > result[-1]['result_line'] for ordinal in remainder), 'only-post-result-cleanup-outside-business')
    result[-1]['cleanup'] = cleanup_frames(events, bindings, result[-1]['event_ordinals'], remainder)
    require(assigned.union(remainder) == set(range(len(events))) and len(assigned)+len(remainder) == len(events), 'all-private-socket-frames-accounted-for')
    return result
