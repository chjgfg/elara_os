"""Independent exact DNS/OPT and original NIC accounting oracle.

All fixture answers are private 203.0.113.7. This proves no public DNS
or DNSSEC authentication. Native and trace mutation checks are separate.
"""
from __future__ import annotations

import hashlib
import re
import struct

from external_wire import checksum, join_stream, require

PASS = "ring3_edns_explicit_wire_permission_deadline_reclaim"
EXPECTED = [0, 0, 9, 5, 5, 2, 2, 7, 0, 0]


def query(index):
    """Encode the independent fixture's complete query."""
    host = "www.youtube.com" if index & 1 else "www.baidu.com"
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in host.split(".")
    ) + b"\0\0\1\0\1"
    header = struct.pack("!6H", 0x1234 + index, 0x100, 1, 0, 0, index != 8)
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    return header + labels + (opt if index != 8 else b"")


def response(index, tcp=False):
    """Encode all bytes independently, including deliberately invalid OPT."""
    require(index != 7, "the timeout fixture sends no answer")
    tc = index in [2, 3, 4, 5] or (index == 9 and not tcp)
    legacy = index in [1, 8]
    large = index == 0 or (index == 9 and tcp)
    question = query(index)[12:-(11 if index != 8 else 0) or None]
    records = []
    if not tc:
        records.append(
            b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4)
            + bytes([203, 0, 113, 7])
        )
    if large:
        payload = b"\xff" + b"a" * 255 + b"\xff" + b"b" * 255
        payload += bytes([87]) + b"c" * 87
        records.append(
            b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 1, 600)
            + payload
        )
    opt_count = 0 if legacy else (2 if index == 6 else 1)
    ttl = 0x8000 | (0x1000000 if index == 3 else 0)
    ttl |= 0x10000 if index == 4 else 0
    option = b"\0\1\0" if index == 5 else b""
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, ttl, len(option))
    header = struct.pack(
        "!6H", 0x1234 + index, 0x83A0 if tc else 0x81A0,
        1, 0 if tc else 1, 0, int(large) + opt_count,
    )
    return header + question + b"".join(records) + (opt + option) * opt_count


def decode(out, denied):
    """Validate Ethernet, IPv4, UDP/TCP checksums and stream identity."""
    frames = re.findall(
        r"^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$", out, re.M
    )
    udp = [[], []]
    streams = [[], []]
    bases = {}
    synacks = {}
    acks = [set(), set()]
    total = 0
    positions = {"tc": [], "syn": [], "segments": []}
    for order, (label, encoded) in enumerate(frames):
        side = int(label)
        raw = bytes.fromhex(encoded)
        total += len(raw)
        require(len(raw) >= 14, "complete Ethernet header")
        kind = struct.unpack_from("!H", raw, 12)[0]
        require(raw[6:12] == bytes([2, 0, 0, 0, 0, side + 1]),
                "actual transmitting interface MAC")
        if kind == 0x806:
            require(len(raw) == 60, "exact Ethernet minimum-size ARP frame")
            htype, ptype, hlen, plen, opcode = struct.unpack_from("!HHBBH", raw, 14)
            sender_mac, sender_ip = raw[22:28], raw[28:32]
            target_mac, target_ip = raw[32:38], raw[38:42]
            peer_mac = bytes([2, 0, 0, 0, 0, 2 - side])
            require((htype, ptype, hlen, plen) == (1, 0x0800, 6, 4)
                    and sender_mac == raw[6:12]
                    and sender_ip == bytes([10, 0, 0, side + 1])
                    and target_ip == bytes([10, 0, 0, 2 - side]),
                    "exact private IPv4 ARP identity")
            if opcode == 1:
                require(raw[:6] == b"\xff" * 6
                        and target_mac == bytes(6), "valid private ARP request")
            else:
                require(opcode == 2 and raw[:6] == peer_mac
                        and target_mac == peer_mac, "valid private ARP reply")
            require(raw[42:] == bytes(len(raw) - 42), "zero Ethernet padding")
            continue
        require(kind == 0x800, "private fixture only IPv4")
        require(raw[:6] == bytes([2, 0, 0, 0, 0, 2 - side]),
                "exact receiving interface MAC")
        ip = raw[14:]
        require(len(ip) >= 20 and ip[0] == 0x45, "IPv4 header")
        size = struct.unpack_from("!H", ip, 2)[0]
        require(20 <= size <= len(ip), "IPv4 length")
        require(checksum(ip[:20]) == 0, "IPv4 checksum")
        require(struct.unpack_from("!H", ip, 6)[0] & 0x3FFF == 0,
                "no fragments")
        source, peer = ip[12:16], ip[16:20]
        require(source == bytes([10, 0, 0, side + 1])
                and peer == bytes([10, 0, 0, 2 - side]),
                "exact private peer addresses")
        proto = ip[9]
        payload = ip[20:size]
        require(len(payload) >= 8, "transport header")
        pseudo = source + peer + bytes([0, proto])
        pseudo += struct.pack("!H", len(payload))
        require(checksum(pseudo + payload) == 0, "transport checksum")
        ports = struct.unpack_from("!HH", payload)
        if proto == 17:
            require(ports == ((53000, 53) if not side else (53, 53000)),
                    "authorized UDP tuple")
            require(struct.unpack_from("!H", payload, 4)[0] == len(payload),
                    "exact UDP length")
            message = payload[8:]
            udp[side].append(message)
            if side and message == response(9):
                positions["tc"].append(order)
            continue
        require(proto == 6 and not denied, "no unauthorized TCP")
        require(ports == ((54000, 53) if not side else (53, 54000)),
                "authorized TCP53 tuple")
        require(len(payload) >= 20, "TCP minimum header")
        width = (payload[12] >> 4) * 4
        require(20 <= width <= len(payload), "TCP data offset")
        seq, ack = struct.unpack_from("!II", payload, 4)
        flags = payload[13]
        if flags & 2:
            base = (seq + 1) & 0xFFFFFFFF
            require(side not in bases or bases[side] == base,
                    "one exact TCP connection")
            bases[side] = base
            if side:
                require(flags & 16, "server SYNACK")
                synacks[side] = ack
            else:
                positions["syn"].append(order)
        if flags & 16:
            acks[side].add(ack)
        if payload[width:]:
            require(side in bases, "TCP handshake before data")
            streams[side].append((seq, payload[width:]))
            positions["segments"].append((
                side, (seq - bases[side]) & 0xFFFFFFFF,
                len(payload) - width, order,
            ))
    if not denied:
        require(set(bases) == {0, 1}
                and synacks.get(1) == bases[0] and bases[1] in acks[0],
                "both sides of real TCP handshake")
    else:
        require(not frames and not bases, "permission rejection zero NIC")
    request = join_stream(streams[0], bases[0]) if bases else b""
    answer = join_stream(streams[1], bases[1]) if bases else b""
    return frames, udp, request, answer, total, positions


def verify(out, denied):
    """Cross-check application claims against exact original wire bytes."""
    frames, udp, request, answer, total, positions = decode(out, denied)
    case_pattern = (
        r"^RING3_EDNS_CASE index=(\d+) code=(\d+) transport=(\d+) "
        r"fallback=(\d+) attempts=(\d+) opt=(\d+) rcode=(\d+) "
        r"version=(\d+) read=(\d+) write=(\d+) begin=(\d+) "
        r"end=(\d+) deadline=(\d+)$"
    )
    rows = [list(map(int, row)) for row in re.findall(case_pattern, out, re.M)]
    if denied:
        require(not rows, "no invented successful denied cases")
        require(out.count(
            "RING3_EDNS_DENIED_OK errno=-13 udp=0 tcp=0 no_nic=1"
        ) == 1, "actual original permission errno")
    else:
        require(udp[0] == [query(i) for i in range(10)],
                "ten exact questions with explicit OPT; no legacy downgrade")
        require(udp[1] == [response(i) for i in range(10) if i != 7],
                "all exact UDP responses and no timeout answer")
        q, a = query(9), response(9, True)
        require(request == struct.pack("!H", len(q)) + q,
                "TCP fallback retains exact OPT and transaction")
        require(answer == struct.pack("!H", len(a)) + a and len(a) > 512,
                "complete large EDNS TCP response")
        require(positions["tc"] and positions["syn"]
                and max(positions["tc"]) < min(positions["syn"]),
                "TCP only after actual valid TC response")
        require(len(rows) == 10, "ten complete actual application reports")
        for index, row in enumerate(rows):
            (ordinal, code, transport, fallback, attempts, opt, rcode,
             version, read, write, begin, end, deadline) = row
            require((ordinal, code, transport, fallback, attempts) == (
                index, EXPECTED[index], 2 if index == 9 else 1,
                int(index == 9), 1,
            ), "typed actual parser result and explicit transport policy")
            require((opt, rcode, version) == (
                int(index not in [1, 7, 8]), 16 if index == 3 else 0,
                1 if index == 4 else 0,
            ), "exact OPT metadata, never DNSSEC authentication")
            require((read, write) == (
                (len(answer), len(request)) if index == 9 else (0, 0)
            ), "reported TCP bytes equal real reassembled stream")
            require(0 < begin <= end and deadline == begin + (
                20 if index == 7 else 1000
            ), "caller original absolute deadline")
            require(end >= deadline if index == 7 else end < deadline,
                    "timeout and successful deadline bounds")
        require(out.count(
            "RING3_EDNS_CLIENT_OK cases=10 dnssec_validated=0 fixture_only=1"
        ) == 1, "explicit private fixture and unauthenticated DNS")
    life = re.findall(
        r"^RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 "
        r"tx=(\d+) rx=(\d+)$", out, re.M
    )
    require(len(life) == 1 and int(life[0][0]) == total,
            "zero original references and exact frame TX accounting")
    require(int(life[0][1]) == 0 if denied else int(life[0][1]) > 240,
            "original receive lifecycle")
    charges = re.findall(
        r"^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) "
        r"task=(\d+) charged=(\d+) detail=(.*)$", out, re.M
    )
    require(len(charges) == len(frames)
            and sum(int(row[3]) for row in charges) == total,
            "one exact original Runtime charge for every frame")
    require(out.count("PASS " + PASS) == 1
            and "USER_ACCEPTANCE_OK" in out, "complete original boot")
    return {
        "frames": len(frames), "wire_bytes": total,
        "cases": len(rows), "denied": denied,
        "tcp_query_sha256": hashlib.sha256(request).hexdigest(),
        "tcp_response_sha256": hashlib.sha256(answer).hexdigest(),
        "fixture_only": True, "public_dns_proven": False,
        "dnssec_validated": False,
    }


def controls(out, denied):
    """Reject erased or forged original trace evidence."""
    changes = {
        "lifecycle": out.replace("RING3_SOCKET_LIFECYCLE", "HIDDEN", 1),
        "complete-boot": out.replace("USER_ACCEPTANCE_OK", "HIDDEN", 1),
    }
    if denied:
        marker = "RING3_EDNS_DENIED_OK errno=-13"
        changes["denial"] = out.replace(marker, marker + "0", 1)
    else:
        changes["missing-wire"] = re.sub(
            r"^SOCKET_NIC_TX index=[01] hex=[0-9a-f]+\n",
            "", out, flags=re.M,
        )
        changes["typed-result"] = out.replace(
            "RING3_EDNS_CASE index=0 code=0",
            "RING3_EDNS_CASE index=0 code=9", 1,
        )
        changes["dnssec"] = out.replace(
            "dnssec_validated=0", "dnssec_validated=1", 1
        )
        changes["charge"] = re.sub(
            r"^SOCKET_WIRE_CHARGE .*\n", "", out, count=1, flags=re.M
        )
    rejected = []
    for name, changed in changes.items():
        require(changed != out, "nonempty trace mutation " + name)
        try:
            verify(changed, denied)
        except (AssertionError, ValueError, KeyError, struct.error):
            rejected.append(name)
        else:
            raise AssertionError("ineffective wire guard " + name)
    return rejected
