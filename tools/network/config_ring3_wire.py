"""Independent DHCP/ARP and real Shell ip/netcfg stdout oracle.

``verify`` consumes original UART text; it neither opens sockets nor runs a VM.
``controls`` damages that same observation and requires rejection. The internal
``--self-test`` fixtures are explicitly synthetic, never Ring3/wire evidence.
Only the standard library is used; importing this module has no I/O effects.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import struct
from pathlib import Path

NAMES = (
    "LINK_BEFORE", "ADDR_BEFORE", "ROUTE_BEFORE", "DHCP_BEFORE",
    "ACQUIRE", "DHCP_BOUND", "ADDR_BOUND", "ROUTE_BOUND", "STOP",
    "ADDR_STOP", "ROUTE_STOP", "DHCP_STOP", "ACQUIRE_AGAIN",
    "DHCP_AGAIN", "STOP_AGAIN",
)
ACQUIRES = ("ACQUIRE", "ACQUIRE_AGAIN")
MAC = bytes.fromhex("020000000001")
ZERO = bytes(4)
BROADCAST = bytes([255]) * 4
ADDRESS = bytes([10, 0, 2, 15])
SERVER = bytes([10, 0, 2, 2])
DNS = bytes([10, 0, 2, 3])
LINK = "1: net1: <UP> mtu 1500 link/ether 02:00:00:00:00:01"
FRAME = re.compile(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n")
LIFECYCLE = re.compile(
    r"^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 "
    r"tx=(\d+) rx=(\d+) dropped=(\d+) irq=(\d+)$", re.M,
)
HEADER = re.compile(
    r"^net1 dhcp bound now_ms=(\d+) xid=(\d+) transmissions=(\d+) "
    r"next_ms=(\d+) loss=(\d+) failure=(\d+) progress=(\d+)$",
)
LEASE = re.compile(
    r"^    lease (\d+\.\d+\.\d+\.\d+)/(\d+) server "
    r"(\d+\.\d+\.\d+\.\d+) expires_ms=(\d+)$",
)


def require(condition: object, message: str) -> None:
    """Reject an observation without replacing it with guessed values."""
    if not condition:
        raise AssertionError(message)


def checksum(data: bytes) -> int:
    """Compute the independent Internet one's-complement checksum."""
    padded = data + bytes(len(data) % 2)
    value = sum(struct.unpack("!" + str(len(padded) // 2) + "H", padded))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def segment(out: str, name: str) -> str:
    """Return the sole complete marker window for one real command."""
    begin = list(re.finditer(
        r"^NET_CONFIG_" + re.escape(name) + r"_BEGIN\n", out, re.M,
    ))
    end = list(re.finditer(
        r"^NET_CONFIG_" + re.escape(name) + r"_END\n", out, re.M,
    ))
    require(len(begin) == len(end) == 1, "sole marker pair: " + name)
    require(begin[0].end() <= end[0].start(), "marker order: " + name)
    return out[begin[0].end():end[0].start()]


def _windows(out: str) -> dict[str, str]:
    """Validate the complete command order and extract bounded windows."""
    observed = re.findall(r"^NET_CONFIG_(\w+)_(BEGIN|END)$", out, re.M)
    expected = [(name, edge) for name in NAMES for edge in ("BEGIN", "END")]
    require(observed == expected, "complete ordered configuration commands")
    return {name: segment(out, name) for name in NAMES}


def _lines(window: str, status: int = 0) -> list[str]:
    """Remove exact Shell control lines, preserving application records."""
    without_wire = FRAME.sub("", window)
    lines = [line for line in without_wire.splitlines()
             if line and line.strip() != "shell>"
             and not re.fullmatch(r"foreground=[1-9][0-9]*", line)]
    numbers = [line for line in lines if re.fullmatch(r"[0-9]+", line)]
    require(numbers == [str(status)], "sole actual command exit status")
    require(lines and lines[-1] == str(status), "status follows command")
    return lines[:-1]


def _options(body: bytes) -> dict[int, bytes]:
    """Parse exact bounded DHCP TLVs, rejecting duplicates and overload."""
    require(241 <= len(body) <= 548, "bounded DHCP payload width")
    require(body[236:240] == bytes([99, 130, 83, 99]), "DHCP magic cookie")
    options: dict[int, bytes] = {}
    at = 240
    while at < len(body):
        code = body[at]
        at += 1
        if code == 0:
            continue
        if code == 255:
            require(not any(body[at:]), "zero-only DHCP post-END padding")
            return options
        require(at < len(body), "DHCP option length byte")
        size = body[at]
        at += 1
        require(at + size <= len(body), "DHCP option value bounds")
        require(code not in options and code != 52, "unique non-overload TLV")
        options[code] = body[at:at + size]
        at += size
    raise AssertionError("mandatory DHCP END option")


def _u32(options: dict[int, bytes], code: int, default: int = -1) -> int:
    """Read a present four-byte DHCP value or an explicit default."""
    value = options.get(code)
    if value is None:
        require(default >= 0, "required DHCP option " + str(code))
        return default
    require(len(value) == 4, "four-byte DHCP option " + str(code))
    return int.from_bytes(value, "big")


def _decode(direction: str, encoded: str) -> dict:
    """Decode one traced Ethernet frame without calling production parsers."""
    require(len(encoded) % 2 == 0, "even wire hexadecimal width")
    data = bytes.fromhex(encoded)
    require(42 <= len(data) <= 1514, "bounded Ethernet frame")
    source, target = data[6:12], data[:6]
    require(source != bytes(6) and not source[0] & 1,
            "unicast Ethernet source")
    if direction == "TX":
        require(source == MAC, "original guest source MAC")
    else:
        require(source != MAC and target in (MAC, bytes([255]) * 6),
                "DHCP peer Ethernet identity")
    kind = int.from_bytes(data[12:14], "big")
    if kind == 0x0806:
        arp = data[14:42]
        require(arp[:6] == bytes.fromhex("000108000604"),
                "Ethernet/IPv4 ARP shape")
        operation = int.from_bytes(arp[6:8], "big")
        require(operation in (1, 2) and arp[8:14] == source,
                "ARP opcode and sender MAC")
        if direction == "TX":
            require(target == bytes([255]) * 6 and operation == 1
                    and arp[14:18] == ZERO and arp[18:24] == bytes(6)
                    and arp[24:28] == ADDRESS, "SPA-zero candidate ARP probe")
        else:
            require(arp[14:18] != ADDRESS
                    and not (operation == 1 and arp[14:18] == ZERO
                             and arp[24:28] == ADDRESS),
                    "accepted lease has no observed competing claim")
        return {"kind": "arp", "direction": direction, "bytes": len(data)}
    require(kind == 0x0800, "only DHCPv4 and candidate ARP traffic")
    ip = data[14:]
    require(len(ip) >= 28 and ip[0] == 0x45, "fixed IPv4 header")
    length = int.from_bytes(ip[2:4], "big")
    require(28 <= length <= len(ip) and checksum(ip[:20]) == 0,
            "IPv4 length and header checksum")
    require(int.from_bytes(ip[6:8], "big") & 0x3FFF == 0
            and ip[8] != 0 and ip[9] == 17, "unfragmented live UDP IPv4")
    udp = ip[20:length]
    first, second, size, check = struct.unpack_from("!HHHH", udp)
    require(size == len(udp) and size >= 249, "exact DHCP UDP length")
    pseudo = ip[12:20] + bytes([0, 17]) + struct.pack("!H", size)
    require(check == 0 or checksum(pseudo + udp) == 0,
            "IPv4 UDP checksum when present")
    body = udp[8:]
    require(body[:4] == bytes([1 if direction == "TX" else 2, 1, 6, 0]),
            "matching BOOTP operation and Ethernet hardware width")
    require(body[28:34] == MAC and not any(body[34:44])
            and body[24:28] == ZERO, "original BOOTP chaddr and relay")
    xid = int.from_bytes(body[4:8], "big")
    require(xid != 0, "nonzero DHCP transaction identity")
    options = _options(body)
    message = options.get(53)
    require(message is not None and len(message) == 1, "one-byte DHCP type")
    message = message[0]
    if direction == "TX":
        require((first, second) == (68, 67) and ip[12:16] == ZERO
                and ip[16:20] == BROADCAST
                and target == bytes([255]) * 6, "guest broadcast DHCP tuple")
        require(message in (1, 3) and body[10:12] == bytes.fromhex("8000")
                and not any(body[12:28]), "initial DISCOVER/REQUEST shape")
        require(options.get(55) == bytes([1, 3, 6, 51, 54, 58, 59])
                and options.get(57) == bytes.fromhex("0240"),
                "original bounded parameter and 576-byte requests")
        require((50 not in options and 54 not in options) if message == 1
                else options.get(50) == ADDRESS
                and options.get(54) == SERVER, "selected request identity")
    else:
        require((first, second) == (67, 68) and ip[12:16] == SERVER
                and ip[16:20] in (BROADCAST, ADDRESS), "server DHCP tuple")
        require(message in (2, 5) and body[16:20] == ADDRESS
                and options.get(54) == SERVER, "selected offer/ACK identity")
    return {"kind": "dhcp", "direction": direction, "xid": xid,
            "message": message, "options": options, "bytes": len(data)}


def _exchange(window: str) -> dict:
    """Require a complete ordered DORA exchange and post-ACK ARP probe."""
    decoded = [_decode(*frame) for frame in FRAME.findall(window)]
    require(decoded, "actual acquisition frames")
    dhcp = [frame for frame in decoded if frame["kind"] == "dhcp"]
    identities = {frame["xid"] for frame in dhcp}
    require(len(identities) == 1, "one xid throughout each DORA exchange")
    stage = -1
    for frame in dhcp:
        actual = {1: 0, 2: 1, 3: 2, 5: 3}[frame["message"]]
        require(actual in (stage, stage + 1),
                "ordered DORA, allowing only same-stage retransmission")
        stage = actual
    require(stage == 3, "complete DISCOVER OFFER REQUEST ACK")
    ack_at = next(i for i, frame in enumerate(decoded)
                  if frame["kind"] == "dhcp" and frame["message"] == 5)
    probes = [i for i, frame in enumerate(decoded)
              if frame["kind"] == "arp" and frame["direction"] == "TX"]
    require(probes and min(probes) > ack_at, "candidate probe follows ACK")
    acks = [frame["options"] for frame in dhcp if frame["message"] == 5]
    require(all(options == acks[0] for options in acks),
            "consistent retransmitted ACK options")
    options = acks[0]
    require(options.get(1) == bytes([255, 255, 255, 0])
            and options.get(3) == SERVER and options.get(6) == DNS,
            "ACK /24 mask, original router and DNS candidate")
    duration = _u32(options, 51)
    renew = _u32(options, 58, duration // 2)
    rebind = _u32(options, 59, duration * 7 // 8)
    require(4 <= duration < 0xFFFFFFFF and 0 < renew < rebind < duration,
            "finite ACK lease with strict T1/T2 ordering")
    return {"xid": identities.pop(), "duration_seconds": duration,
            "renew_seconds": renew, "rebind_seconds": rebind,
            "dhcp_frames": len(dhcp), "probe_frames": len(probes),
            "frames": len(decoded)}


def _bound(window: str, wire: dict, progress: int) -> dict:
    """Tie real command lease/clock output to the independently read ACK."""
    lines = _lines(window)
    require(len(lines) == 3, "bound header, lease and candidate DNS records")
    header, lease = HEADER.fullmatch(lines[0]), LEASE.fullmatch(lines[1])
    require(header and lease, "well-formed actual bound command records")
    now, xid, transmissions, next_at, loss, failure, shown = map(
        int, header.groups(),
    )
    address, prefix, server, expires = lease.groups()
    expires = int(expires)
    obtained = expires - wire["duration_seconds"] * 1000
    require((address, int(prefix), server) ==
            ("10.0.2.15", 24, "10.0.2.2"), "stdout matches ACK address/server")
    require(xid == wire["xid"] and transmissions == loss == failure == 0
            and shown == progress, "exact bound transaction and phase fields")
    require(obtained >= 0 and obtained + 1000 <= now < next_at
            and next_at == obtained + wire["renew_seconds"] * 1000,
            "ACK-derived lease deadline and full candidate probe wait")
    require(lines[2] == "    dns-candidate 10.0.2.3 (NSS unchanged)",
            "wire-derived DNS remains a candidate, not installed NSS")
    return {"now_ms": now, "xid": xid, "obtained_ms": obtained,
            "renew_ms": next_at, "expires_ms": expires}


def _disabled(window: str) -> int:
    """Require disabled DHCP with no stale lease or candidate records."""
    lines = _lines(window)
    require(len(lines) == 1, "one disabled status record")
    match = re.fullmatch(r"net1 dhcp disabled now_ms=(\d+)", lines[0])
    require(match, "actual disabled DHCP status")
    return int(match.group(1))


def verify(out: str, denied: bool = False) -> dict:
    """Verify original UART text and return compact derived evidence."""
    windows = _windows(out)
    frames = FRAME.findall(out)
    require(out.count("EXTERNAL_NIC_TX hex=") +
            out.count("EXTERNAL_NIC_RX hex=") == len(frames),
            "every frame trace is complete lowercase even hexadecimal")
    if denied:
        require(not frames, "ungranted commands emit no guest NIC frame")
        for name, window in windows.items():
            # The public syscall ABI is Errno::Permission = 13, not the
            # ordinal of an internal network error. Check it independently.
            expected = ("ip: query error=13" if name.startswith(
                ("LINK", "ADDR", "ROUTE"),
            ) else "netcfg: DHCP error=13")
            require(_lines(window, 1) == [expected],
                    "actual denied command has only permission error: " + name)
        return {"denied": True, "commands": len(NAMES), "frames": 0,
                "scope": "real command rejection; no configuration or wire"}
    in_acquires = [frame for name in ACQUIRES
                   for frame in FRAME.findall(windows[name])]
    require(frames == in_acquires, "all wire stays in acquisition windows")
    require(_lines(windows["LINK_BEFORE"]) == [LINK],
            "actual link index, MAC and MTU")
    for name in ("ADDR_BEFORE", "ADDR_STOP"):
        require(_lines(windows[name]) == [LINK],
                "unconfigured IPv4 before acquisition/after stop: " + name)
    for name in ("ROUTE_BEFORE", "ROUTE_STOP"):
        require(_lines(windows[name]) == [], "no stale route: " + name)
    first_wire, second_wire = [
        _exchange(windows[name]) for name in ACQUIRES
    ]
    require(second_wire["xid"] > first_wire["xid"],
            "second acquisition never reuses or wraps transaction identity")
    first = _bound(windows["ACQUIRE"], first_wire, 5)
    retained = _bound(windows["DHCP_BOUND"], first_wire, 0)
    second = _bound(windows["ACQUIRE_AGAIN"], second_wire, 5)
    second_retained = _bound(windows["DHCP_AGAIN"], second_wire, 0)
    require({k: v for k, v in first.items() if k != "now_ms"} ==
            {k: v for k, v in retained.items() if k != "now_ms"}
            and retained["now_ms"] >= first["now_ms"],
            "lease survives command exit without a new DHCP transaction")
    require({k: v for k, v in second.items() if k != "now_ms"} ==
            {k: v for k, v in second_retained.items() if k != "now_ms"}
            and second_retained["now_ms"] >= second["now_ms"],
            "second lease survives command exit")
    require(_lines(windows["ADDR_BOUND"]) ==
            [LINK, "    inet 10.0.2.15/24"], "ip addr matches wire ACK")
    require(_lines(windows["ROUTE_BOUND"]) == [
        "10.0.2.0/24 dev net1 scope link src 10.0.2.15",
        "default via 10.0.2.2 dev net1 metric 100",
    ], "ip route matches DHCP mask/router, using original route metric")
    before, stopped, disabled, stopped_again = map(
        _disabled, (windows[name] for name in
                    ("DHCP_BEFORE", "STOP", "DHCP_STOP", "STOP_AGAIN")),
    )
    require(before <= first["obtained_ms"]
            and retained["now_ms"] <= stopped <= disabled
            and disabled <= second["obtained_ms"]
            and second_retained["now_ms"] <= stopped_again,
            "one monotonic service clock across independent commands")
    totals = {
        direction: sum(len(encoded) // 2 for way, encoded in frames
                       if way == direction)
        for direction in ("TX", "RX")
    }
    lifecycle = LIFECYCLE.findall(out)
    require(len(lifecycle) == 1, "one original clean service lifecycle")
    tx, rx, dropped, irq = map(int, lifecycle[0])
    require((tx, rx) == (totals["TX"], totals["RX"]) and irq > 0
            and dropped == 0, "exact wire bytes, clean ingest and real IRQ")
    return {
        "denied": False, "commands": len(NAMES), "frames": len(frames),
        "wire_bytes": totals, "acquisitions": [first_wire, second_wire],
        "leases": [first, second], "lease_survives_command_exit": True,
        "stop_revokes_address_and_route": True, "nss_installed": False,
        "wire_sha256": hashlib.sha256(
            b"".join(bytes.fromhex(encoded) for _, encoded in frames),
        ).hexdigest(),
        "scope": "guest DHCP/ARP with exact ip/netcfg output; egress untested",
    }


def _fix_checksums(frame: bytearray) -> bytearray:
    """Repair checksums after semantic mutations, not malformed captures."""
    if frame[12:14] != bytes.fromhex("0800"):
        return frame
    length = int.from_bytes(frame[16:18], "big")
    frame[24:26] = bytes(2)
    frame[24:26] = checksum(bytes(frame[14:34])).to_bytes(2, "big")
    frame[40:42] = bytes(2)
    udp = bytes(frame[34:14 + length])
    pseudo = bytes(frame[26:34]) + bytes([0, 17]) + len(udp).to_bytes(2, "big")
    value = checksum(pseudo + udp) or 65535
    frame[40:42] = value.to_bytes(2, "big")
    return frame


def _edit_frame(out: str, index: int, transform) -> str:
    """Replace one trace and adjust lifecycle bytes after omission."""
    matches = list(FRAME.finditer(out))
    match = matches[index]
    original = bytes.fromhex(match[2])
    changed = transform(bytearray(original))
    replacement = ("" if changed is None else "EXTERNAL_NIC_" + match[1]
                   + " hex=" + bytes(changed).hex() + "\n")
    result = out[:match.start()] + replacement + out[match.end():]
    difference = (0 if changed is None else len(changed)) - len(original)
    if difference:
        lifecycle = LIFECYCLE.search(result)
        require(lifecycle, "fixture lifecycle available")
        totals = list(map(int, lifecycle.groups()))
        totals[0 if match[1] == "TX" else 1] += difference
        line = ("EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 "
                + "tx=%d rx=%d dropped=%d irq=%d" % tuple(totals))
        result = result[:lifecycle.start()] + line + result[lifecycle.end():]
    return result


def _set_bytes(frame: bytearray, at: int, value: bytes) -> bytearray:
    """Change one semantic field and recompute independent checksums."""
    frame[at:at + len(value)] = value
    return _fix_checksums(frame)


def _option_offset(frame: bytes, code: int) -> int:
    """Find a present DHCP option in a validated original captured packet."""
    at = 42 + 240
    while at < len(frame):
        kind = frame[at]
        at += 1
        if kind == 0:
            continue
        require(kind != 255 and at < len(frame), "mutation option exists")
        size = frame[at]
        if kind == code:
            return at + 1
        at += 1 + size
    raise AssertionError("mutation option absent")


def _replace_window(out: str, name: str, changed: str) -> str:
    """Mutate exactly one already-validated command window."""
    original = segment(out, name)
    begin = "NET_CONFIG_" + name + "_BEGIN\n"
    start = out.index(begin) + len(begin)
    return out[:start] + changed + out[start + len(original):]


def _drop_frames(out: str, predicate) -> str:
    """Omit all matching retransmissions while preserving byte accounting."""
    indices = [i for i, frame in enumerate(FRAME.findall(out))
               if predicate(_decode(*frame))]
    for index in reversed(indices):
        out = _edit_frame(out, index, lambda _: None)
    return out


def _reuse_second_xid(out: str) -> str:
    """Reuse the first identity consistently in second wire and its stdout."""
    xid = _exchange(segment(out, "ACQUIRE"))["xid"]

    def replace(match):
        """Repair every changed packet so checksum rejection cannot suffice."""
        frame = bytearray.fromhex(match[2])
        if frame[12:14] == bytes.fromhex("0800"):
            frame = _set_bytes(frame, 46, xid.to_bytes(4, "big"))
        return "EXTERNAL_NIC_" + match[1] + " hex=" + frame.hex() + "\n"

    for name in ("ACQUIRE_AGAIN", "DHCP_AGAIN"):
        window = FRAME.sub(replace, segment(out, name))
        window = re.sub(r"xid=\d+", "xid=" + str(xid), window)
        out = _replace_window(out, name, window)
    return out


def controls(out: str, denied: bool = False) -> list[str]:
    """Require actual mutations of this valid capture to fail verification."""
    verify(out, denied)
    if denied:
        first = segment(out, "LINK_BEFORE")
        dhcp = segment(out, "ACQUIRE")
        cases = {
            "denied-ip-permission": _replace_window(
                out, "LINK_BEFORE", first.replace("error=13", "error=0"),
            ),
            "denied-dhcp-permission": _replace_window(
                out, "ACQUIRE", dhcp.replace("error=13", "error=0"),
            ),
            "denied-ip-internal-error-ordinal": _replace_window(
                out, "LINK_BEFORE", first.replace("error=13", "error=8"),
            ),
            "denied-dhcp-internal-error-ordinal": _replace_window(
                out, "ACQUIRE", dhcp.replace("error=13", "error=8"),
            ),
            "denied-command-status": _replace_window(
                out, "LINK_BEFORE", re.sub(r"(?m)^1$", "0", first),
            ),
            "denied-wire": out + "EXTERNAL_NIC_TX hex=00\n",
            "denied-forged-address": _replace_window(
                out, "LINK_BEFORE", "    inet 10.0.2.15/24\n" + first,
            ),
            "denied-forged-lease": _replace_window(
                out, "ACQUIRE", "net1 dhcp bound now_ms=1\n" + dhcp,
            ),
        }
    else:
        frames = FRAME.findall(out)
        decoded = [_decode(*frame) for frame in frames]
        request = next(i for i, f in enumerate(decoded)
                       if f.get("message") == 3)
        ack = next(i for i, f in enumerate(decoded)
                   if f.get("message") == 5)
        probe = next(i for i, f in enumerate(decoded)
                     if f["kind"] == "arp" and f["direction"] == "TX")
        first = segment(out, "ACQUIRE")
        cases = {
            "missing-wire": FRAME.sub("", out),
            "missing-offer-with-accounting": _drop_frames(
                out, lambda f: f.get("message") == 2,
            ),
            "missing-probe-with-accounting": _drop_frames(
                out, lambda f: f["kind"] == "arp"
                and f["direction"] == "TX",
            ),
            "wrong-ack-xid-valid-checksum": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, 46, (decoded[ack]["xid"] % 0xFFFFFFFF + 1)
                    .to_bytes(4, "big"),
                ),
            ),
            "wrong-ack-chaddr-valid-checksum": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, 70, bytes.fromhex("020000000002"),
                ),
            ),
            "wrong-request-selection": _edit_frame(
                out, request, lambda f: _set_bytes(
                    f, _option_offset(f, 50), bytes([10, 0, 2, 99]),
                ),
            ),
            "invalid-option-length-valid-checksum": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, _option_offset(f, 53) - 1, bytes([254]),
                ),
            ),
            "wrong-ack-mask": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, _option_offset(f, 1), bytes([255, 255, 0, 0]),
                ),
            ),
            "wrong-ack-router": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, _option_offset(f, 3), bytes([10, 0, 2, 99]),
                ),
            ),
            "wrong-ack-dns-candidate": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, _option_offset(f, 6), bytes([10, 0, 2, 99]),
                ),
            ),
            "invalid-ack-lease-duration": _edit_frame(
                out, ack, lambda f: _set_bytes(
                    f, _option_offset(f, 51), bytes([0, 0, 0, 3]),
                ),
            ),
            "nonzero-probe-source": _edit_frame(
                out, probe, lambda f: _set_bytes(f, 28, ADDRESS),
            ),
            "wrong-probe-target": _edit_frame(
                out, probe, lambda f: _set_bytes(f, 38, SERVER),
            ),
            "wrong-bootp-operation": _edit_frame(
                out, ack, lambda f: _set_bytes(f, 42, bytes([1])),
            ),
            "bad-transport-checksum": _edit_frame(
                out, ack, lambda f: f[:40] + bytes([f[40] ^ 1]) + f[41:],
            ),
            "wire-outside-command": "".join(
                match[0] for match in FRAME.finditer(out)
            ) + FRAME.sub("", out),
            "wrong-ip-address": out.replace(
                "    inet 10.0.2.15/24", "    inet 10.0.2.99/24",
            ),
            "wrong-default-route": out.replace(
                "default via 10.0.2.2", "default via 10.0.2.99",
            ),
            "wrong-stdout-lease-deadline": _replace_window(
                out, "ACQUIRE", re.sub(
                    r"expires_ms=(\d+)",
                    lambda m: "expires_ms=" + str(int(m[1]) + 1), first,
                ),
            ),
            "failed-command-status": _replace_window(
                out, "ACQUIRE", re.sub(r"(?m)^0$", "1", first),
            ),
            "stale-address-after-stop": _replace_window(
                out, "ADDR_STOP", "    inet 10.0.2.15/24\n"
                + segment(out, "ADDR_STOP"),
            ),
            "wrong-wire-accounting": re.sub(
                r"(references=0 tx=)(\d+)",
                lambda m: m[1] + str(int(m[2]) + 1), out, count=1,
            ),
            "duplicate-command-marker": out + "NET_CONFIG_STOP_END\n",
            "second-acquisition-reuses-wire-and-stdout-xid":
                _reuse_second_xid(out),
        }
    rejected = []
    for name, changed in cases.items():
        require(changed != out, "control changes observation: " + name)
        try:
            verify(changed, denied)
        except (AssertionError, ValueError, KeyError, IndexError,
                struct.error):
            rejected.append(name)
        else:
            raise AssertionError("accepted damaged observation: " + name)
    return rejected


def _synthetic_dhcp(message: int, xid: int) -> str:
    """Construct a synthetic-only DHCP parser fixture, never evidence."""
    transmit = message in (1, 3)
    body = bytearray(300)
    body[:4] = bytes([1 if transmit else 2, 1, 6, 0])
    body[4:8] = xid.to_bytes(4, "big")
    body[10:12] = bytes.fromhex("8000")
    body[28:34] = MAC
    body[236:240] = bytes([99, 130, 83, 99])
    pairs = [(53, bytes([message]))]
    if transmit:
        if message == 3:
            pairs += [(50, ADDRESS), (54, SERVER)]
        pairs += [(55, bytes([1, 3, 6, 51, 54, 58, 59])),
                  (57, bytes.fromhex("0240"))]
    else:
        body[16:20] = ADDRESS
        pairs += [(54, SERVER), (1, bytes([255, 255, 255, 0])),
                  (3, SERVER), (6, DNS), (51, (86400).to_bytes(4, "big"))]
    options = b"".join(bytes([code, len(value)]) + value
                       for code, value in pairs) + bytes([255])
    body[240:240 + len(options)] = options
    udp = struct.pack("!HHHH", 68 if transmit else 67,
                      67 if transmit else 68, len(body) + 8, 0) + body
    ip = bytearray(20)
    ip[0], ip[8], ip[9] = 0x45, 64, 17
    ip[2:4] = (20 + len(udp)).to_bytes(2, "big")
    ip[12:16], ip[16:20] = (ZERO if transmit else SERVER), BROADCAST
    source = MAC if transmit else bytes.fromhex("52550a000202")
    frame = bytearray(bytes([255]) * 6 + source + bytes.fromhex("0800"))
    frame += ip + udp
    direction = "TX" if transmit else "RX"
    encoded = _fix_checksums(frame).hex()
    return "EXTERNAL_NIC_" + direction + " hex=" + encoded + "\n"


def _synthetic_probe() -> str:
    """Construct one synthetic-only candidate ARP fixture."""
    frame = (bytes([255]) * 6 + MAC + bytes.fromhex("08060001080006040001")
             + MAC + ZERO + bytes(6) + ADDRESS)
    return "EXTERNAL_NIC_TX hex=" + frame.hex() + "\n"


def _synthetic_bound(xid: int, obtained: int, progress: int) -> str:
    """Render synthetic-only command records matching an artificial ACK."""
    return ("net1 dhcp bound now_ms=%d xid=%d transmissions=0 next_ms=%d "
            "loss=0 failure=0 progress=%d\n"
            "    lease 10.0.2.15/24 server 10.0.2.2 expires_ms=%d\n"
            "    dns-candidate 10.0.2.3 (NSS unchanged)\n"
            % (obtained + 1400, xid, obtained + 43200000, progress,
               obtained + 86400000))


def synthetic(denied: bool = False) -> str:
    """Return labeled-in-code synthetic UART fixtures solely for self-test."""
    first = "".join(_synthetic_dhcp(m, 42) for m in (1, 2, 3, 5))
    second = "".join(_synthetic_dhcp(m, 43) for m in (1, 2, 3, 5))
    records = {
        "LINK_BEFORE": LINK + "\n", "ADDR_BEFORE": LINK + "\n",
        "ROUTE_BEFORE": "", "DHCP_BEFORE": "net1 dhcp disabled now_ms=0\n",
        "ACQUIRE": first + _synthetic_probe() + _synthetic_bound(42, 100, 5),
        "DHCP_BOUND": _synthetic_bound(42, 100, 0),
        "ADDR_BOUND": LINK + "\n    inet 10.0.2.15/24\n",
        "ROUTE_BOUND": "10.0.2.0/24 dev net1 scope link src 10.0.2.15\n"
                       "default via 10.0.2.2 dev net1 metric 100\n",
        "STOP": "net1 dhcp disabled now_ms=1600\n",
        "ADDR_STOP": LINK + "\n", "ROUTE_STOP": "",
        "DHCP_STOP": "net1 dhcp disabled now_ms=1700\n",
        "ACQUIRE_AGAIN": second + _synthetic_probe()
                         + _synthetic_bound(43, 2100, 5),
        "DHCP_AGAIN": _synthetic_bound(43, 2100, 0),
        "STOP_AGAIN": "net1 dhcp disabled now_ms=3600\n",
    }
    if denied:
        records = {name: ("ip: query error=13\n" if name.startswith(
            ("LINK", "ADDR", "ROUTE"),
        ) else "netcfg: DHCP error=13\n") for name in NAMES}
    result = "".join(
        "NET_CONFIG_" + name + "_BEGIN\nshell>\nforeground="
        + str(62 + index) + "\n" + records[name] + "shell>\n"
        + ("1\n" if denied else "0\n") + "shell>\nNET_CONFIG_"
        + name + "_END\n"
        for index, name in enumerate(NAMES)
    )
    if not denied:
        frames = FRAME.findall(result)
        total = [sum(len(encoded) // 2 for way, encoded in frames if way == d)
                 for d in ("TX", "RX")]
        result += (
            "EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 "
            "tx=%d rx=%d dropped=0 irq=4\n" % tuple(total)
        )
    return result


def _foreground_controls(out: str, denied: bool = False) -> int:
    """Reject application text resembling a Shell foreground control line."""
    window = segment(out, "LINK_BEFORE")
    malformed = (
        "foreground=0", "foreground=-1", "foreground=+62",
        "foreground=01", "foreground=62x", "foreground=x62",
        " foreground=62", "foreground=62 ", "app foreground=62",
        "foreground=62 app", "foreground=\uff16\uff12",
    )
    for line in malformed:
        changed = _replace_window(
            out, "LINK_BEFORE", window.replace("foreground=62\n", line + "\n"),
        )
        require(changed != out, "foreground control changes observation")
        try:
            verify(changed, denied)
        except AssertionError:
            continue
        raise AssertionError("discarded application record: " + repr(line))
    return len(malformed)


def self_test() -> dict:
    """Test independent parser and controls without claiming any guest run."""
    positive, denied = synthetic(), synthetic(True)
    good, blocked = verify(positive), verify(denied, True)
    rejected = controls(positive)
    denied_rejected = controls(denied, True)
    foreground_rejected = (_foreground_controls(positive)
                           + _foreground_controls(denied, True))
    repeated = FRAME.sub(lambda match: match[0] * 2, positive)
    repeated = LIFECYCLE.sub(
        lambda match: (
            "EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 "
            "tx=%d rx=%d dropped=0 irq=4"
            % (int(match[1]) * 2, int(match[2]) * 2)
        ), repeated,
    )
    require(verify(repeated)["frames"] == 20
            and controls(repeated) == rejected,
            "retransmitted fixtures retain all necessary controls")
    udp_zero = positive
    indices = [i for i, frame in enumerate(FRAME.findall(positive))
               if _decode(*frame)["kind"] == "dhcp"]
    for index in indices:
        udp_zero = _edit_frame(
            udp_zero, index, lambda f: f[:40] + bytes(2) + f[42:],
        )
    zero_result = verify(udp_zero)
    require({k: v for k, v in zero_result.items() if k != "wire_sha256"} ==
            {k: v for k, v in good.items() if k != "wire_sha256"}
            and controls(udp_zero) == rejected,
            "IPv4 UDP zero checksum is valid and remains testable")
    require(good["frames"] == 10 and blocked["frames"] == 0,
            "synthetic fixture frame census")
    return {"status": "synthetic_only", "fresh_boots": 0,
            "controls": len(rejected), "denied_controls": len(denied_rejected),
            "frames": good["frames"], "commands": len(NAMES),
            "foreground_controls": foreground_rejected,
            "retransmission_controls": len(rejected),
            "zero_udp_checksum_controls": len(rejected)}


def main() -> None:
    """Run synthetic self-test or independently verify a saved UART."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--uart", type=Path)
    parser.add_argument("--denied", action="store_true")
    args = parser.parse_args()
    require(args.self_test != (args.uart is not None),
            "choose exactly one of --self-test and --uart")
    if args.self_test:
        print("CONFIG_RING3_ORACLE_SELF_TEST_OK " + json.dumps(
            self_test(), sort_keys=True, separators=(",", ":"),
        ), flush=True)
        return
    out = args.uart.read_text(encoding="utf-8")
    value = {"observation": verify(out, args.denied),
             "controls": controls(out, args.denied),
             "uart_sha256": hashlib.sha256(args.uart.read_bytes()).hexdigest()}
    print("CONFIG_RING3_ORACLE_OK " + json.dumps(
        value, sort_keys=True, separators=(",", ":"),
    ), flush=True)


if __name__ == "__main__":
    main()
