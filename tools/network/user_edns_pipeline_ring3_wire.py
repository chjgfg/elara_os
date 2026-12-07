"""Independent original-wire oracle for explicit user EDNS TCP pipeline."""
from __future__ import annotations

import hashlib
import re
import struct

from external_wire import require
import user_edns_ring3_wire as base

INDICES = [0, 1, 8, 9, 10]


def query(index):
    """The pipeline always emits EDNS, even for a legacy response."""
    raw = bytearray(base.query(index))
    if index == 8:
        raw[11] = 1
        raw += b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    return bytes(raw)


def framed(raw):
    """Use the actual TCP DNS two-byte length prefix."""
    return struct.pack("!H", len(raw)) + raw


def responses():
    """Two reversed replies, reused connection, then an EDNS version error."""
    error = bytearray(base.response(9, True))
    error[-5] = 1
    return [base.response(1), base.response(0), base.response(8), bytes(error)]


def verify(out, denied):
    """Match real data, slot ownership and original resource retirement."""
    frames, udp, request, answer, total, positions = base.decode(out, denied)
    require(udp == [[], []], "TCP-only pipeline has no hidden UDP downgrade")
    answer_rows = re.findall(
        r"^RING3_EDNS_PIPE_ANSWER index=(\d+) code=(\d+) opt=(\d+) "
        r"version=(\d+) payload=(\d+) ipv4=(\d+)$", out, re.M,
    )
    batches = re.findall(
        r"^RING3_EDNS_PIPE_BATCH batch=(\d+) responses=(\d+) "
        r"read=(\d+) write=(\d+) fd_same=1$", out, re.M,
    )
    result = re.findall(
        r"^RING3_EDNS_PIPE_RESULT code=5 responses=3 fd_closed=1 "
        r"read=(\d+) write=(\d+) begin=(\d+) end=(\d+) "
        r"deadline=(\d+)$", out, re.M,
    )
    if denied:
        require(not answer_rows and not batches and not result,
                "no fictitious pipeline successes on denial")
        require(out.count(
            "RING3_EDNS_PIPE_DENIED_OK errno=-13 udp=0 tcp=0 no_nic=1"
        ) == 1, "original Service rejects before every NIC frame")
    else:
        queries = [framed(query(index)) for index in INDICES]
        replies = [framed(message) for message in responses()]
        require(request == b"".join(queries),
                "five exact same-connection queries retain copied OPT")
        require(answer == b"".join(replies),
                "four exact replies and no legacy retry for wrong version")
        require(batches == [
            ("1", "2", str(sum(map(len, replies[:2]))),
             str(sum(map(len, queries[:2])))),
            ("2", "3", str(sum(map(len, replies[:3]))),
             str(sum(map(len, queries[:3])))),
        ], "two real batches reuse the same complete stream")
        expected = [tuple(map(str, (
            index, 5 if index >= 9 else 0, int(index in [0, 9]),
            int(index == 9), 1232 if index in [0, 9] else 0,
            0 if index >= 9 else 0xCB007107,
        ))) for index in INDICES]
        require(answer_rows == expected,
                "per-slot OPT metadata, READY preservation, failed peer slot")
        require(len(result) == 1, "one complete terminal actual result")
        read, write, begin, end, deadline = map(int, result[0])
        require((read, write) == (len(answer), len(request)),
                "final application counts equal real wire streams")
        require(0 < begin <= end < deadline and deadline == begin + 2000,
                "one caller deadline across all three pipeline batches")
        segments = positions["segments"]
        require(any(side == 1 and offset == 0 and length == 1
                    for side, offset, length, _ in segments),
                "real first length prefix is split at one byte")
        needed = sum(map(len, queries[:2]))
        first_response = min(order for side, _, _, order in segments if side)
        received = set()
        for side, offset, length, order in segments:
            if side == 0 and order < first_response:
                received.update(range(offset, offset + length))
        require(set(range(needed)) <= received,
                "both pipelined questions are on wire before first reply")
        require(out.count(
            "RING3_EDNS_PIPE_CLIENT_OK queries=5 ready_preserved=1 "
            "copied_opt=1 dnssec_validated=0"
        ) == 1, "actual user lifecycle assertions and unauthenticated DNS")
    lifecycle = re.findall(
        r"^RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 "
        r"tx=(\d+) rx=(\d+)$", out, re.M,
    )
    require(lifecycle == [(str(total), str(total))],
            "zero original references and exact bidirectional accounting")
    charges = re.findall(
        r"^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) "
        r"task=(\d+) charged=(\d+) detail=(.*)$", out, re.M,
    )
    require(len(charges) == len(frames)
            and sum(int(row[3]) for row in charges) == total,
            "every real frame belongs to original Runtime accounting")
    require(out.count("PASS " + base.PASS) == 1
            and "USER_ACCEPTANCE_OK" in out, "complete original boot")
    return {
        "frames": len(frames), "wire_bytes": total, "denied": denied,
        "questions": 0 if denied else 5,
        "responses": 0 if denied else 4,
        "query_sha256": hashlib.sha256(request).hexdigest(),
        "response_sha256": hashlib.sha256(answer).hexdigest(),
        "fixture_only": True, "public_dns_proven": False,
        "dnssec_validated": False,
    }


def controls(out, denied):
    """Reject forged real traces independently of successful application exit."""
    changes = {
        "lifecycle": out.replace("RING3_SOCKET_LIFECYCLE", "HIDDEN", 1),
        "boot": out.replace("USER_ACCEPTANCE_OK", "HIDDEN", 1),
    }
    if denied:
        old = "RING3_EDNS_PIPE_DENIED_OK errno=-13"
        changes["denial"] = out.replace(old, old + "0", 1)
    else:
        changes["slot-opt"] = out.replace(
            "RING3_EDNS_PIPE_ANSWER index=1 code=0 opt=0",
            "RING3_EDNS_PIPE_ANSWER index=1 code=0 opt=1", 1,
        )
        changes["failed-ready"] = out.replace(
            "RING3_EDNS_PIPE_ANSWER index=8 code=0",
            "RING3_EDNS_PIPE_ANSWER index=8 code=5", 1,
        )
        changes["missing-wire"] = re.sub(
            r"^SOCKET_NIC_TX index=[01] hex=[0-9a-f]+\n",
            "", out, flags=re.M,
        )
        changes["dnssec"] = out.replace(
            "dnssec_validated=0", "dnssec_validated=1", 1
        )
    rejected = []
    for name, changed in changes.items():
        require(changed != out, "nonempty mutation " + name)
        try:
            verify(changed, denied)
        except (AssertionError, ValueError, KeyError, struct.error):
            rejected.append(name)
        else:
            raise AssertionError("ineffective wire control " + name)
    return rejected
