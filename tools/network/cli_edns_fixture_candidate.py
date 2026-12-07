"""Narrow private fixed-CLI EDNS fixture candidate; not an acceptance runner.

ReplySequence is pure bytes. Server construction explicitly opens the original
loopback listener; imports and the byte self-check never construct a Server.
The original HTTP/TCP/echo fixture and all existing EDNS profiles stay unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.insert(0, str(ROOT / 'tools/network'))
import cli_vfs_denied_fixture as original
import netd_renewal_fixture as ethernet
import nss_edns_fixture as bounded

SCHEMA = 'elara.fixed-cli-edns.fixture-candidate.v1'
PROFILES = ('edns-large-do0', 'edns-no-opt-compatible',
            'vfs-mode0000', 'entropy-capability-denied')
HOSTS = ('www.baidu.com', 'www.youtube.com', 'www.baidu.com')
ANSWER = bytes((10, 0, 2, 80))
OPT = bytes.fromhex('00002904d0000000000000')


def require(condition, gate):
    if not condition:
        raise AssertionError(gate)


@dataclass(frozen=True)
class Query:
    nonce: int
    question: bytes
    raw: bytes


def query(raw, host):
    require(isinstance(raw, bytes) and 12 <= len(raw) <= 1232, 'bounded-query')
    nonce, flags, qd, an, ns, ar = struct.unpack_from('!6H', raw)
    require((flags, qd, an, ns, ar) == (0x100, 1, 0, 0, 1), 'exact-edns-query-header')
    parsed, end = bounded.read_name(raw, 12)
    require(parsed == host and raw[end:end+4] == bytes.fromhex('00010001'), 'exact-host-a-in')
    end += 4
    require(raw[end:] == OPT, 'exact-unique-opt1232-do0-no-options')
    return Query(nonce, raw[12:end], raw)


def response(value, mode):
    require(mode in ('large', 'no-opt', 'tc'), 'declared-dns-response-mode')
    if mode == 'tc':
        return struct.pack('!6H', value.nonce, 0x8380, 1, 0, 0, 1) + value.question + OPT
    record = bytes.fromhex('c00c000100010000000a0004') + ANSWER
    extra = b''
    if mode == 'large':
        text = bytes((255,)) + b'a' * 255 + bytes((255,)) + b'b' * 255
        text += bytes((87,)) + b'c' * 87
        require(len(text) == 600, 'actual-600-byte-txt-rdata')
        extra = bytes.fromhex('c00c') + struct.pack('!HHIH', 16, 1, 10, len(text)) + text
    additional = 2 if mode == 'large' else 0
    result = struct.pack('!6H', value.nonce, 0x8180, 1, 1, 0, additional)
    result += value.question + record + extra + (OPT if mode == 'large' else b'')
    require((512 < len(result) <= 1232) if mode == 'large' else len(result) <= 512, 'actual-dns-payload-capacity')
    return result


class ReplySequence:
    """Three explicitly ordered queries; repeated or zero IDs are valid."""
    def __init__(self, profile):
        require(profile in PROFILES, 'known-fixed-cli-edns-profile')
        self.profile, self.rows = profile, []

    def reply(self, payload):
        require(self.profile in PROFILES[:2], 'denied-profile-emits-zero-dns')
        ordinal = len(self.rows)
        require(ordinal < 3, 'exactly-three-approved-dns-queries')
        value = query(payload, HOSTS[ordinal])
        mode = 'tc' if ordinal == 2 else 'large' if self.profile == PROFILES[0] else 'no-opt'
        answer = response(value, mode)
        self.rows.append(dict(schema=SCHEMA, ordinal=ordinal, host=HOSTS[ordinal],
            profile=self.profile, mode=mode, query_hex=payload.hex(),
            response_hex=answer.hex(), response_bytes=len(answer)))
        return answer

    def assert_complete(self):
        expected = 3 if self.profile in PROFILES[:2] else 0
        require(len(self.rows) == expected, 'complete-declared-dns-sequence')
        return dict(schema=SCHEMA, profile=self.profile, queries=expected,
                    acceptance_proven=False, real_boot_proven=False)


class Server(original.Server):
    """Retain real HTTP/FIN/ACK/echo transport and narrow only DNS UDP."""
    def __init__(self, profile):
        self.edns = ReplySequence(profile)
        super().__init__()
        self.thread.name = 'private-fixed-cli-edns-candidate'

    def _frame(self, frame):
        if (len(frame) >= 42 and frame[12:14] == bytes.fromhex('0800')
                and frame[23] == 17 and frame[42:] != original.PAYLOAD):
            packet = bounded.decode_guest_frame(frame, ethernet.DNS1)
            require(packet['protocol'] == 17, 'fixed-edns-udp-only')
            answer = self.edns.reply(packet['payload'])
            self._event('TX', frame)
            self._send(ethernet.udp(ethernet.DNS1, ethernet.ADDRESS, 53, 53000, answer))
            return
        super()._frame(frame)

    def assert_complete(self):
        require(not self.errors and self.echo_count == 2, 'fixture-clean-with-two-independent-echoes')
        return self.edns.assert_complete()
