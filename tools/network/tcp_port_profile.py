"""Read explicit trusted CLI image intervals, never derive authority from argv."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "src/network_runtime/sockets/tcp_ports/mod.rs"


def _profile(declaration):
    raw = (ROOT / SOURCE).read_bytes()
    found = re.findall(rb"pub const " + re.escape(declaration.encode("ascii")) + rb": \[u16; 2\] = \[(\d+), (\d+)\];", raw)
    assert len(found) == 1, "one explicit Rust CLI TCP interval declaration"
    first, last = map(int, found[0])
    assert 0 < first <= last <= 65535 and last - first < 32
    return dict(source=SOURCE, source_sha256=hashlib.sha256(raw).hexdigest(),
                first=first, last=last, candidates=last-first+1,
                compiler_flags=["-DEL_NET_HTTP_TCP_PORT_FIRST=" + str(first),
                                "-DEL_NET_HTTP_TCP_PORT_LAST=" + str(last)])


def profile():
    return _profile("CLI_TCP_PORTS")


def dhcp_profile():
    return _profile("DHCP_CLI_TCP_PORTS")
