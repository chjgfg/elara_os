"""Same-boot real CLI continuity, bounded exhaustion and original grant guards.

The guest maps www.baidu.com to a private QEMU socket Ethernet HTTP fixture.
Only temporary loopback sockets are used; no public Baidu connection is made
and host network settings stay put.
"""
from __future__ import annotations
import argparse
import copy
import io
import json
import os
from pathlib import Path
import re
import struct
import sys
import tarfile

sys.dont_write_bytecode = True
import tcp_ports_acceptance as native
import tcp_port_profile
import build_cache
import user_http11_ring3_acceptance as http
import http_ethernet_fixture
from external_wire import checksum, join_stream

ROOT, n, sh, nss, cli = http.ROOT, http.n, http.sh, http.nss, native.cli
SCHEMA = "elara.network-tcp-ports-ring3.v1"
CASES = [("CURL1", "/bin/curl -i http://www.baidu.com/robots.txt",
          "/robots.txt", b"HTTP/1.0"),
         ("CURL2", "/bin/curl --http1.1 http://www.baidu.com/chunked",
          "/chunked", b"HTTP/1.1"),
         ("CURL3", "/bin/curl -i --http1.1 http://www.baidu.com/chunked",
          "/chunked", b"HTTP/1.1")]


def digest(data):
    return native.digest(data)


def save(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n"); handle.flush(); os.fsync(handle.fileno())
    assert json.loads(path.read_text(encoding="utf-8")) == value


def artifact(path):
    path = (ROOT / path).resolve()
    assert path.is_relative_to((ROOT / "target").resolve()) and path.is_file()
    return path


def build_guard(item, source, cache):
    mode, build = item["mode"], item["build"]
    feature = {"bounded": "network-tcp-ports-probe",
               "single": "network-tcp-single-port-control",
               "denied": "network-shell-denied-control"}[mode]
    assert build["source"] == source and build["features"] == [feature]
    binary = artifact(build["artifact"]["path"])
    assert digest(binary.read_bytes()) == build["artifact"]["sha256"]
    common = ["--offline", "--locked", "--manifest-path",
              str(ROOT / "src/user_runtime/baremetal/Cargo.toml"),
              "--release", "--target", "x86_64-unknown-none",
              "--target-dir", str(cache / "kernel"), "--features", feature]
    for stage in ["build", "clippy"]:
        row = build[stage]
        expected = ["cargo", stage, *common]
        if stage == "clippy": expected += ["--", "-D", "warnings"]
        assert row["exit_code"] == 0 and row["command"] == expected
    result = item["result"]; actual = result["command"]
    disk = artifact(item["disk"])
    http.vm_guard(result, binary, disk, item["fixture_port"])
    original = sh.users(Path(actual[0]), Path("unused-zig")).UART_COMMANDS
    assert result["uart_commands"] == commands(mode) + original


def server_frame_guard(item):
    events = item["server_events"]
    assert isinstance(events, list)
    for ordinal, event in enumerate(events):
        assert set(event) == {"ordinal", "direction", "elapsed_ns", "hex"}
        assert type(event["ordinal"]) is int and event["ordinal"] == ordinal
        assert event["direction"] in {"TX", "RX"}
        assert type(event["elapsed_ns"]) is int and event["elapsed_ns"] >= 0
        assert re.fullmatch(r"(?:[0-9a-f]{2}){14,}", event["hex"])
    frames = re.findall(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n", item["result"]["stdout"])
    for direction in ["TX", "RX"]:
        assert [encoded for actual, encoded in frames if actual == direction] == [
            event["hex"] for event in events if event["direction"] == direction
        ], "independent Ethernet peer and guest NIC contain the same actual frames"
    http.ethernet_guard(item["result"]["stdout"], events)


def selected(mode):
    assert mode in {"bounded", "single", "denied"}
    return CASES if mode == "bounded" else CASES[:2]


def commands(mode):
    value = ["echo NET_SHELL_MEMORY_BEGIN", "/bin/compiler_memory", "status",
             "echo NET_SHELL_MEMORY_END", "echo NET_SHELL_MEMORY_OVERRIDE_BEGIN",
             "/bin/compiler_memory_override", "status", "echo NET_SHELL_MEMORY_OVERRIDE_END"]
    for index, (name, command, _, _) in enumerate(selected(mode), 1):
        for label, operation in [("GETENT" + str(index), "/bin/getent hosts www.baidu.com"),
                                 (name, command)]:
            value += ["echo TCP_PORT_" + label + "_BEGIN", operation, "status",
                      "echo TCP_PORT_" + label + "_END"]
    if mode == "bounded":
        value += ["echo TCP_PORT_REJECT_BEGIN", "/bin/tcp-ports", "status",
                  "echo TCP_PORT_REJECT_END"]
    return value


def segment(raw, name):
    first, last = "TCP_PORT_" + name + "_BEGIN\n", "TCP_PORT_" + name + "_END\n"
    assert raw.count(first) == raw.count(last) == 1, name
    return raw.split(first, 1)[1].split(last, 1)[0]


def frames(raw, allowed):
    values = []
    for direction, encoded in re.findall(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n", raw):
        data = bytes.fromhex(encoded); assert len(data) >= 14
        kind = struct.unpack_from("!H", data, 12)[0]
        if kind == 0x806:
            assert len(data) >= 42
            values.append((direction, len(data), None)); continue
        assert kind == 0x800
        ip = data[14:]; assert len(ip) >= 20 and ip[0] == 0x45
        length = struct.unpack_from("!H", ip, 2)[0]
        assert 20 <= length <= len(ip) and checksum(ip[:20]) == 0
        assert struct.unpack_from("!H", ip, 6)[0] & 0x3fff == 0
        tcp = ip[20:length]; assert ip[9] == 6 and len(tcp) >= 20
        source, target = ip[12:16], ip[16:20]
        assert checksum(source + target + b"\0\6" + struct.pack("!H", len(tcp)) + tcp) == 0
        local, peer = (source, target) if direction == "TX" else (target, source)
        a, b = struct.unpack_from("!HH", tcp)
        port, remote = (a, b) if direction == "TX" else (b, a)
        assert local == bytes([10, 0, 2, 15]) and peer == bytes([10, 0, 2, 100])
        assert remote == 80 and port in allowed
        width = (tcp[12] >> 4) * 4; assert 20 <= width <= len(tcp)
        seq, ack = struct.unpack_from("!II", tcp, 4)
        values.append((direction, len(data), dict(port=port, seq=seq, ack=ack,
                                                  flags=tcp[13], data=tcp[width:])))
    return values


def wire(item):
    raw, mode, rows = item["result"]["stdout"], item["mode"], item["server"]
    assert item["result"]["exit_code"] == 33 and not item["errors"]
    http.kernel_guard(item["result"], mode == "denied")
    sh.memory_guard(raw)
    profile = tcp_port_profile.profile(); first = profile["first"]
    allowed = set(range(first, first + (3 if mode == "bounded" else 1)))
    records = frames(raw, allowed)
    totals = {d: sum(size for direction, size, _ in records if direction == d) for d in ["TX", "RX"]}
    lifecycle = re.findall(r"^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$", raw, re.M)
    if mode == "denied":
        assert not records and not rows and not lifecycle and "SHELL_NETWORK_GRANT denied" in raw
    else:
        assert len(lifecycle) == 1 and list(map(int, lifecycle[0][:2])) == [totals["TX"], totals["RX"]]
        assert int(lifecycle[0][3]) > 0 and len(rows) == (3 if mode == "bounded" else 1)
    exchanges = []
    for index, (name, _, path, version) in enumerate(selected(mode)):
        lookup = segment(raw, "GETENT" + str(index + 1))
        assert re.search(r"(?m)^0$", lookup) and "10.0.2.100 www.baidu.com\n" in lookup
        assert not frames(lookup, allowed), "hosts NSS emits no network packets"
        part = segment(raw, name)
        success = mode == "bounded" or (mode == "single" and index == 0)
        assert re.search(r"(?m)^" + ("0" if success else "1") + r"$", part)
        packets = [(d, p) for d, _, p in frames(part, allowed) if p]
        if not success:
            assert not frames(part, allowed), "refused operation emits zero NIC frames"
            if mode == "single": assert "net: http error=13\n" in part
            else: assert re.findall(r"(?m)^net: http error=([0-9]+)$", part) == ["10"]
            continue
        port = first + index
        assert packets and all(p["port"] == port for _, p in packets), "monotonic non-reused selected port"
        bases = {d: (p["seq"] + 1) & 0xffffffff for d, p in packets if p["flags"] & 2}
        assert set(bases) == {"TX", "RX"}
        assert any(d == "RX" and p["flags"] & 18 == 18 and p["ack"] == bases["TX"] for d, p in packets)
        streams = {d: join_stream([(p["seq"], p["data"]) for direction, p in packets
                                   if direction == d and p["data"]], bases[d]) for d in ["TX", "RX"]}
        request = b"GET " + path.encode() + b" " + version + b"\r\nHost: www.baidu.com\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n"
        response = http.REPLIES[path]; row = rows[len(exchanges)]
        assert streams == {"TX": request, "RX": response}
        assert row["sent"] and row["path"] == path
        assert row["request_hex"] == request.hex() and row["response_hex"] == response.hex()
        closing = http.graceful_close(packets, bases, streams)
        closing_counterexamples = http.close_controls(packets, bases, streams)
        clean = re.sub(r"EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n", "", part)
        assert (http.PLAIN if index == 0 else http.BODY).decode() in clean
        assert "6\nELARA_" not in clean
        assert ("Content-Length: 18" in clean) == (index == 0)
        assert ("Transfer-Encoding: chunked" in clean) == (index == 2)
        exchanges.append(dict(command=name, local_port=port, request_sha256=digest(request),
                              response_sha256=digest(response), closing=closing,
                              closing_controls=closing_counterexamples))
    if mode == "bounded":
        reject = segment(raw, "REJECT")
        assert re.search(r"(?m)^0$", reject)
        assert "TCP_PORT_REJECT_OK exhausted=99 outside=13 attempts=2\n" in reject
        assert not frames(reject, allowed), "exhausted and outside grant attempts emit zero NIC frames"
        assert ("TCP_PORT_GRANT local=" + str(first) + ".." + str(profile["last"]) + " peer=80 original_service=true\n") in raw
        assert raw.count("TCP_PORT_GRANT local=") == 1, "one original grant for all commands"
    return dict(frames=len(records), totals=totals, exchanges=exchanges,
                getent_commands=len(selected(mode)), rejected_commands=0 if mode == "bounded" else 1 if mode == "single" else 2,
                narrow_exhausted=mode == "bounded", outside_denied=mode == "bounded")


def controls(item):
    candidates = []
    for name, transform in ([("wrong-rejection-error", lambda raw: raw.replace("net: http error=10\n", "net: http error=8\n")),
                            ("wrong-rejection-status", lambda raw: re.sub(r"(?m)^1$", "0", raw))] if item["mode"] == "denied" else
                           [("no-wire", lambda raw: re.sub(r"EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n", "", raw)),
                            ("missing-exhaustion", lambda raw: raw.replace("exhausted=99", "exhausted=0")),
                            ("wrong-body", lambda raw: raw.replace(http.BODY.decode(), "WRONG_CHUNKED_BODY\n"))] if item["mode"] == "bounded" else []):
        changed = copy.deepcopy(item); changed["result"]["stdout"] = transform(item["result"]["stdout"])
        assert changed != item
        try: wire(changed)
        except AssertionError: candidates.append(name)
        else: raise AssertionError("accepted invalid wire evidence: " + name)
    def replay(changed):
        candidate = copy.deepcopy(item); candidate["result"]["stdout"] = changed
        return wire(candidate)
    for exchange in wire(item)["exchanges"]:
        port = exchange["local_port"]
        candidates += [str(port) + ":" + name for name in http.closing_wire_controls(
            item["result"]["stdout"], replay, local_port=port)]
    return candidates


def add_probe(path, info, artifact):
    with path.open("rb") as handle: handle.seek(1024 * 1024); old = handle.read(info["bytes"])
    stream = io.BytesIO(); raw = artifact.read_bytes()
    with tarfile.open(fileobj=io.BytesIO(old), mode="r") as source, tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as target:
        assert "bin/tcp-ports" not in source.getnames()
        for member in source.getmembers(): target.addfile(member, source.extractfile(member) if member.isfile() else None)
        member = tarfile.TarInfo("bin/tcp-ports"); member.size = len(raw); member.mode = 0o111; member.mtime = 0
        target.addfile(member, io.BytesIO(raw))
    data = stream.getvalue(); assert len(data) <= 1024 * 1024
    with path.open("r+b") as handle: handle.seek(1024 * 1024); handle.write(data); handle.write(bytes(1024 * 1024 - len(data)))
    value = copy.deepcopy(info); value.update(bytes=len(data), sha256=digest(data))
    value["entries"]["bin/tcp-ports"] = dict(bytes=len(raw), mode=0o111, sha256=digest(raw))
    return value


def validate(value):
    assert value["schema"] == SCHEMA and value["status"] == "ring3_development_passed"
    assert value["fresh_boots"] == 3 and value["host_network_modified"] is False
    assert value["public_connections"] == 0 and value["dhcp_dns_integrated"] is False
    assert value["source"] == native.sources()
    assert value["backend"] == "qemu-socket-loopback-ethernet"
    assert value["fixture_host_mapping"] == {"www.baidu.com": "10.0.2.100"}
    assert value["long_term_port_reuse"] is False
    assert value["maximum_distinct_ports"] == tcp_port_profile.profile()["candidates"]
    receipt = artifact(value["native_receipt"])
    assert digest(receipt.read_bytes()) == value["native_receipt_sha256"]
    native.validate(json.loads(receipt.read_text(encoding="utf-8")))
    probe = value["probe"]
    assert probe["build"]["exit"] == 0
    assert cli.fixture.elf_audit(artifact(probe["artifact"]).read_bytes()) == probe["elf"]
    assert probe["runtime"] == cli.fixture.runtime_identity(ROOT / "src/user_runtime/sdk/runtime.c")
    assert [i["mode"] for i in value["boots"]] == ["bounded", "single", "denied"]
    for item in value["boots"]:
        build_guard(item, value["source"], build_cache.CACHE_ROOT.resolve())
        assert item["build"]["build"]["exit_code"] == item["build"]["clippy"]["exit_code"] == 0
        kernel_artifact = item["build"]["artifact"]
        assert digest(artifact(kernel_artifact["path"]).read_bytes()) == kernel_artifact["sha256"]
        image = value["images"]["bounded" if item["mode"] == "bounded" else "legacy"]
        assert image["http_worker"].get("tcp_port_profile") == (tcp_port_profile.profile() if item["mode"] == "bounded" else None)
        for app in [image, image["http_worker"]]:
            raw = artifact(app["artifact"]).read_bytes()
            assert cli.fixture.elf_audit(raw) == app["elf"]
            assert app["build"]["exit"] == 0
            assert app["runtime"] == cli.fixture.runtime_identity(ROOT / "src/user_runtime/sdk/runtime.c")
        entries = item["volume"]["entries"]
        for name in ["bin/curl", "bin/getent"]:
            assert entries[name] == dict(bytes=image["elf"]["bytes"], mode=0o111, sha256=image["elf"]["sha256"])
        worker = image["http_worker"]
        assert entries["lib/net-http"] == dict(bytes=worker["elf"]["bytes"], mode=0o111, sha256=worker["elf"]["sha256"])
        if item["mode"] == "bounded":
            assert entries["bin/tcp-ports"] == dict(bytes=probe["elf"]["bytes"], mode=0o111, sha256=probe["elf"]["sha256"])
        else: assert "bin/tcp-ports" not in entries
        with (ROOT / item["disk"]).open("rb") as handle: handle.seek(1024 * 1024); data = handle.read(item["volume"]["bytes"])
        assert digest(data) == item["volume"]["sha256"]
        with tarfile.open(fileobj=io.BytesIO(data), mode="r") as archive:
            names = archive.getnames()
            assert len(names) == len(set(names)), "no duplicate executed archive members"
            for name, entry in item["volume"]["entries"].items():
                member = archive.getmember(name); raw = archive.extractfile(member).read()
                assert dict(bytes=len(raw), mode=member.mode, sha256=digest(raw)) == entry
        server_frame_guard(item)
        assert item["wire"] == wire(item) and item["controls"] == controls(item)


def tamper(value):
    changes = [("grade", ["status"], "milestone_passed"),
               ("source", ["source", "sha256"], "0" * 64),
               ("public", ["public_connections"], 1),
               ("host-network", ["host_network_modified"], True),
               ("long-term-reuse", ["long_term_port_reuse"], True),
               ("capacity", ["maximum_distinct_ports"], 65535),
               ("backend", ["backend"], "qemu-user-restrict-guestfwd-loopback"),
               ("fixture-port", ["boots", 0, "fixture_port"], 0),
               ("native-sha", ["native_receipt_sha256"], "0" * 64),
               ("actual-exit", ["boots", 0, "result", "exit_code"], 0),
               ("kernel-source", ["boots", 0, "build", "source", "sha256"], "0" * 64),
               ("feature", ["boots", 1, "build", "features"], ["network-shell-probe"]),
               ("worker-elf", ["images", "bounded", "http_worker", "elf", "sha256"], "0" * 64),
               ("wire", ["boots", 0, "wire", "exchanges", 0, "local_port"], 1),
               ("server-frame", ["boots", 0, "server_events", 0, "hex"], "00" * 14),
               ("cargo-extra-argument", ["boots", 0, "build", "build", "command"],
                value["boots"][0]["build"]["build"]["command"] + ["--all-features"]),
               ("qemu-extra-network", ["boots", 0, "result", "command"],
                value["boots"][0]["result"]["command"][:-2] + ["-nic", "user"]
                + value["boots"][0]["result"]["command"][-2:]),
               ("qemu-network-alias", ["boots", 0, "result", "command"],
                value["boots"][0]["result"]["command"][:-2] + ["-netdev=user,id=other"]
                + value["boots"][0]["result"]["command"][-2:]),
               ("uart-extra-command", ["boots", 0, "result", "uart_commands"],
                value["boots"][0]["result"]["uart_commands"] + ["/bin/forged"])]
    rejected = []
    for name, keys, replacement in changes:
        candidate = copy.deepcopy(value); parent = candidate
        for key in keys[:-1]: parent = parent[key]
        parent[keys[-1]] = replacement
        try: validate(candidate)
        except (AssertionError, KeyError, ValueError, OSError): rejected.append(name)
        else: raise AssertionError("accepted forged TCP ports evidence: " + name)
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser.add_argument("--zig", type=Path, default=platform / "zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu", type=Path, default=platform / "qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--native-receipt", type=Path)
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        value = json.loads(args.verify_receipt.read_text(encoding="utf-8"))
        validate(value)
        assert value["receipt_controls"] == tamper(value)
        print("TCP_PORT_RING3_VERIFY_OK boots=3 continuous=3 narrow_exhausted=1 outside_denied=1 fresh_boots=0", flush=True); return
    assert args.output_dir and args.native_receipt and args.zig.is_file() and args.qemu.is_file()
    native.validate(json.loads(args.native_receipt.read_text(encoding="utf-8")))
    out = args.output_dir.resolve(); assert out.is_relative_to((ROOT / "target").resolve())
    out.mkdir(parents=True, exist_ok=False); before = native.sources()
    images = {"bounded": nss.nss_cli_image(args.zig, out / "bounded-apps", tcp_port_profile=True),
              "legacy": nss.nss_cli_image(args.zig, out / "legacy-apps", tcp_port_profile=False)}
    previous = cli.OUT; cli.OUT = out / "bounded-apps"
    try: probe = cli.link_app(args.zig, ROOT / "src/user_runtime/sdk/runtime.c", "tcp-ports", [],
                              [ROOT / "src/user_runtime/apps/tcp_ports/mod.c"], extra=tcp_port_profile.profile()["compiler_flags"])
    finally: cli.OUT = previous
    boots = []
    for mode in ["bounded", "single", "denied"]:
        print("TCP_PORT_RING3_BEGIN " + mode, flush=True)
        directory = out / mode; directory.mkdir()
        a = build_cache.wrap_guest_capture(sh.users(args.qemu, args.zig), build_cache.CACHE_ROOT)
        image = images["bounded" if mode == "bounded" else "legacy"]
        nss.install_users(a, args.zig, ROOT / image["artifact"], image)
        feature = {"bounded": "network-tcp-ports-probe", "single": "network-tcp-single-port-control", "denied": "network-shell-denied-control"}[mode]
        binary = a.build_kernel(output=directory, features=[feature])
        build = json.loads((directory / "kernel-build.json").read_text(encoding="utf-8"))
        path, volume = http.prepare_disk(a, directory, "allowed")
        if mode == "bounded": volume = add_probe(path, volume, ROOT / probe["artifact"])
        previous = a.UART_COMMANDS; a.UART_COMMANDS = commands(mode) + previous
        server = http_ethernet_fixture.Server(http.REPLIES); lines = []
        try:
            with server: result = a.capture_vm(http.qemu_args(a, binary, path, server.port), 33, on_line=lines.append)
        except BaseException as error:
            save(directory / "failed.json", dict(mode=mode, partial="".join(lines), errors=server.errors,
                 server=server.rows, server_events=server.events, fixture_port=server.port, error=repr(error)))
            raise
        finally: a.UART_COMMANDS = previous
        item = dict(mode=mode, build=build, result=result, server=server.rows, errors=server.errors,
                    server_events=server.events, fixture_port=server.port,
                    volume=volume, disk=path.relative_to(ROOT).as_posix())
        save(directory / "observed.json", item)
        item["wire"] = wire(item); item["controls"] = controls(item); boots.append(item)
        assert native.sources() == before
        print("TCP_PORT_RING3_BOOT_OK mode=" + mode + " exchanges=" + str(len(item["wire"]["exchanges"])), flush=True)
    value = dict(schema=SCHEMA, status="ring3_development_passed", source=before, boots=boots, images=images, probe=probe,
                 fresh_boots=3, native_receipt=args.native_receipt.resolve().relative_to(ROOT).as_posix(),
                 native_receipt_sha256=digest(args.native_receipt.read_bytes()),
                 host_network_modified=False, public_connections=0, dhcp_dns_integrated=False,
                 long_term_port_reuse=False, maximum_distinct_ports=tcp_port_profile.profile()["candidates"],
                 backend="qemu-socket-loopback-ethernet", fixture_host_mapping={"www.baidu.com": "10.0.2.100"})
    validate(value); value["receipt_controls"] = tamper(value)
    path = out / "ring3.json"; save(path, value)
    print("TCP_PORT_RING3_OK boots=3 continuous=3 narrow_exhausted=1 outside_denied=1 host_network_modified=false sha256=" + digest(path.read_bytes()), flush=True)


if __name__ == "__main__": main()
