"""Real Ring3 IPv4 UDP receive ownership on an isolated QEMU hub."""
import argparse
import collections
import copy
import json
import re
import shutil
import struct
from pathlib import Path

import socket_acceptance as s

ROOT = s.ROOT
OUT = ROOT / "target/network-rx-owner"
MARKER = "ring3_udp_rx_owner_exact_peer_wait_fallback_inherited"


def source_copy(root):
    for folder in ["src", "tests"]:
        for path in (ROOT/folder).rglob("*"):
            relative = path.relative_to(ROOT)
            if "target" in relative.parts or not path.is_file():
                continue
            if path.suffix not in [".rs", ".S", ".c", ".h", ".ld", ".toml", ".lock"]:
                continue
            destination = root/relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)


def users(qemu, zig):
    a = s.users(qemu, zig)
    capture = a.capture

    def compile_user(args, *positional, **keywords):
        if any(str(arg).replace("\\", "/").endswith("/apps/network.c") for arg in args):
            args = [*args, "-DELARA_RX_OWNER_PROBE"]
        return capture(args, *positional, **keywords)

    a.capture = compile_user
    return a


def wire(out):
    require = s.n.require
    tx = [(int(i), bytes.fromhex(data)) for i, data in
          re.findall(r"^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$", out, re.M)]
    rx = [(int(i), bytes.fromhex(data)) for i, data in
          re.findall(r"^RING3_RX_OWNER_WIRE index=([01]) hex=([0-9a-f]+)$", out, re.M)]
    charges = re.findall(
        r"^RING3_RX_OWNER_FRAME index=([01]) bytes=(\d+) charged=(\d+) "
        r"class=(creator|inherited|control) task=(\d+) creator=(\d+)$", out, re.M)
    require(len(tx) == len(rx) == len(charges) == 8, "eight actual TX/RX/charge records")
    require(collections.Counter((1-i, b) for i, b in tx) == collections.Counter(rx),
            "every transmitted frame received once by the other interface")
    data, arp, classes = [[], []], [], collections.Counter()
    foreign = []
    for (index, frame), record in zip(rx, charges):
        charged_index, length, charged, kind, task, creator = record
        require((int(charged_index), int(length), int(charged)) == (index, len(frame), len(frame)),
                "RX charges exactly the independently decoded wire length")
        classes[kind] += len(frame)
        source = 2-index
        own_mac = bytes([2, 0, 0, 0, 0, source])
        peer_mac = bytes([2, 0, 0, 0, 0, index+1])
        require(60 <= len(frame) <= 1514 and frame[6:12] == own_mac, "RX Ethernet source")
        ether = struct.unpack_from("!H", frame, 12)[0]
        if ether == 0x806:
            htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", frame, 14)
            require((htype, ptype, hlen, plen) == (1, 0x800, 6, 4), "ARP protocol")
            require(len(frame) == 60 and frame[42:] == bytes(18), "ARP exact padding")
            require(frame[22:28] == own_mac and frame[28:32] == bytes([10, 0, 0, source])
                    and frame[38:42] == bytes([10, 0, 0, index+1]), "ARP identities")
            require((op == 1 and frame[:6] == bytes([255])*6 and frame[32:38] == bytes(6))
                    or (op == 2 and frame[:6] == peer_mac and frame[32:38] == peer_mac), "ARP target")
            require(kind == "control", "ARP cannot charge a socket")
            arp.append(op)
            continue
        require(ether == 0x800 and frame[:6] == peer_mac, "unicast IPv4")
        ip = frame[14:]
        length = struct.unpack_from("!H", ip, 2)[0]
        require(ip[0] == 0x45 and 28 <= length <= len(ip) and ip[9] == 17
                and struct.unpack_from("!H", ip, 6)[0] & 0x3fff == 0
                and s.n.checksum(ip[:20]) == 0, "unfragmented IPv4 UDP checksum")
        require(len(frame) == max(60, 14+length) and ip[length:] == bytes(len(ip)-length)
                and ip[8] == 64, "IPv4 length TTL and exact padding")
        require(ip[12:16] == bytes([10, 0, 0, source])
                and ip[16:20] == bytes([10, 0, 0, index+1]), "exact peer IPs")
        udp = ip[20:length]
        local, peer, size, check = struct.unpack_from("!HHHH", udp)
        require(size == len(udp) and check != 0
                and s.n.checksum(ip[12:20]+struct.pack("!BBH", 0, 17, size)+udp) == 0,
                "UDP exact length and independent checksum")
        if local == 20002:
            require(index == 1 and peer == 20001 and udp[8:] == b"F" and kind == "control",
                    "foreign peer is never charged to the victim socket")
            require(task != creator, "foreign frame charged to explicit control owner")
            foreign.append(frame.hex())
        else:
            require((local, peer) == (20001-index, 20000+index), "exact connected UDP ports")
            require((index == 1 and kind == "creator" and task == creator)
                    or (index == 0 and kind == "inherited" and task != creator),
                    "creator or live inherited readable owner")
            data[1-index].append(udp[8:])
    payload = bytes(i ^ 0x5a for i in range(96))
    require(data == [[payload, b"", b"!"], [payload, b""]] and sorted(arp) == [1, 2]
            and len(foreign) == 1, "all original messages retained and one foreign message rejected")
    total = sum(len(frame) for _, frame in rx)
    require(total == 636 and dict(classes) == {"control": 180, "creator": 258, "inherited": 198},
            "exact independent RX byte attribution")
    require("RING3_RX_OWNER_RESULT creator=258 inherited=198 foreign_fallback=60 wait_retry=1" in out,
            "kernel RX totals agree with independent frames")
    require("RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=636 rx=636" in out,
            "all descriptions references and domains reclaimed")
    require(re.search(r"RING3_RX_OWNER_WAIT index=1 bytes=138 preserved=1", out) is not None
            and out.count("RING3_RX_OWNER_RETRY index=1 bytes=138 preserved=1") == 1,
            "real exhausted owner waits and retries original frame")
    for token in ["RING3_UDP_EXEC_CLOEXEC_OK", "RING3_UDP_FORK_EXEC_OK", "RING3_UDP_CLIENT_OK",
                  "RING3_UDP_SERVER_OK", "RING3_RX_FOREIGN_SENT"]:
        require(out.count(token) == 1, "one real Ring3 marker: "+token)
    return {"frames": len(rx), "wire_bytes": total, "classes": dict(classes),
            "foreign_frames": foreign, "wait_retry": True, "readable_inherited_owner": True}


def controls(output):
    dependency, flags = s.core.protocol_dependency()
    guard = s.NET+"ipv4_rx_charges_exact_readable_socket_and_wait_keeps_the_original_frame"
    cases = [
        ("original-worker-charge", "src/network_runtime/sockets/mod.rs",
         "let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();",
         "let charged_owner = owner;", guard, "Ok(Processed { result: Ok(Udp), charged: 33 })"),
        ("foreign-peer-attribution", "src/network_runtime/sockets/mod.rs",
         "|| expected_peer != peer", "|| (expected_peer != peer && false)", guard, "assertion failed"),
        ("write-only-read-owner", "src/user_runtime/sockets/ownership/mod.rs",
         "handle.read\n                    } else {",
         "handle.read || handle.write\n                    } else {",
         "user_runtime::tests::service_tests::socket_tests::ownership_tests::"
         "only_owned_authorized_network_references_can_supply_a_task",
         "RX ownership requires a live owned read reference"),
    ]
    results = []
    for name, file, old, new, test, reason in cases:
        destination = output/"controls"/name
        root = destination/"source"
        source_copy(root)
        path = root/file
        source = path.read_text(encoding="utf-8")
        s.n.require(source.count(old) == 1, "unique RX authority anchor: "+name)
        path.write_text(source.replace(old, new, 1), encoding="utf-8")
        binary = destination/"tests.exe"
        build = s.n.run(["rustc", "--edition=2021", "--test", "-D", "warnings", *flags,
                         root/"src/network_runtime/harness.rs", "-o", binary], env=s.n.environment())
        result = s.n.run([binary, test, "--exact", "--nocapture"], expected=101, env=s.n.environment())
        s.n.require(test in result["output"] and reason in result["output"]
                    and "0 passed; 1 failed" in result["output"], "designated RX guard: "+name)
        results.append({"name": name, "file": file, "guard": test, "build": build, "test": result})
        (output/"controls-progress.json").write_text(
            json.dumps(results, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    return {"dependency": dependency, "controls": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--zig", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--reuse-kernel", action="store_true")
    parser.add_argument("--failure")
    parser.add_argument("--controls-only", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.controls_only:
        result = controls(output)
        path = output/"controls.json"
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
        s.n.require(json.loads(path.read_text(encoding="utf-8")) == result, "RX controls roundtrip")
        print("RX_OWNER_CONTROLS_OK controls="+str(len(result["controls"])), flush=True)
        return
    a = users(args.qemu, args.zig)
    original_vm = a.capture_vm
    executions = []

    def capture_vm(command, expected):
        result = original_vm(command, expected)
        executions.append(copy.deepcopy(result))
        (output/"raw-guests.json").write_text(
            json.dumps(executions, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
        return result

    a.capture_vm = capture_vm
    binary = output/"kernel.bin"
    if not args.reuse_kernel:
        binary = a.build_kernel(output=output, features=["network-rx-owner-probe"])
    snapshot = s.u.snapshot()
    old_wire, old_extra = s.wire, s.EXTRA
    s.wire, s.EXTRA = wire, MARKER
    try:
        result = s.guests(a, binary, output, "intx", failure=args.failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_extra
    s.n.require(s.u.snapshot() == snapshot, "source unchanged during RX guest acceptance")
    value = {"status": "designated_failure" if args.failure else "development_guest_passed",
             "source": snapshot, "result": result, "scope": "IPv4 unfragmented connected UDP only",
             "host_network_modified": False}
    receipt = output/"acceptance.json"
    receipt.write_text(json.dumps(value, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    s.n.require(json.loads(receipt.read_text(encoding="utf-8")) == value, "RX receipt roundtrip")
    print("RX_OWNER_ACCEPTANCE_OK boots="+str(len(result["runs"]))+" status="+value["status"], flush=True)


if __name__ == "__main__":
    main()
