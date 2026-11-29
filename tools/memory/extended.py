"""Two-CPU NUMA, real DIMM hotplug and ATA swap hardware acceptance."""
from __future__ import annotations
import argparse
import json
import re
import socket
import struct
import subprocess
import threading
import time
import sys
sys.dont_write_bytecode = True
import acceptance as a

NAMES = a.SCENARIOS + ["smp_heap", "smp_tlb_migration", "smp_active_reclaim", "numa_interleave", "huge_2m_split_wp", "compression_before_swap", "ata_swap_fault_restore", "dimm_hot_add", "dimm_drain_eject"]

def execute(debug=False, candidate=None, failure=None):
    source = a.snapshot()
    manifest = json.loads((a.OUTPUT / "kernel-build.json").read_text(encoding="utf-8"))
    a.require(manifest["source"] == source, "kernel source mismatch")
    a.require(a.digest(a.ROOT / manifest["artifact"]["path"]) == manifest["artifact"]["sha256"], "kernel artifact mismatch")
    if candidate is not None:
        candidate = candidate.resolve()
        a.require(candidate.is_relative_to(a.OUTPUT), "mutation artifact outside target/memory")
        manifest = {"source": source, "artifact": {"path": candidate.relative_to(a.ROOT).as_posix(), "sha256": a.digest(candidate)}}
    disk = a.OUTPUT / "extended-swap.raw" if candidate is None else candidate.parent / "swap.raw"
    with disk.open("wb") as f:
        f.truncate(16 * 1024 * 1024)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    args = [str(a.QEMU), "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "64M,slots=2,maxmem=128M",
            "-object", "memory-backend-ram,id=mem0,size=32M", "-object", "memory-backend-ram,id=mem1,size=32M",
            "-numa", "node,nodeid=0,cpus=0,memdev=mem0", "-numa", "node,nodeid=1,cpus=1,memdev=mem1",
            "-numa", "dist,src=0,dst=1,val=21", "-object", "memory-backend-ram,id=hotmem,size=16M",
            "-drive", "file=" + str(disk) + ",format=raw,if=ide,index=0,cache=writeback",
            "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-net", "none",
            "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-S", "-kernel", str(a.ROOT / manifest["artifact"]["path"])]
    if debug:
        args += ["-d", "int,cpu_reset,guest_errors", "-D", str(a.OUTPUT / "extended-cpu.log")]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    started = time.monotonic()
    p = subprocess.Popen(args, cwd=a.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    watchdog = threading.Timer(180, p.kill)
    watchdog.start()
    lines, messages, commands = [], [], []
    try:
        for _ in range(200):
            try:
                q = socket.create_connection(("127.0.0.1", port), timeout=2)
                break
            except OSError:
                if p.poll() is not None:
                    print(p.stdout.read(), flush=True)
                a.require(p.poll() is None, "QEMU failed before QMP startup")
                time.sleep(0.05)
        else:
            raise RuntimeError("QMP connection timeout")
        q.settimeout(10)
        stream = q.makefile("rwb", buffering=0)
        def receive():
            raw = stream.readline()
            if not raw:
                return None
            item = json.loads(raw)
            messages.append(item)
            return item
        def command(name, arguments=None):
            payload = {"execute": name}
            if arguments is not None:
                payload["arguments"] = arguments
            commands.append(payload)
            stream.write((json.dumps(payload) + "\n").encode())
            while True:
                result = receive()
                a.require(result is not None and "error" not in result, "QMP command failed: " + repr(result))
                if "return" in result:
                    return result["return"]
        a.require("QMP" in receive(), "QMP greeting missing")
        command("qmp_capabilities")
        command("cont")
        for line in p.stdout:
            print(line, end="", flush=True)
            lines.append(line)
            if line.strip() == "READY_HOTADD":
                command("device_add", {"driver": "pc-dimm", "id": "dimm0", "memdev": "hotmem", "node": 1, "addr": 0x100000000})
            elif line.strip() == "READY_HOTREMOVE":
                command("device_del", {"id": "dimm0"})
            elif line.strip() == "READY_HOTEJECT_ACK":
                for _ in range(100):
                    devices = command("query-memory-devices")
                    if not devices:
                        break
                    time.sleep(0.01)
                a.require(not devices, "QEMU still owns the DIMM")
                a.require(any(m.get("event") == "DEVICE_DELETED" and m.get("data", {}).get("device") == "dimm0" for m in messages), "DEVICE_DELETED missing")
                p.stdin.write("o")
                p.stdin.flush()
        code = p.wait(timeout=10)
        while True:
            try:
                if receive() is None:
                    break
            except (OSError, ValueError):
                break
        stream.close()
        q.close()
    finally:
        watchdog.cancel()
        if p.poll() is None:
            p.kill()
            p.wait()
    output = "".join(lines)
    report = {"source": source, "artifact": manifest["artifact"], "args": args, "exit": code,
              "seconds": round(time.monotonic() - started, 3), "stdout": output, "qmp_commands": commands, "qmp_messages": messages}
    a.save((a.OUTPUT / "extended-hardware-attempt.json") if candidate is None else candidate.parent / "hardware-attempt.json", report)
    if failure is not None:
        a.require(code == 35 and "FAIL panicked at" in output and failure in output, "hardware negative missed its business assertion")
        a.require(a.snapshot() == source, "negative mutated production")
        return report
    a.require(code == 33, f"hardware exit {code}")
    names = re.findall(r"^PASS (\S+) faults=\d+$", output, re.MULTILINE)
    a.require(names == NAMES and f"ELARA_MEMORY_ACCEPTANCE_OK scenarios={len(NAMES)}" in output and "FAIL" not in output, "hardware scenarios mismatch")
    a.require("SMP_ONLINE cpus=2" in output and "ACPI_NUMA mask=3 cpus=2" in output, "hardware topology missing")
    a.require(any(m.get("event") == "DEVICE_DELETED" and m.get("data", {}).get("device") == "dimm0" for m in messages), "guest DIMM eject not acknowledged by QEMU")
    raw = disk.read_bytes()
    a.require(raw[16 * 512:16 * 512 + 8] == b"ELSWAP01", "on-disk swap commit missing")
    expected = b"".join(struct.pack("<Q", (i * 0x123456789 + 0x987654321) & ((1 << 64) - 1)) for i in range(512))
    a.require(raw[17 * 512:25 * 512] == expected, "real disk page bytes mismatch")
    a.require(a.snapshot() == source, "source changed during hardware acceptance")
    report.update(status="passed", scenarios=names, disk={"path": disk.relative_to(a.ROOT).as_posix(), "sha256": a.digest(disk), "page_bytes_verified": 4096})
    a.save(a.OUTPUT / "extended-hardware.json", report)
    print("MEMORY_EXTENDED_HARDWARE_OK", len(names), flush=True)
    return report

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug", action="store_true")
    execute(parser.parse_args().debug)
