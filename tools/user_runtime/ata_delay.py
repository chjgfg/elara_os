"""Hold a real ATA cache flush for six seconds; prove its distinct deadline."""
from __future__ import annotations
import json
import shutil
import socket
import threading
import time
import acceptance as a
import negative


def run(command, disk, binary, expected):
    args = list(command)
    at = args.index("-chardev")
    del args[at:at + 2]
    args[args.index("-drive") + 1] = f"file=blkdebug::{disk.as_posix()},format=raw,if=ide,index=0,id=ata0,cache=writeback"
    args[args.index("-kernel") + 1] = str(binary)
    if expected == 0:
        # A debug-exit while blkdebug holds I/O deadlocks QEMU's exit drain.
        # Let the panic halt in the guest, release I/O, then quit via QMP.
        device = args.index("isa-debug-exit,iobase=0xf4,iosize=0x04")
        del args[device - 1:device + 1]
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    args += ["-S", "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off"]
    evidence = {"delay_seconds": 6, "break_hit": False, "commands": []}
    errors = []
    issued = threading.Event()
    failed = threading.Event()

    def observe(line):
        if line.strip() == "ATA_FLUSH_ISSUED":
            issued.set()
        if "SDK allocation/thread/cancel/data probe" in line:
            failed.set()

    def controller():
        try:
            deadline = time.monotonic() + 30
            while True:
                try:
                    connection = socket.create_connection(("127.0.0.1", port), timeout=2)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            with connection, connection.makefile("rwb", buffering=0) as stream:
                connection.settimeout(30)
                a.require("QMP" in json.loads(stream.readline()), "QMP greeting missing")

                def qmp(execute, arguments):
                    identity = len(evidence["commands"])
                    evidence["commands"].append({"execute": execute, "arguments": arguments})
                    stream.write(json.dumps({"execute": execute, "arguments": arguments, "id": identity}).encode() + bytes([10]))
                    print("ATA_QMP", execute, arguments, flush=True)
                    while True:
                        line = stream.readline()
                        if not line:
                            raise EOFError("QMP closed")
                        response = json.loads(line)
                        if response.get("id") == identity:
                            a.require("error" not in response, "QMP error: " + str(response))
                            return response["return"]

                def hmp(command):
                    result = qmp("human-monitor-command", {"command-line": command})
                    a.require(result == "", "unexpected qemu-io response: " + repr(result))

                qmp("qmp_capabilities", {})
                hmp('qemu-io ata0 "break flush_to_disk held"')
                qmp("cont", {})
                a.require(issued.wait(timeout=30), "guest did not issue its first flush")
                hmp('qemu-io ata0 "wait_break held"')
                evidence["break_hit"] = True
                began = time.monotonic()
                print("ATA_FLUSH_HELD seconds=6", flush=True)
                time.sleep(evidence["delay_seconds"])
                evidence["held_seconds"] = time.monotonic() - began
                hmp('qemu-io ata0 "resume held"')
                evidence["resumed"] = True
                if expected == 0:
                    a.require(failed.wait(timeout=30), "short deadline did not reach its business assertion")
                    evidence["guest_assertion_observed"] = True
                    qmp("quit", {})
        except Exception as error:
            errors.append(repr(error))
            print("ATA_DELAY_CONTROLLER_ERROR", repr(error), flush=True)

    worker = threading.Thread(target=controller, daemon=True)
    worker.start()
    try:
        result = a.capture_vm(args, expected=expected, on_line=observe)
    finally:
        worker.join(timeout=35)
    a.require(not worker.is_alive() and not errors, "ATA delay controller failed: " + str(errors))
    a.require(evidence["break_hit"] and evidence.get("held_seconds", 0) >= 6, "flush delay not injected")
    return {"result": result, "injection": evidence}


def execute():
    source = a.snapshot()
    stage = json.loads((a.OUTPUT / "baremetal.json").read_text(encoding="utf-8"))
    a.require(stage["source"] == source, "stale production hardware stage")
    original = a.OUTPUT / "swap.raw"
    original_digest = a.digest(original)
    directory = a.OUTPUT / ("ata-delay-" + str(time.time_ns()))
    directory.mkdir()
    positive_disk = directory / "positive.raw"
    shutil.copy2(original, positive_disk)
    kernel = a.ROOT / json.loads((a.OUTPUT / "kernel-build.json").read_text(encoding="utf-8"))["artifact"]["path"]
    positive = run(stage["result"]["command"], positive_disk, kernel, 33)
    output = positive["result"]["stdout"]
    a.require("ATA_ERROR" not in output and "USER_ACCEPTANCE_OK" in output and not a.kernel_failed(output), "delayed flush did not complete cleanly")
    a.require([line.split()[1] for line in output.splitlines() if line.startswith("PASS ")] == a.SCENARIOS, "delayed flush scenario coverage differs")
    a.require(positive["injection"].get("resumed"), "flush completed without release")

    control = directory / "five-second-control"
    negative.copy_source(control)
    negative.change(control, "memory/baremetal/disk.rs", "Phase::Flush => (false, false, FLUSH_MS)", "Phase::Flush => (false, false, COMMAND_MS)")
    control_kernel = a.build_kernel(candidate=control)
    control_disk = directory / "control.raw"
    shutil.copy2(original, control_disk)
    rejected = run(stage["result"]["command"], control_disk, control_kernel, 0)
    output = rejected["result"]["stdout"]
    a.require(all(marker in output for marker in ["ATA_ERROR timeout", "phase=Flush", "budget_ms=5000", "SDK allocation/thread/cancel/data probe"]), "short flush control missed its business assertion")
    a.require("USER_ACCEPTANCE_OK" not in output and rejected["injection"].get("guest_assertion_observed"), "short deadline was not rejected")
    a.require(a.snapshot() == source and a.digest(original) == original_digest, "delay probe mutated production source or disk")
    a.save(a.OUTPUT / "ata-delay.json", {"source": source, "positive": positive, "control": rejected, "control_build": json.loads((control / "kernel-build.json").read_text(encoding="utf-8")), "control_kernel_sha256": a.digest(control_kernel), "production_disk_unchanged": True})
    print("ATA_FLUSH_DELAY_ACCEPTANCE_OK delayed=6s flush_budget=15s control_budget=5s", flush=True)
