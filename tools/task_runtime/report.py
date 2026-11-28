"""Import, cross-check and export the final runtime milestone receipt."""
from __future__ import annotations

import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from acceptance import ROOT, OUTPUT, snapshot, save, require, digest


def execute():
    current = snapshot()
    reports = {}
    for name in ("policy-latest", "windows-latest", "kernel-build", "baremetal-latest", "negative-latest", "linux-check", "linux-build", "linux-latest"):
        path = OUTPUT / (name + ".json")
        report = json.loads(path.read_text(encoding="utf-8"))
        require(report["source"] == current, "stale source in " + name)
        report.pop("source")
        reports[name] = report
    windows, linux = reports["windows-latest"], reports["linux-latest"]
    for report in (windows, linux):
        require(report["status"] == "passed" and report["failed"] == report["ignored"] == 0, "host acceptance incomplete")
        identities = [(r["target"], n) for r in report["results"] for n in r["test_names"]]
        require(len(identities) == len(set(identities)) == report["passed"], "host test count mismatch")
    require(linux["base_unchanged"] and len(linux["boot_ids"]) == 1, "Linux VM provenance incomplete")
    require(reports["linux-check"]["result"]["exit_code"] == 0, "Linux Clippy incomplete")
    require(reports["kernel-build"]["clippy"]["exit_code"] == 0, "kernel Clippy incomplete")
    hardware = reports["baremetal-latest"]["results"]
    require(len(hardware) == 10 and all(r["exit_code"] == 33 for r in hardware), "hardware scenarios incomplete")
    negative = reports["negative-latest"]["results"]
    require(len(negative) == 21 and all(r["compiled"] and r["exit_code"] == (35 if r["kind"] == "hardware" else 101) for r in negative), "negative controls incomplete")
    require(sum(r["kind"] == "hardware" for r in negative) == 15, "hardware control count mismatch")
    require(reports["policy-latest"]["result"]["passed"] == 37, "policy coverage incomplete")
    for item in current["files"]:
        data = (ROOT / item["path"]).read_bytes().replace(b"\r\n", b"\n")
        import hashlib
        item["lf_bytes"] = len(data)
        item["lf_sha256"] = hashlib.sha256(data).hexdigest()
    receipt = {
        "schema": "elara.task-runtime-kernel.acceptance.v1", "date": "2026-11-29", "status": "passed",
        "source": current, "reports": reports,
        "coverage": [
            {"item": "preemption-and-realtime", "evidence": ["preemption", "realtime", "realtime_inheritance"]},
            {"item": "hardware-timer-and-wheel", "evidence": ["wheel"]},
            {"item": "priority-inheritance", "evidence": ["inheritance", "realtime_inheritance"]},
            {"item": "physical-budget-and-jetsam", "evidence": ["memory", "memory_lifecycle"]},
            {"item": "kernel-io-shaping", "evidence": ["io", "io_global", "io_failure"]},
            {"item": "native-linux-vm", "passed": linux["passed"], "failed": 0, "ignored": 0},
        ],
        "limits": ["single CPU; trusted integer kernel tasks", "no userspace isolation, SMP or FPU/SIMD context", "managed physical pool 256 x 4096 bytes; static kernel stacks and remaining RAM reserved", "host Shell remains cooperative; not booted inside the kernel", "QEMU timing is not production WCET/interrupt-latency certification", "affected-area regression, not a new complete filesystem sweep"],
        "revisions": [
            "IRQ accounting and dispatch separated to avoid double rotation",
            "cli/sti preserve compiler memory barriers; nomem removed from ISR critical sections",
            "QEMU runner permits debug-exit shutdown; no-shutdown removed",
            "boot command parses the final token, not digits in image paths",
            "ATA selects master before readiness polling; waits for the correct DRQ phase and permits latched ERR before a new command",
            "blkdebug pwritev event verified by actual EIO; unsuccessful write_aio attempt not counted",
            "libtest multiline logs parsed from test starts plus a successful complete summary; first Linux coverage-parser failure not counted",
            "TaskKey/Frame/IoPermit/TimerId carry non-reused instance namespaces",
            "RT execution and inherited blocking have separate bounded counters",
            "physical pool registered at task spawn and reclaimed only after stopped context is off CPU",
        ],
    }
    destination = ROOT / "docs/task-runtime-kernel-acceptance-2026-11-29.json"
    save(destination, receipt)
    reread = json.loads(destination.read_text(encoding="utf-8"))
    require(json.loads(json.dumps(reread, ensure_ascii=False)) == receipt, "receipt re-import failed")
    print("FINAL_RUNTIME_RECEIPT_OK", destination, destination.stat().st_size, digest(destination), flush=True)


if __name__ == "__main__":
    execute()
