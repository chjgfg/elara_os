"""Freeze extension evidence separately, preserving the original v1 receipt."""
from __future__ import annotations
import datetime
import json
import subprocess
import sys
sys.dont_write_bytecode = True
from acceptance import ROOT, OUTPUT, snapshot, save, require, digest
from extended import NAMES

FORMAL = ROOT / "docs/memory-extensions-acceptance-2026-11-29.json"

def execute():
    source = snapshot()
    phases = {name: json.loads((OUTPUT / (name + ".json")).read_text(encoding="utf-8")) for name in
              ["policy", "windows", "linux-build", "linux", "kernel-build", "extended-hardware", "negative"]}
    for name, phase in phases.items():
        require(phase["source"] == source, "mismatched extension source: " + name)
    windows, linux = phases["windows"], phases["linux"]
    require(windows["status"] == linux["status"] == "passed", "native regression incomplete")
    identities = lambda p: [n for r in p["results"] for n in r["test_names"]]
    names = identities(windows)
    require(names == identities(linux) and len(names) == len(set(names)), "native test identities differ/repeat")
    require(linux["vm_exit"] == 0 and linux["base_unchanged"] and len(linux["boot_ids"]) == 1, "Linux lifecycle incomplete")
    hardware = phases["extended-hardware"]
    require(hardware["status"] == "passed" and hardware["exit"] == 33 and hardware["scenarios"] == NAMES, "missing hardware scenarios")
    require(digest(ROOT / hardware["artifact"]["path"]) == hardware["artifact"]["sha256"], "kernel changed")
    require(digest(ROOT / hardware["disk"]["path"]) == hardware["disk"]["sha256"], "swap disk changed")
    require(any(m.get("event") == "DEVICE_DELETED" and m.get("data", {}).get("device") == "dimm0" for m in hardware["qmp_messages"]), "device eject proof missing")
    negative = phases["negative"]["results"]
    require(len(negative) == 26 and len({r["gate"] for r in negative}) == 26 and all(r["compiled"] for r in negative), "compiled negative gates incomplete")
    pure = phases["policy"]["result"]["test_names"]
    pure_memory = [n for n in pure if n.startswith("memory::")]
    native_memory = [n for n in names if n.startswith("memory::")]
    require(set(pure_memory).issubset(native_memory), "native crate omitted pure memory guards")
    for entry in source["files"]:
        entry["git_blob_oid"] = subprocess.check_output(["git", "hash-object", entry["path"]], cwd=ROOT, text=True).strip()
    report = {"schema": "elara-memory-extensions-acceptance-v2", "status": "passed",
              "recorded_at": datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).isoformat(),
              "baseline": "8f1e1fcd55e25547bded7eb55ce4cc80e9954077", "source": source,
              "scope": {"kernel": "real two-CPU/two-node x86-64; AP INIT/SIPI/xAPIC; acknowledged remote CR3 reloads; NUMA migration/interleave; explicit 2MiB PDE/demotion; QMP DIMM add/drain/eject; ATA swap/flush/PF restore; same physical pool",
                        "host": "explicit OpenFile FileBackend and bounded FileSwap; real Windows/Linux filesystem roundtrip",
                        "bounds": {"topology_nodes": 8, "cpus": 16, "firmware_exclusions": 128, "hardware_frame_metadata": 32768, "initial_ram_bytes": 67108864, "tested_dimm_bytes": 16777216, "user_window_bytes": 8388608, "hardware_swap_slots": 16},
                        "excluded": ["physical-NUMA performance certification", "full SMP user task scheduler/AP Ring3 stacks", "CPU hotplug", "transparent huge-page promotion", "full ACPI AML/SCI interpreter", "reboot swap recovery or CPU/device S4 hibernation", "host transparent mmap", "ELF loader/syscall ABI", "merged task-runtime and memory boot images"]},
              "summary": {"pure_memory_tests": len(pure_memory), "shared_scheduler_tests": len(pure) - len(pure_memory), "native_memory_tests_per_platform": len(native_memory), "native_regression_per_platform": len(names), "hardware_scenarios": len(NAMES), "negative_gates": len(negative)},
              "evidence": phases}
    save(FORMAL, report)
    require(json.loads(FORMAL.read_text(encoding="utf-8")) == report and snapshot()["sha256"] == source["sha256"], "formal roundtrip/source mismatch")
    print("MEMORY_EXTENSIONS_FORMAL_OK", json.dumps(report["summary"]), "files", source["count"], "sha256", source["sha256"], flush=True)

if __name__ == "__main__":
    execute()
