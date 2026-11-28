"""Necessary-gate controls: mutate build fixtures, never production source or assertions."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from acceptance import ROOT, OUTPUT, QEMU, ZIG, snapshot, save, run, digest, require, disk_args


def execute():
    before = snapshot()
    cases = [
        ("preemption", "baremetal/main.rs", "k.stacks[key.slot()]\n", "stack\n", 0, "non-yielding task was not preempted"),
        ("budget", "policy/preempt.rs", "if charged.remaining == 0 {", "if charged.remaining == u64::MAX {", 1, "BudgetExceeded"),
        ("inheritance", "policy/preempt.rs", "if donor.rank < t.rank {", "if false {", 2, "PI chain did not complete"),
        ("wheel", "baremetal/main.rs", "k.wheel.advance(k.scheduler.now())", "k.wheel.advance(0)", 3, "timer wheel did not wake sleeping task"),
        ("memory-quota", "policy/memory.rs", "if client.pages >= client.limit.pages {", "if false {", 4, "Quota"),
        ("memory-reserve", "policy/memory.rs", "if free == 0 || (!client.limit.protected && free <= self.reserve) {", "if false {", 4, "Reserved"),
        ("reclaim-stopped-proof", "baremetal/main.rs", "scheduler.stop(low, StopReason::OutOfMemory).unwrap();", "let _ = low;", 4, "Busy"),
        ("memory-zero-on-reuse", "baremetal/main.rs", "machine::zero_page(frame.address());\n    machine::check_page(frame.address(), 0);\n    assert_eq!(pool.allocate(high)", "machine::check_page(frame.address(), 0);\n    assert_eq!(pool.allocate(high)", 4, "left: 165"),
        ("io-task", "policy/bandwidth.rs", "client.bucket.tokens -= bytes;", "client.bucket.tokens -= 0;", 5, "IO bypassed per-task shaping"),
        ("io-global", "policy/bandwidth.rs", "global.tokens -= bytes;", "global.tokens -= 0;", 6, "IO bypassed global shaping"),
        ("spawn-physical-budget", "baremetal/main.rs", "k.workspaces[key.slot()] = Some(k.allocate(key).unwrap());", "k.workspaces[key.slot()] = None;", 0, "task has no managed memory"),
        ("lifecycle-reclaim", "baremetal/main.rs", "self.retired_pages += self.memory.reclaim(proof).unwrap();", "let _ = proof;", 7, "stopped victim pages not reclaimed"),
        ("blocking-wcet", "policy/preempt.rs", "if sponsor == key {", "if true {", 8, "lock blocking consumed own WCET"),
        ("failed-transfer-progress", "baremetal/main.rs", "permit.finish(failure.transferred);", "permit.finish(0);", 9, "failed transfer progress lost"),
        ("slot-reuse-retirement", "baremetal/main.rs", "k.retired[key.slot()] = false;", "let _ = key;", 7, "reused task slot leaked physical pages"),
    ]
    directory = OUTPUT / "negative" / f"{before['sha256'][:12]}-{time.time_ns()}"
    directory.mkdir(parents=True, exist_ok=False)
    results = []
    for name, file, old, new, scenario, marker in cases:
        candidate = directory / name
        for folder in ("baremetal", "policy"):
            source = ROOT / "src/task_runtime" / folder
            destination = candidate / folder
            destination.mkdir(parents=True, exist_ok=False)
            for path in source.iterdir():
                if path.is_file() and path.suffix in (".rs", ".S", ".ld", ".toml", ".lock"):
                    shutil.copyfile(path, destination / path.name)
        path = candidate / file
        original = path.read_text(encoding="utf-8")
        require(original.count(old) == 1, f"ambiguous or missing gate: {name}")
        path.write_text(original.replace(old, new), encoding="utf-8")
        print("NEGATIVE_GATE", name, flush=True)
        env = os.environ.copy()
        env["CARGO_INCREMENTAL"] = "0"
        env["RUSTFLAGS"] = "-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T" + (candidate / "baremetal/link.ld").as_posix()
        build = directory / "build"
        run(["cargo", "build", "--offline", "--locked", "--manifest-path", candidate / "baremetal/Cargo.toml", "--target", "x86_64-unknown-none", "--target-dir", build, "--release"], env=env)
        image = candidate / "kernel.bin"
        run([ZIG, "objcopy", "-O", "binary", build / "x86_64-unknown-none/release/elara-runtime-kernel", image])
        disk = candidate / "disk.img"
        disk.write_bytes(bytes(2 * 1024 * 1024))
        args = [QEMU, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "1", "-m", "64", "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-net", "none",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", image, "-append", str(scenario)]
        args += disk_args(scenario, disk)
        child = subprocess.Popen([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=ROOT,
                                 creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        try:
            output = child.communicate(timeout=30)[0].decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            child.kill()
            output = child.communicate()[0].decode("utf-8", errors="replace")
            print(output, end="", flush=True)
            raise RuntimeError(f"negative did not reach its business assertion: {name}") from None
        print(output, end="", flush=True)
        require(child.returncode == 35 and marker in output and "FAIL kernel panic" in output,
                f"negative was not an assertion failure: {name} ({child.returncode})")
        require(snapshot() == before, "negative modified production source")
        results.append({"kind": "hardware", "gate": name, "compiled": True, "exit_code": child.returncode, "expected_assertion": marker, "stdout": output,
                        "mutation": {"path": file, "old": old, "new": new}, "image_sha256": digest(image)})
        save(OUTPUT / "negative-latest.json", {"source": before, "results": results})
    print("NEGATIVE_HARDWARE_GATES_OK", len(results), flush=True)
    policy_cases = [
        ("scheduler-namespace", "preempt.rs", "namespace: self.namespace,", "namespace: 0,", "foreign_scheduler_keys_and_stop_proofs_are_rejected"),
        ("frame-namespace", "memory.rs", "frame.namespace != self.namespace", "false", "foreign_pool_frame_cannot_release_matching_slot_generation_and_owner"),
        ("permit-namespace", "bandwidth.rs", "permit.namespace != self.namespace", "false", "foreign_shaper_permit_cannot_complete_matching_sequence_and_owner"),
        ("timer-namespace", "wheel.rs", "e.id == id", "e.id.1 == id.1", "foreign_timer_id_does_not_cancel_same_sequence"),
        ("blocking-accounting", "preempt.rs", "if sponsor == key {", "if true {", "blocking_donation_preserves_own_wcet_and_resets_next_period"),
        ("blocking-enforcement", "preempt.rs", "if charged.blocking_remaining == 0 {", "if charged.blocking_remaining == u64::MAX {", "zero_blocking_contract_cannot_spend_unbounded_inherited_time"),
    ]
    for name, file, old, new, test in policy_cases:
        candidate = directory / name
        shutil.copytree(ROOT / "src/task_runtime/policy", candidate)
        path = candidate / file
        original = path.read_text(encoding="utf-8")
        require(original.count(old) == 1, "ambiguous policy gate: " + name)
        path.write_text(original.replace(old, new), encoding="utf-8")
        binary = candidate / "tests.exe"
        run(["rustc", "--edition", "2021", "--test", candidate / "mod.rs", "-o", binary])
        command = [str(binary), "tests::" + test, "--exact", "--nocapture"]
        child = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        output = child.stdout.decode("utf-8", errors="replace")
        print(output, end="", flush=True)
        require(child.returncode == 101 and "0 passed; 1 failed; 0 ignored" in output and "panicked at" in output,
                "policy negative did not hit its business assertion: " + name)
        require(snapshot() == before, "policy negative modified production source")
        results.append({"kind": "policy", "gate": name, "compiled": True, "exit_code": child.returncode,
                        "test": test, "stdout": output, "mutation": {"path": file, "old": old, "new": new}, "binary_sha256": digest(binary)})
        save(OUTPUT / "negative-latest.json", {"source": before, "results": results})
    print("NEGATIVE_ALL_GATES_OK", len(results), flush=True)
