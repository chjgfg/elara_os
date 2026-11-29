"""Reproducible exec milestone; all transient builds and VMs stay in target/."""
from __future__ import annotations
import argparse
import json
import re
import sys
import time
sys.dont_write_bytecode = True
import kernel_threads as threads
import acceptance as a

a.OUTPUT = a.ROOT / "target/user-runtime-multithread-exec"
a.OUTPUT.mkdir(parents=True, exist_ok=True)
MARKERS = ["MEXEC_FAILED_LOAD_KEEPS_SIBLINGS_OK", "MEXEC_LEADER_COMMIT_OK",
    "MEXEC_NONLEADER_COMMIT_OK", "MEXEC_REEXEC_CAPACITY_OK", "MEXEC_PARENT_CHILD_STATUS_OK"]


def negative():
    import negative as mutations
    source = a.snapshot()
    directory = a.OUTPUT / ("exec-negative-" + str(time.time_ns()))
    prefix = "user_runtime::tests::service_tests::exec_tests::"
    cases = [
        ("staging-oom", "user_runtime/process.rs", "e.staged.task == victim", "e.staged.task != e.staged.task",
            "pressure_on_hidden_staging_stops_its_owner_and_never_reclaims_a_remote_old_context", "staging OOM lost owning process"),
        ("scheduler-detach", "user_runtime/exec.rs",
            "(0..16).any(|cpu| self.current_on(cpu) == Some(transaction.pid))", "false",
            "exec_waits_for_scheduler_detach_and_backend_inactivity_before_cloexec_or_reclaim", "exec freed active scheduler context"),
        ("sibling-stop", "user_runtime/exec.rs",
            ".stop(t.task, StopReason::Cancelled)", ".state(t.task).map(|_| ())",
            "exec_waits_for_scheduler_detach_and_backend_inactivity_before_cloexec_or_reclaim", "assertion"),
        ("pin-preflight", "user_runtime/exec.rs",
            "self.memory.check_image_replacement(p.space, &proof)",
            "self.memory.check_image_replacement(p.space, &proof).or(Ok(()))",
            "failed_load_and_pinned_preflight_leave_both_threads_and_handles_untouched", "assertion"),
        ("caller-tid", "user_runtime/exec.rs", "tid: caller.tid,",
            "tid: if caller.tid.raw() > 0 { Tid::allocate().expect(\"id\") } else { caller.tid },",
            "nonleader_exec_keeps_tid_and_one_budget_without_reviving_the_retired_owner", "assertion"),
        ("staging-abort", "user_runtime/exec.rs",
            "self.discard_exec_image(transaction.staged)?;", "let _ = transaction.staged;",
            "group_exit_aborts_a_pending_exec_and_releases_its_private_staging_once", "assertion"),
        ("cloexec", "user_runtime/exec.rs",
            "h.is_some_and(|h| h.cloexec)", "h.is_some_and(|h| false && h.cloexec)",
            "exec_waits_for_scheduler_detach_and_backend_inactivity_before_cloexec_or_reclaim", "assertion"),
    ]
    result = {"source": source, "results": []}
    for name, path, old, new, test, marker in cases:
        root = directory/name
        mutations.copy_source(root)
        mutations.change(root, path, old, new)
        binary = root/"tests.exe"
        build = a.capture(["rustc", "--edition", "2021", "-D", "warnings", "--test",
            root/"src/user_runtime/harness.rs", "-o", binary])
        run = a.capture([binary, prefix+test, "--exact", "--nocapture"], expected=101, timeout=60)
        a.require(marker in run["stdout"] and "0 passed; 1 failed; 0 ignored" in run["stdout"], "wrong exec assertion: "+name)
        result["results"].append({"kind": "policy", "gate": name, "test": prefix+test,
            "mutation": {"path": path, "old": old, "new": new}, "build": build, "result": run})
        a.require(a.snapshot() == source, "production source changed")
        a.save(a.OUTPUT/"exec-negative.json", result)
    root = directory/"machine-image-context"
    mutations.copy_source(root)
    old = " || k.context_spaces[i] != Some(next.space)"
    mutations.change(root, "user_runtime/baremetal/main.rs", old, "")
    binary = a.build_kernel(candidate=root)
    run = a.baremetal(candidate=binary, failure="multithread exec probe")
    result["results"].append({"kind": "hardware", "gate": "machine-image-context",
        "mutation": {"path": "user_runtime/baremetal/main.rs", "old": old, "new": ""},
        "build": json.loads((root/"kernel-build.json").read_text(encoding="utf-8")), "result": run})
    a.require(a.snapshot() == source, "production source changed")
    a.save(a.OUTPUT/"exec-negative.json", result)
    print("MULTITHREAD_EXEC_NEGATIVE_OK", len(result["results"]), flush=True)


def report():
    a.require(not a.kernel_failed("MEXEC_FAILED_LOAD_KEEPS_SIBLINGS_OK\n")
        and a.kernel_failed("ok\nFAIL panicked at main.rs\n"), "kernel log classifier")
    source = a.snapshot()
    names = ["policy", "windows", "kernel-build", "baremetal", "baremetal-sse",
        "linux-build", "linux", "thread-negative", "exec-negative", "exceptions"]
    stages = {n: json.loads((a.OUTPUT/(n+".json")).read_text(encoding="utf-8")) for n in names}
    for name, stage in stages.items():
        a.require(stage["source"] == source, "stale source: "+name)
    tests = [stages["policy"]["result"], *stages["windows"]["results"], *stages["linux"]["results"]]
    a.require(all(t["failed"] == 0 and t["ignored"] == 0 and t["exit_code"] == 0 for t in tests), "test failures")
    windows = [t for r in stages["windows"]["results"] for t in r["test_names"]]
    linux = [t for r in stages["linux"]["results"] for t in r["test_names"]]
    a.require(windows == linux and len(set(windows)) == len(windows), "cross-platform test identity mismatch")
    vm = stages["linux"]
    a.require(vm["status"] == "passed" and vm["base_unchanged"] and vm["vm_exit"] == 0 and len(vm["boot_ids"]) == 1, "unclean Linux VM")
    builds = [stages["policy"]["no_std"], stages["windows"]["clippy"], stages["kernel-build"]["build"],
        stages["kernel-build"]["clippy"], stages["linux-build"]["clippy"]]
    a.require(all(b["exit_code"] == 0 for b in builds), "build/lint failure")
    for name in ["baremetal", "baremetal-sse"]:
        for run in [stages[name]["result"], stages[name]["reboot"]]:
            a.require(run["exit_code"] == 33 and re.findall(r"^PASS (\S+)", run["stdout"], re.M) == a.SCENARIOS, "incomplete hardware matrix")
            a.require(all(m in run["stdout"] for m in MARKERS), "missing exec probe")
    a.require(len(stages["thread-negative"]["results"]) == 12 and len(stages["exec-negative"]["results"]) == 8, "incomplete controls")
    probe = stages["exceptions"]
    a.require(probe["build"]["source"] == source and len(probe["results"]) == 2 and len(probe["negative"]) == 4, "incomplete exception matrix")
    result = {"schema": "elara.user-runtime.multithread-exec.v1", "date": "2026-11-29",
        "baseline_commit": "36b827b31dd0e339fb6ed0cb3af6eb45b574a26f", "source": source, "stages": stages,
        "scope": "Multi-thread exec milestone; the complete user-runtime module is still in progress.",
        "limits": ["After staging and preflight succeed, siblings are retired permanently. Commit waits for scheduler detach, all-CPU CR3 inactivity and no pins.",
            "The original task remains the unique budget, memory and I/O owner; the exec caller retains its own TaskKey and Tid.",
            "PT_INTERP/versioned symbols/IFUNC/constructors/dlopen, Shell pipelines/job control, signals/IPC and the remaining file environment are not claimed here.",
            "M:1 SDK scheduler and allocator metadata are not a concurrent pthread/libc implementation; old receipts only attest their original snapshots."]}
    target = a.ROOT/"docs/user-runtime-multithread-exec-acceptance-2026-11-29.json"
    a.save(target, result)
    a.require(a.snapshot() == source, "source changed during report")
    print("MULTITHREAD_EXEC_REPORT_OK", target, target.stat().st_size, a.digest(target), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["policy", "windows", "build-kernel", "baremetal", "baremetal-sse",
        "linux-build", "linux", "thread-negative", "negative", "exceptions", "report"])
    phase = parser.parse_args().phase
    if phase in ["negative", "report"]: globals()[phase]()
    elif phase == "policy": a.policy()
    elif phase == "windows": threads.windows()
    elif phase == "build-kernel": a.build_kernel()
    elif phase == "baremetal": a.baremetal()
    elif phase == "baremetal-sse": a.baremetal(cpu="qemu64")
    elif phase == "thread-negative": threads.negative()
    elif phase == "exceptions":
        import exceptions
        exceptions.execute(negative=True)
    else: a.linux(phase)
