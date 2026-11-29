"""Kernel-thread milestone checks; generated sources, disks and logs stay in target/."""
from __future__ import annotations
import argparse
import json
import re
import sys
import time
sys.dont_write_bytecode = True
import acceptance as a

a.OUTPUT = a.ROOT / "target/user-runtime-kernel-threads"
a.OUTPUT.mkdir(parents=True, exist_ok=True)


def windows():
    source = a.snapshot()
    result = {"source": source, "clippy": a.capture([
        "cargo", "clippy", "--offline", "--locked", "--all-targets", "--", "-D", "warnings"]),
        "results": [a.test(["cargo", "test", "--offline", "--locked", "--lib", selected,
            "--", "--test-threads=1", "--nocapture"]) for selected in a.FILTERS]}
    a.require(a.snapshot() == source, "source changed during Windows tests")
    a.save(a.OUTPUT / "windows.json", result)
    print("KERNEL_THREAD_WINDOWS_OK", sum(r["passed"] for r in result["results"]), flush=True)


def negative():
    import negative as mutations
    source = a.snapshot()
    directory = a.OUTPUT / ("negative-" + str(time.time_ns()))
    cases = [
        ("late-trap-stop", "user_runtime/threads.rs", "Ok(TrapDisposition::Reschedule)", "Ok(TrapDisposition::Handle)", "user_runtime::tests::thread_tests::a_remote_stop_turns_late_syscall_and_fault_traps_into_detach_only", "assertion"),
        ("execution-owner", "task_runtime/policy/preempt.rs", "self.task_mut(key)?.execution_owner = Some(owner);", "self.task_mut(key)?.execution_owner = None;", "user_runtime::tests::thread_tests::reserved_threads_on_two_cpus_spend_one_execution_budget_and_stop_as_one_group", "assertion"),
        ("remote-detach", "task_runtime/policy/preempt.rs", "self.current.contains(&Some(key))", "false", "user_runtime::tests::thread_tests::thread_join_waits_for_actual_remote_detach_and_consumes_status_once", "remote context still owns the stack"),
        ("shared-io", "task_runtime/policy/bandwidth.rs", "client.bucket.tokens -= bytes;", "client.bucket.tokens -= 0;", "user_runtime::tests::thread_tests::siblings_share_capability_revocation_and_the_original_io_bucket", "assertion"),
        ("shared-close", "user_runtime/syscall.rs", ".handles[at] = None;", ".handles[at] = p.handles[at];", "user_runtime::tests::thread_tests::siblings_share_capability_revocation_and_the_original_io_bucket", "assertion"),
        ("private-tls", "user_runtime/process.rs", "thread.tls = address;", "thread.tls = 0;", "user_runtime::tests::thread_tests::same_process_threads_are_selected_on_two_cpus_with_one_space_and_private_tls", "assertion"),
        ("join-claim", "user_runtime/threads.rs", "self.abandon_join(target);", "", "user_runtime::tests::thread_tests::cancelling_a_joiner_releases_its_claim_without_waking_or_reaping_the_target", "assertion"),
        ("group-stop-proof", "task_runtime/policy/preempt.rs", "self.context_stopped(t.key)?;", "let _ = t.key;", "runtime_policy::tests::retired_initial_context_keeps_the_single_budget_until_last_member_stops", "assertion"),
        ("join-cycle", "user_runtime/threads.rs", "if next == caller.tid {", "if false {", "user_runtime::tests::thread_tests::join_cycles_competing_joiners_and_foreign_processes_are_rejected", "assertion"),
        ("executable-entry", "user_runtime/threads.rs", "(start.entry, 1, Access::Execute)", "(start.entry, 1, Access::Read)", "user_runtime::tests::thread_tests::rejected_start_and_full_table_do_not_create_spaces_or_bypass_group_capacity", "assertion"),
    ]
    result = {"source": source, "results": []}
    for name, path, old, new, test, marker in cases:
        root = directory/name
        mutations.copy_source(root)
        mutations.change(root, path, old, new)
        binary = root/"tests.exe"
        build = a.capture(["rustc", "--edition", "2021", "-D", "warnings", "--test", root/"src/user_runtime/harness.rs", "-o", binary])
        run = a.capture([binary, test, "--exact", "--nocapture"], expected=101, timeout=60)
        a.require(marker in run["stdout"] and "0 passed; 1 failed; 0 ignored" in run["stdout"], "wrong assertion: " + name)
        result["results"].append({"kind": "policy", "gate": name, "test": test,
            "mutation": {"path": path, "old": old, "new": new}, "build": build, "result": run})
        a.require(a.snapshot() == source, "production source changed")
        a.save(a.OUTPUT/"thread-negative.json", result)
    hardware = [
        ("thread-tls-context", "c.fs = boot.tls;", "c.fs = if boot.argument != 0 { 0 } else { boot.tls };"),
        ("thread-irq-rotation", "if vector == 32 || vector == 240 {\n        k.ticks[i] += 1;", "if vector == 32 || vector == 240 {\n        if k.thread_probe { return resume(context as *mut Context as usize); }\n        k.ticks[i] += 1;"),
    ]
    for name, old, new in hardware:
        root = directory/name
        mutations.copy_source(root)
        mutations.change(root, "user_runtime/baremetal/main.rs", old, new)
        binary = a.build_kernel(candidate=root)
        run = a.baremetal(candidate=binary, failure="kernel scheduled thread probe")
        result["results"].append({"kind": "hardware", "gate": name,
            "mutation": {"path": "user_runtime/baremetal/main.rs", "old": old, "new": new},
            "build": json.loads((root/"kernel-build.json").read_text(encoding="utf-8")), "result": run})
        a.require(a.snapshot() == source, "production source changed")
        a.save(a.OUTPUT/"thread-negative.json", result)
    print("KERNEL_THREAD_NEGATIVE_OK", len(result["results"]), flush=True)


def report():
    source = a.snapshot()
    names = ["policy", "windows", "kernel-build", "baremetal", "baremetal-sse", "linux-build", "linux", "thread-negative", "exceptions"]
    stages = {name: json.loads((a.OUTPUT/(name+".json")).read_text(encoding="utf-8")) for name in names}
    for name, stage in stages.items():
        a.require(stage["source"] == source, "stale source: " + name)
    positives = [stages["policy"]["result"], *stages["windows"]["results"]]
    a.require(all(r["failed"] == 0 and r["ignored"] == 0 for r in positives), "failed or ignored tests")
    linux=stages["linux"]
    a.require(linux["status"]=="passed" and linux["base_unchanged"] and linux["vm_exit"]==0
        and len(linux["boot_ids"])==1,"Linux VM did not complete cleanly")
    a.require(all(r["failed"]==0 and r["ignored"]==0 for r in linux["results"]),"Linux failures")
    win_names=[n for r in stages["windows"]["results"] for n in r["test_names"]]
    linux_names=[n for r in linux["results"] for n in r["test_names"]]
    a.require(win_names==linux_names and len(set(win_names))==len(win_names),"Windows/Linux test identity mismatch")
    a.require(stages["windows"]["clippy"]["exit_code"]==0
        and stages["linux-build"]["clippy"]["exit_code"]==0
        and stages["kernel-build"]["build"]["exit_code"]==0
        and stages["kernel-build"]["clippy"]["exit_code"]==0,"build/lint failure")
    probe=stages["exceptions"]
    a.require(len(probe["results"])==2 and len(probe["negative"])==4,"exception matrix incomplete")
    a.require(probe["build"]["source"]==source,"exception build source mismatch")
    for name in ["baremetal", "baremetal-sse"]:
        for run in [stages[name]["result"], stages[name]["reboot"]]:
            a.require(run["exit_code"] == 33 and re.findall(r"^PASS (\S+)", run["stdout"], re.M) == a.SCENARIOS, "incomplete hardware matrix")
            for marker in ["KTHREAD_CPU_TLS_FP_OK", "KTHREAD_INDEPENDENT_SLEEP_OK", "KTHREAD_CAPACITY_CANCEL_JOIN_OK", "KTHREAD_GROUP_EXIT_OK"]:
                a.require(marker in run["stdout"], "missing " + marker)
    a.require(len(stages["thread-negative"]["results"]) == 12, "incomplete negative matrix")
    result = {"schema": "elara.user-runtime.kernel-threads.v1", "date": "2026-11-29",
        "source": source, "baseline_commit": "3ef1dac31e463496c6aa9a04ced6d8199cbeaf8a", "stages": stages,
        "limits": ["Raw kernel-thread stacks/TLS are supplied by the caller; join waits for remote CPU detachment before the caller may unmap them.",
            "The existing M:1 SDK scheduler is separate and must not be used concurrently by several kernel threads.",
            "exec with additional unjoined contexts returns Busy. This milestone does not claim POSIX threads, complete signal/IPC support or the remaining linker/Shell/VFS extensions.",
            "Earlier receipts remain unchanged. The exceptions stage separately reruns Bochs single-core #XM/#AC against this thread snapshot; it does not claim dual-core Bochs support."]}
    target = a.ROOT/"docs/user-runtime-kernel-threads-acceptance-2026-11-29.json"
    a.save(target, result)
    a.require(a.snapshot() == source, "source changed during report")
    print("KERNEL_THREAD_REPORT_OK", target, target.stat().st_size, a.digest(target), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["policy", "windows", "build-kernel", "baremetal", "baremetal-sse", "linux-build", "linux", "negative", "exceptions", "report"])
    phase = parser.parse_args().phase
    if phase in ["windows", "negative", "report"]: globals()[phase]()
    elif phase == "policy": a.policy()
    elif phase == "build-kernel": a.build_kernel()
    elif phase == "baremetal": a.baremetal()
    elif phase == "baremetal-sse": a.baremetal(cpu="qemu64")
    elif phase=="exceptions":
        import exceptions
        exceptions.execute(negative=True)
    else: a.linux(phase)
