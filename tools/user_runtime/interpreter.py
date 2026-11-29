"""Cooperative PT_INTERP milestone; every stage binds the exact source snapshot."""
from __future__ import annotations
import argparse
from datetime import datetime
import json
import re
import struct
import sys
import time
sys.dont_write_bytecode = True
import acceptance as a
import kernel_threads as threads

a.OUTPUT = a.ROOT / "target/user-runtime-interpreter"
a.OUTPUT.mkdir(parents=True, exist_ok=True)
BASELINE = "a5e4a43415a2d7c32395d97bf463e63d99ae16ba"
MARKER = "INTERPRETER_PHDR_HANDOFF_EXEC_TLS_OK"


def describe(path):
    b = path.read_bytes()
    u = lambda at, kind: struct.unpack_from("<" + kind, b, at)[0]
    headers, dynamic, needed = [], None, []
    for i in range(u(56, "H")):
        p = u(32, "Q") + i * u(54, "H")
        h = dict(zip(["type", "flags", "offset", "address", "physical", "bytes", "memory", "align"],
            struct.unpack_from("<IIQQQQQQ", b, p)))
        headers.append(h)
        if h["type"] == 3:
            h["interpreter"] = b[h["offset"]:h["offset"] + h["bytes"]].decode("utf-8")
        if h["type"] == 2: dynamic = h
    def at(address):
        for h in headers:
            if h["type"] == 1 and h["address"] <= address < h["address"] + h["bytes"]:
                return h["offset"] + address - h["address"]
        raise AssertionError("dynamic pointer outside file-backed LOAD")
    tags = {}
    if dynamic:
        for p in range(dynamic["offset"], dynamic["offset"] + dynamic["bytes"], 16):
            tag, value = u(p, "Q"), u(p + 8, "Q")
            if tag == 0: break
            tags.setdefault(tag, []).append(value)
        for offset in tags.get(1, []):
            start = at(tags[5][0]) + offset
            needed.append(b[start:b.index(0, start)].decode("utf-8"))
    return {"path": path.relative_to(a.ROOT).as_posix(), "bytes": len(b), "sha256": a.digest(path),
        "type": u(16, "H"), "entry": u(24, "Q"), "headers": headers, "needed": needed}


def toolchain():
    source = a.snapshot()
    images = {n: describe(a.OUTPUT / "users" / n) for n in ["interpreted", "ld-elara.so", "libsample.so", "libsecond.so", "libthird.so", "libfourth.so"]}
    main, loader = images["interpreted"], images["ld-elara.so"]
    a.require(all(i["bytes"] <= 16384 for i in images.values()), "per-image byte limit")
    a.require(sum(i["bytes"] for i in images.values()) <= 81920, "total executable limit")
    a.require([h.get("interpreter") for h in main["headers"] if h["type"] == 3] == ["/lib/ld-elara.so\0"], "no real PT_INTERP")
    a.require(main["type"] == loader["type"] == 3, "expected PIE interpreter pair")
    a.require(not loader["needed"] and all(h["type"] != 3 for h in loader["headers"]), "interpreter must be self-contained")
    a.require(set(main["needed"]) == {"libsample.so", "libsecond.so", "libthird.so", "libfourth.so"}, "missing application dependencies")
    for image in [main, loader]:
        a.require(any(h["type"] == 7 for h in image["headers"]), "no independent static TLS")
        a.require(any(h["type"] == 0x6474e552 for h in image["headers"]), "no RELRO")
    a.save(a.OUTPUT / "toolchain.json", {"source": source, "images": images})
    print("INTERPRETER_TOOLCHAIN_OK", {n: i["bytes"] for n, i in images.items()}, flush=True)


def negative():
    import negative as mutations
    source = a.snapshot()
    directory = a.OUTPUT / ("negative-" + str(time.time_ns()))
    prefix = "user_runtime::tests::interpreter_tests::"
    cases = [
        ("entry", "user_runtime/linker.rs", "self.image(self.interpreter.unwrap_or(0)).entry", "self.image(0).entry",
            prefix + "startup_uses_interpreter_entry_and_main_headers_without_changing_argv_envp", "interpreter was bypassed"),
        ("snapshot-path", "user_runtime/linker.rs", "if path == interpreter.path", "if !path.is_empty()",
            prefix + "requested_interpreter_snapshot_is_mandatory_exact_and_never_incidental", "wrong interpreter accepted"),
        ("symbol-scope", "user_runtime/linker.rs", "if (self.interpreter == Some(from)) != (self.interpreter == Some(i))", "if false",
            prefix + "interpreter_and_application_symbol_scopes_cannot_satisfy_each_others_imports", "interpreter scope leaked"),
        ("mapped-phdr", "user_runtime/elf.rs", "(phdr.is_some() || image.interpreter.is_some())", "phdr.is_some()",
            prefix + "phdr_must_describe_the_real_file_backed_table_and_not_an_alias", "unmapped main PHDR was published"),
        ("path-terminator", "user_runtime/elf.rs", "if path[n - 1] != 0", "if false",
            prefix + "malformed_interpreter_paths_extents_order_and_duplicates_fail_before_allocation", "accepted malformed interpreter 3"),
        ("explicit-total", "user_runtime/linker.rs", "set.bytes() > super::EXEC_SET_BYTES", "set.bytes() > 2 * super::EXEC_SET_BYTES",
            prefix + "explicit_snapshots_cannot_bypass_per_image_or_combined_executable_limits", "explicit snapshots exceeded combined executable limit"),
        ("archive-total", "user_runtime/archive.rs", "e.bytes as usize > limit.saturating_sub(used)", "e.bytes as usize > limit.saturating_sub(used) + EXEC_BYTES",
            "user_runtime::tests::archive_tests::archive_interpreter_budget_rejects_before_reading_its_payload", "interpreter bytes bypassed the total budget"),
    ]
    result = {"source": source, "results": []}
    for name, path, old, new, test, marker in cases:
        root = directory / name
        mutations.copy_source(root)
        # The archive has two identical byte checks: mutate only the interpreter.
        if name == "archive-total":
            file = root / "src" / path
            text = file.read_text(encoding="utf-8")
            a.require(text.count(old) == 2, "archive gate count changed")
            left, right = text.rsplit(old, 1)
            file.write_text(left + new + right, encoding="utf-8")
        else: mutations.change(root, path, old, new)
        binary = root / "tests.exe"
        build = a.capture(["rustc", "--edition", "2021", "-D", "warnings", "--test", root / "src/user_runtime/harness.rs", "-o", binary])
        run = a.capture([binary, test, "--exact", "--nocapture"], expected=101, timeout=60)
        a.require(marker in run["stdout"] and "0 passed; 1 failed; 0 ignored" in run["stdout"], "wrong assertion: " + name)
        result["results"].append({"kind": "policy", "gate": name, "test": test,
            "mutation": {"path": path, "old": old, "new": new}, "build": build, "result": run})
        a.require(a.snapshot() == source, "production source changed")
        a.save(a.OUTPUT / "interpreter-negative.json", result)
    for name, path, old, new in [
        ("sdk-sixth-lookup", "user_runtime/sdk/runtime.c", "index[0]>EL_TLS_MODULES", "index[0]>EL_TLS_MODULES-1"),
        ("sdk-sixth-copy", "user_runtime/sdk/threads.c", "m<=EL_TLS_MODULES", "m<EL_TLS_MODULES"),
    ]:
        root = directory / name
        mutations.copy_source(root)
        mutations.change(root, path, old, new)
        binary = a.build_kernel(candidate=root)
        run = a.baremetal(candidate=binary, failure="interpreter handoff and exec")
        result["results"].append({"kind": "hardware", "gate": name,
            "mutation": {"path": path, "old": old, "new": new},
            "build": json.loads((root / "kernel-build.json").read_text(encoding="utf-8")), "result": run})
        a.require(a.snapshot() == source, "production source changed")
        a.save(a.OUTPUT / "interpreter-negative.json", result)
    root = directory / "machine-entry-bypass"
    mutations.copy_source(root)
    old, new = "self.image(self.interpreter.unwrap_or(0)).entry", "self.image(0).entry"
    mutations.change(root, "user_runtime/linker.rs", old, new)
    binary = a.build_kernel(candidate=root)
    run = a.baremetal(candidate=binary, failure="interpreter handoff and exec")
    a.require("left: Code(89)" in run["stdout"], "main did not detect skipped interpreter")
    result["results"].append({"kind": "hardware", "gate": "machine-entry-bypass",
        "mutation": {"path": "user_runtime/linker.rs", "old": old, "new": new},
        "build": json.loads((root / "kernel-build.json").read_text(encoding="utf-8")), "result": run})
    a.require(a.snapshot() == source, "production source changed")
    a.save(a.OUTPUT / "interpreter-negative.json", result)
    print("INTERPRETER_NEGATIVE_OK", len(result["results"]), flush=True)


def report():
    source = a.snapshot()
    names = ["policy", "windows", "kernel-build", "toolchain", "baremetal", "baremetal-sse",
        "linux-build", "linux", "interpreter-negative"]
    stages = {n: json.loads((a.OUTPUT / (n + ".json")).read_text(encoding="utf-8")) for n in names}
    for name, stage in stages.items(): a.require(stage["source"] == source, "stale source: " + name)
    tests = [stages["policy"]["result"], *stages["windows"]["results"], *stages["linux"]["results"]]
    a.require(all(t["failed"] == t["ignored"] == t["exit_code"] == 0 for t in tests), "test failures")
    windows = [t for r in stages["windows"]["results"] for t in r["test_names"]]
    linux = [t for r in stages["linux"]["results"] for t in r["test_names"]]
    a.require(windows == linux and len(windows) == len(set(windows)), "cross-platform test identities")
    builds = [stages["policy"]["no_std"], stages["windows"]["clippy"], stages["kernel-build"]["build"],
        stages["kernel-build"]["clippy"], stages["linux-build"]["clippy"]]
    a.require(all(b["exit_code"] == 0 for b in builds), "build or lint failure")
    for name in ["baremetal", "baremetal-sse"]:
        for run in [stages[name]["result"], stages[name]["reboot"]]:
            a.require(run["exit_code"] == 33 and re.findall(r"^PASS (\S+)", run["stdout"], re.M) == a.SCENARIOS, "incomplete hardware matrix")
            a.require(MARKER in run["stdout"], "interpreter probe did not complete")
    vm = stages["linux"]
    a.require(vm["status"] == "passed" and vm["base_unchanged"] and vm["vm_exit"] == 0 and len(vm["boot_ids"]) == 1, "unclean Linux VM")
    a.require(len(stages["interpreter-negative"]["results"]) == 10, "incomplete controls")
    result = {"schema": "elara.user-runtime.interpreter.v1", "date": datetime.now().astimezone().isoformat(),
        "baseline_commit": BASELINE, "source": source, "stages": stages,
        "scope": "Cooperative Elara eager-link PT_INTERP startup; complete user runtime remains in progress.",
        "limits": ["Self-contained interpreter, separate symbol scope; four libraries, 16 KiB per image, 80 KiB total unchanged.",
            "CPU enters interpreter with main PHDR/PHENT/PHNUM/ENTRY and interpreter BASE; not Linux/glibc ld.so compatible.",
            "Kernel eagerly relocates, installs static TLS and seals RELRO before userspace; acknowledgement is not kernel authority.",
            "IFUNC, constructors/destructors, dlopen, Ring3 shell pipelines/job control, general signals/IPC and remaining file environment are pending.",
            "Prior exception, ATA-delay, host CLI and mutation receipts are not rerun evidence for this snapshot."]}
    target = a.ROOT / ("docs/user-runtime-interpreter-acceptance-" + datetime.now().strftime("%Y-%m-%d") + ".json")
    if target.exists():
        previous = json.loads(target.read_text(encoding="utf-8"))
        a.require(previous["source"] == source and previous["stages"] == stages, "do not overwrite a different receipt")
        result = previous
    else: a.save(target, result)
    a.require(json.loads(json.dumps(json.loads(target.read_text(encoding="utf-8")), ensure_ascii=False)) == result, "receipt round trip")
    a.require(a.snapshot() == source, "source changed during report")
    print("INTERPRETER_REPORT_OK", target, target.stat().st_size, a.digest(target), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["policy", "windows", "build-kernel", "toolchain",
        "baremetal", "baremetal-sse", "linux-build", "linux", "negative", "report"])
    phase = parser.parse_args().phase
    if phase == "policy": a.policy()
    elif phase == "windows": threads.windows()
    elif phase == "build-kernel": a.build_kernel(); toolchain()
    elif phase == "toolchain": toolchain()
    elif phase == "baremetal": a.baremetal()
    elif phase == "baremetal-sse": a.baremetal(cpu="qemu64")
    elif phase in ["linux-build", "linux"]: a.linux(phase)
    else: globals()[phase]()
