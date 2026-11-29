"""Symbol-version milestone; immutable prior receipts and transient target/ builds."""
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

a.OUTPUT = a.ROOT / "target/user-runtime-symbol-versions"
a.OUTPUT.mkdir(parents=True, exist_ok=True)
MARKER = "SYMBOL_VERSIONS_DEFAULT_LEGACY_TLS_OK"
BASELINE = "0627a82934283208996a478d7b09ab64f17644d7"


def describe(path):
    """Independent file-offset inspection of the actual toolchain output."""
    b = path.read_bytes()
    u = lambda at, kind: struct.unpack_from("<" + kind, b, at)[0]
    loads, dynamic = [], None
    for i in range(u(56, "H")):
        p = u(32, "Q") + i * u(54, "H")
        kind, offset, address, size = u(p, "I"), u(p + 8, "Q"), u(p + 16, "Q"), u(p + 32, "Q")
        if kind == 1: loads.append((address, offset, size))
        if kind == 2: dynamic = (offset, size)
    a.require(dynamic is not None, "fixture lacks PT_DYNAMIC")
    def at(address):
        for start, offset, size in loads:
            if start <= address < start + size: return offset + address - start
        raise AssertionError("fixture pointer outside file-backed LOAD")
    tags = {}
    for p in range(dynamic[0], sum(dynamic), 16):
        tag, value = u(p, "Q"), u(p + 8, "Q")
        if tag == 0: break
        tags.setdefault(tag, []).append(value)
    get = lambda key: tags[key][0]
    def string(offset):
        start = at(get(5)) + offset
        return b[start:b.index(0, start)].decode("utf-8")
    definitions, needs = [], []
    if 0x6ffffffc in tags:
        p = at(get(0x6ffffffc))
        for _ in range(get(0x6ffffffd)):
            definitions.append({"index": u(p + 4, "H"), "flags": u(p + 2, "H"),
                "hash": u(p + 8, "I"), "name": string(u(p + u(p + 12, "I"), "I"))})
            p += u(p + 16, "I")
    if 0x6ffffffe in tags:
        p = at(get(0x6ffffffe))
        for _ in range(get(0x6fffffff)):
            aux = p + u(p + 8, "I")
            for _ in range(u(p + 2, "H")):
                needs.append({"file": string(u(p + 4, "I")), "index": u(aux + 6, "H"),
                    "hash": u(aux, "I"), "name": string(u(aux + 8, "I"))})
                aux += u(aux + 12, "I")
            p += u(p + 12, "I")
    versions = {v["index"]: v["name"] for v in definitions + needs}
    symbols = []
    for i in range(u(at(get(4)) + 4, "I")):
        p = at(get(6)) + i * 24
        v = u(at(get(0x6ffffff0)) + i * 2, "H")
        symbols.append({"name": string(u(p, "I")), "section": u(p + 6, "H"),
            "value": u(p + 8, "Q"), "kind": b[p + 4] & 15,
            "version": versions.get(v & 0x7fff), "hidden": bool(v & 0x8000)})
    return {"path": path.relative_to(a.ROOT).as_posix(), "bytes": len(b),
        "sha256": a.digest(path), "definitions": definitions, "needs": needs, "symbols": symbols}


def toolchain():
    source = a.snapshot()
    images = {name: describe(a.OUTPUT / "users" / name) for name in ["linked", "libsample.so", "libsecond.so"]}
    a.require(all(v["bytes"] <= 16384 for v in images.values()), "production executable size limit")
    exported = [s for s in images["libsample.so"]["symbols"] if s["name"] == "library_step"]
    a.require({(s["version"], s["hidden"]) for s in exported} == {("ELARA_1", True), ("ELARA_2", False)}, "missing old/default versions")
    a.require(len(exported) == 2 and len({s["value"] for s in exported}) == 2, "aliases do not select distinct code")
    requested = {(s["name"], s["version"]) for s in images["linked"]["symbols"] if s["section"] == 0}
    a.require({("library_step", "ELARA_1"), ("library_step", "ELARA_2"),
        ("library_tls", "ELARA_2"), ("shared_value", "ELARA_2"),
        ("second_step", "ELARA_SECOND_1")} <= requested, "fixture omits a required relocation kind")
    a.require(any(n["file"] == "libsecond.so" and n["name"] == "ELARA_SECOND_1" for n in images["libsample.so"]["needs"]), "no transitive version need")
    a.save(a.OUTPUT / "toolchain.json", {"source": source, "images": images})
    print("SYMBOL_VERSION_TOOLCHAIN_OK", {n: v["bytes"] for n, v in images.items()}, flush=True)


def negative():
    import negative as mutations
    source = a.snapshot()
    directory = a.OUTPUT / ("negative-" + str(time.time_ns()))
    prefix = "user_runtime::tests::version_tests::"
    cases = [
        ("exact-version", "user_runtime/versions.rs", "name == n && hash == h", "name.starts_with(n) || hash != h",
            "explicit_versions_choose_old_hidden_or_new_default_and_unversioned_chooses_default", "selected wrong symbol version"),
        ("default-hidden", "user_runtime/versions.rs", "Self::Named { hidden: false, .. }", "Self::Named { hidden: true, .. }",
            "a_hidden_version_is_not_an_unversioned_default_but_remains_locally_usable", "hidden version leaked into default lookup"),
        ("provider-requirement", "user_runtime/linker.rs", "if !requirement.weak", "if requirement.weak",
            "mandatory_versions_are_checked_without_relocations_and_on_the_named_provider", "missing provider version was ignored"),
        ("hash-collision", "user_runtime/versions.rs", "r.name == name", "r.name.len() == name.len()",
            "version_names_are_compared_after_hashes_and_an_unrelated_version_is_skipped", "hash collision satisfied a different version name"),
        ("needed-authority", "user_runtime/versions.rs", "dynamic.string(image, *offset)? == file", "dynamic.string(image, *offset)?.len() == file.len()",
            "requirement_chains_flags_hashes_file_authority_and_symbol_ownership_are_validated", "requirement escaped DT_NEEDED authority"),
        ("chain-termination", "user_runtime/versions.rs", "else if offset == 0", "else if offset.is_multiple_of(4)",
            "malformed_version_metadata_fails_before_any_process_or_page_is_published", "accepted malformed version field"),
        ("duplicate-index", "user_runtime/versions.rs", "indices[..count].contains(&r.index)", "indices[..count].contains(&0)",
            "duplicate_indices_and_partial_table_tag_pairs_fail_closed", "duplicate version index was accepted"),
        ("record-overlap", "user_runtime/versions.rs", "start < *b && *a < end", "start < *a && *b < end",
            "distinct_version_records_must_not_alias_the_same_auxiliary_bytes", "aliased version records were accepted"),
    ]
    result = {"source": source, "results": []}
    for name, path, old, new, test, marker in cases:
        root = directory / name
        mutations.copy_source(root)
        mutations.change(root, path, old, new)
        binary = root / "tests.exe"
        build = a.capture(["rustc", "--edition", "2021", "-D", "warnings", "--test", root / "src/user_runtime/harness.rs", "-o", binary])
        run = a.capture([binary, prefix + test, "--exact", "--nocapture"], expected=101, timeout=60)
        a.require(marker in run["stdout"] and "0 passed; 1 failed; 0 ignored" in run["stdout"], "wrong version assertion: " + name)
        result["results"].append({"kind": "policy", "gate": name, "test": prefix + test,
            "mutation": {"path": path, "old": old, "new": new}, "build": build, "result": run})
        a.require(a.snapshot() == source, "production source changed")
        a.save(a.OUTPUT / "version-negative.json", result)
    root = directory / "machine-version-selection"
    mutations.copy_source(root)
    old, new = "name == n && hash == h", "name.starts_with(n) || hash != h"
    mutations.change(root, "user_runtime/versions.rs", old, new)
    binary = a.build_kernel(candidate=root)
    run = a.baremetal(candidate=binary, failure="dynamic ELF TLS fork/IRQ")
    result["results"].append({"kind": "hardware", "gate": "machine-version-selection",
        "mutation": {"path": "user_runtime/versions.rs", "old": old, "new": new},
        "build": json.loads((root / "kernel-build.json").read_text(encoding="utf-8")), "result": run})
    a.require(a.snapshot() == source, "production source changed")
    a.save(a.OUTPUT / "version-negative.json", result)
    print("SYMBOL_VERSION_NEGATIVE_OK", len(result["results"]), flush=True)


def report():
    source = a.snapshot()
    names = ["policy", "windows", "kernel-build", "toolchain", "baremetal", "baremetal-sse",
        "linux-build", "linux", "version-negative"]
    stages = {n: json.loads((a.OUTPUT / (n + ".json")).read_text(encoding="utf-8")) for n in names}
    for name, stage in stages.items(): a.require(stage["source"] == source, "stale source: " + name)
    tests = [stages["policy"]["result"], *stages["windows"]["results"], *stages["linux"]["results"]]
    a.require(all(t["failed"] == 0 and t["ignored"] == 0 and t["exit_code"] == 0 for t in tests), "test failures")
    windows = [t for r in stages["windows"]["results"] for t in r["test_names"]]
    linux = [t for r in stages["linux"]["results"] for t in r["test_names"]]
    a.require(windows == linux and len(windows) == len(set(windows)), "cross-platform test identity mismatch")
    builds = [stages["policy"]["no_std"], stages["windows"]["clippy"], stages["kernel-build"]["build"],
        stages["kernel-build"]["clippy"], stages["linux-build"]["clippy"]]
    a.require(all(b["exit_code"] == 0 for b in builds), "build or lint failure")
    for name in ["baremetal", "baremetal-sse"]:
        for run in [stages[name]["result"], stages[name]["reboot"]]:
            a.require(run["exit_code"] == 33 and re.findall(r"^PASS (\S+)", run["stdout"], re.M) == a.SCENARIOS, "incomplete hardware matrix")
            a.require(MARKER in run["stdout"], "version probe did not run")
    vm = stages["linux"]
    a.require(vm["status"] == "passed" and vm["base_unchanged"] and vm["vm_exit"] == 0 and len(vm["boot_ids"]) == 1, "unclean Linux VM")
    a.require(len(stages["version-negative"]["results"]) == 9, "incomplete controls")
    result = {"schema": "elara.user-runtime.symbol-versions.v1", "date": datetime.now().astimezone().isoformat(),
        "baseline_commit": BASELINE, "source": source, "stages": stages,
        "scope": "Bounded ELF versioned-symbol loading; complete user runtime remains in progress.",
        "limits": ["At most 32 distinct definition/need indices and 64 auxiliary records per image; at most four authorized libraries.",
            "Exact version names and ELF hashes, default/hidden semantics, named provider validation; no glibc unversioned fallback.",
            "PT_INTERP, IFUNC, constructors/destructors and dlopen are not implemented by this milestone.",
            "Shell pipelines/job control, general signals/IPC and the remaining file environment are still pending.",
            "Historical exception and other mutation receipts attest only their original source snapshots, not this one."]}
    target = a.ROOT / "docs/user-runtime-symbol-versions-acceptance-2026-11-29.json"
    a.require(not target.exists(), "do not overwrite a published receipt")
    a.save(target, result)
    a.require(json.loads(target.read_text(encoding="utf-8")) == result, "receipt round-trip mismatch")
    a.require(a.snapshot() == source, "source changed during report")
    print("SYMBOL_VERSION_REPORT_OK", target, target.stat().st_size, a.digest(target), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["policy", "windows", "build-kernel", "toolchain", "baremetal",
        "baremetal-sse", "linux-build", "linux", "negative", "report"])
    phase = parser.parse_args().phase
    if phase == "policy": a.policy()
    elif phase == "windows": threads.windows()
    elif phase == "build-kernel": a.build_kernel(); toolchain()
    elif phase == "toolchain": toolchain()
    elif phase == "baremetal": a.baremetal()
    elif phase == "baremetal-sse": a.baremetal(cpu="qemu64")
    elif phase in ["linux-build", "linux"]: a.linux(phase)
    else: globals()[phase]()
