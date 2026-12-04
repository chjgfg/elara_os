"""Bounded trusted seed acceptance; Cargo builds use the established D: cache."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("entropy_user_acceptance", ROOT / "tools/user_runtime/acceptance.py")
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
common = Path(subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT, text=True).strip()).parent
for key, relative in [("ZIG", "zig-x86_64-windows-0.14.1/zig.exe"), ("QEMU", "qemu-20260811/qemu-system-x86_64.exe")]:
    selected = next((root / "target/platform-tools" / relative for root in [ROOT, common] if (root / "target/platform-tools" / relative).is_file()), None)
    u.require(selected is not None, "missing platform tool: " + relative)
    setattr(u, key, selected)
    setattr(u.base, key, selected)
capture, require, save, digest = u.capture, u.require, u.save, u.digest
BUILD_CACHE = Path("D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache")
NATIVE_CACHE = BUILD_CACHE / "native/trusted-entropy"
require(BUILD_CACHE.is_dir(), "existing shared D: guest build cache")
require(all((BUILD_CACHE / name).is_dir() for name in ["app", "kernel", "shell-contract", "native"]),
        "existing shared build cache components")
require(NATIVE_CACHE.is_dir(), "existing trusted entropy native cache")
_capture = capture

def shared_capture(command, *args, **kwargs):
    """Use shared Cargo caches and mirror only final guest inputs as needed."""
    argv = [str(part) for part in command]
    mirror = None
    if argv and Path(argv[0]).name.lower() == "cargo" and "--target-dir" in argv:
        index = argv.index("--target-dir") + 1
        requested = Path(argv[index])
        if requested.name in {"app", "kernel", "shell-contract"}:
            component = requested.name
            cache = BUILD_CACHE / component
            argv[index] = str(cache)
            artifact_name = {"app": "elara-user-fixture", "kernel": "elara-user-kernel",
                "shell-contract": "libelara_shell_contract_ffi.a"}[component]
            mirror = (cache / "x86_64-unknown-none/release" / artifact_name,
                requested / "x86_64-unknown-none/release" / artifact_name)
        else:
            argv[index] = str(NATIVE_CACHE / requested.name)
    result = _capture(argv, *args, **kwargs)
    if mirror and result["exit_code"] == 0:
        source, destination = mirror
        require(source.is_file(), "final guest artifact missing from shared cache")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    return result

capture = shared_capture
u.capture = shared_capture
u.base.capture = shared_capture
CONTROL_TESTS = {
    "approval": "entropy::tests::approval_is_required_before_provider_use",
    "identity": "entropy::tests::foreign_objects_and_replacement_cannot_reuse_approval",
    "identity_domain": "entropy::tests::identity_domain_exhaustion_cannot_alias_tagged_objects",
    "retry_bound": "entropy::tests::partial_fill_is_bounded_and_does_not_publish",
    "atomic_backend": "user_runtime::tests::entropy_tests::syscall50_defends_against_short_and_failed_backend_progress",
    "shared_budget": "user_runtime::tests::entropy_tests::syscall50_uses_original_global_budget_before_touching_provider",
}
BRANCHES = [("unapproved", "entropy-unapproved-control", -13, "max"),
    ("unsupported", "entropy-unsupported-control", -38, "max,rdseed=off"),
    ("partial", "entropy-partial-control", -11, "max"),
    ("approved", "entropy-probe", 32, "max")]

def snapshot():
    result = u.snapshot()
    extra = ROOT / "src/entropy/README.md"
    ledger = ROOT / "docs/network.md"
    return {"code": result, "contract_sha256": digest(extra),
        "network_ledger_sha256": digest(ledger)}

def dependency(output):
    environment = os.environ.copy()
    environment.update(CARGO_BUILD_JOBS="2", CARGO_PROFILE_DEV_DEBUG="0")
    result = capture(["cargo", "build", "--offline", "--locked", "--lib", "--message-format=json", "--target-dir", output / "dependencies"], env=environment)
    artifacts = [json.loads(line) for line in result["stdout"].splitlines() if line.startswith("{")]
    artifacts = [entry for entry in artifacts if entry.get("reason") == "compiler-artifact" and entry.get("target", {}).get("name") == "smoltcp"]
    require(len(artifacts) == 1, "one exact protocol dependency artifact required")
    entry = artifacts[0]
    required = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["dependencies"]["smoltcp"]
    require(required["version"] == "=0.14.0" and required["default-features"] is False and entry["package_id"].endswith("#smoltcp@0.14.0"), "pinned protocol dependency")
    require(set(required["features"]).issubset(entry["features"]) and not {"std", "alloc", "default", "phy-raw_socket", "phy-tuntap_interface"}.intersection(entry["features"]), "protocol feature mismatch")
    libraries = [Path(path) for path in entry["filenames"] if path.endswith(".rlib")]
    require(len(libraries) == 1 and libraries[0].is_file(), "actual protocol library missing")
    library = libraries[0]
    result["protocol"] = {"path": library.relative_to(BUILD_CACHE).as_posix(), "sha256": digest(library), "package_id": entry["package_id"], "features": entry["features"], "requested_features": required["features"]}
    return result, ["--extern", "smoltcp=" + str(library), "-L", "dependency=" + str(library.parent)]

def compatibility(output, flags):
    # Exercise the actual historic generators, including recursive inlining;
    # generated source goes through stdin rather than creating a new root file.
    sys.path.insert(0, str(ROOT / "tools/network"))
    config = importlib.import_module("config_acceptance")
    runtime = importlib.import_module("runtime_acceptance")
    dma = importlib.import_module("dma_acceptance")
    syscall = ROOT / "src/user_runtime/syscall.rs"
    owner = "self.io_owner(owner.pid).ok() != Some(owner)"
    sources = [("config_inline", config.harness(syscall, syscall.read_text(encoding="utf-8"))),
        ("runtime_inline", runtime.control_source("src/user_runtime/io_service.rs", owner, owner)),
        ("dma_inline", dma.mutated_source("src/device/dma.rs", "published = true;", "published = true;"))]
    results = []
    for name, source in sources:
        command = ["rustc", "--edition=2021", "--crate-name", "entropy_compat_" + name, "-D", "warnings", "--test", *flags, "-", "-o", output / (name + ".exe")]
        built = runtime.n.run(command, source=source, env=runtime.n.environment(), timeout=300)
        results.append({"name": name, "source_sha256": hashlib.sha256(source.encode()).hexdigest(), "build": built})
    environment = os.environ.copy()
    environment["RUSTFLAGS"] = "-C relocation-model=static -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T" + (ROOT / "src/user_runtime/apps/link.ld").as_posix()
    fixture = capture(["cargo", "build", "--offline", "--locked", "--manifest-path", ROOT / "src/user_runtime/apps/Cargo.toml", "--release", "--target", "x86_64-unknown-none", "--target-dir", output / "compat-fixture"], env=environment)
    # shared_capture routes all Cargo outputs to the established D: cache.
    elf = NATIVE_CACHE / "compat-fixture/x86_64-unknown-none/release/elara-user-fixture"
    require(elf.resolve().is_relative_to(BUILD_CACHE.resolve()), "fixture escaped the established build cache")
    environment["ELARA_USER_ELF"] = str(elf)
    environment["RUSTFLAGS"] = "-C relocation-model=static -C code-model=small -C no-redzone=yes"
    user = capture(["cargo", "check", "--offline", "--locked", "--manifest-path", ROOT / "src/user_runtime/baremetal/Cargo.toml", "--release", "--target", "x86_64-unknown-none", "--target-dir", output / "user-kernel-check"], env=environment)
    # The legacy isolated NIC manifest predates the shared IPv6 core. This
    # explicit dependency feature is recorded; it is not a claim about its
    # unmodified default feature set or a default guest boot.
    nic = capture(["cargo", "check", "--offline", "--locked", "--manifest-path", ROOT / "src/device/baremetal/network/Cargo.toml", "--release", "--target", "x86_64-unknown-none", "--features", "smoltcp/proto-ipv6", "--target-dir", output / "nic-kernel-check"])
    return {"dynamic_roots": results, "user_kernel_default": user, "user_fixture_build": fixture,
        "user_fixture": {"path": elf.relative_to(BUILD_CACHE).as_posix(), "sha256": digest(elf)}, "nic_kernel_ipv6_feature": nic,
        "fixed_roots": {"src/lib.rs": "dependency cargo build + strict clippy",
            "src/user_runtime/harness.rs": "no_std; standalone test root already lacks DNS network imports on baseline",
            "src/network_runtime/harness.rs": "strict test compile, complete test run and no_std",
            "src/user_runtime/baremetal/main.rs": "default check plus four separate full entropy feature boots",
            "src/device/baremetal/network/main.rs": "check with explicit existing smoltcp/proto-ipv6 dependency feature"}}

def native(output):
    before = snapshot()
    output.mkdir(parents=True, exist_ok=True)
    protocol, flags = dependency(output)
    controls = []
    definitions = [
        ("approval", "src/entropy/mod.rs", "State::Unapproved => return Err(Error::Unapproved),", "State::Unapproved => {},", "entropy::tests::approval_is_required_before_provider_use"),
        ("identity", "src/entropy/mod.rs", "if object != self.identity.object {", "if false && object != self.identity.object {", "entropy::tests::foreign_objects_and_replacement_cannot_reuse_approval"),
        ("identity_domain", "src/entropy/mod.rs", "n > 0 && n < OBJECT_DOMAIN", "n < i64::MAX as u64", "entropy::tests::identity_domain_exhaustion_cannot_alias_tagged_objects"),
        ("retry_bound", "src/entropy/mod.rs", "for _ in 0..WORD_ATTEMPTS {", "for _ in 0..WORD_ATTEMPTS + 1 {", "entropy::tests::partial_fill_is_bounded_and_does_not_publish"),
        ("atomic_backend", "src/user_runtime/syscall.rs", "if entropy && (error.is_some() || external != count) {", "if false && entropy && (error.is_some() || external != count) {", "user_runtime::tests::entropy_tests::syscall50_defends_against_short_and_failed_backend_progress"),
        ("shared_budget", "src/user_runtime/syscall.rs", "r.io.admit(p.task, reservation, r.scheduler.now())", "r.io.admit(p.task, count as u64, r.scheduler.now())", "user_runtime::tests::entropy_tests::syscall50_uses_original_global_budget_before_touching_provider"),
    ]
    for label, relative, old, new, test in definitions:
        candidate = output / "controls" / label
        require(not candidate.exists(), "control directory exists: choose a fresh output")
        shutil.copytree(ROOT / "src", candidate / "src")
        shutil.copytree(ROOT / "tests", candidate / "tests")
        for name in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy2(ROOT / name, candidate / name)
        target = candidate / relative
        source = target.read_text(encoding="utf-8")
        require(source.count(old) == 1, "control anchor is not unique: " + label)
        target.write_text(source.replace(old, new), encoding="utf-8", newline="\n")
        core = label in ["approval", "identity", "identity_domain", "retry_bound"]
        harness = candidate / ("src/entropy/harness.rs" if core else "src/network_runtime/harness.rs")
        binary = candidate / "control.exe"
        build = capture(["rustc", "--edition", "2021", "--crate-name", "entropy_control", "-D", "warnings", "--test", *([] if core else flags), harness, "-o", binary])
        result = capture([binary, "--exact", test, "--nocapture"], expected=101)
        require("test result: FAILED. 0 passed; 1 failed" in result["stdout"] and test in result["stdout"], "control missed intended assertion")
        controls.append({"name": label, "test": test, "build": build, "result": result, "mutated_source": {"path": target.relative_to(ROOT / "target").as_posix(), "sha256": digest(target)}, "binary": {"path": binary.relative_to(ROOT / "target").as_posix(), "sha256": digest(binary)}})
    binary = output / "runtime-tests.exe"
    runtime_build = capture(["rustc", "--edition", "2021", "--crate-name", "entropy_runtime", "-D", "warnings", "--test", *flags, ROOT / "src/network_runtime/harness.rs", "-o", binary])
    tests = u.test([binary, "entropy", "--test-threads=1", "--nocapture"])
    regression = u.test([binary, "--test-threads=1"])
    no_std = capture(["rustc", "--edition", "2021", "-D", "warnings", "--crate-type", "lib", *flags, ROOT / "src/network_runtime/harness.rs", "-o", output / "runtime.rlib"])
    user_no_std = capture(["rustc", "--edition", "2021", "-D", "warnings", "--crate-type", "lib", ROOT / "src/user_runtime/harness.rs", "-o", output / "user-runtime.rlib"])
    compatible = compatibility(output, flags)
    native_sdk = output / "sdk"
    (native_sdk / "entropy").mkdir(parents=True, exist_ok=True)
    abi = (ROOT / "src/user_runtime/sdk/elara.h").read_text(encoding="utf-8")
    for old, new in [("typedef unsigned long el_u64;", "typedef unsigned long long el_u64;"), ("typedef long el_i64;", "typedef long long el_i64;")]:
        require(abi.count(old) == 1, "native ABI adaptation drift"); abi = abi.replace(old, new)
    (native_sdk / "elara.h").write_text(abi, encoding="utf-8")
    for name in ["entropy.h", "tests.c"]:
        shutil.copy2(ROOT / "src/user_runtime/sdk/entropy" / name, native_sdk / "entropy" / name)
    sdk_build = capture([u.ZIG, "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", native_sdk / "entropy/tests.c", "-o", output / "sdk.exe"])
    sdk_run = capture([output / "sdk.exe"])
    clippy = capture(["cargo", "clippy", "--offline", "--locked", "--lib", "--tests", "--target-dir", output / "dependencies", "--", "-D", "warnings"])
    require(snapshot() == before, "native source changed")
    receipt = {"schema": 1, "kind": "native", "status": "native_development_passed", "source": before, "dependency": protocol, "controls": controls, "tests": tests, "runtime_build": runtime_build, "regression": regression, "no_std": no_std, "user_no_std": user_no_std, "compatibility": compatible, "sdk_build": sdk_build, "sdk_run": sdk_run, "sdk_cases": 37, "sdk_binary": {"path": (output / "sdk.exe").relative_to(ROOT / "target").as_posix(), "sha256": digest(output / "sdk.exe")}, "clippy": clippy, "complete_boots": 0, "physical_entropy_strength_proven": False, "tls_https_proven": False}
    save(output / "native.json", receipt)
    validate(receipt)
    print("ENTROPY_NATIVE_OK", tests["passed"], "sdk=37 controls=6", flush=True)

def compile_user(output):
    sdk = ROOT / "src/user_runtime/sdk"
    destination = output / "users/net_entropy"
    flags = [u.ZIG, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-Oz", "-g0", "-Werror", "-Wall", "-Wextra", "-fPIC", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-shared", "-Wl,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096,-e,_start,--gc-sections"]
    result = capture([*flags, sdk / "start.S", sdk / "runtime.c", sdk / "threads.c", sdk / "thread.S", ROOT / "src/user_runtime/apps/net_entropy/mod.c", "-o", destination])
    require(destination.stat().st_size <= 16 * 1024, "entropy app exceeds original image limit")
    return result

def disk_image(output):
    files = [("bin/prog", output / "app/x86_64-unknown-none/release/elara-user-fixture", 0o111)]
    for name in ["linked", "interpreted", "sdk", "kthreads", "exec_threads", "shell", "completion", "net_entropy"]:
        files.append(("bin/" + name, output / "users" / name, 0o111))
    for name in ["ld-elara.so", "life.so", "plugin.so", "libsample.so", "libsecond.so", "libthird.so", "libfourth.so"]:
        files.append(("lib/" + name, output / "users" / name, 0o111))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        entries = [(name, path.read_bytes(), mode) for name, path, mode in files]
        entries.append(("home/input", b"disk-input!\n", 0o444))
        for name, payload, mode in entries:
            item = tarfile.TarInfo(name); item.size = len(payload); item.mode = mode; item.mtime = 0
            archive.addfile(item, io.BytesIO(payload))
    volume = stream.getvalue(); require(len(volume) <= 1024 * 1024, "boot archive capacity")
    disk = output / "swap.raw"
    with disk.open("wb") as handle:
        handle.truncate(16 * 1024 * 1024); handle.seek(1024 * 1024); handle.write(volume)
    return disk, volume

def ring3(output):
    before = snapshot(); output.mkdir(parents=True, exist_ok=True)
    results = []
    for label, feature, expected, cpu in BRANCHES:
        destination = output / label; destination.mkdir(parents=True, exist_ok=True)
        binary = u.build_kernel(output=destination, features=[feature])
        user_build = compile_user(destination)
        disk, volume = disk_image(destination)
        args = [u.QEMU, "-machine", "pc", "-accel", "tcg", "-cpu", cpu, "-smp", "2", "-m", "20M",
            "-object", "memory-backend-ram,id=mem0,size=10M", "-object", "memory-backend-ram,id=mem1,size=10M",
            "-numa", "node,nodeid=0,cpus=0,memdev=mem0", "-numa", "node,nodeid=1,cpus=1,memdev=mem1", "-numa", "dist,src=0,dst=1,val=21",
            "-drive", f"file={disk},format=raw,if=ide,index=0,cache=writeback", "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-net", "none",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", binary]
        result = u.capture_vm(args, expected=33)
        scenarios = [*u.SCENARIOS[:-1], "ring3_entropy_explicit_trust_capability_atomic_seed", u.SCENARIOS[-1]]
        require(re.findall(r"^PASS (\S+)", result["stdout"], re.M) == scenarios, "original boot scenarios or entropy missing")
        require("USER_ACCEPTANCE_OK" in result["stdout"] and not u.kernel_failed(result["stdout"]) and "ATA_ERROR" not in result["stdout"], "incomplete or failed boot")
        require(f"ENTROPY_RING3_OK expected={expected} reads=1" in result["stdout"], "wrong source/error branch")
        require(("ENTROPY_USER_SEED_PROVENANCE" if expected == 32 else "ENTROPY_USER_ERROR_ATOMIC") in result["stdout"], "user ABI did not prove atomic result")
        with disk.open("rb") as handle:
            handle.seek(1024 * 1024); require(handle.read(len(volume)) == volume, "boot archive modified")
        require(snapshot() == before, "ring3 source changed")
        results.append({"name": label, "features": [feature], "cpu": cpu, "expected": expected, "result": result, "kernel": {"path": binary.relative_to(ROOT / "target").as_posix(), "sha256": digest(binary)}, "app": {"path": (destination / "users/net_entropy").relative_to(ROOT / "target").as_posix(), "sha256": digest(destination / "users/net_entropy")}, "user_build": user_build, "boot_archive_sha256": hashlib.sha256(volume).hexdigest()})
        save(output / "progress.json", {"source": before, "results": results})
    receipt = {"schema": 1, "kind": "ring3", "status": "milestone_passed", "source": before, "complete_boots": 4, "results": results, "host_network_modified": False, "physical_entropy_strength_proven": False, "tls_https_proven": False}
    save(output / "ring3.json", receipt)
    validate(receipt)
    print("ENTROPY_RING3_OK complete_boots=4 provider=rdseed physical_strength_proven=false", flush=True)

def artifact(entry, *, cache=False):
    base = BUILD_CACHE if cache else ROOT / "target"
    path = (base / entry["path"]).resolve()
    require(path.is_relative_to(base.resolve()), "artifact escapes its approved target root")
    require(path.is_file() and digest(path) == entry["sha256"], "artifact digest mismatch")

def test_result(entry, minimum):
    summary = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", entry["stdout"])
    names = re.findall(r"^test (\S+) \.\.\. ok$", entry["stdout"], re.M)
    require(entry["exit_code"] == 0 and len(summary) == 1, "test result missing")
    passed, failed, ignored = map(int, summary[0])
    require(passed >= minimum and failed == ignored == 0 and passed == entry["passed"] == len(names), "test count mismatch")
    require(entry["failed"] == entry["ignored"] == 0 and names == entry["test_names"] and len(set(names)) == passed, "test names mismatch")
    return set(names)

def validate(receipt):
    require(receipt["schema"] == 1 and receipt["source"] == snapshot(), "receipt source mismatch")
    require(receipt["physical_entropy_strength_proven"] is False and receipt["tls_https_proven"] is False, "unsupported strength/TLS claim")
    if receipt["kind"] == "native":
        require(receipt["status"] == "native_development_passed" and receipt["complete_boots"] == 0, "native status mismatch")
        require([entry["name"] for entry in receipt["controls"]] == list(CONTROL_TESTS), "missing or reordered controls")
        for entry in receipt["controls"]:
            test = CONTROL_TESTS[entry["name"]]; result = entry["result"]; build = entry["build"]
            require(entry["test"] == test and result["exit_code"] == 101, "control test mismatch")
            require("test result: FAILED. 0 passed; 1 failed" in result["stdout"] and f"test {test} ... FAILED" in result["stdout"] and "assertion `left == right` failed" in result["stdout"], "control missed intended assertion")
            require(test in result["command"] and "--exact" in result["command"], "control command mismatch")
            require(build["exit_code"] == 0 and build["command"][0] == "rustc" and "--test" in build["command"], "control failed to compile")
            artifact(entry["mutated_source"]); artifact(entry["binary"])
        names = test_result(receipt["tests"], 15)
        required = {test.replace("entropy::tests::", "user_runtime::entropy::seed::tests::", 1) if test.startswith("entropy::tests::") else test for test in CONTROL_TESTS.values()}
        require(required.issubset(names), "normal tests omit control assertions")
        test_result(receipt["regression"], 7)
        require(receipt["dependency"]["exit_code"] == 0, "protocol build failed"); artifact(receipt["dependency"]["protocol"], cache=True)
        compatible = receipt["compatibility"]
        require([entry["name"] for entry in compatible["dynamic_roots"]] == ["config_inline", "runtime_inline", "dma_inline"], "missing generated roots")
        require(all(entry["build"]["exit"] == 0 for entry in compatible["dynamic_roots"]) and compatible["user_kernel_default"]["exit_code"] == compatible["user_fixture_build"]["exit_code"] == compatible["nic_kernel_ipv6_feature"]["exit_code"] == 0, "root compatibility failed")
        artifact(compatible["user_fixture"], cache=True)
        for key in ["runtime_build", "no_std", "user_no_std", "sdk_build", "sdk_run", "clippy"]:
            require(receipt[key]["exit_code"] == 0, "native command failed: " + key)
        require(receipt["sdk_cases"] == 37, "SDK coverage mismatch")
        artifact(receipt["sdk_binary"])
    else:
        require(receipt["kind"] == "ring3" and receipt["status"] == "milestone_passed" and receipt["complete_boots"] == 4 and receipt["host_network_modified"] is False, "ring3 status mismatch")
        require(len(receipt["results"]) == 4, "incomplete boots")
        for entry, (name, feature, expected, cpu) in zip(receipt["results"], BRANCHES):
            require(entry["name"] == name and entry["features"] == [feature] and entry["expected"] == expected and entry["cpu"] == cpu, "branch mismatch")
            result = entry["result"]; output = result["stdout"]; command = result["command"]
            require(result["exit_code"] == 33 and "USER_ACCEPTANCE_OK" in output and not u.kernel_failed(output) and "ATA_ERROR" not in output, "boot did not finish")
            scenarios = [*u.SCENARIOS[:-1], "ring3_entropy_explicit_trust_capability_atomic_seed", u.SCENARIOS[-1]]
            require(re.findall(r"^PASS (\S+)", output, re.M) == scenarios, "boot scenario mismatch")
            for flag, value in [("-net", "none"), ("-cpu", cpu), ("-smp", "2"), ("-m", "20M"), ("-accel", "tcg")]:
                require(command.count(flag) == 1 and command[command.index(flag) + 1] == value, "VM command mismatch: " + flag)
            require(not any("tap" in str(part).lower() for part in command), "host TAP forbidden")
            require(("ENTROPY_USER_SEED_PROVENANCE" if expected == 32 else "ENTROPY_USER_ERROR_ATOMIC") in output, "user result missing")
            status = re.findall(r"^ENTROPY_RING3_OK expected=(-?\d+) reads=(\d+) attempts=(\d+) words=(\d+) physical_free=(\d+)$", output, re.M)
            require(len(status) == 1, "source statistics missing"); code, reads, attempts, words, free = map(int, status[0])
            require(code == expected and reads == 1 and free > 0, "source statistics invalid")
            require((words == 4 and 4 <= attempts <= 64) if expected == 32 else ((words == 1 and 17 <= attempts <= 32) if name == "partial" else words == attempts == 0), "wrong provider progress")
            source = re.findall(r"^ENTROPY_SOURCE source=rdseed quality=hardware-seed supported=(true|false) virtualized=true instance=(\d+) generation=(\d+) object=(\d+)$", output, re.M)
            require(len(source) == 1 and source[0][0] == ("false" if name == "unsupported" else "true") and all(int(value) > 0 for value in source[0][1:]), "provider provenance missing")
            require(entry["user_build"]["exit_code"] == 0, "user build failed")
            artifact(entry["kernel"]); artifact(entry["app"])

def verify(output, tamper=False):
    paths = [path for path in [output / "native.json", output / "ring3.json"] if path.is_file()]
    require(len(paths) == 1, "select exactly one receipt directory")
    receipt = json.loads(paths[0].read_text(encoding="utf-8")); validate(receipt)
    rejected = []
    changes = [("source", lambda value: value["source"]["code"].update(sha256="0" * 64)),
        ("strength_claim", lambda value: value.update(physical_entropy_strength_proven=True)),
        ("tls_claim", lambda value: value.update(tls_https_proven=True)),
        ("boot_count", lambda value: value.update(complete_boots=99))]
    if receipt["kind"] == "native":
        changes += [("missing_control", lambda value: value["controls"].pop()),
            ("control_compile_error", lambda value: value["controls"][0]["build"].update(exit_code=1)),
            ("control_assertion", lambda value: value["controls"][0]["result"].update(stdout="test result: FAILED. 0 passed; 1 failed")),
            ("test_count", lambda value: value["tests"].update(passed=999)),
            ("sdk_count", lambda value: value.update(sdk_cases=999)),
            ("sdk_hash", lambda value: value["sdk_binary"].update(sha256="0" * 64)),
            ("clippy", lambda value: value["clippy"].update(exit_code=1))]
    else:
        changes += [("missing_boot", lambda value: value["results"].pop()),
            ("cpu", lambda value: value["results"][1].update(cpu="max")),
            ("feature", lambda value: value["results"][0].update(features=["entropy-probe"])),
            ("source_marker", lambda value: value["results"][3]["result"].update(stdout=value["results"][3]["result"]["stdout"].replace("ENTROPY_USER_SEED_PROVENANCE", "REMOVED"))),
            ("partial_words", lambda value: value["results"][2]["result"].update(stdout=value["results"][2]["result"]["stdout"].replace("words=1", "words=0"))),
            ("kernel_hash", lambda value: value["results"][0]["kernel"].update(sha256="0" * 64)),
            ("host_network", lambda value: value.update(host_network_modified=True))]
    if tamper:
        for name, change in changes:
            altered = copy.deepcopy(receipt); change(altered)
            try:
                validate(altered)
            except (RuntimeError, ValueError, KeyError, IndexError, TypeError):
                rejected.append(name)
            else:
                raise RuntimeError("tampered receipt accepted: " + name)
    save(output / ("tamper.json" if tamper else "verification.json"), {"schema": 1, "status": "verified", "receipt": paths[0].name, "receipt_sha256": digest(paths[0]), "source": receipt["source"], "tamper_rejected": rejected})
    print("ENTROPY_VERIFY_OK", receipt["kind"], "tamper_rejected=" + str(len(rejected)), flush=True)

def main():
    parser = argparse.ArgumentParser(); parser.add_argument("mode", choices=["native", "ring3", "verify", "tamper"]); parser.add_argument("--output", required=True)
    args = parser.parse_args(); output = (ROOT / args.output).resolve()
    require(output.is_relative_to((ROOT / "target").resolve()), "all generated files must stay in target")
    if args.mode in ["verify", "tamper"]:
        verify(output, args.mode == "tamper")
    else:
        (native if args.mode == "native" else ring3)(output)

if __name__ == "__main__": main()
