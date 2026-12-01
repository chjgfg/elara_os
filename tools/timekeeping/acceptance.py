"""Reproducible host, isolated-QEMU and compiled gate-removal acceptance.
No host clock, timezone or physical CMOS is modified. All scratch is in target.
"""
import argparse
import hashlib
import io
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "target/timekeeping"
QEMU = Path(os.environ.get("ELARA_TIMEKEEPING_QEMU", OUT / "platform/qemu-20260811/qemu-system-x86_64.exe"))
ZIG = Path(os.environ.get("ELARA_TIMEKEEPING_ZIG", OUT / "platform/zig-x86_64-windows-0.14.1/zig.exe"))
ELF = OUT / "kernel-target/x86_64-unknown-none/release/elara-timekeeping-kernel"
RAW = OUT / "timekeeping-kernel.bin"
CLI = OUT / "timekeeping-cli.exe"
CHECKS = []


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_sha(path):
    data = path.read_bytes()
    if b"\0" not in data:
        try:
            data.decode("utf-8")
            data = data.replace(b"\r\n", b"\n")
        except UnicodeDecodeError:
            pass
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def source_manifest():
    p = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT, capture_output=True, check=True)
    names = set(p.stdout.decode("utf-8").split("\0"))
    rows = []
    for name in sorted(names):
        if not name or "/target/" in "/" + name or name.startswith("docs/timekeeping-acceptance") or name in ("README.md", "docs/timekeeping.md"):
            continue
        path = ROOT / name
        if path.is_file():
            rows.append({"path": name, "sha256": source_sha(path)})
    return {"sha256": hashlib.sha256(canonical(rows)).hexdigest(), "files": rows}


def environment(target):
    env = os.environ.copy()
    tmp = OUT / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    env.update({"TMP": str(tmp), "TEMP": str(tmp), "TMPDIR": str(tmp), "CARGO_TARGET_DIR": str(OUT / target)})
    env.pop("RUSTFLAGS", None)
    return env


def run(args, *, env=None, cwd=ROOT, expected=0, stdin=None, timeout=1800):
    args = [str(a) for a in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    item = {"command": args, "cwd": str(cwd), "stdin": stdin, "expected_exit": expected}
    CHECKS.append(item)
    child = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    buffers = {"stdout": [], "stderr": []}
    def read(stream, key):
        for line in stream:
            buffers[key].append(line)
            print(line, end="", file=sys.stderr if key == "stderr" else sys.stdout, flush=True)
    threads = [threading.Thread(target=read, args=(child.stdout, "stdout")), threading.Thread(target=read, args=(child.stderr, "stderr"))]
    for thread in threads:
        thread.start()
    if stdin is not None:
        child.stdin.write(stdin)
        child.stdin.close()
    try:
        child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(child.pid), "/T", "/F"], capture_output=True, check=False)
        else:
            child.kill()
        child.wait()
        item["timed_out"] = True
    for thread in threads:
        thread.join()
    item.update({k: "".join(v) for k, v in buffers.items()})
    item["exit_code"] = child.returncode
    print("EXIT", child.returncode, flush=True)
    allowed = [expected] if isinstance(expected, int) else expected
    if item.get("timed_out") or child.returncode not in allowed:
        raise RuntimeError("command failed: " + subprocess.list2cmdline(args))
    return item


def rust_files():
    paths = list((ROOT / "src/timekeeping").glob("*.rs"))
    paths += list((ROOT / "tests/timekeeping").glob("*.rs"))
    paths += [ROOT / p for p in ["src/timekeeping/baremetal/main.rs", "src/device/rtc.rs", "src/device/baremetal/rtc.rs", "tests/timekeeping.rs", "tools/timekeeping/main.rs"]]
    return sorted(paths)


def write_harness(folder, source):
    folder.mkdir(parents=True, exist_ok=True)
    text = 'extern crate self as elara_os;\n'
    text += '#[path = ' + json.dumps((source / "src/timekeeping/mod.rs").as_posix()) + '] pub mod timekeeping;\n'
    text += 'pub mod device { #[path = ' + json.dumps((source / "src/device/rtc.rs").as_posix()) + '] pub mod rtc; }\n'
    text += '#[path = ' + json.dumps((source / "tests/timekeeping/mod.rs").as_posix()) + '] mod integration;\n'
    path = folder / "harness.rs"
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def host_checks():
    env = environment("candidate-target")
    run(["rustc", "--version"], env=env)
    run(["cargo", "--version"], env=env)
    run(["rustfmt", "--edition", "2021", "--config", "skip_children=true", "--check", *rust_files()], env=env)
    # Python syntax check stays in memory; no __pycache__ outside target.
    compile(Path(__file__).read_text(encoding="utf-8"), str(__file__), "exec")
    regression = run(["cargo", "test", "--locked", "--lib"], env=env, expected=[0, 101])
    assert "running 1471 tests" in regression["stdout"], "candidate test binary has wrong test inventory"
    for name in ["calendar_vectors_and_boundaries", "sample_units_fraction_clock_identity_and_wall_adjustment_are_independent", "strict_format_and_offset_keep_epoch", "rtc_bcd_binary_12_24_and_century"]:
        assert "test timekeeping::tests::" + name + " ... ok" in regression["stdout"], name
    repository = {"status": "passed"}
    if regression["exit_code"]:
        output = regression["stdout"] + regression["stderr"]
        name = "shell::tests::cat_prints_file_contents_and_reports_limits"
        assert "1 failed;" in output and "---- " + name + " stdout ----" in output
        assert 'text.contains("exceeds the 65536-byte display limit")' in output
        repository = baseline_shell_control(name, env)
    timekeeping = run(["cargo", "test", "--locked", "--test", "timekeeping", "--", "--nocapture"], env=env)
    assert "16 passed; 0 failed; 0 ignored" in timekeeping["stdout"]
    runtime = run(["cargo", "test", "--locked", "--test", "task_runtime"], env=env, expected=[0, 101])
    runtime_repository = {"status": "passed"}
    if runtime["exit_code"]:
        output = runtime["stdout"] + runtime["stderr"]
        name = "acceptance::executable_reports_live_qos_and_join_returns_worker_budget"
        assert "5 passed; 1 failed;" in output and "---- " + name + " stdout ----" in output
        assert "assertion failed: result.stderr.is_empty()" in output
        candidate_stderr = runtime_child_control(runtime, ROOT, env)
        runtime_repository = baseline_runtime_control(name, candidate_stderr, env)
    run(["cargo", "build", "--locked"], env=env)
    run(["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"], env=env)
    run(["rustc", "--edition", "2021", "-D", "warnings", ROOT / "tools/timekeeping/main.rs", "-o", CLI], env=env)
    return {"cli_sha256": sha(CLI), "repository_regression": repository, "repository_runtime_regression": runtime_repository, "candidate_cargo_target": env["CARGO_TARGET_DIR"], "baseline_cargo_target": str(OUT / "baseline-target"), "candidate_unit_test_inventory": 1471, "timekeeping_unit_tests": 4, "timekeeping_integration_tests": 16, "format_scope": [str(p.relative_to(ROOT)) for p in rust_files()]}


def baseline_checkout():
    baseline = "61a975a06b9e230768ccf18517926eaa9035fa84"
    folder = OUT / "baseline-control"
    folder.mkdir(parents=True, exist_ok=True)
    data = subprocess.check_output(["git", "archive", "--format=tar", baseline], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(folder, filter="data")
    assert not (folder / "src/timekeeping").exists(), "control must omit the module"
    return baseline, folder


def baseline_shell_control(test, env):
    baseline, folder = baseline_checkout()
    env = {**env, "CARGO_TARGET_DIR": str(OUT / "baseline-target")}
    # Prove the Shell gate and its implementation are the same as the candidate.
    for path in [folder / "src/shell.rs", *list((folder / "src/script").rglob("*.rs"))]:
        assert source_sha(path) == source_sha(ROOT / path.relative_to(folder))
    item = run(["cargo", "test", "--locked", "--lib", test, "--", "--exact", "--nocapture"], env=env, cwd=folder, expected=101)
    output = item["stdout"] + item["stderr"]
    assert "running 1 test" in output and "0 passed; 1 failed" in output
    assert 'text.contains("exceeds the 65536-byte display limit")' in output
    print("BASELINE_FAILURE_CONFIRMED", test, baseline, flush=True)
    return {"status": "known_baseline_failure", "test": test, "baseline": baseline, "baseline_excludes_timekeeping": True, "same_shell_and_script_lf_normalized_bytes": True, "global_suite_passed": False}


def runtime_child_control(item, folder, env):
    # Reuse only the fixture created by the unmodified failing test. Capture the
    # child's actual stderr, which the original assertion does not print.
    roots = re.findall(r"^Data root: (.+)$", item["stdout"], re.MULTILINE)
    assert len(roots) == 1
    local_root = roots[0].strip().removeprefix("\\\\?\\")
    config = Path(local_root).with_suffix(".runtime.env")
    assert config.is_file() and config.resolve().is_relative_to((folder / "target").resolve())
    commands = "\nsleep 3600 bg\nsleep 3600 &\njobs\nps\nruntime\nkill %1\nwait %1\nkill 1\nwait 1\nruntime\nexit 0\n"
    child = run([Path(env["CARGO_TARGET_DIR"]) / "debug/elara-host.exe", config], env=env, cwd=folder, stdin=commands, timeout=60)
    assert child["stderr"] == "Error: execution cancelled\n", repr(child["stderr"])
    for marker in ["[1] joined: exited 143", "[1] cancelled 130", "workers=1/48", "qos=Utility workers=0", "Bye."]:
        assert marker in child["stdout"], marker
    return child["stderr"]


def baseline_runtime_control(test, candidate_stderr, env):
    baseline, folder = baseline_checkout()
    env = {**env, "CARGO_TARGET_DIR": str(OUT / "baseline-target")}
    # All pre-existing Rust sources and integration tests must be identical;
    # only the two required module declarations are removed for comparison.
    compared = []
    for directory in ["src", "tests"]:
        for path in sorted((folder / directory).rglob("*.rs")):
            if "target" in path.relative_to(folder).parts:
                continue
            name = path.relative_to(folder).as_posix()
            original = path.read_text(encoding="utf-8")
            current = (ROOT / name).read_text(encoding="utf-8")
            if name == "src/lib.rs":
                current = current.replace("pub mod timekeeping;\n", "", 1)
            elif name == "src/device/mod.rs":
                current = current.replace("pub mod rtc;\n", "", 1)
            assert current == original, name
            compared.append(name)
    item = run(["cargo", "test", "--locked", "--test", "task_runtime", test, "--", "--exact", "--nocapture"], env=env, cwd=folder, expected=101)
    output = item["stdout"] + item["stderr"]
    assert "running 1 test" in output and "0 passed; 1 failed" in output
    assert "assertion failed: result.stderr.is_empty()" in output
    assert runtime_child_control(item, folder, env) == candidate_stderr
    print("BASELINE_FAILURE_CONFIRMED", test, baseline, flush=True)
    return {"status": "known_baseline_failure", "test": test, "baseline": baseline, "baseline_excludes_timekeeping": True, "same_preexisting_rust_sources_lf_normalized": compared, "child_stderr": candidate_stderr, "suite_passed": False}


def cli_checks():
    env = environment("candidate-target")
    cases = [
        ([], "utc", 0, "2000-01-01T00:00:00Z"),
        ([], "unix", 0, "unix_seconds=946684800 nanosecond=0"),
        ([], "status", 0, "quality=RtcUnverified"),
        ([], "rtc-read", 0, "2000-01-01T00:00:00Z"),
        ([], "set 2030-01-01T00:00:00Z", 3, "ERROR Unauthorized"),
        ([], "rtc-write 2030-01-01T00:00:00Z", 3, "ERROR Unauthorized"),
        (["--fixture-control"], "set 2023-02-29T00:00:00Z", 2, "Syntax"),
        (["--fixture-control"], "set 2030-01-01T00:00:00Z", 0, "Applied"),
        (["--fixture-rtc-write"], "rtc-write 2042-12-31T23:59:58Z", 0, "rtc_written old="),
        (["--fixture-control"], "rtc-write 2030-01-01T00:00:00Z", 3, "Unauthorized"),
        (["--fixture-rtc-write"], "set 2030-01-01T00:00:00Z", 3, "Unauthorized"),
        (["--rtc-unavailable"], "rtc-read", 5, "RetryExhausted(Io)"),
        ([], "x" * 97, 2, "Syntax"),
    ]
    for flags, command, code, needle in cases:
        item = run([CLI, *flags, *command.split()], env=env, expected=code, timeout=15)
        if needle not in item["stdout"] + item["stderr"]:
            raise AssertionError("CLI missing expected output " + needle)
    batch = "utc\noffset 480\nlocal\nfixture-tick 3\nset 2030-01-01T00:00:00Z\nfixture-tick 4\nlocal\nunix\n"
    item = run([CLI, "--fixture-control", "--batch"], env=env, stdin=batch, timeout=15)
    for needle in ["2000-01-01T08:00:00+08:00", "2030-01-01T08:00:00+08:00", "nanosecond=333333333"]:
        assert needle in item["stdout"], needle
    item = run([CLI, "--batch"], env=env, stdin="x" * 98 + "\n", expected=2, timeout=15)
    run([CLI, "--batch"], env=env, stdin="utc\n" * 129, expected=2, timeout=15)
    print("TIMEKEEPING_CLI_ACCEPTANCE_OK 16", flush=True)
    return {"process_cases": 16, "adapter": "in_memory_fixture_only"}


def build_kernel():
    assert QEMU.is_file(), QEMU
    assert ZIG.is_file(), ZIG
    env = environment("kernel-target")
    env["RUSTFLAGS"] = "-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T" + (ROOT / "src/memory/baremetal/link.ld").as_posix()
    manifest = ROOT / "src/timekeeping/baremetal/Cargo.toml"
    run(["cargo", "clippy", "--locked", "--manifest-path", manifest, "--target", "x86_64-unknown-none", "--release", "--", "-D", "warnings"], env=env)
    run(["cargo", "build", "--locked", "--manifest-path", manifest, "--target", "x86_64-unknown-none", "--release"], env=env)
    run([ZIG, "objcopy", "-O", "binary", ELF, RAW], env=env)
    run([QEMU, "--version"], env=env)
    run([ZIG, "version"], env=env)
    return {"elf_sha256": sha(ELF), "raw_sha256": sha(RAW), "qemu_sha256": sha(QEMU), "zig_sha256": sha(ZIG)}


def boot(mode, base):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    args = [QEMU, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "1", "-m", "128", "-display", "none", "-serial", "stdio", "-monitor", "none", "-net", "none", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-rtc", f"base={base},clock=vm", "-kernel", RAW, "-append", str(mode)]
    if mode:
        args += ["-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off"]
    args = [str(a) for a in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    child = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    lines, events = [], []
    messages = queue.Queue()
    def reader():
        for line in child.stdout:
            messages.put(line)
        messages.put(None)
    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    reset = False
    timed_out = False
    deadline = time.monotonic() + 45
    try:
        while True:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            try:
                line = messages.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is None:
                break
            lines.append(line)
            print(line, end="", flush=True)
            if mode and not reset and "READY_SYSTEM_RESET" in line:
                with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                    f = sock.makefile("rw", encoding="utf-8", newline="\n")
                    events.append(json.loads(f.readline()))
                    for command in ["qmp_capabilities", "system_reset"]:
                        f.write(json.dumps({"execute": command}) + "\n")
                        f.flush()
                        while True:
                            response = json.loads(f.readline())
                            events.append(response)
                            if "error" in response:
                                raise RuntimeError(response)
                            if "return" in response:
                                break
                reset = True
                print("QMP system_reset acknowledged", flush=True)
        child.wait(timeout=3)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        thread.join(timeout=3)
    output = "".join(lines)
    item = {"mode": mode, "rtc_base": base, "command": args, "exit_code": child.returncode, "stdout": output, "qmp_messages": events, "reset_acknowledged": reset, "timed_out": timed_out}
    CHECKS.append(item)
    print("QEMU_EXIT", child.returncode, flush=True)
    assert not timed_out and child.returncode == 33 and "FAIL" not in output
    for marker in ["TIMEKEEPING_ACCEPTANCE_OK", "PASS monotonic_isolation", "budget_stop=3 wake=12 timers=5,8,12", "PASS hardware_commands", "RTC " + base[:10]]:
        assert marker in output, marker
    if mode:
        assert reset and "PASS rtc_retained_same_vm_reset" in output
        assert "PASS rtc_explicit_write_readback" in output
    else:
        expected = "2000-01-01" if base.startswith("1999") else "2000-02-29"
        assert "RTC " + expected in output
    return item


def mutation_checks():
    # Only target copies are changed. Each mutant must compile and then hit the
    # named original assertion; build errors, timeout and unrelated crashes fail.
    env = environment("mutation-target")
    cases = [
        ("clock_identity", "src/timekeeping/clock.rs", "if s.instance != self.last.instance || s.rate != self.last.rate {", "if false {", "integration::boundaries::clock_preserves_fractions_and_rejects_foreign_or_reversed_samples", "WrongClock"),
        ("fraction", "src/timekeeping/clock.rs", "/ u128::from(s.rate.numerator);", "/ u128::from(s.rate.numerator) / 1_000_000_000 * 1_000_000_000;", "integration::boundaries::clock_preserves_fractions_and_rejects_foreign_or_reversed_samples", "333333333"),
        ("clock_control", "src/timekeeping/service.rs", "if control.instance != self.instance {", "if false && control.instance != self.instance {", "integration::boundaries::control_is_instance_bound_and_offset_does_not_change_utc_or_correction", "Unauthorized"),
        ("rtc_control", "src/device/rtc.rs", "service\n        .authorize_rtc(permit)\n        .map_err(|_| RtcError::Unauthorized)?;", "let _ = service.authorize_rtc(permit);", "integration::write_refuses_foreign_permit_before_bus_mutation_and_reports_restore_failure", "Unauthorized"),
        ("rtc_uip", "src/device/rtc.rs", "if status_a & 0x80 != 0 || bus.read(0x0a)? & 0x80 != 0 {", "if (status_a & 0x80 != 0 || bus.read(0x0a)? & 0x80 != 0) && false {", "integration::rtc_snapshot_retries_are_bounded_and_battery_failure_is_explicit", "UpdateInProgress"),
        ("rtc_restore", "src/device/rtc.rs", "if bus.write(r, v).is_err() {\n            if bus.write(0x0b, old_b).is_err() {\n                return Err(RtcError::ControlRestoreFailed);\n            }", "if bus.write(r, v).is_err() {", "integration::rtc_failures::rtc_write_each_failure_restores_control_or_reports_unknown_state", "restore failed at write 2"),
    ]
    results = []
    paths = [*list((ROOT / "src/timekeeping").glob("*.rs")), ROOT / "src/device/rtc.rs", *list((ROOT / "tests/timekeeping").glob("*.rs"))]
    for name, filename, old, new, test, assertion in cases:
        folder = OUT / "mutations" / name
        for path in paths:
            destination = folder / path.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)
        target = folder / filename
        original = target.read_text(encoding="utf-8")
        assert original.count(old) == 1, (name, "mutation anchor mismatch")
        target.write_text(original.replace(old, new), encoding="utf-8", newline="\n")
        harness = write_harness(folder, folder)
        binary = folder / "tests.exe"
        run(["rustc", "--edition", "2021", "--test", harness, "-o", binary], env=env)
        item = run([binary, "--exact", test, "--nocapture"], env=env, expected=101, timeout=30)
        output = item["stdout"] + item["stderr"]
        assert "running 1 test" in output and "1 failed" in output and assertion in output
        assert "assertion" in output, "must hit a test assertion"
        results.append({"gate": name, "test": test, "expected_assertion": assertion, "compiled": True, "assertion_failed_as_expected": True})
        print("NECESSITY_GATE_OK", name, flush=True)
    return results


def save_receipt(path, receipt):
    payload_hash = hashlib.sha256(canonical(receipt)).hexdigest()
    envelope = {"schema": "elara-timekeeping-acceptance-v1", "payload_sha256": payload_hash, "receipt": receipt}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    imported = json.loads(path.read_text(encoding="utf-8"))
    assert imported == envelope and hashlib.sha256(canonical(imported["receipt"])).hexdigest() == payload_hash
    print("RECEIPT_ROUNDTRIP_OK", path, "file_sha256=" + sha(path), "payload_sha256=" + payload_hash, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["all", "host", "hardware", "mutations"], default="all")
    parser.add_argument("--receipt", type=Path, default=OUT / "acceptance.json")
    args = parser.parse_args()
    before = source_manifest()
    receipt = {"status": "running", "scope": "timekeeping_v1_affected", "date": "2026-12-01", "phase": args.phase, "baseline": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(), "source": before, "source_scope_note": "All repository files except target products and derived timekeeping receipt/ledger/README; executable sources and acceptance tools are included", "checks": CHECKS, "limits": ["independent module command; no system Shell/Ring3 ABI", "RTC retention only within the same QEMU instance across system_reset; no power-off persistence", "single-core existing PIT/IRQ backend; no SMP claim", "fixed UTC offsets, no timezone database, leap seconds, NTP or slew"]}
    urls = {"invocation.html": "https://www.qemu.org/docs/master/system/invocation.html", "mc146818rtc.c": "https://qemu.googlesource.com/qemu/+/refs/heads/master/hw/rtc/mc146818rtc.c", "mc146818rtc_regs.h": "https://qemu.googlesource.com/qemu/+/refs/heads/master/include/hw/rtc/mc146818rtc_regs.h"}
    receipt["specifications"] = [{"name": name, "source": url, "sha256": sha(OUT / "specs" / name)} for name, url in urls.items() if (OUT / "specs" / name).is_file()]
    try:
        if args.phase in ["all", "host"]:
            receipt["host"] = host_checks()
            receipt["cli"] = cli_checks()
        if args.phase in ["all", "hardware"]:
            receipt["kernel"] = build_kernel()
            receipt["qemu"] = [boot(0, "1999-12-31T23:59:57"), boot(0, "2000-02-28T23:59:57"), boot(1, "2041-01-01T00:00:00")]
        if args.phase in ["all", "mutations"]:
            receipt["necessity"] = mutation_checks()
        after = source_manifest()
        assert before == after, "source changed during acceptance"
        receipt["test_results"] = [{"command": item["command"], "counts": [list(row) for row in re.findall(r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored", item.get("stdout", ""))]} for item in CHECKS if "test result:" in item.get("stdout", "")]
        receipt["status"] = "passed"
        print("TIMEKEEPING_ACCEPTANCE_OK", args.phase, "source_sha256=" + before["sha256"], flush=True)
    except BaseException as error:
        receipt["status"] = "failed"
        receipt["error"] = repr(error)
        save_receipt(args.receipt, receipt)
        raise
    save_receipt(args.receipt, receipt)


if __name__ == "__main__":
    main()
