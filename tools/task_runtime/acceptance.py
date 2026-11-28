"""Reproducible task-runtime checks. All generated fixtures stay under target/."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
import re
import threading

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/task-runtime"
KERNEL = ROOT / "src/task_runtime/baremetal"
TOOLS = ROOT / "target/platform-tools"
QEMU = TOOLS / "qemu-20260811/qemu-system-x86_64.exe"
ZIG = TOOLS / "zig-x86_64-windows-0.14.1/zig.exe"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def snapshot():
    paths = [p for directory in (ROOT / "src", ROOT / "tests", ROOT / "tools/task_runtime")
             for p in directory.rglob("*") if p.is_file() and p.suffix in (".rs", ".S", ".ld", ".toml", ".lock", ".py")]
    paths += [ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "tools/linux_acceptance.py"]
    files = [{"path": p.relative_to(ROOT).as_posix(), "bytes": p.stat().st_size, "sha256": digest(p)}
             for p in sorted(set(paths), key=lambda p: p.relative_to(ROOT).as_posix())]
    rows = [f"{p['path']}:{p['bytes']}:{p['sha256']}" for p in files]
    return {"count": len(files), "sha256": hashlib.sha256("\n".join(rows).encode()).hexdigest(), "files": files}


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    require(json.loads(path.read_text(encoding="utf-8")) == value, "receipt roundtrip")


def run(args, *, env=None, timeout=600):
    args = [str(a) for a in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    start = time.monotonic()
    result = subprocess.run(args, cwd=ROOT, env=env, timeout=timeout)
    print("COMMAND_EXIT", result.returncode, "seconds", round(time.monotonic() - start, 3), flush=True)
    require(result.returncode == 0, f"command failed ({result.returncode}): {args[0]}")


def capture(args, *, env=None, timeout=1800):
    args = [str(a) for a in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    start = time.monotonic()
    child = subprocess.Popen(args, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
    expired = threading.Event()
    def stop():
        expired.set()
        child.kill()
    watchdog = threading.Timer(timeout, stop)
    watchdog.start()
    lines = []
    try:
        for line in child.stdout:
            lines.append(line)
            print(line, end="", flush=True)
        code = child.wait()
    finally:
        watchdog.cancel()
        if child.poll() is None:
            child.kill()
            child.wait()
    entry = {"command": args, "exit_code": code, "seconds": round(time.monotonic() - start, 3), "stdout": "".join(lines)}
    print("COMMAND_EXIT", code, "seconds", entry["seconds"], flush=True)
    require(not expired.is_set() and code == 0, "command failed or timed out")
    return entry


def tests(args, *, env=None):
    result = capture(args, env=env)
    names = re.findall(r"^test (\S+) \.\.\.", result["stdout"], re.MULTILINE)
    summary = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", result["stdout"])
    require(len(summary) == 1, "missing test summary")
    passed, failed, ignored = map(int, summary[0])
    require(passed > 0 and failed == 0 and ignored == 0 and len(names) == passed, "test coverage mismatch")
    result.update(passed=passed, failed=failed, ignored=ignored, test_names=names)
    return result


def test_groups():
    return [("elara_os", ["task_runtime::"]), ("elara_os", ["tasks::tests::"]),
            ("elara_os", ["script::control::tests::"]), ("elara_os", ["script::jobs::observation_tests::"]),
            ("elara_os", ["filesystem::tests::system_providers::"]),
            ("elara_os", ["shell::tests::ps_reports_a_held_task_before_and_after_completion", "--exact"]),
            ("elara_os", ["shell::tests::tasks_are_listed_waited_and_never_host_processes", "--exact"]),
            ("task_runtime", []), ("task_lifecycle_cli", []),
            ("script_language", ["job_tests::"]), ("script_language", ["stream_tests::"]),
            ("script_language", ["nested_tests::"]), ("execution_cli", [])]


def windows():
    before = snapshot()
    env = os.environ.copy()
    env["CARGO_INCREMENTAL"] = "0"
    report = {"source": before, "results": [], "status": "running"}
    report["clippy"] = capture(["cargo", "clippy", "--offline", "--locked", "--all-targets", "--", "-D", "warnings"], env=env)
    for target, filters in test_groups():
        command = ["cargo", "test", "--offline", "--locked", "--lib"] if target == "elara_os" else ["cargo", "test", "--offline", "--locked", "--test", target]
        result = tests([*command, *filters[:1], "--", *filters[1:], "--test-threads=1", "--nocapture"], env=env)
        result.update(target=target, filter=filters)
        report["results"].append(result)
        save(OUTPUT / "windows-latest.json", report)
    report["build"] = capture(["cargo", "build", "--offline", "--locked"], env=env)
    identities = [(r["target"], n) for r in report["results"] for n in r["test_names"]]
    require(len(identities) == len(set(identities)), "duplicate Windows test names")
    require(before == snapshot(), "source changed during Windows acceptance")
    report.update(status="passed", passed=len(identities), failed=0, ignored=0)
    save(OUTPUT / "windows-latest.json", report)
    print("WINDOWS_RUNTIME_ACCEPTANCE_OK", len(identities), flush=True)


def policy():
    before = snapshot()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    binary = OUTPUT / ("policy-tests.exe" if os.name == "nt" else "policy-tests")
    run(["rustc", "--edition", "2021", "-D", "warnings", "--test", ROOT / "src/task_runtime/policy/mod.rs", "-o", binary])
    result = tests([binary, "--nocapture"])
    require(before == snapshot(), "source changed during policy acceptance")
    save(OUTPUT / "policy-latest.json", {"source": before, "result": result})


def build_kernel():
    before = snapshot()
    require(ZIG.is_file(), "portable Zig not installed")
    env = os.environ.copy()
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = "-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T" + (KERNEL / "link.ld").as_posix()
    check = capture(["cargo", "clippy", "--offline", "--locked", "--manifest-path", KERNEL / "Cargo.toml", "--target", "x86_64-unknown-none",
                     "--target-dir", OUTPUT / "kernel", "--release", "--", "-D", "warnings"], env=env)
    run(["cargo", "build", "--offline", "--locked", "--manifest-path", KERNEL / "Cargo.toml", "--target", "x86_64-unknown-none",
         "--target-dir", OUTPUT / "kernel", "--release"], env=env)
    elf = OUTPUT / "kernel/x86_64-unknown-none/release/elara-runtime-kernel"
    binary = OUTPUT / "kernel.bin"
    run([ZIG, "objcopy", "-O", "binary", elf, binary])
    data = elf.read_bytes()
    require(data[:5] == bytes([127, 69, 76, 70, 2]) and struct.unpack_from("<H", data, 18)[0] == 62, "not an x86-64 ELF")
    raw = binary.read_bytes()
    header = raw[:8192].find(struct.pack("<I", 0x1BADB002))
    require(header >= 0, "missing Multiboot header")
    require(sum(struct.unpack_from("<III", raw, header)) & 0xFFFFFFFF == 0, "invalid Multiboot checksum")
    artifact = {"elf": {"path": elf.relative_to(ROOT).as_posix(), "bytes": elf.stat().st_size, "sha256": digest(elf)},
                "image": {"path": binary.relative_to(ROOT).as_posix(), "bytes": len(raw), "sha256": digest(binary)}}
    require(before == snapshot(), "source changed during kernel build")
    save(OUTPUT / "kernel-build.json", {"source": before, "artifact": artifact, "clippy": check})
    print("BAREMETAL_BUILD_OK", json.dumps(artifact), flush=True)


def baremetal(scenario=None):
    manifest = json.loads((OUTPUT / "kernel-build.json").read_text(encoding="utf-8"))
    before = snapshot()
    require(manifest["source"] == before, "kernel build source is stale")
    for value in manifest["artifact"].values():
        require(digest(ROOT / value["path"]) == value["sha256"], "kernel artifact changed")
    results = []
    names = ["preemption", "realtime", "inheritance", "wheel", "memory", "io", "io_global", "memory_lifecycle", "realtime_inheritance", "io_failure"]
    for number in range(len(names)) if scenario is None else [scenario]:
        disk = OUTPUT / "disks" / f"scenario-{number}.img"
        disk.parent.mkdir(parents=True, exist_ok=True)
        disk.write_bytes(bytes(2 * 1024 * 1024))
        args = [QEMU, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "1", "-m", "64",
                "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
                "-net", "none", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-kernel", OUTPUT / "kernel.bin", "-append", str(number)]
        args += disk_args(number, disk)
        print("BAREMETAL_SCENARIO", names[number], flush=True)
        start = time.monotonic()
        child = subprocess.Popen([str(a) for a in args], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        try:
            stdout = child.communicate(timeout=60)[0].decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            child.kill()
            stdout = child.communicate()[0].decode("utf-8", errors="replace")
            print(stdout, end="", flush=True)
            raise RuntimeError(f"bare-metal scenario timed out: {names[number]}") from None
        print(stdout, end="", flush=True)
        result = {"scenario": names[number], "command": [str(a) for a in args], "exit_code": child.returncode, "seconds": round(time.monotonic() - start, 3), "stdout": stdout}
        results.append(result)
        save(OUTPUT / "baremetal-latest.json", {"source": before, "artifact": manifest["artifact"], "results": results})
        require(child.returncode == 33 and f"PASS {names[number]} " in stdout and "ELARA_BAREMETAL_ACCEPTANCE_OK" in stdout and "FAIL" not in stdout,
                f"bare-metal scenario failed: {names[number]} ({child.returncode})")
        if number in (5,6):
            raw = disk.read_bytes()
            expected = bytearray(len(raw))
            for sector in range(8, 16 if number==6 else 12):
                expected[sector * 512:(sector + 1) * 512] = struct.pack("<H", 0xA000 | sector) * 256
            require(raw == expected, "disk readback or outside-sector boundary mismatch")
            result["host_disk_readback"] = {"sha256": digest(disk), "outside_sectors_unchanged": True}
        elif number == 9:
            require(disk.read_bytes() == bytes(2 * 1024 * 1024), "failed IO changed disk")
            result["host_disk_readback"] = {"sha256": digest(disk), "all_sectors_unchanged": True}
    require(snapshot() == before, "source changed during bare-metal acceptance")
    save(OUTPUT / "baremetal-latest.json", {"source": before, "artifact": manifest["artifact"], "results": results})
    print("BAREMETAL_ACCEPTANCE_OK", len(results), flush=True)


def disk_args(scenario, disk):
    if scenario != 9:
        return ["-drive", f"if=ide,index=0,format=raw,file={disk}"]
    config = disk.with_suffix(".blkdebug")
    config.write_text('[inject-error]\nevent = "pwritev"\niotype = "write"\nerrno = "5"\nonce = "on"\nimmediately = "on"\n', encoding="ascii")
    device = {"driver": "blkdebug", "node-name": "fault", "config": str(config),
              "image": {"driver": "raw", "file": {"driver": "file", "filename": str(disk)}}}
    return ["-blockdev", json.dumps(device, separators=(",", ":")), "-device", "ide-hd,drive=fault,bus=ide.0,unit=0"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["policy", "windows", "build-kernel", "baremetal", "negative", "linux-build", "linux-check", "linux"])
    parser.add_argument("--scenario", type=int, choices=range(10))
    args = parser.parse_args()
    if args.phase == "policy":
        policy()
    elif args.phase == "windows":
        windows()
    elif args.phase == "build-kernel":
        build_kernel()
    elif args.phase == "baremetal":
        baremetal(args.scenario)
    elif args.phase == "negative":
        import negative
        negative.execute()
    else:
        import linux
        {"linux-build": linux.build, "linux-check": linux.check, "linux": linux.execute}[args.phase]()


if __name__ == "__main__":
    main()
