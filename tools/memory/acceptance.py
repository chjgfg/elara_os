"""Memory module acceptance. Generated builds/VMs/fixtures remain in target/memory."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/memory"
KERNEL = ROOT / "src/memory/baremetal"
TOOLS = ROOT / "target/platform-tools"
ZIG = TOOLS / "zig-x86_64-windows-0.14.1/zig.exe"
QEMU = TOOLS / "qemu-20260811/qemu-system-x86_64.exe"
SCENARIOS = ["firmware_map", "kernel_heap", "demand_zero", "cr3_isolation", "copy_on_write", "tlb_revoke_wp", "nx_execute", "ring3_permissions", "guard_page", "compression_restore", "pin_reclaim", "shared_alias", "stopped_reclaim", "pressure_oom", "physical_conservation"]

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def snapshot():
    files = [p for directory in ("src", "tests", "tools/task_runtime", "tools/memory") for p in (ROOT / directory).rglob("*") if p.is_file() and p.suffix in (".rs", ".S", ".ld", ".toml", ".lock", ".py")]
    files += [ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "tools/linux_acceptance.py"]
    entries = [{"path": p.relative_to(ROOT).as_posix(), "bytes": p.stat().st_size, "sha256": digest(p)} for p in sorted(set(files))]
    rows = [f"{p['path']}:{p['bytes']}:{p['sha256']}" for p in entries]
    return {"count": len(entries), "sha256": hashlib.sha256("\n".join(rows).encode()).hexdigest(), "files": entries}

def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    require(json.loads(path.read_text(encoding="utf-8")) == data, "JSON roundtrip failed")

def capture(args, *, env=None, expected=0, timeout=1800):
    args = [str(a) for a in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    start = time.monotonic()
    child = subprocess.Popen(args, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    expired = threading.Event()
    def stop():
        expired.set()
        child.kill()
    watchdog = threading.Timer(timeout, stop)
    watchdog.start()
    lines = []
    try:
        for line in child.stdout:
            print(line, end="", flush=True)
            lines.append(line)
        code = child.wait()
    finally:
        watchdog.cancel()
        if child.poll() is None:
            child.kill()
            child.wait()
    entry = {"command": args, "exit_code": code, "seconds": round(time.monotonic() - start, 3), "stdout": "".join(lines)}
    print("COMMAND_EXIT", code, "seconds", entry["seconds"], flush=True)
    require(not expired.is_set(), "command timeout")
    require(code == expected, f"unexpected command exit {code}, expected {expected}")
    return entry

def test(args, *, env=None):
    r = capture(args, env=env)
    # A successful catch_unwind test can print its expected panic between the
    # test-name prefix and its final 'ok'. Exit + summary still prove success.
    names = re.findall(r"^test (\S+) \.\.\.", r["stdout"], re.MULTILINE)
    summary = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", r["stdout"])
    require(len(summary) == 1 and tuple(map(int, summary[0])) == (len(names), 0, 0) and len(names) > 0, "test identities or summary mismatch")
    r.update(passed=len(names), failed=0, ignored=0, test_names=names)
    return r

def policy():
    before = snapshot()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    binary = OUTPUT / ("policy-tests.exe" if os.name == "nt" else "policy-tests")
    build = capture(["rustc", "--edition", "2021", "-D", "warnings", "--test", ROOT / "src/memory/harness.rs", "-o", binary])
    no_std = capture(["rustc", "--edition", "2021", "-D", "warnings", "--crate-type", "lib", ROOT / "src/memory/harness.rs", "-o", OUTPUT / "libmemory.rlib"])
    result = test([binary, "--test-threads=1", "--nocapture"])
    require(snapshot() == before, "source changed during policy tests")
    save(OUTPUT / "policy.json", {"source": before, "build": build, "no_std": no_std, "result": result})

def windows():
    before = snapshot()
    env = os.environ.copy()
    env["CARGO_INCREMENTAL"] = "0"
    report = {"source": before, "status": "running", "results": []}
    report["clippy"] = capture(["cargo", "clippy", "--offline", "--locked", "--all-targets", "--", "-D", "warnings"], env=env)
    for filters in ["memory::", "task_runtime::"]:
        report["results"].append(test(["cargo", "test", "--offline", "--locked", "--lib", filters, "--", "--test-threads=1", "--nocapture"], env=env))
        save(OUTPUT / "windows.json", report)
    report["build"] = capture(["cargo", "build", "--offline", "--locked"], env=env)
    require(snapshot() == before, "source changed during Windows acceptance")
    report.update(status="passed", passed=sum(r["passed"] for r in report["results"]))
    save(OUTPUT / "windows.json", report)

def build_kernel():
    before = snapshot()
    env = os.environ.copy()
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = "-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T" + (KERNEL / "link.ld").as_posix()
    base = ["--offline", "--locked", "--manifest-path", KERNEL / "Cargo.toml", "--target", "x86_64-unknown-none", "--target-dir", OUTPUT / "kernel", "--release"]
    clippy = capture(["cargo", "clippy", *base, "--", "-D", "warnings"], env=env)
    build = capture(["cargo", "build", *base], env=env)
    elf = OUTPUT / "kernel/x86_64-unknown-none/release/elara-memory-kernel"
    binary = OUTPUT / "kernel.bin"
    capture([ZIG, "objcopy", "-O", "binary", elf, binary])
    raw = binary.read_bytes()
    header = raw[:8192].find(struct.pack("<I", 0x1BADB002))
    require(header >= 0 and sum(struct.unpack_from("<III", raw, header)) & 0xFFFFFFFF == 0, "Multiboot header invalid")
    require(snapshot() == before, "source changed during kernel build")
    save(OUTPUT / "kernel-build.json", {"source": before, "clippy": clippy, "build": build, "artifact": {"path": binary.relative_to(ROOT).as_posix(), "sha256": digest(binary), "bytes": len(raw)}})

def baremetal():
    before = snapshot()
    manifest = json.loads((OUTPUT / "kernel-build.json").read_text(encoding="utf-8"))
    require(manifest["source"] == before and digest(ROOT / manifest["artifact"]["path"]) == manifest["artifact"]["sha256"], "stale kernel build")
    result = capture([QEMU, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "1", "-m", "64", "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-net", "none", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", OUTPUT / "kernel.bin"], expected=33, timeout=90)
    names = re.findall(r"^PASS (\S+) faults=\d+$", result["stdout"], re.MULTILINE)
    require(names == SCENARIOS and f"ELARA_MEMORY_ACCEPTANCE_OK scenarios={len(names)}" in result["stdout"] and "FAIL" not in result["stdout"], "baremetal scenario coverage mismatch")
    require(snapshot() == before, "source changed during baremetal tests")
    save(OUTPUT / "baremetal.json", {"source": before, "artifact": manifest["artifact"], "result": result, "scenarios": names})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["policy", "windows", "build-kernel", "baremetal", "linux-build", "linux", "negative", "report"])
    args = parser.parse_args()
    if args.phase in ("policy", "windows", "build-kernel", "baremetal"):
        globals()[args.phase.replace("-", "_")]()
    elif args.phase.startswith("linux"):
        import linux
        linux.build() if args.phase == "linux-build" else linux.execute()
    elif args.phase == "negative":
        import negative
        negative.execute()
    else:
        import report
        report.execute()

if __name__ == "__main__":
    main()
