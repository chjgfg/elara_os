"""Shell common-profile acceptance. All generated files and VM disks stay in target/."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/shell-improvements"
FIXTURE = ROOT / "tests/script/common-v1.json"
sys.path.insert(0, str(ROOT / "tools/user_runtime"))
import acceptance as a
_original_snapshot = a.snapshot
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]

def source():
    result = _original_snapshot()
    entry = {"path": FIXTURE.relative_to(ROOT).as_posix(), "bytes": FIXTURE.stat().st_size, "sha256": a.digest(FIXTURE)}
    files = sorted([*result["files"], entry], key=lambda row: row["path"])
    return {"count": len(files), "files": files, "sha256": hashlib.sha256("\n".join(f"{f['path']}:{f['bytes']}:{f['sha256']}" for f in files).encode()).hexdigest()}

a.snapshot = source
a.OUTPUT = OUTPUT / "ring3"
a.OUTPUT.mkdir(parents=True, exist_ok=True)
for variable, directory in [("ZIG_GLOBAL_CACHE_DIR", "zig-global"), ("ZIG_LOCAL_CACHE_DIR", "zig-local")]:
    os.environ[variable] = str(OUTPUT / "cache" / directory)
os.environ["CARGO_INCREMENTAL"] = "0"

def commands():
    result = []
    for index, case in enumerate(CASES):
        result += [f"echo SHELL_COMMON_BEGIN_{index}", case["source"], "status", f"echo SHELL_COMMON_END_{index}"]
    result += ["echo SHELL_COMMON_GUARD_BEGIN", "cat /data/profile-guard", "status", "echo SHELL_COMMON_GUARD_END"]
    return result

def section(text, start, end):
    a.require(text.count(start + "\n") == 1 and text.count(end + "\n") == 1, "missing or duplicate case boundary " + start)
    return text.split(start + "\n", 1)[1].split(end + "\n", 1)[0]

def responses(text, ring3=False):
    records = []
    for index, case in enumerate(CASES):
        value = section(text, f"SHELL_COMMON_BEGIN_{index}", f"SHELL_COMMON_END_{index}")
        controls = []
        if ring3:
            lines = []
            for line in value.splitlines(keepends=True):
                if line == "shell>\n": continue
                if re.fullmatch(r"foreground=[1-9][0-9]*\n", line): controls.append(line.strip()); continue
                lines.append(line)
            value = "".join(lines)
            if case.get("rejected"):
                a.require(value.count("syntax error\n") == 1, "profile did not reject " + case["id"])
                value = value.replace("syntax error\n", "", 1)
        expected = case["stdout"] + str(case["status"]) + "\n"
        a.require(value == expected, f"{case['id']}: expected {expected!r}, got {value!r}")
        records.append({"id": case["id"], "stdout": case["stdout"], "status": case["status"], "controls": controls})
    return records

def configure(args):
    for option, attribute in [(args.zig, "ZIG"), (args.qemu, "QEMU")]:
        if option:
            path = Path(option).resolve()
            a.require(path.is_file(), "tool does not exist: " + str(path))
            setattr(a, attribute, path)
            setattr(a.base, attribute, path)

def build():
    a.require(Path(a.ZIG).is_file(), "pass --zig with the installed compiler executable")
    formatter()
    a.build_kernel()
    print("SHELL_COMMON_BUILD_OK", (a.OUTPUT / "users/shell").stat().st_size, flush=True)


def formatter():
    before = source()
    directory = OUTPUT / "formatter"
    directory.mkdir(parents=True, exist_ok=True)
    lines = (ROOT / "src/user_runtime/apps/shell_pipeline.c").read_text(encoding="utf-8").splitlines()
    functions = "\n".join(line for line in lines if line.startswith(("static el_u64 decimal(", "static void number_to(")))
    a.require(len(functions.splitlines()) == 2, "formatter extraction drift")
    fixture = '''typedef unsigned long long el_u64; typedef long long el_i64;
static char captured[64]; static el_u64 used, channel;
static el_i64 el_write_all(el_u64 h,const void *p,el_u64 n){if(n>64)return -1;const char *s=p;for(el_u64 i=0;i<n;i++)captured[i]=s[i];used=n;channel=h;return (el_i64)n;}
FUNCTIONS
static int same(el_u64 h,const char *s){el_u64 i=0;if(channel!=h)return 0;while(s[i]){if(i>=used||s[i]!=captured[i])return 0;i++;}return i==used;}
int main(void){
number_to(7,"error=",-1);if(!same(7,"error=-1\\n"))return 2;
number_to(9,"",(-9223372036854775807LL-1));if(!same(9,"-9223372036854775808\\n"))return 3;
number_to(3,"status=",9223372036854775807LL);if(!same(3,"status=9223372036854775807\\n"))return 4;
number_to(5,"",0);if(!same(5,"0\\n"))return 5;return 0;}
'''
    normal = directory / "normal.c"
    normal.write_text(fixture.replace("FUNCTIONS", functions), encoding="utf-8")
    gate = "if(value<0)"
    a.require(functions.count(gate) == 1, "signed formatter gate drift")
    negative = directory / "negative.c"
    negative.write_text(fixture.replace("FUNCTIONS", functions.replace(gate, "if(0)", 1)), encoding="utf-8")
    results = {}
    for name, path, expected in [("normal", normal, 0), ("negative", negative, 2)]:
        binary = directory / (name + ".exe")
        compiled = a.capture([a.ZIG, "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", path, "-o", binary])
        results[name] = {"build": compiled, "run": a.capture([binary], expected=expected)}
    a.require(source() == before, "formatter probe changed source")
    a.save(OUTPUT / "formatter.json", {"source": before, "results": results})
    print("SHELL_FORMATTER_OK signed_limits_and_channels=4 negative_caught=2", flush=True)

def windows():
    before = source()
    cargo = ["cargo", "--config", "build.incremental=false"]
    clippy = a.capture([*cargo, "clippy", "--offline", "--locked", "-j", "1", "--all-targets", "--", "-D", "warnings"])
    results = {}
    for name, target in [("script-unit", ["--lib", "script::"]),
                         ("signal-unit", ["--lib", "user_runtime::tests::signal_tests::"]),
                         *[(name, ["--lib", prefix]) for name, prefix in [
                             ("user-runtime-unit", "user_runtime::"), ("network-unit", "network::"),
                             ("network-runtime-unit", "network_runtime::"), ("device-unit", "device::")]],
                         *[(name, ["--test", name]) for name in ["shell_input", "script_language", "script_cli", "terminal_pty"]]]:
        results[name] = a.test([*cargo, "test", "--offline", "--locked", "-j", "1", *target, "--", "--test-threads=1", "--nocapture"])
    a.require(source() == before, "source changed during Windows Shell acceptance")
    a.save(OUTPUT / "windows.json", {"source": before, "clippy": clippy, "results": results})
    print("SHELL_WINDOWS_OK", flush=True)


def network():
    before = source()
    command = a.capture([sys.executable, "-X", "utf8", "-B", "-u",
        ROOT / "tools/network/socket_acceptance.py", "--development-probe",
        "--qemu", a.QEMU, "--zig", a.ZIG])
    probe = json.loads((ROOT / "target/network-socket/development.json").read_text(encoding="utf-8"))
    a.require(source() == before, "network compatibility changed source")
    a.save(OUTPUT / "network.json", {"source": before, "command": command, "probe": probe,
        "scope": "two real Ring3 connected-UDP/fork/exec boots; not the full 58-boot network matrix"})
    print("SHELL_NETWORK_COMPATIBILITY_OK boots=2", flush=True)

def host():
    before = source()
    built = a.capture(["cargo", "--config", "build.incremental=false", "build", "--offline", "--locked", "-j", "1", "--bin", "elara-host"])
    directory = OUTPUT / ("host-" + str(time.time_ns()))
    directory.mkdir(parents=True)
    data = directory / "data"
    configuration = directory / "fixture.env"
    configuration.write_text("ELARA_DATA_ROOT=" + str(data) + "\n", encoding="utf-8")
    # Same relative script paths in separately authorized writable working directories.
    startup = "\ncd /tmp\n"
    lines = []
    for index, case in enumerate(CASES):
        quoted = "'" + case["source"].replace("'", "'\\''") + "'"
        lines += [f"echo SHELL_COMMON_BEGIN_{index}", "source --profile common-v1 -c " + quoted, "status", f"echo SHELL_COMMON_END_{index}"]
    program = startup + "\n".join(lines) + "\nexit 0\n"
    executable = ROOT / "target/debug/elara-host.exe"
    result = subprocess.run([str(executable), str(configuration)], cwd=ROOT, input=program, capture_output=True, text=True, encoding="utf-8", timeout=180)
    print(result.stdout, end="", flush=True)
    print(result.stderr, end="", file=sys.stderr, flush=True)
    a.require(result.returncode == 0, "host process failed")
    records = responses(result.stdout)
    a.require(not (data / "tmp/profile-guard").exists(), "host common-profile prefix executed")
    a.require(source() == before, "source changed during host acceptance")
    a.save(OUTPUT / "host.json", {"source": before, "build": built, "executable_sha256": a.digest(executable), "cases": records, "stdout": result.stdout, "stderr": result.stderr, "exit_code": result.returncode})
    print("SHELL_COMMON_HOST_OK", len(records), flush=True)

def vm(candidate=None):
    a.require(Path(a.QEMU).is_file(), "pass --qemu with the installed executable")
    baseline = ['echo "hello shell"', 'cat /home/input', 'cat /missing', 'put /data/shell "hello data"', 'append /data/shell again', 'cat /data/shell', 'run /bin/linked']
    native = ["echo SHELL_NATIVE_BEGIN", "echo NATIVX\x1b[D\x1b[3~E", "ech\tTAB_OK",
        "echo HISTORY_OK", "\x1b[A", "echo 'multi\nline'",
        "cat /missing > /data/stderr-only", "cat /data/stderr-only",
        "put /data/eof-script 'sleep 100000 &'", "run /bin/shell < /data/eof-script",
        "echo SHELL_EOF_RESTORED", "echo SHELL_RACE_BEGIN"]
    native += [command for _ in range(16) for command in ["false | true", "status"]]
    native += ["echo SHELL_RACE_END", "echo SHELL_NATIVE_END"]
    # Real nested run exercises return tickets after each child pipeline, then
    # proves the original shell can read and execute again after nested exit.
    a.UART_COMMANDS = baseline + native + ["run /bin/shell --common", "cd /data"] + commands() + ["exit 47", "echo SHELL_NATIVE_RESTORED", "exit 47"]
    result = a.baremetal(candidate=candidate, cpu="qemu64")
    receipt = json.loads((a.OUTPUT / "baremetal-sse.json").read_text(encoding="utf-8"))
    a.require(receipt["result"] == result, "VM receipt does not match the completed run")
    return {"boot": result, "reboot": receipt["reboot"]}

def ring3():
    before = source()
    result = vm()
    checked = {}
    for name, run in result.items():
        native = section(run["stdout"], "SHELL_NATIVE_BEGIN", "SHELL_NATIVE_END")
        a.require("NATIVE\n" in native and "TAB_OK\n" in native, name + " native editing failed")
        a.require(native.count("HISTORY_OK\n") == 2, name + " native history failed")
        a.require(native.count("error=2\n") == 1, name + " native diagnostic leaked into stdout redirection")
        a.require(native.count("SHELL_EOF_RESTORED\n") == 1, name + " EOF job shutdown did not return")
        race = section(native, "SHELL_RACE_BEGIN", "SHELL_RACE_END")
        race = "".join(line for line in race.splitlines(keepends=True) if line != "shell>\n" and not re.fullmatch(r"foreground=[1-9][0-9]*\n", line))
        a.require(race == "0\n" * 16, name + " short-lived groups were not reaped correctly: " + repr(race))
        a.require(">\nmulti\nline\n" in native, name + " native continuation failed")
        a.require(run["stdout"].count("SHELL_NATIVE_RESTORED\n") == 1, name + " nested terminal not restored")
        records = responses(run["stdout"], ring3=True)
        guard = section(run["stdout"], "SHELL_COMMON_GUARD_BEGIN", "SHELL_COMMON_GUARD_END")
        guard = "".join(line for line in guard.splitlines(keepends=True) if line != "shell>\n" and not re.fullmatch(r"foreground=[1-9][0-9]*\n", line))
        a.require(guard == "error=2\n1\n", name + " Ring3 common-profile prefix executed: " + repr(guard))
        checked[name] = {"cases": records, "guard": guard}
    a.require(source() == before, "source changed during Ring3 acceptance")
    a.save(OUTPUT / "ring3.json", {"source": before, "cases": checked["boot"]["cases"], "checked": checked, "result": result})
    print("SHELL_COMMON_RING3_OK", len(records), flush=True)

def negative():
    before = source()
    destination = OUTPUT / ("negative-" + str(time.time_ns()))
    candidate = destination / "source"
    for name in ["src/script/contract", "src/user_runtime/sdk", "src/user_runtime/apps"]:
        shutil.copytree(ROOT / name, candidate / name)
    grammar = candidate / "src/script/contract/mod.rs"
    text = grammar.read_text(encoding="utf-8")
    old = 'b";$'
    a.require(text.count(old) == 1, "shared grammar mutation target drifted")
    grammar.write_text(text.replace(old, 'b";', 1), encoding="utf-8")
    a.build_users(candidate, destination)
    binary = destination / "kernel.bin"
    shutil.copy2(a.OUTPUT / "kernel.bin", binary)
    elf = Path("app/x86_64-unknown-none/release/elara-user-fixture")
    (destination / elf).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(a.OUTPUT / elf, destination / elf)
    result = vm(candidate=binary)
    caught = {}
    for name, run in result.items():
        error_text = None
        try: responses(run["stdout"], ring3=True)
        except RuntimeError as error: error_text = str(error)
        a.require(error_text is not None and "no-prefix" in error_text, name + " removed admission gate did not break the common-profile assertion")
        guard = section(run["stdout"], "SHELL_COMMON_GUARD_BEGIN", "SHELL_COMMON_GUARD_END")
        a.require("forbidden\n" in guard, name + " negative run did not produce the forbidden prefix effect")
        caught[name] = {"error": error_text, "guard": guard}
    a.require(source() == before, "negative run changed production sources")
    a.save(OUTPUT / "negative.json", {"source": before, "removed_gate": "unquoted dollar refusal in the shared grammar", "caught": caught, "result": result})
    print("SHELL_COMMON_NEGATIVE_CAUGHT", caught, flush=True)

def report():
    current = source()
    receipts = {name: json.loads((OUTPUT / (name + ".json")).read_text(encoding="utf-8")) for name in ["host", "ring3", "negative", "windows", "network", "formatter"]}
    a.require(all(receipt["source"] == current for receipt in receipts.values()), "stale shell receipts")
    built = json.loads((a.OUTPUT / "kernel-build.json").read_text(encoding="utf-8"))
    a.require(built["source"] == current and a.digest(ROOT / built["artifact"]["path"]) == built["artifact"]["sha256"], "stale Shell kernel build")
    host_cases = [{key: row[key] for key in ["id", "stdout", "status"]} for row in receipts["host"]["cases"]]
    ring3_cases = [{key: row[key] for key in ["id", "stdout", "status"]} for row in receipts["ring3"]["cases"]]
    a.require(host_cases == ring3_cases, "host/Ring3 common-profile mismatch")
    evidence = {name: {key: value for key, value in receipt.items() if key != "source"} for name, receipt in receipts.items()}
    evidence["kernel-build"] = {key: value for key, value in built.items() if key != "source"}
    a.save(OUTPUT / "acceptance.json", {"source": current, "profile": "elara-shell/common-v1", "cases": host_cases, "evidence": evidence, "limits": ["511 UTF-8 bytes, 3 stages, 16 arguments/stage; foreground common subset", "relative paths run in authorized host /tmp and Ring3 /data; namespace backends remain distinct", "diagnostic formatting/transport and platform-specific process/signal behavior are outside this common profile", "host-script expansions/functions/heredoc/FD redirection are host extensions; Ring3 is not a POSIX shell"]})
    print("SHELL_COMMON_ACCEPTANCE_OK", len(host_cases), a.digest(OUTPUT / "acceptance.json"), flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["build", "host", "ring3", "negative", "windows", "network", "report"])
    parser.add_argument("--zig")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    configure(args)
    started = time.monotonic()
    status_path = OUTPUT / (args.phase + "-status.json")
    a.save(status_path, {"phase": args.phase, "state": "running", "pid": os.getpid(), "source": source()["sha256"]})
    try:
        globals()[args.phase]()
    except BaseException as error:
        a.save(status_path, {"phase": args.phase, "state": "failed", "error": str(error), "seconds": round(time.monotonic() - started, 3)})
        print("SHELL_PHASE_FAILED", args.phase, str(error), flush=True)
        raise
    a.save(status_path, {"phase": args.phase, "state": "passed", "seconds": round(time.monotonic() - started, 3), "source": source()["sha256"]})
