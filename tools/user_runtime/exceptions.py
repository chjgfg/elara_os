"""Real #XM/#AC in Bochs; same ELF, trap, Runtime, CR3 and reclaim path.

This explicitly single-CPU fixture complements, never replaces, the normal
dual-CPU/NUMA QEMU acceptance. All images and candidate mutations stay in target/.
"""
from __future__ import annotations
import argparse
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import time
sys.dont_write_bytecode = True
import acceptance as a

BOCHS_DIR = a.ROOT / "target/platform-tools/bochs-3.1"
BOCHS = BOCHS_DIR / "bochs.exe"


def symbols(elf):
    data = elf.read_bytes()
    a.require(data[:6] == b"\x7fELF\x02\x01", "fixture must be LE ELF64")
    start = struct.unpack_from("<Q", data, 40)[0]
    width, count = struct.unpack_from("<HH", data, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, start+i*width) for i in range(count)]
    result = {}
    for section in sections:
        if section[1] != 2:
            continue
        strings = sections[section[6]]
        names = data[strings[4]:strings[4]+strings[5]]
        for at in range(section[4], section[4]+section[5], section[9]):
            name, _, _, _, value, _ = struct.unpack_from("<IBBHQQ", data, at)
            end = names.find(b"\0", name)
            result[names[name:end].decode()] = value
    locations = {name: result[name] for name in ["sse_fault_instruction", "alignment_fault_instruction"]}
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phsize, phcount = struct.unpack_from("<HH", data, 54)
    for name, opcode in [("sse_fault_instruction", b"\xf3\x0f\x5e\xc1"), ("alignment_fault_instruction", b"\x48\x8b\x40\x01")]:
        segments = [struct.unpack_from("<IIQQQQQQ", data, phoff+i*phsize) for i in range(phcount)]
        segment = [p for p in segments if p[0] == 1 and p[3] <= locations[name] and locations[name]+len(opcode) <= p[3]+p[5]]
        a.require(len(segment) == 1, "fault instruction must be file-backed")
        offset = segment[0][2]+locations[name]-segment[0][3]
        a.require(data[offset:offset+len(opcode)] == opcode, "fault instruction is not the required DIVSS/unaligned load")
    return locations


def boot_image(binary, directory):
    raw = binary.read_bytes()
    at = raw[:8192].find(struct.pack("<I", 0x1badb002))
    a.require(at >= 0, "missing Multiboot header")
    _, load, end, bss, entry = struct.unpack_from("<IIIII", raw, at+12)
    a.require(load == 0x100000 and end-load == len(raw) and bss < 20*1024*1024, "unsupported handoff bounds")
    loader = directory/"loader.bin"
    obj = directory/"loader.o"
    assemble = a.capture([a.ZIG, "cc", "-target", "x86-freestanding-none", "-c",
        f"-DLOAD_END={end}", f"-DBSS_END={bss}", f"-DKERNEL_ENTRY={entry}",
        f"-DKERNEL_SECTORS={(len(raw)+511)//512}",
        a.ROOT/"tools/user_runtime/exception_boot.S", "-o", obj])
    linker = os.environ.get("ELARA_BOOT_LD") or shutil.which("ld")
    a.require(linker is not None and Path(linker).is_file(), "MinGW GNU ld is required")
    # This host's bundled rust-lld crashes on this ELF32 fixture object. GNU
    # BFD resolves them into a PE32 text section; objcopy extracts only that
    # section, whose link address remains 0x7c00. No PE header reaches the BIOS.
    linked_image = directory/"loader.exe"
    linked = a.capture([linker, "-m", "i386pe", "--image-base=0",
        "--section-alignment=0x200", "--file-alignment=0x200",
        "--section-start=.text=0x7c00", "-e", "_start", "--disable-reloc-section", obj, "-o", linked_image])
    objcopy = Path(linker).with_name("objcopy.exe")
    a.require(objcopy.is_file(), "missing GNU objcopy")
    converted = a.capture([objcopy, "-O", "binary", "--only-section=.text", linked_image, loader])
    build = {"assemble": assemble, "link": linked, "objcopy": converted, "linker_sha256": a.digest(linker), "objcopy_sha256": a.digest(objcopy)}
    a.require(loader.stat().st_size == 4096 and loader.read_bytes()[510:512] == b"\x55\xaa", "bad BIOS loader")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data, mode in [("bin/prog", (binary.parent/"app/x86_64-unknown-none/release/elara-user-fixture").read_bytes(), 0o111), ("home/input", b"disk-input!\n", 0o444)]:
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = mode; info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    archive = stream.getvalue()
    a.require(len(archive) <= 1024*1024 and 4*1024*1024+len(raw) < 64*16*63*512, "fixture disk bounds")
    disk = directory/"boot.raw"
    with disk.open("wb") as file:
        file.truncate(64*16*63*512)
        file.write(loader.read_bytes())
        file.seek(1024*1024); file.write(archive)
        file.seek(4*1024*1024); file.write(raw)
    return disk, {"build": build, "loader_sha256": a.digest(loader), "disk_sha256": a.digest(disk),
        "kernel_lba": 8192, "load_end": end, "bss_end": bss, "entry": entry,
        "firmware_map": "BIOS INT15 E820; original kernel Multiboot parser"}


def run(binary, directory, cpu="core2_penryn_t9600", failure=None):
    directory.mkdir(parents=True, exist_ok=True)
    disk, handoff = boot_image(binary, directory)
    uart, log = directory/"uart.txt", directory/"bochs.log"
    a.require(not uart.exists() and not log.exists(), "use a fresh run directory")
    config = directory/"bochsrc.txt"
    config.write_text(f'''config_interface: textconfig
display_library: nogui
megs: 32
cpu: model={cpu}, count=1, ips=50000000, reset_on_triple_fault=0, ignore_bad_msrs=0
romimage: file="{(BOCHS_DIR/'BIOS-bochs-latest').as_posix()}"
vgaromimage: file="{(BOCHS_DIR/'VGABIOS-lgpl-latest.bin').as_posix()}"
boot: disk
ata0-master: type=disk, path="{disk.as_posix()}", mode=flat, cylinders=64, heads=16, spt=63
com1: enabled=1, mode=file, dev="{uart.as_posix()}"
clock: sync=none, time0=0
mouse: enabled=0
port_e9_hack: enabled=1
log: {log.as_posix()}
panic: action=fatal
error: action=report
info: action=report
debug: action=ignore
''', encoding="utf-8")
    command = [str(BOCHS), "-q", "-f", str(config)]
    print("COMMAND", subprocess.list2cmdline(command), flush=True)
    env = os.environ.copy(); env["BXSHARE"] = str(BOCHS_DIR)
    start = time.monotonic(); output = []
    child = subprocess.Popen(command, cwd=a.ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=0x08000000)
    child.stdin.write(b"\n"); child.stdin.flush()
    def drain():
        for line in iter(child.stdout.readline, b""):
            output.append(line.decode("utf-8", errors="replace"))
    reader = threading.Thread(target=drain); reader.start()
    offset = 0; expired = False
    try:
        while child.poll() is None:
            if uart.exists():
                data = uart.read_bytes()
                if len(data) > offset:
                    print(data[offset:].decode("utf-8", errors="replace"), end="", flush=True); offset = len(data)
            if time.monotonic()-start > 180:
                expired = True; child.kill(); break
            time.sleep(0.1)
        code = child.wait()
    finally:
        if child.poll() is None: child.kill(); child.wait()
        reader.join(timeout=5)
    text = uart.read_text(encoding="utf-8", errors="replace") if uart.exists() else ""
    print(text.encode()[offset:].decode(errors="replace"), end="", flush=True)
    diagnostics = "".join(output)
    print(diagnostics, end="", flush=True)
    result = {"command": command, "cpu": cpu, "cpus": 1, "exit_code": code,
        "seconds": round(time.monotonic()-start, 3), "stdout": text, "diagnostics": diagnostics,
        "emulator_log": log.read_text(encoding="utf-8", errors="replace") if log.exists() else "",
        "handoff": handoff, "emulator_sha256": a.digest(BOCHS),
        "firmware_sha256": a.digest(BOCHS_DIR/"BIOS-bochs-latest"), "config": config.read_text(encoding="utf-8")}
    a.save(directory/"result.json", result)
    a.require(not expired, "Bochs timeout")
    # The official Windows build implements its shutdown port as a fatal
    # UNMAP event, hence host exit 1. Guest success is decided separately by
    # the required assertion transcript, never by that host status.
    a.require(code == 1 and "[UNMAP ] Shutdown port: shutdown requested" in diagnostics, "Bochs did not shut down through guest port")
    a.require("ATA_ERROR" not in text, "ATA failure")
    a.require(a.digest(disk) == handoff["disk_sha256"], "probe modified its boot/data disk")
    if failure:
        a.require(failure in text and a.kernel_failed(text) and "EXCEPTION_ACCEPTANCE_OK" not in text, "negative missed required assertion")
    else:
        a.require("EXCEPTION_ACCEPTANCE_OK" in text and not a.kernel_failed(text) and "UNVERIFIED" not in text, "exception acceptance incomplete")
        locations = symbols(binary.parent/"app/x86_64-unknown-none/release/elara-user-fixture")
        faults = re.findall(r"USER_FAULT mode=(13|15) vector=(\d+) error=(\d+) address=(0x[0-9a-f]+)", text)
        expected = {("13", "19", "0", hex(locations["sse_fault_instruction"])), ("15", "17", "0", hex(locations["alignment_fault_instruction"]))}
        a.require(len(faults) == 2 and set(faults) == expected, "exact fault vector/error/instruction mismatch")
        a.require(text.index("USER_OK") > max(text.index("USER_FAULT mode=13"), text.index("USER_FAULT mode=15")), "survivor did not run after both faults")
        expected_context = "fxsave-sse" if cpu == "core2_penryn_t9600" else "xsave-avx"
        a.require("CONTEXT_MODE "+expected_context in text, "wrong FPU capability branch")
        result["verified_faults"] = [list(fault) for fault in faults]; result["instruction_symbols"] = locations
    a.save(directory/"result.json", result)
    print("BOCHS_EXCEPTION_RUN_OK", cpu, "negative" if failure else "positive", flush=True)
    return result


def execute(negative=False):
    before = a.snapshot()
    directory = a.OUTPUT/("exceptions-"+str(time.time_ns()))
    directory.mkdir(parents=True)
    binary = a.build_kernel(output=directory, features=["exception-probes"])
    result = {"source": before, "build": json.loads((directory/"kernel-build.json").read_text(encoding="utf-8")), "results": []}
    for cpu in ["core2_penryn_t9600", "corei7_ivy_bridge_3770k"]:
        result["results"].append(run(binary, directory/cpu, cpu))
    if negative:
        import negative as mutations
        cases = [
            ("sse-masked", "user_runtime/apps/program.S", "mxcsr_unmask: .long 0x1d80", "mxcsr_unmask: .long 0x1f80", "mode=13 vector=19"),
            ("alignment-disabled", "user_runtime/apps/program.S", "or qword ptr [rsp], 0x40000", "or qword ptr [rsp], 0", "mode=15 vector=17"),
            ("xm-vector", "user_runtime/baremetal/context.S", "process_xm:\npush 0\npush 19", "process_xm:\npush 0\npush 18", "mode=13 vector=19"),
            ("ac-vector", "user_runtime/baremetal/context.S", "process_ac:\npush 17", "process_ac:\npush 18", "mode=15 vector=17"),
        ]
        result["negative"] = []
        for name, file, old, new, marker in cases:
            root = directory/name; mutations.copy_source(root); mutations.change(root, file, old, new)
            candidate = a.build_kernel(candidate=root, features=["exception-probes"])
            test = run(candidate, root/"run", failure="required hardware exception "+marker)
            result["negative"].append({"gate": name, "mutation": {"path": file, "old": old, "new": new}, "build": json.loads((root/"kernel-build.json").read_text(encoding="utf-8")), "result": test})
    a.require(a.snapshot() == before, "production source changed")
    a.save(a.OUTPUT/"exceptions.json", result)
    print("USER_EXCEPTION_ACCEPTANCE_OK", len(result["results"]), len(result.get("negative", [])), flush=True)


def regression():
    before = a.snapshot()
    a.policy()
    a.build_kernel()
    a.baremetal()
    a.baremetal(cpu="qemu64")
    result = {"source": before, "clippy": a.capture(["cargo", "clippy", "--offline", "--locked", "--all-targets", "--", "-D", "warnings"]), "results": []}
    for selected in a.FILTERS:
        result["results"].append(a.test(["cargo", "test", "--offline", "--locked", "--lib", selected, "--", "--test-threads=1", "--nocapture"]))
    a.require(a.snapshot() == before, "source changed during regression")
    a.save(a.OUTPUT/"exception-regression.json", result)
    print("USER_EXCEPTION_REGRESSION_OK", sum(r["passed"] for r in result["results"]), flush=True)


def report():
    before = a.snapshot()
    names = ["exceptions", "policy", "kernel-build", "baremetal", "baremetal-sse", "exception-regression"]
    stages = {name: json.loads((a.OUTPUT/(name+".json")).read_text(encoding="utf-8")) for name in names}
    for name, stage in stages.items():
        a.require(stage["source"] == before, "stale stage: "+name)
    probe = stages["exceptions"]
    a.require(probe["build"]["source"] == before and probe["build"]["features"] == ["exception-probes"], "wrong exception build identity")
    a.require(stages["kernel-build"]["features"] == [], "production regression used probe mode")
    a.require(len(probe["results"]) == 2 and len(probe.get("negative", [])) == 4, "incomplete exception matrix")
    for run in probe["results"]:
        a.require(len(run["verified_faults"]) == 2 and "EXCEPTION_ACCEPTANCE_OK" in run["stdout"], "missing real exceptions")
    for control in probe["negative"]:
        a.require("required hardware exception" in control["result"]["stdout"] and "EXCEPTION_ACCEPTANCE_OK" not in control["result"]["stdout"], "invalid negative control")
        a.require(control["build"]["build"]["exit_code"] == 0 and control["build"]["clippy"]["exit_code"] == 0, "negative did not compile")
    boots = []
    for name in ["baremetal", "baremetal-sse"]:
        stage = stages[name]
        a.require(stage["image_sha256"] == stages["kernel-build"]["artifact"]["sha256"], "regression kernel mismatch")
        for run in [stage["result"], stage["reboot"]]:
            a.require(run["exit_code"] == 33 and re.findall(r"^PASS (\S+)", run["stdout"], re.M) == a.SCENARIOS, "incomplete regular regression")
            a.require("ATA_ERROR" not in run["stdout"] and not a.kernel_failed(run["stdout"]), "regular hardware error")
            boots.append({"context": stage["context"], "seconds": run["seconds"], "scenarios": len(a.SCENARIOS), "exit_code": run["exit_code"]})
    tests = [stages["policy"]["result"], *stages["exception-regression"]["results"]]
    a.require(all(r["failed"] == 0 and r["ignored"] == 0 for r in tests), "test failures or ignored tests")
    old = a.ROOT/"docs/user-runtime-completion-acceptance-2026-11-29.json"
    a.require(a.digest(old) == "f1a63cdbe96e8e291434873224b89d425363b140f44c398304a14dcd97a6d96d", "historical V3 receipt changed")
    result = {"schema": "elara.user-runtime.exception-acceptance.v1", "date": "2026-11-29",
        "baseline_commit": "70dcf6690b70becef77d703865e6b3d6f88ed047", "historical_v3_sha256": a.digest(old),
        "source": before, "summary": {"exception_boots": 2, "real_faults": 4, "negative_controls": 4,
            "policy_passed": tests[0]["passed"], "windows_lib_passed": sum(r["passed"] for r in tests[1:]),
            "normal_hardware_boots": boots, "exception_delivery_unverified": []},
        "limits": ["The Bochs fixture has one CPU and 32 MiB; it proves real DIVSS #XM and unaligned-load #AC, exact error/RIP, survivor syscalls and full page recovery. It is not dual-core Bochs evidence.",
            "The separate unchanged default-mode regression remains QEMU TCG, 2 CPUs/2 NUMA/20 MiB. TCG still reports these two instructions as UNVERIFIED; Bochs supplies their separate delivery proof.",
            "Bochs Windows Shutdown port deliberately exits the emulator with status 1 through its fatal UNMAP event; both positive and negative runs have that host status. Guest assertions, real instruction opcodes and exact faults determine pass/fail.",
            "The historical nine-stage V3 receipt is preserved. This supplement reruns affected hardware/no_std/Windows library paths; it does not relabel the old Linux, host CLI or ATA-delay runs as current-source tests.",
            "Existing Elara ABI, M:1 threads, eager-linker capacity, bounded /data and adjacent-module boundaries remain unchanged."],
        "stages": stages}
    destination = a.ROOT/"docs/user-runtime-exception-acceptance-2026-11-29.json"
    a.save(destination, result)
    a.require(a.snapshot() == before, "source changed while reporting")
    print("USER_EXCEPTION_REPORT_OK", destination, destination.stat().st_size, a.digest(destination), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(); parser.add_argument("--negative", action="store_true")
    parser.add_argument("--regression", action="store_true"); parser.add_argument("--report", action="store_true")
    options = parser.parse_args()
    if options.report: report()
    elif options.regression: regression()
    else: execute(options.negative)
