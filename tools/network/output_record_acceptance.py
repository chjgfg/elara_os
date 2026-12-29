"""ip/netcfg production output records, actual ELF builds and emitter controls.

Only native modeled syscalls run. No QEMU or host network operation occurs.
Historical emitter sources are read from an explicit Git commit, never written.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


base = module("config_acceptance", "tools/network/config_acceptance.py")
dhcp = module("dhcp_acceptance", "tools/network/dhcp_control_acceptance.py")
require, run = base.require, base.run


def hashes():
    files = [Path(__file__), ROOT / "tools/network/config_acceptance.py",
             ROOT / "tools/network/dhcp_control_acceptance.py"]
    for relative in ["src/user_runtime/sdk", "src/user_runtime/apps/net_config", "src/user_runtime/apps/net_dhcp"]:
        files.extend(p for p in (ROOT / relative).rglob("*") if p.is_file() and p.suffix in {".h", ".c", ".S", ".md"})
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(files))}


def emitter(source):
    functions = re.findall(r"^static int emit\([^\n]+\}\r?$", source, re.M)
    require(len(functions) == 1, "one exact actual emitter function")
    return functions[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--before-commit", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to(ROOT / "target"), "products only in target")
    out.mkdir(parents=True, exist_ok=True)
    receipt = out / "output-record-acceptance.json"
    require(not receipt.exists(), "never overwrite an existing receipt")
    require(args.zig.is_file(), "explicit existing compiler")
    commit = subprocess.check_output(["git", "rev-parse", "--verify", args.before_commit + "^{commit}"], cwd=ROOT, text=True).strip()
    require(len(commit) == 40 and all(c in "0123456789abcdef" for c in commit), "exact historical commit")
    base.OUT = out
    before = hashes()
    evidence = {"scope": "actual native SDK/formatters and ELF builds; Ring3 execution not performed", "historical_commit": commit, "apps": {}}
    native_flags = [args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    elf_flags = [args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-ffreestanding",
                 "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-mno-red-zone", "-Oz", "-g0", "-Werror", "-Wall", "-Wextra", "-fPIC", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-shared", "-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096"]
    sdk = ROOT / "src/user_runtime/sdk"
    for name, app, component, provider, marker in [
        ("ip", "net_config", "config", base, "NET_CONFIG_NATIVE"),
        ("netcfg", "net_dhcp", "dhcp", dhcp, "NET_DHCP_NATIVE"),
    ]:
        item = {}
        source = provider.native_source()
        binary = out / (name + ".exe")
        item["native_build"] = run([*native_flags, "-", "-o", binary], source=source)
        item["native"] = run([binary])
        require(marker + "_OK" in item["native"]["output"], "actual formatter assertions " + name)
        elf = out / (name + ".elf")
        relative = "src/user_runtime/apps/" + app + "/mod.c"
        item["elf_build"] = run([*elf_flags, '-Wl,--no-undefined', sdk / "start.S", sdk / "runtime.c", sdk / "threads.c", sdk / "thread.S", sdk / ("net/" + component + "/mod.c"), *([sdk / 'net/manual_config/mod.c', '-Wl,-T,' + str(ROOT / dhcp.compiler_memory.DISCARD_COMMENTS_SCRIPT)] if name == 'netcfg' else []), ROOT / relative, "-o", elf])
        require(elf.read_bytes()[:5] == b"\x7fELF\x02" and elf.stat().st_size <= 16384, "actual bounded ELF " + name)
        item["elf"] = {"bytes": elf.stat().st_size, "sha256": hashlib.sha256(elf.read_bytes()).hexdigest(), "executed": False}
        current = (ROOT / relative).read_text(encoding="utf-8").replace('#include "../../sdk/net/' + component + '/' + component + '.h"', "", 1)
        if name == 'netcfg':
            current = dhcp.command_source()
        historical = subprocess.check_output(["git", "show", commit + ":" + relative], cwd=ROOT, text=True, encoding="utf-8").replace('#include "../../sdk/net/' + component + '/' + component + '.h"', "", 1)
        require(source.count(current) == 1, "exact current production formatter " + name)
        current_emit, historical_emit = emitter(current), emitter(historical)
        require(source.count(current_emit) == 1, "unique current production emitter " + name)
        require("el_write_all(" in historical_emit, "historical production emitter actually used fragmented writes")
        item["historical_source_sha256"] = hashlib.sha256(historical.encode()).hexdigest()
        item["historical_emitter"] = {"source": historical_emit, "sha256": hashlib.sha256(historical_emit.encode()).hexdigest(), "scope": "emit function only; current command and deadline gates retained"}
        historical_control = source.replace(current_emit, historical_emit, 1)
        require(historical_control.replace(historical_emit, current_emit, 1) == source, "only the actual historical emitter changes " + name)
        controls = [("historical-emitter", historical_control, "one raw write per complete record")]
        old = "return append(fd,s,el_strlen(s));"
        require(source.count(old) == 1, "unique formatter buffer gate")
        controls.append(("fragmented-emitter", source.replace(old, "return el_write(fd,s,el_strlen(s))==(el_i64)el_strlen(s);", 1), "one bounded complete line per write"))
        old = "el_write(fd,record_bytes,record_size)!=(el_i64)record_size"
        require(source.count(old) == 1, "unique exact-write gate")
        controls.append(("short-write-accepted", source.replace(old, "el_write(fd,record_bytes,record_size)<0", 1), "partial AGAIN zero and failed output never retry or continue"))
        item["controls"] = []
        for label, changed, assertion in controls:
            target = out / (name + "-" + label + ".exe")
            build = run([*native_flags, "-", "-o", target], source=changed)
            failed = run([target], expected=1)
            require(marker + "_FAIL " + assertion in failed["output"], "designated production control " + name + "/" + label)
            item["controls"].append({"name": label, "build": build, "failed": failed})
        evidence["apps"][name] = item
    require(hashes() == before, "source identity unchanged through acceptance")
    evidence["sources"] = before
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("NET_OUTPUT_RECORD_ACCEPTANCE_OK apps=2 controls=6 host_network_operations=0 receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
