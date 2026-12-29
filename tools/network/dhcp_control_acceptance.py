"""DHCP control ABI, actual Rust gates and native modeled netcfg command.

No host network configuration or QEMU is performed. Dependency identity must be
supplied explicitly; no mtime or ambiguous glob selection is accepted.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import compiler_memory

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("config_acceptance", ROOT / "tools/network/config_acceptance.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, run = base.require, base.run


def command_source(source=None):
    if source is None:
        source = (ROOT / 'src/user_runtime/apps/net_dhcp/mod.c').read_text(encoding='utf-8')
    for include in ['#include "../../sdk/net/dhcp/dhcp.h"',
                    '#include "../../sdk/net/manual_config/manual_config.h"']:
        source = source.replace(include, '', 1)
    return source


def netcfg_comment_metadata_compare(original, compact):
    # The old net_cli_dhcp comparison freezes exactly nine allocated sections.
    # This command is a different ELF (14 sections); keep that old guard intact.
    before, old_ph, programs, old = compiler_memory._comment_elf(original)
    after, new_ph, _, new = compiler_memory._comment_elf(compact)
    require(len(original) > 16384 >= len(compact), 'unchanged ELF file capacity')
    require(all(a == b for i, (a, b) in enumerate(zip(before, after)) if i not in {6, 12, 13})
            and after[12] == before[12] - 1, 'only section metadata header changes')
    require(old_ph == new_ph, 'identical complete program headers')
    require(set(old) - set(new) == {'.comment'} and not set(new) - set(old), 'only comment removed')
    for name in old.keys() & new.keys():
        if name != '.shstrtab':
            require(old[name] == new[name], 'identical section header and bytes: ' + name)
    require({name for name, item in old.items() if not item['row'][2] & 2} == {'', '.comment', '.shstrtab'}
            and old['.comment']['row'][1:4] == (1, 48, 0), 'comment is nonallocated metadata only')
    require(all(item['row'][1:4] == (3, 0, 0) for item in (old['.shstrtab'], new['.shstrtab'])),
            'section names are nonallocated metadata only')
    loads = []
    for segment in programs:
        if segment[0] != 1:
            continue
        at, size = segment[2], segment[5]
        a, b = bytearray(original[at:at + size]), bytearray(compact[at:at + size])
        for start, end in ((40, 48), (60, 64)):
            for offset in range(max(at, start), min(at + size, end)):
                a[offset - at] = b[offset - at] = 0
        require(a == b, 'all loaded bytes including padding unchanged')
        loads.append(dict(offset=at, bytes=size, sha256=hashlib.sha256(a).hexdigest()))
    require(loads, 'actual load segments compared')
    return dict(original_bytes=len(original), compact_bytes=len(compact), saved_bytes=len(original)-len(compact),
                load_segments=loads, removed_section='.comment',
                allocated_sections=sorted(name for name, item in old.items() if item['row'][2] & 2),
                program_headers_sha256=hashlib.sha256(old_ph).hexdigest())


def native_source():
    header = (ROOT / "src/user_runtime/sdk/elara.h").read_text(encoding="utf-8")
    for old, new in [("typedef unsigned long el_u64;", "typedef unsigned long long el_u64;"),
                     ("typedef long el_i64;", "typedef long long el_i64;")]:
        require(header.count(old) == 1, "actual LP64 ABI")
        header = header.replace(old, new, 1)
    begin = header.index("static inline el_i64 el_call(")
    end = header.index("\n}", begin) + 2
    header = (header[:begin] + "static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n"
              + "static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c); }"
              + header[end:])
    header = header.replace("static inline ", "static inline __attribute__((unused)) ")
    parts = [header]
    for relative, include in [
        ("src/user_runtime/sdk/net/dhcp/dhcp.h", '#include "../../elara.h"'),
        ("src/user_runtime/sdk/net/dhcp/mod.c", '#include "dhcp.h"'),
        ("src/user_runtime/sdk/net/manual_config/manual_config.h", '#include "../../elara.h"'),
        ("src/user_runtime/sdk/net/manual_config/mod.c", '#include "manual_config.h"'),
    ]:
        source = (ROOT / relative).read_text(encoding="utf-8")
        require(source.count(include) == 1, "actual source include " + relative)
        parts.append(source.replace(include, "", 1))
    parts.append(command_source())
    tests = (ROOT / "src/user_runtime/apps/net_dhcp/native_tests.c").read_text(encoding="utf-8")
    include = '#include "manual_native_tests.c"'
    require(tests.count(include) == 1, 'actual manual command tests')
    parts.append(tests.replace(include, (ROOT / 'src/user_runtime/apps/net_dhcp/manual_native_tests.c').read_text(encoding='utf-8'), 1))
    return "\n".join(parts)


def hashes():
    paths = [Path(__file__), ROOT / "tools/network/config_acceptance.py",
             ROOT / 'tools/network/compiler_memory.py', ROOT / compiler_memory.DISCARD_COMMENTS_SCRIPT]
    for directory in ["src/network", "src/network_runtime", "src/user_runtime", "src/memory", "src/task_runtime/policy", "src/timekeeping", "src/device"]:
        paths.extend(p for p in (ROOT / directory).rglob("*") if p.is_file() and p.suffix in {".rs", ".h", ".c", ".S", ".md"})
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(paths))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--smoltcp-rlib", type=Path)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--native-only", action="store_true")
    args = parser.parse_args()
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to(ROOT / "target"), "products only in target")
    out.mkdir(parents=True, exist_ok=True)
    base.OUT = out
    receipt = out / "dhcp-control-acceptance.json"
    require(not receipt.exists(), "never overwrite a receipt")
    require(args.zig.is_file(), "explicit existing compiler")
    before = hashes()
    evidence = {"scope": "actual Rust DHCP control and native modeled netcfg; Ring3 NIC integration pending"}
    flags = [args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    native = out / "native.exe"
    evidence["native_build"] = run([*flags, "-", "-o", native], source=native_source())
    evidence["native"] = run([native])
    require("NET_DHCP_NATIVE_OK" in evidence["native"]["output"], "actual SDK and command assertions")
    sdk = ROOT / "src/user_runtime/sdk"
    elf = out / "netcfg.elf"
    elf_flags = [args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-ffreestanding",
                 "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                 "-mno-red-zone", "-Oz", "-g0", "-Werror", "-Wall", "-Wextra", "-fPIC",
                 "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-shared",
                 "-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096"]
    evidence["freestanding_build"] = run([*elf_flags, '-Wl,--no-undefined', sdk / "start.S", sdk / "runtime.c", sdk / "threads.c", sdk / "thread.S", sdk / "net/dhcp/mod.c", sdk / 'net/manual_config/mod.c', ROOT / "src/user_runtime/apps/net_dhcp/mod.c", "-o", elf])
    if elf.stat().st_size > 16 * 1024:
        original = elf.read_bytes()
        original_path = out / 'netcfg-with-comments.elf'
        require(not original_path.exists(), 'preserve original oversized ELF')
        original_path.write_bytes(original)
        evidence['compact_build'] = run([*elf_flags, '-Wl,--no-undefined',
            '-Wl,-T,' + str(ROOT / compiler_memory.DISCARD_COMMENTS_SCRIPT),
            sdk / 'start.S', sdk / 'runtime.c', sdk / 'threads.c', sdk / 'thread.S',
            sdk / 'net/dhcp/mod.c', sdk / 'net/manual_config/mod.c',
            ROOT / 'src/user_runtime/apps/net_dhcp/mod.c', '-o', elf])
        evidence['comment_metadata'] = netcfg_comment_metadata_compare(original, elf.read_bytes())
    require(elf.read_bytes()[:5] == b"\x7fELF\x02" and elf.stat().st_size <= 16 * 1024, "bounded real ELF")
    evidence["elf"] = {"bytes": elf.stat().st_size, "sha256": hashlib.sha256(elf.read_bytes()).hexdigest(), "executed": False}
    evidence["native_controls"] = []
    for name, old, new, assertion in [
        ("dhcp-op", "el_call(49,8,(el_u64)request,sizeof(request))", "el_call(49,7,(el_u64)request,sizeof(request))", "only actual DHCP control syscall is permitted"),
        ("snapshot-validation", "result==EL_DHCP_BYTES&&el_dhcp_valid(out)", "result==EL_DHCP_BYTES", "malformed kernel bytes never rendered"),
        ("bound-completion", "el_dhcp_word(snapshot.bytes,40)==4&&el_dhcp_word(snapshot.bytes,96)==1", "el_dhcp_word(snapshot.bytes,32)", "acquire waits for bound after queued backend and probe states"),
    ]:
        source = native_source()
        count = 2 if name in ('dhcp-op','snapshot-validation') else 1
        require(source.count(old) == count, "exact native gate count " + name)
        binary = out / (name + ".exe")
        build = run([*flags, "-", "-o", binary], source=source.replace(old, new, count))
        failed = run([binary], expected=1)
        require("NET_DHCP_NATIVE_FAIL " + assertion in failed["output"], "designated native necessity " + name)
        evidence["native_controls"].append({"name": name, "build": build, "failed": failed})
    if not args.native_only:
        # Match the shared suite for large Network/Runtime fixtures on libtest threads.
        os.environ["RUST_MIN_STACK"] = "16777216"
        require(args.smoltcp_rlib is not None, "--smoltcp-rlib must name the exact locked Cargo artifact")
        rlib = args.smoltcp_rlib.resolve()
        require(rlib.is_file() and rlib.name.startswith("libsmoltcp-") and rlib.suffix == ".rlib", "explicit actual smoltcp artifact")
        evidence["dependency"] = {"path": str(rlib), "sha256": hashlib.sha256(rlib.read_bytes()).hexdigest()}
        rust_flags = ["--edition=2021", "-D", "warnings", "--extern", "smoltcp=" + str(rlib), "-L", "dependency=" + str(rlib.parent)]
        binary = out / "control.exe"
        evidence["rust_build"] = run(["rustc", *rust_flags, "--test", "-", "-o", binary], source=base.harness())
        evidence["rust_control"] = run([binary, "dhcp_control", "--test-threads=1", "--nocapture"])
        require("23 passed; 0 failed" in evidence["rust_control"]["output"] and
                "preferred_start_uses_original_output_grant_budget_and_busy_gates" in evidence["rust_control"]["output"] and
                "policy_owner_is_exact_not_inherited_and_restart_keeps_active_configuration" in evidence["rust_control"]["output"] and
                "configurable_policy_is_separate_pinned_charged_and_drives_original_dhcp" in evidence["rust_control"]["output"] and
                "preferred_start_cannot_bypass_existing_runtime_budget" in evidence["rust_control"]["output"],
                "all twenty-three DHCP/manual control tests including policy and saved-address admission")
        evidence["rust_all"] = run([binary, "--test-threads=1", "--quiet"])
        evidence["no_std"] = run(["rustc", *rust_flags, "--crate-type", "lib", "-", "-o", out / "control.rlib"], source=base.harness())
        controls = [
            ("independent-grant", "src/network_runtime/sockets/dhcp_control/mod.rs", ".and_then(|d| d.dhcp)", ".and_then(|d| d.dhcp.or_else(|| self.dhcp_controls.iter().flatten().next().map(|c| c.interface)))", "network_runtime::sockets::dhcp_control::tests::dhcp_control_ungranted_actor_cannot_borrow_another_control_record"),
            ("original-budget", "src/user_runtime/sockets/dhcp_control/mod.rs", ".admit(task, DHCP_CONTROL_BYTES as u64, r.now())", ".admit(task, 1, r.now())", "user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_original_budget_denial_and_wait_never_mutate"),
            ("writable-output", "src/user_runtime/sockets/dhcp_control/mod.rs", "Access::Write", "Access::Read", "user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_validates_and_pins_output_before_any_configuration_effect"),
            ("stop-identity", "src/network_runtime/sockets/dhcp_control/mod.rs", "control.observe(before);", "// necessity control: skip observing current core identity", "user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_abi_drives_real_dora_and_requires_backend_and_full_probe_wait"),
        ]
        evidence["controls"] = []
        for name, relative, old, new, test in controls:
            path = ROOT / relative
            source = path.read_text(encoding="utf-8")
            require(source.count(old) == (2 if name == "writable-output" else 1), "exact production gate count " + name)
            mutation = source.replace(old, new)
            binary = out / (name + ".exe")
            build = run(["rustc", *rust_flags, "--test", "-", "-o", binary], source=base.harness(path, mutation))
            failed = run([binary, test, "--exact", "--nocapture"], expected=101)
            require("0 passed; 1 failed" in failed["output"], "specified original test fails " + name)
            evidence["controls"].append({"name": name, "build": build, "failed": failed})
    require(hashes() == before, "no source drift during acceptance")
    evidence["sources"] = before
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("NET_DHCP_CONTROL_ACCEPTANCE_OK controls=" + str(len(evidence.get("controls", []))) + " native_controls=3 receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
