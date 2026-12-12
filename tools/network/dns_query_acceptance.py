"""Applied DHCP DNS read ABI: real shared Rust gates and actual native SDK.

No host network, NIC, Ring3 execution, NSS installation or channel revocation.
Mutation sources stay in memory; products and receipts stay under target.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
os.environ["RUST_MIN_STACK"] = "16777216"
import user_dns_pipeline_ring3_acceptance as elf_checks
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dhcp_acceptance", ROOT / "tools/network/dhcp_control_acceptance.py")
dhcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dhcp)
base = dhcp.base
require, run = base.require, base.run
USER = "user_runtime::tests::service_tests::socket_tests::dns_query_tests::"
NET = "network_runtime::sockets::dns_query::tests::"


def hashes():
    result = dhcp.hashes()
    for p in [Path(__file__), ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "docs/network.md"]:
        result[p.relative_to(ROOT).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (ROOT / "tools/network").glob("*.py"):
        result[p.relative_to(ROOT).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return dict(sorted(result.items()))


def histories():
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted((ROOT / "docs").glob("network*acceptance*.json"))}


def verify(value, receipt):
    require(value["host_network_operations"] == 0, "no host network operations")
    require(value["rust_min_stack"] == 16777216, "large shared-network test stack")
    require(value["sources"] == hashes(), "same native and Rust sources")
    require(value["execution_source"] == elf_checks.u.snapshot(), "same full execution input")
    require(value["historical_receipts"] == histories(), "historical receipts unchanged")
    for name in ("formatting", "native_build", "native", "rust_build",
                 "dns_query", "all", "no_std", "clippy", "freestanding_build"):
        require(value[name]["exit"] == 0, "successful stage " + name)
    dependency = value["dependency"]
    require(dependency["cargo_build"]["exit"] == 0, "successful locked dependency build")
    messages = [json.loads(line) for line in dependency["cargo_build"]["output"].splitlines() if line.startswith("{")]
    library, artifact, package = base.select_smoltcp(messages, Path(dependency["path"]))
    require(artifact == dependency["artifact"] and package == dependency["package"]
            and hashlib.sha256(library.read_bytes()).hexdigest() == dependency["sha256"], "actual selected dependency")
    require("DNS_CONFIG_NATIVE_OK checks=357 calls=22" in value["native"]["output"], "native assertions")
    require("18 passed; 0 failed" in value["dns_query"]["output"], "18 DNS query tests")
    require("1381 passed; 0 failed" in value["all"]["output"], "1381 shared tests")
    names = {"independent-grant", "interface-scope", "grant-generation", "publisher-identity",
             "network-identity", "interface-identity", "interface-slot", "publication-identity",
             "applied-only", "original-budget", "writable-output", "second-pin-cleanup", "exact-provider"}
    controls = value["controls"]
    require(len(controls) == 13 and {c["name"] for c in controls} == names, "exact Rust controls")
    for control in controls:
        require(control["build"]["exit"] == 0 and control["failed"]["exit"] == 101
                and "0 passed; 1 failed" in control["failed"]["output"], "compiled business failure")
        require("--exact" in control["failed"]["command"] and
                any("dns_query_" in s for s in control["failed"]["command"]), "designated test")
    native_controls = value["native_controls"]
    require(len(native_controls) == 4 and {c["name"] for c in native_controls} ==
            {"sdk-op", "sdk-validation", "sdk-expectation", "sdk-link-down-loss"}, "exact SDK controls")
    for control in native_controls:
        require(control["build"]["exit"] == 0 and control["failed"]["exit"] == 1
                and "DNS_CONFIG_NATIVE_FAIL " in control["failed"]["output"], "SDK business failure")
    command = value["freestanding_build"]["command"]
    require("-Wl,--no-undefined" in command and command[-2] == "-o", "strict actual ELF link")
    artifact = Path(command[-1]).resolve()
    require(artifact.is_relative_to((ROOT / "target").resolve()) and artifact.is_file(), "local ELF")
    require(value["elf"] == {**elf_checks.elf_audit(artifact.read_bytes()), "executed": False}, "actual unexecuted ELF")
    require(value["elf_controls"] == elf_checks.elf_controls(artifact.read_bytes()), "original ELF controls")
    require(receipt.is_relative_to((ROOT / "target").resolve()), "native receipt under target")


def replay_controls(value, receipt):
    names = ("source", "history", "missing-test", "false-success", "missing-control", "uncompiled-control", "executed-elf", "undefined-link")
    for name in names:
        changed = copy.deepcopy(value)
        if name == "source": changed["execution_source"]["sha256"] = "0" * 64
        elif name == "history": changed["historical_receipts"].clear()
        elif name == "missing-test": changed["dns_query"]["output"] = ""
        elif name == "false-success": changed["all"]["exit"] = 1
        elif name == "missing-control": changed["controls"].pop()
        elif name == "uncompiled-control": changed["controls"][0]["build"]["exit"] = 1
        elif name == "executed-elf": changed["elf"]["executed"] = True
        else: changed["freestanding_build"]["command"].remove("-Wl,--no-undefined")
        try:
            verify(changed, receipt)
        except (AssertionError, KeyError, ValueError):
            continue
        raise AssertionError("accepted damaged DNS query receipt: " + name)
    return list(names)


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
        ("src/user_runtime/sdk/net/dns_config/dns_config.h", '#include "../../elara.h"'),
        ("src/user_runtime/sdk/net/dns_config/mod.c", '#include "dns_config.h"'),
    ]:
        source = (ROOT / relative).read_text(encoding="utf-8")
        require(source.count(include) == 1, "actual include " + relative)
        parts.append(source.replace(include, "", 1))
    parts.append((ROOT / "src/user_runtime/sdk/net/dns_config/native_tests.c").read_text(encoding="utf-8"))
    return "\n".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--cargo-target-dir", type=Path, default=Path("target/network-dhcp"))
    parser.add_argument("--smoltcp-rlib", type=Path)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--quick", action="store_true", help="development only; no receipt or necessity controls")
    args = parser.parse_args()
    if args.verify_receipt:
        receipt = args.verify_receipt.resolve()
        value = json.loads(receipt.read_text(encoding="utf-8"))
        verify(value, receipt)
        replay_controls(value, receipt)
        print("DNS_QUERY_RECEIPT_OK shared=1381 tests=18 controls=16 ring3=0 sha256="
              + hashlib.sha256(receipt.read_bytes()).hexdigest(), flush=True)
        return
    require(args.out_dir is not None, "explicit output directory")
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to((ROOT / "target").resolve()), "products only in target")
    out.mkdir(parents=True, exist_ok=True)
    base.OUT = out
    receipt = out / "dns-query-acceptance.json"
    require(not receipt.exists(), "never overwrite receipt")
    require(args.zig.is_file(), "existing explicit compiler")
    before, execution_source, history = hashes(), elf_checks.u.snapshot(), histories()
    evidence = {"scope": "shared production Runtime/Service plus native modeled SDK; no Ring3/NIC/NSS wiring", "host_network_operations": 0,
                "rust_min_stack": int(os.environ["RUST_MIN_STACK"])}
    formatted = [ROOT / directory / name for directory in ["src/user_runtime/sockets/dns_query", "src/network_runtime/sockets/dns_query"] for name in ["mod.rs", "tests.rs"]]
    evidence["formatting"] = run(["rustfmt", "--check", "--edition=2021", "--config", "skip_children=true", *formatted])
    cflags = [args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    native = out / "native.exe"
    evidence["native_build"] = run([*cflags, "-", "-o", native], source=native_source())
    evidence["native"] = run([native])
    require("DNS_CONFIG_NATIVE_OK" in evidence["native"]["output"], "actual native assertions")
    dependency, external = base.protocol_dependency(args.cargo_target_dir, args.smoltcp_rlib)
    evidence["dependency"] = dependency
    flags = ["--edition=2021", "-D", "warnings", *external]
    binary = out / "query.exe"
    evidence["rust_build"] = run(["rustc", *flags, "--test", "-", "-o", binary], source=base.harness())
    evidence["dns_query"] = run([binary, "dns_query_", "--test-threads=1", "--nocapture"])
    require("18 passed; 0 failed" in evidence["dns_query"]["output"], "seven provider and eleven Runtime tests")
    if args.quick:
        print("DNS_QUERY_DEVELOPMENT_OK no_formal_receipt=1", flush=True)
        return
    evidence["all"] = run([binary, "--test-threads=1", "--quiet"])
    evidence["no_std"] = run(["rustc", *flags, "--crate-type", "lib", "-", "-o", out / "query.rlib"], source=base.harness())
    evidence["clippy"] = run(["cargo", "clippy", "--locked", "--offline", "--all-targets", "--target-dir", args.cargo_target_dir, "--", "-D", "warnings"])
    sdk = ROOT / "src/user_runtime/sdk"
    elf = out / "dns-query.elf"
    elf_flags = [args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-ffreestanding",
                 "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                 "-mno-red-zone", "-Oz", "-g0", "-Werror", "-Wall", "-Wextra", "-fPIC",
                 "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-shared", "-Wl,--no-undefined",
                 "-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096"]
    probe = '#include "dns_config.h"\nint el_main(el_u64 argc,char **argv,char **env){(void)argc;(void)argv;(void)env;el_dns_config out;el_dns_identity id;if(el_dns_config_query(1,0,&out))return 1;if(!el_dns_config_identity(&out,&id))return 2;return el_dns_config_query(1,&id,&out)?3:0;}\n'
    evidence["freestanding_build"] = run([*elf_flags, sdk / "start.S", sdk / "runtime.c", sdk / "threads.c", sdk / "thread.S", sdk / "net/dns_config/mod.c", "-I", sdk / "net/dns_config", "-x", "c", "-", "-o", elf], source=probe)
    require(elf.read_bytes()[:5] == b"\x7fELF\x02" and elf.stat().st_size <= 16 * 1024, "original 16KiB ELF limit")
    evidence["elf"] = {**elf_checks.elf_audit(elf.read_bytes()), "executed": False}
    evidence["elf_controls"] = elf_checks.elf_controls(elf.read_bytes())
    controls = [
        ("independent-grant", "src/network_runtime/sockets/query/mod.rs", ".and_then(|d| d.query)", ".and_then(|d| d.query.or_else(|| self.domains.iter().flatten().find_map(|other| other.query)))", USER + "dns_query_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot"),
        ("interface-scope", "src/network_runtime/sockets/query/mod.rs", ".find(|id| (id.slot + 1) as u64 == index)", ".find(|id| (id.slot + 1) as u64 == index || index != 0)", NET + "dns_query_grant_is_independent_and_display_index_cannot_escape_it"),
        ("grant-generation", "src/network_runtime/sockets/query/mod.rs", "self.network.config(interface).map_err(errno)?;", "let _ = self.network.config(interface).map_err(errno);", NET + "dns_query_stale_grant_never_follows_reused_interface_slot"),
        ("publisher-identity", "src/network_runtime/sockets/dns_query/mod.rs", "id[0] != self.dns_publications.identity()", "false && id[0] != self.dns_publications.identity()", NET + "dns_query_revalidates_each_identity_component_without_adopting_current_dns"),
        ("network-identity", "src/network_runtime/sockets/dns_query/mod.rs", "id[1] != interface.instance", "false && id[1] != interface.instance", NET + "dns_query_revalidates_each_identity_component_without_adopting_current_dns"),
        ("interface-identity", "src/network_runtime/sockets/dns_query/mod.rs", "id[2] != interface.generation", "false && id[2] != interface.generation", NET + "dns_query_revalidates_each_identity_component_without_adopting_current_dns"),
        ("interface-slot", "src/network_runtime/sockets/dns_query/mod.rs", "index != query.interface_index", "false && index != query.interface_index", NET + "dns_query_ticket_includes_original_interface_slot_even_with_equal_generations"),
        ("publication-identity", "src/network_runtime/sockets/dns_query/mod.rs", "id[3] != publication.generation()", "false && id[3] != publication.generation()", NET + "dns_query_revalidates_each_identity_component_without_adopting_current_dns"),
        ("applied-only", "src/network_runtime/sockets/dns_publication/mod.rs", "if let Some(lease) = state.lease {", "if let Some(lease) = state.lease.or(state.candidate) {", NET + "dns_query_only_applied_dns_and_full_identity_are_disclosed"),
        ("original-budget", "src/user_runtime/sockets/dns_query/mod.rs", ".admit(task, DNS_CONFIG_BYTES as u64, r.now())", ".admit(task, 1, r.now())", USER + "dns_query_task_and_global_budget_denials_never_enter_provider_or_charge"),
        ("writable-output", "src/user_runtime/sockets/dns_query/mod.rs", "Access::Write", "Access::Read", USER + "dns_query_readonly_destination_is_rejected_before_provider_or_budget"),
        ("second-pin-cleanup", "src/user_runtime/sockets/dns_query/mod.rs", 'r.memory.unpin(space, old).expect("DNS query pin");', 'let _ = old;', USER + "dns_query_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge"),
        ("exact-provider", "src/user_runtime/sockets/dns_query/mod.rs", "if r.network_service != Some(sockets.key().raw())", "if false && r.network_service != Some(sockets.key().raw())", USER + "dns_query_inner_service_key_is_revalidated_after_runtime_entry_without_charge"),
    ]
    evidence["controls"] = []
    for name, relative, old, new, test in controls:
        path = ROOT / relative
        source = path.read_text(encoding="utf-8")
        if name == "writable-output":
            marker = "pub(super) fn execute<"
            prefix, separator, body = source.partition(marker)
            require(bool(separator) and prefix.count(old) == 2 and body.count(old) == 2,
                    "exact scoped write gates " + name)
            mutated = prefix + marker + body.replace(old, new)
        elif name == "exact-provider":
            marker = "pub(super) fn execute<"
            prefix, separator, body = source.partition(marker)
            require(bool(separator) and prefix.count(old) == 2 and body.count(old) == 1,
                    "exact scoped provider gate " + name)
            mutated = prefix + marker + body.replace(old, new, 1)
        else:
            require(source.count(old) == (2 if name == "independent-grant" else 1),
                    "exact gate count " + name)
            mutated = source.replace(old, new, 1)
        executable = out / (name + ".exe")
        build = run(["rustc", *flags, "--test", "-", "-o", executable], source=base.harness(path, mutated))
        failed = run([executable, test, "--exact", "--nocapture"], expected=101)
        require("0 passed; 1 failed" in failed["output"], "designated business assertion fails " + name)
        evidence["controls"].append({"name": name, "build": build, "failed": failed})
    evidence["native_controls"] = []
    for name, old, new, assertion in [
        ("sdk-op", "el_call(49,9,(el_u64)request,sizeof(request))", "el_call(49,7,(el_u64)request,sizeof(request))", "only actual DNS query syscall is permitted"),
        ("sdk-validation", "!el_dns_config_valid(out)||", "", "malformed kernel bytes rejected"),
        ("sdk-expectation", "!=request[2+i]", "!=request[2+i]&&0", "Ready must match every expected identity component"),
        ("sdk-link-down-loss", "detail<=0x205", "detail<=0x204", "link-down loss detail remains a valid unavailable snapshot"),
    ]:
        source = native_source()
        require(source.count(old) == 1, "exact SDK gate " + name)
        executable = out / (name + ".exe")
        build = run([*cflags, "-", "-o", executable], source=source.replace(old, new, 1))
        failed = run([executable], expected=1)
        require("DNS_CONFIG_NATIVE_FAIL " + assertion in failed["output"], "designated SDK assertion " + name)
        evidence["native_controls"].append({"name": name, "build": build, "failed": failed})
    after_controls = hashes()
    drift = sorted(set(before) ^ set(after_controls) |
                   {name for name in before.keys() & after_controls.keys()
                    if before[name] != after_controls[name]})
    require(not drift, "no source drift: " + ",".join(drift))
    evidence["sources"] = before
    evidence["execution_source"], evidence["historical_receipts"] = execution_source, history
    verify(evidence, receipt)
    evidence["replay_controls"] = replay_controls(evidence, receipt)
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    require(json.loads(receipt.read_text(encoding="utf-8")) == evidence, "receipt JSON round trip")
    print("DNS_QUERY_ACCEPTANCE_OK controls=13 native_controls=4 receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
