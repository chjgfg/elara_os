"""Read-only network-query ABI and ip command. Never configures host networking.

Native C tests validate the actual SDK and formatter against a modeled syscall;
the original Rust harness validates Network/Service/Runtime. Neither substitutes
for later Ring3 Shell integration. Sources for controls remain in memory.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "target/network-config"


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def run(args, *, source=None, expected=0):
    args = [str(arg) for arg in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    temporary = OUT / "compiler-temp"
    temporary.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary),
               CARGO_INCREMENTAL="0")
    child = subprocess.Popen(args, cwd=ROOT, env=env,
                             stdin=subprocess.PIPE if source is not None else None,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="strict")
    if source is not None:
        child.stdin.write(source)
        child.stdin.close()
    lines = []
    for line in child.stdout:
        print(line, end="", flush=True)
        lines.append(line)
    code = child.wait()
    print("COMMAND_EXIT", code, flush=True)
    require(code == expected, f"expected exit {expected}, got {code}")
    return {"command": args, "exit": code, "output": "".join(lines)}


def native_source():
    header = (ROOT / "src/user_runtime/sdk/elara.h").read_text(encoding="utf-8")
    for old, new in [("typedef unsigned long el_u64;", "typedef unsigned long long el_u64;"),
                     ("typedef long el_i64;", "typedef long long el_i64;")]:
        require(header.count(old) == 1, "original LP64 scalar definition")
        header = header.replace(old, new, 1)
    begin = header.index("static inline el_i64 el_call(")
    end = header.index("\n}", begin) + 2
    header = (header[:begin] + "static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n"
              + "static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c); }"
              + header[end:])
    header = header.replace("static inline ", "static inline __attribute__((unused)) ")
    pieces = [header]
    files = [("src/user_runtime/sdk/net/config/config.h", '#include "../../elara.h"'),
             ("src/user_runtime/sdk/net/config/mod.c", '#include "config.h"'),
             ("src/user_runtime/apps/net_config/mod.c", '#include "../../sdk/net/config/config.h"')]
    for name, include in files:
        source = (ROOT / name).read_text(encoding="utf-8")
        require(source.count(include) == 1, "actual source include " + name)
        pieces.append(source.replace(include, "", 1))
    pieces.append((ROOT / "src/user_runtime/apps/net_config/native_tests.c").read_text(encoding="utf-8"))
    return "\n".join(pieces)


def inline(path, target=None, changed=None, explicit_module_path=False):
    source = changed if path == target else path.read_text(encoding="utf-8")
    # An absolute #[path] on foo.rs changes Rust's child-module directory.
    # Inline the entire affected root, preserving explicit test paths while
    # resolving each child against its original owning file before inlining.
    def replace(match):
        explicit, public, name = match.groups()
        public = public or ""
        base = (path.parent if path.name == "mod.rs" or explicit_module_path
                else path.parent / path.stem)
        child = path.parent / explicit if explicit else base / (name + ".rs")
        if not explicit and not child.is_file():
            child = base / name / "mod.rs"
        require(child.is_file(), "original child module " + str(child))
        return public + "mod " + name + " {\n" + inline(
            child, target, changed, explicit_module_path=bool(explicit)) + "\n}"
    pattern = r'^' + r'(?:#\[path\s*=\s*"([^"]+)"\]\r?\n)?' + r'(pub(?:\([^)]*\))? )?mod (\w+);$'
    return re.sub(pattern, replace, source, flags=re.M)


def harness(target=None, changed=None):
    result = '#![cfg_attr(not(test),no_std)]\n#![forbid(unsafe_code)]\n'
    files = {"memory": "src/memory/mod.rs", "runtime_policy": "src/task_runtime/policy/mod.rs",
             "device": "src/device/mod.rs", "diagnostics": "src/diagnostics/mod.rs",
             "service_manager": "src/service_manager/mod.rs",
             "timekeeping": "src/timekeeping/mod.rs",
             "network": "src/network/mod.rs", "user_runtime": "src/user_runtime/mod.rs",
             "network_runtime": "src/network_runtime/mod.rs"}
    for name, relative in files.items():
        path = ROOT / relative
        if target and (path == target or path.parent in target.parents):
            result += "pub mod " + name + " {\n" + inline(path, target, changed) + "\n}\n"
        else:
            result += "#[path=" + json.dumps(path.as_posix()) + "] pub mod " + name + ";\n"
    return result + "pub mod task_runtime {pub use crate::runtime_policy as policy;}\n"


def source_hashes():
    paths = sorted([*ROOT.glob("src/network/engine/query/*.rs"), *ROOT.glob("src/network_runtime/sockets/query/**/*.rs"),
                    *ROOT.glob("src/user_runtime/sockets/query/*.rs"), *ROOT.glob("src/user_runtime/sdk/net/config/*"),
                    *ROOT.glob("src/user_runtime/apps/net_config/*"),
                    *(ROOT / relative for relative in ["src/network/engine.rs", "src/network/mod.rs", "src/network_runtime/sockets/mod.rs",
                      "src/user_runtime/sockets/mod.rs", "src/user_runtime/sockets/runtime_tests.rs", "Cargo.toml", "Cargo.lock"]), Path(__file__)])
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.is_file()}


def select_smoltcp(messages, explicit=None):
    artifacts = [a for a in messages if a.get("reason") == "compiler-artifact"
                 and a.get("target", {}).get("name") == "smoltcp"
                 and a.get("target", {}).get("kind") == ["lib"]]
    require(len(artifacts) == 1, "one exact Cargo smoltcp library artifact")
    artifact = artifacts[0]
    packages = [p for p in tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))["package"] if p["name"] == "smoltcp"]
    require(len(packages) == 1 and packages[0]["version"] == "0.14.0", "one locked smoltcp 0.14.0 package")
    package = packages[0]
    require(artifact["package_id"] == package["source"] + "#smoltcp@" + package["version"], "exact locked smoltcp package identity")
    expected = {"medium-ip", "proto-ipv4", "proto-ipv6", "socket", "socket-tcp", "socket-tcp-reno", "iface-max-addr-count-3"}
    require(set(artifact["features"]) == expected, "exact no-host no-allocation smoltcp features")
    require(artifact["target"]["crate_types"] == ["lib"] and not artifact["profile"]["test"], "host library profile, not a test or executable")
    libraries = [Path(p).resolve() for p in artifact["filenames"] if p.endswith(".rlib")]
    require(len(libraries) == 1 and libraries[0].is_file(), "one existing exact Cargo rlib")
    library = libraries[0]
    require(library.name.startswith("libsmoltcp-"), "actual smoltcp artifact filename")
    require(explicit is None or Path(explicit).resolve() == library, "explicit rlib must match the Cargo artifact")
    return library, artifact, package


def dependency_controls(messages, out):
    # These tiny selector-only fixtures are never passed to rustc. The real
    # protocol binary below always comes from the actual Cargo JSON event.
    folder = out / "dependency-selection-controls"
    folder.mkdir(parents=True, exist_ok=True)
    good, newer = folder / "libsmoltcp-exact.rlib", folder / "libsmoltcp-newer.rlib"
    good.write_bytes(b"selector-only exact Cargo event\n")
    newer.write_bytes(b"selector-only unrelated newer artifact\n")
    os.utime(good, ns=(1_000_000_000, 1_000_000_000))
    os.utime(newer, ns=(2_000_000_000, 2_000_000_000))
    artifact = next(a for a in messages if a.get("reason") == "compiler-artifact" and a.get("target", {}).get("name") == "smoltcp" and a.get("target", {}).get("kind") == ["lib"])
    item = json.loads(json.dumps(artifact))
    item["filenames"] = [str(good)]
    require(select_smoltcp([item])[0] == good.resolve(), "exact Cargo selection ignores unrelated newest artifact")
    rejected = []
    for name, changed, explicit in [
        ("missing", [], None), ("duplicate", [item, item], None),
        ("wrong-package", [dict(item, package_id="registry+unrelated#smoltcp@0.14.0")], None),
        ("host-feature", [dict(item, features=item["features"] + ["std"])], None),
        ("missing-ipv6", [dict(item, features=[f for f in item["features"] if f != "proto-ipv6"])], None),
        ("missing-capacity", [dict(item, features=[f for f in item["features"] if f != "iface-max-addr-count-3"])], None),
        ("capacity-two", [dict(item, features=["iface-max-addr-count-2" if f == "iface-max-addr-count-3" else f for f in item["features"]])], None),
        ("conflicting-capacities", [dict(item, features=item["features"] + ["iface-max-addr-count-2"])], None),
        ("allocation-feature", [dict(item, features=item["features"] + ["alloc"])], None),
        ("wrong-explicit-path", [item], newer),
    ]:
        try:
            select_smoltcp(changed, explicit)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError("selector must reject " + name)
    require(len(rejected) == 10, "all exact dependency identity rejections")
    # Reproduce the actual prior mtime predicate in a child, with the same two
    # existing files. Python compilation must succeed; the identity assertion
    # must fail because the former predicate selects the unrelated newer file.
    source = "from pathlib import Path\n" + "dep=Path(" + repr(str(folder)) + ")\n"
    source += 'candidates = sorted(dep.glob("libsmoltcp-*.rlib"), key=lambda p: p.stat().st_mtime_ns)\n'
    source += "assert candidates[-1].resolve()==Path(" + repr(str(good)) + ").resolve(), 'exact Cargo artifact must win over mtime'\n"
    compile(source, "historical-mtime-control", "exec")
    failed = run([sys.executable, "-X", "utf8", "-B", "-u", "-c", source], expected=1)
    require("AssertionError: exact Cargo artifact must win over mtime" in failed["output"], "historical selector fails the designated identity assertion")
    return {"positive": "exact Cargo artifact selected despite unrelated newer file", "rejected": rejected, "historical_compile_exit": 0, "historical_failed": failed}


def protocol_dependency(target, explicit):
    target = (ROOT / target).resolve()
    require(target.is_relative_to((ROOT / "target").resolve()), "Cargo products only in target")
    built = run(["cargo", "build", "--locked", "--offline", "--lib", "--message-format=json", "--target-dir", target])
    messages = [json.loads(line) for line in built["output"].splitlines() if line.startswith("{")]
    library, artifact, package = select_smoltcp(messages, explicit)
    artifacts = []
    for event in messages:
        if event.get("reason") != "compiler-artifact":
            continue
        files = [{"path": str(Path(p).resolve()), "sha256": hashlib.sha256(Path(p).read_bytes()).hexdigest()} for p in event["filenames"]]
        artifacts.append({"package_id": event["package_id"], "target": event["target"], "profile": event["profile"], "features": event["features"], "files": files})
    evidence = {"cargo_build": built, "package": package, "artifact": artifact,
                "path": str(library), "sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
                "cargo_artifacts": artifacts,
                "cargo_version": run(["cargo", "--version", "--verbose"]),
                "rustc_version": run(["rustc", "--version", "--verbose"]),
                "manifests": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in ["Cargo.toml", "Cargo.lock"]},
                "environment": {k: os.environ.get(k) for k in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET"]},
                "selection_controls": dependency_controls(messages, OUT)}
    return evidence, ["--extern", "smoltcp=" + str(library), "-L", "dependency=" + str(library.parent)]


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--cargo-target-dir", type=Path, default=Path("target/network-dhcp"))
    parser.add_argument("--smoltcp-rlib", type=Path, help="optional exact path; must match this locked Cargo build's artifact")
    parser.add_argument("--out-dir", type=Path, default=OUT.relative_to(ROOT))
    parser.add_argument("--native-only", action="store_true")
    args = parser.parse_args()
    OUT = (ROOT / args.out_dir).resolve()
    require(OUT.is_relative_to(ROOT / "target"), "all generated products stay in target")
    OUT.mkdir(parents=True, exist_ok=True)
    receipt = OUT / "config-acceptance.json"
    require(not receipt.exists(), "never overwrite an existing receipt")
    require(args.zig.is_file(), "existing compiler")
    before = source_hashes()
    native_exe = OUT / "native.exe"
    evidence = {"scope": "actual Rust query stack and native SDK/command; Ring3 integration pending",
                "native_build": run([args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-", "-o", native_exe], source=native_source())}
    evidence["native"] = run([native_exe])
    require("NET_CONFIG_NATIVE_OK" in evidence["native"]["output"], "all actual formatter assertions")
    require("NET_CONFIG6_NATIVE_OK" in evidence["native"]["output"], "IPv6 status SDK and command")
    sdk = ROOT / "src/user_runtime/sdk"
    elf = OUT / "ip.elf"
    elf_flags = [args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-ffreestanding",
                 "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                 "-mno-red-zone", "-Oz", "-g0", "-Werror", "-Wall", "-Wextra", "-fPIC",
                 "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-shared",
                 "-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096"]
    evidence["freestanding_build"] = run([*elf_flags, sdk / "start.S", sdk / "runtime.c",
                                            sdk / "threads.c", sdk / "thread.S",
                                            sdk / "net/config/mod.c", ROOT / "src/user_runtime/apps/net_config/mod.c",
                                            "-o", elf])
    require(elf.read_bytes()[:5] == b"\x7fELF\x02" and elf.stat().st_size <= 16 * 1024,
            "bounded actual x86_64 Ring3 program, not yet run")
    evidence["elf"] = {"bytes": elf.stat().st_size, "sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
                       "executed": False}
    evidence["native_controls"] = []
    evidence["native6_controls"] = []
    for name, old, new, assertion in [
        ("status6-op", "el_call(49,16,(el_u64)request,sizeof(request))", "el_call(49,7,(el_u64)request,sizeof(request))", "only IPv6 status syscall is permitted"),
        ("status6-validation", "result==EL_NET_CONFIG_BYTES&&el_net_status6_valid(out,index)", "result==EL_NET_CONFIG_BYTES", "invalid status never rendered"),
        ("query-op", "el_call(49,7,(el_u64)request,sizeof(request))", "el_call(49,0,(el_u64)request,sizeof(request))", "only actual query syscall is permitted"),
        ("snapshot-validation", "result==EL_NET_CONFIG_BYTES&&el_net_config_valid(out)", "result==EL_NET_CONFIG_BYTES", "malformed kernel bytes are not rendered"),
    ]:
        source = native_source()
        require(source.count(old) == 1, "unique actual SDK authority " + name)
        binary = OUT / (name + ".exe")
        build = run([args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-", "-o", binary], source=source.replace(old, new, 1))
        failed = run([binary], expected=1)
        require("NET_CONFIG_NATIVE_FAIL " + assertion in failed["output"], "specific native gate " + name)
        evidence["native6_controls" if name.startswith("status6-") else "native_controls"].append({"name": name, "build": build, "failed": failed})
    if not args.native_only:
        evidence["dependency"], flags = protocol_dependency(args.cargo_target_dir, args.smoltcp_rlib)
        binary = OUT / "query.exe"
        evidence["rust_build"] = run(["rustc", "--edition=2021", "--test", "-D", "warnings", *flags, "-", "-o", binary], source=harness())
        evidence["rust_query"] = run([binary, "socket_tests::query_tests::query_", "--test-threads=1", "--nocapture"])
        evidence["rust_query6"] = run([binary, "::ipv6_status_", "--test-threads=1", "--nocapture"])
        require("4 passed; 0 failed" in evidence["rust_query6"]["output"], "IPv6 observation and authority gates")
        require("14 passed; 0 failed" in evidence["rust_query"]["output"], "all fourteen exact op7 tests, without unrelated DNS name matches")
        evidence["rust_network_query"] = run([binary, "network::engine::query::tests::", "--test-threads=1", "--nocapture"])
        require("2 passed; 0 failed" in evidence["rust_network_query"]["output"], "both exact Network query tests")
        evidence["rust_all"] = run([binary, "--test-threads=1"])
        evidence["no_std"] = run(["rustc", "--edition=2021", "--crate-type", "lib", "-D", "warnings", *flags, "-", "-o", OUT / "query.rlib"], source=harness())
        controls = [
            ("route-scope", "src/network/engine/query/mod.rs", ".filter(|r| r.interface == id)", ".filter(|_| true)", "network::engine::query::tests::query_route_view_never_includes_other_interfaces_or_mutates_route_selection"),
            ("query-generation", "src/network/engine/query/mod.rs", "let interface = self.interface(self.interface_index(id)?);", "let interface = self.interface(id.slot);", "network::engine::query::tests::query_snapshots_validate_instance_generation_and_read_current_configuration"),
            ("duplicate-grant", "src/network_runtime/sockets/query/mod.rs", "if grant.interfaces.contains(&Some(id))", "if false && grant.interfaces.contains(&Some(id))", "user_runtime::tests::service_tests::socket_tests::query_tests::query_authorization_is_atomic_for_foreign_stale_duplicate_and_empty_interfaces"),
            ("original-budget", "src/user_runtime/sockets/query/mod.rs", ".admit(task, QUERY_BYTES as u64, r.now())", ".admit(task, 1, r.now())", "user_runtime::tests::service_tests::socket_tests::query_tests::query_task_and_global_budget_denials_never_enter_provider_or_charge"),
            ("independent-grant", "src/network_runtime/sockets/query/mod.rs", ".and_then(|d| d.query)", ".and_then(|d| d.query.or_else(|| self.domains.iter().flatten().find_map(|other| other.query)))", "user_runtime::tests::service_tests::socket_tests::query_tests::query_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot"),
            ("writable-output", "src/user_runtime/sockets/query/mod.rs", "Access::Write", "Access::Read", "user_runtime::tests::service_tests::socket_tests::query_tests::query_readonly_destination_is_rejected_before_provider_or_budget"),
            ("second-pin-cleanup", "src/user_runtime/sockets/query/mod.rs", 'r.memory.unpin(space, old).expect("query pin");', 'let _ = old; // necessity control: leak the first pin', "user_runtime::tests::service_tests::socket_tests::query_tests::query_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge"),
            ("exact-service", "src/user_runtime/sockets/query/mod.rs", "if r.network_service != Some(sockets.key().raw())", "if false && r.network_service != Some(sockets.key().raw())", "user_runtime::tests::service_tests::socket_tests::query_tests::query_inner_service_key_is_revalidated_after_runtime_entry_without_charge"),
        ]
        evidence["controls"] = []
        for name, relative, old, new, guard in controls:
            path = ROOT / relative
            source = path.read_text(encoding="utf-8")
            require(source.count(old) == (2 if name == "writable-output" else 1), "exact production authority count " + name)
            exe = OUT / (name + ".exe")
            mutation = source.replace(old, new) if name == "writable-output" else source.replace(old, new, 1)
            build = run(["rustc", "--edition=2021", "--test", "-D", "warnings", *flags, "-", "-o", exe], source=harness(path, mutation))
            failed = run([exe, guard, "--exact", "--nocapture"], expected=101)
            require("0 passed; 1 failed" in failed["output"], "designated test must fail " + name)
            evidence["controls"].append({"name": name, "build": build, "failed": failed})
    require(source_hashes() == before, "no source drift during validation")
    evidence["sources"] = before
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("NET_CONFIG_ACCEPTANCE_OK", "controls=" + str(len(evidence.get("controls", []))), "receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
