"""Full shared Rust census and necessary controls for HTTP TCP port integration."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
import build_cache
import tcp_ipv4_retirement_acceptance as prior

ROOT, n = prior.ROOT, prior.runner
BASE = "772d159e6bb3a9dab9854702be2642355f5341f5"
BASE_RECEIPT = "docs/network-tcp-dhcp-recovery-mainline-acceptance-2026-12-04.json"
SCHEMA = "elara.tcp-http-ports-shared.v1"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def option(command, key):
    n.require(command.count(key) == 1 and command.index(key)+1 < len(command), "one actual option: " + key)
    return command[command.index(key)+1]


def executable(row):
    command = row["command"]
    n.require(command[0] == "rustc" and option(command, "-D") == "warnings" and "-A" not in command,
              "strict compilation without warning exemptions")
    path = Path(option(command, "-o")).resolve()
    n.require(path.is_relative_to((ROOT / "target").resolve()) and path.is_file(), "owned compiled artifact")
    return path


def artifact_ref(path):
    return dict(path=path.relative_to(ROOT).as_posix(), sha256=sha(path))


def baseline():
    n.run(["git", "merge-base", "--is-ancestor", BASE, "HEAD"], env=n.environment())
    blob = subprocess.check_output(["git", "show", BASE + ":" + BASE_RECEIPT], cwd=ROOT)
    value = json.loads(blob.decode("utf-8"))
    evidence = (ROOT / value["native"]["path"]).resolve()
    n.require(evidence.is_relative_to((ROOT / "target").resolve())
              and sha(evidence) == value["native"]["sha256"], "delivered 1027-test original evidence")
    original = json.loads(evidence.read_text(encoding="utf-8"))
    names = original["identities"]
    n.require(value["status"] == "milestone_passed" and len(names) == len(set(names)) == 1027,
              "exact 1027 unique delivered shared tests")
    return dict(commit=BASE, receipt=BASE_RECEIPT, sha256=hashlib.sha256(blob).hexdigest(), identities=names)


def port_cases():
    return [
        ("ports-history", "src/network/tcp/channels/ports/mod.rs", "fn preflight_bounded_connect(",
         "Err(Failure::PortUsed) => {}", "Err(Failure::PortUsed) => return Ok(port),",
         "network::tcp::channels::tests::port_tests::bounded_tcp_ports_preserve_lifetime_history_and_original_buffers",
         "bounded TCP preflight must skip lifetime-used ports"),
        ("ports-authorization", "src/network_runtime/sockets/tcp_ports/mod.rs", "fn prepare_bounded_tcp(",
         "if !policy.allows_tcp(TcpOpen {", "if false && !policy.allows_tcp(TcpOpen {",
         "network_runtime::tests::socket_tests::tcp_ports_tests::bounded_tcp_service_never_broadens_local_peer_direction_or_process_grants",
         "bounded TCP must reject tuples outside the original complete grant"),
        ("ports-service-generation", "src/user_runtime/sockets/tcp_ports/mod.rs", "fn execute<",
         "            .map_err(TcpBoundedError::errno)?;\n        if r.network_service != Some(sockets.key().raw()) {",
         "            .map_err(TcpBoundedError::errno)?;\n        if false && r.network_service != Some(sockets.key().raw()) {",
         "user_runtime::tests::service_tests::socket_tests::tcp_ports_tests::bounded_tcp_abi_checks_full_service_identity_before_and_after_preflight",
         "bounded TCP must reject an identity change before any admission"),
        ("ports-placeholder", "src/user_runtime/sockets/tcp_ports/mod.rs", "fn execute<",
         "                *slot = None;", "                let _ = slot;",
         "user_runtime::tests::service_tests::socket_tests::tcp_ports_tests::bounded_tcp_repeated_final_failures_leave_capacity_for_success_and_exact_close",
         "final failure leaked placeholder on attempt"),
    ]


def cases():
    return prior.cases() + port_cases() + close_cases()


def close_cases():
    file = "src/network/tcp/quiescence/mod.rs"
    prefix = "network::tcp::channels::tests::close_tests::"
    return [
        ("close-fin-proof", file, "pub fn quiescence(",
         "state == State::Closed && entry.close_proof == CloseProof::Unconfirmed",
         "state == State::Closed && entry.close_proof == CloseProof::FinAcknowledged",
         prefix + "peer_first_close_keeps_exact_fin_ack_after_descriptor_reap_and_rejects_stale_reuse",
         "peer-first close must retain the protocol-accepted FIN acknowledgement"),
        ("close-rst-proof", file, "fn close_ack(",
         "flags & 0x17 == 0x10", "flags & 0x12 == 0x10",
         prefix + "peer_first_close_rst_ack_never_confirms_even_with_the_exact_fin_ack_number",
         "RST with an exact FIN ACK is still an unconfirmed close"),
        ("close-transition-proof", file, "fn confirm_closed(",
         "self.sockets.get::<super::protocol::Socket>(handle).state() == State::Closed",
         "self.sockets.get::<super::protocol::Socket>(handle).state() != State::Listen",
         prefix + "peer_first_close_timeout_without_final_ack_stays_unconfirmed",
         "LAST-ACK timeout without a received FIN ACK cannot succeed"),
        ("close-unknown-proof", file, "pub fn quiescence(",
         "state == State::Closed && entry.close_proof == CloseProof::Unconfirmed",
         "false && state == State::Closed && entry.close_proof == CloseProof::Unconfirmed",
         prefix + "peer_first_close_timeout_without_final_ack_stays_unconfirmed",
         "LAST-ACK timeout without a received FIN ACK cannot succeed"),
    ]


def controls(flags, output):
    original = prior.cases
    prior.cases = lambda: original() + port_cases() + close_cases()
    try:
        return prior.controls(flags, output, [])
    finally:
        prior.cases = original


def rust_sources():
    # Compare final tracked bytes with the fixed delivered base. This includes
    # committed, staged and unstaged changes, so committing the batch cannot
    # shrink the formatting census during receipt replay. Deleted paths have
    # no current source to format; disabling renames keeps additions explicit.
    commands = [
        ["git", "diff", "--name-only", "-z", "--no-renames", "--diff-filter=ACMT", BASE, "--", "src"],
        ["git", "ls-files", "-z", "--others", "--exclude-standard", "--", "src"],
    ]
    names = []
    for command in commands:
        names.extend(name.decode("utf-8") for name in subprocess.check_output(command, cwd=ROOT).split(b"\0") if name)
    return sorted({name for name in names if name.endswith(".rs")})


def verify(value):
    n.require(value["schema"] == SCHEMA and value["status"] == "native_development_passed", "completed shared native batch")
    n.require(value["source"] == prior.unified.snapshot() and value["baseline"] == baseline(), "same complete current code and baseline")
    n.require(value["windows_network_changes"] == value["public_connections"] == value["fresh_boots"] == 0, "native evidence scope")
    names = prior.names(value["run"]); listed = prior.names(value["list"], listed=True)
    n.require(names == value["identities"] and set(names) == set(listed) and len(names) == 1050, "all 1050 listed shared identities executed once")
    n.require(set(value["baseline"]["identities"]).issubset(names), "all delivered 1027 tests retained")
    n.require(len(set(names)-set(value["baseline"]["identities"])) == 23, "fourteen ports, five integration and four peer-first close identities added")
    n.require(set(case[5] for case in cases()).issubset(names), "all necessary business guards in shared run")
    n.require(re.search(r"test result: ok[.] " + str(len(names)) + r" passed; 0 failed; 0 ignored;", value["run"]["output"]), "no hidden or ignored shared failures")
    dependency, flags = prior.protocol_dependency(Path(value["dependency"]["path"]))
    n.require(dependency == value["dependency"], "pinned original protocol dependency")
    n.require(len(value["no_std"]) == 3 and all(row["exit"] == 0 for row in value["no_std"]), "three no_std builds")
    n.require(all(value[key]["exit"] == 0 for key in ("build", "list", "run", "formatting", "clippy", "diff_check")), "all shared build gates")
    binary = executable(value["build"])
    n.require("--test" in value["build"]["command"] and str(ROOT / "src/network_runtime/harness.rs") in value["build"]["command"], "original full shared entry")
    n.require(value["run"]["command"] == [str(binary), "--test-threads=1"]
              and value["list"]["command"] == [str(binary), "--list"], "unfiltered same executable census and run")
    artifacts = [artifact_ref(binary)]
    for row, file in zip(value["no_std"], ["src/network/standalone.rs", "src/network_runtime/harness.rs", "src/user_runtime/harness.rs"]):
        path = executable(row); command = row["command"]
        n.require("--crate-type=lib" in command and "--test" not in command and str(ROOT / file) in command, "exact original no_std source")
        artifacts.append(artifact_ref(path))
    n.require(value["formatting"]["command"] == ["rustfmt", "--check", "--edition=2021", "--config", "reorder_modules=false,skip_children=true", *value["rust_sources"]], "exact localized Rust formatting check")
    n.require(value["rust_sources"] == rust_sources()
              and all(file in value["source"]["entries"] for file in value["rust_sources"]),
              "exact fixed-base changed Rust census applies to frozen sources")
    n.require(value["clippy"]["command"] == ["cargo", "clippy", "--offline", "--locked", "--all-targets", "--target-dir", str(build_cache.CACHE_ROOT / "native"), "--", "-D", "warnings"], "strict original Clippy using shared D cache")
    n.require(value["diff_check"]["command"] == ["git", "-c", "core.whitespace=cr-at-eol", "diff", "--check"], "CRLF-aware diff gate")
    n.require(len(value["controls"]) == len(cases()), "all sixteen strict mechanism controls")
    tree = prior.retirement.sources()
    tree.update({p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in (ROOT / "tests").rglob("*.rs")})
    for row, case in zip(value["controls"], cases()):
        name, file, scope, old, new, identity, assertion = case
        changed = dict(tree); changed[file] = prior.retirement.mutation(changed[file], scope, old, new)
        source = prior.retirement.inline(changed, focused=False)
        n.require(row["mutated_source_sha256"] == hashlib.sha256(source.encode()).hexdigest(), "same complete isolated mutant")
        n.require((row["name"], row["file"], row["guard"], row["assertion"]) == (name, file, identity, assertion), "exact necessary control")
        n.require(row["build"]["exit"] == 0 and row["run"]["exit"] == 101 and assertion in row["run"]["output"]
                  and "0 passed; 1 failed" in row["run"]["output"] and f"test {identity} ... FAILED" in row["run"]["output"], "strict compiled designated business failure")
        mutant = executable(row["build"])
        n.require("--test" in row["build"]["command"] and "-" in row["build"]["command"]
                  and row["run"]["command"] == [str(mutant), identity, "--exact", "--nocapture"], "exact isolated mutant compilation and single business test")
        artifacts.append(artifact_ref(mutant))
    for row in [value["build"], *value["no_std"], *[row["build"] for row in value["controls"]]]:
        for key in ("--extern", "-L"):
            n.require(option(row["command"], key) == option(flags, key), "strict build consumes pinned delivered protocol bytes")
    n.require(value["artifacts"] == artifacts, "all exact shared/native control binary and no_std artifacts")
    for row in value["artifacts"]:
        path = (ROOT / row["path"]).resolve()
        n.require(path.is_relative_to((ROOT / "target").resolve()) and sha(path) == row["sha256"], "actual executable/library identity")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--dependency", type=Path, default=prior.DEPENDENCY)
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        value = json.loads(args.verify_receipt.read_text(encoding="utf-8")); verify(value)
        print("HTTP_TCP_SHARED_REPLAY_OK shared=" + str(len(value["identities"])) + " retained=1027 controls=16 fresh_boots=0", flush=True); return
    out = args.output_dir.resolve(); n.require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists(), "fresh target batch")
    out.mkdir(parents=True)
    old_environment = n.environment
    n.environment = lambda: build_cache.native_environment(old_environment(), build_cache.CACHE_ROOT)
    source = prior.unified.snapshot(); dependency, flags = prior.protocol_dependency(args.dependency)
    value = dict(schema=SCHEMA, status="running", source=source, baseline=baseline(), dependency=dependency,
                 windows_network_changes=0, public_connections=0, fresh_boots=0)
    value["rust_sources"] = rust_sources()
    value["formatting"] = n.run(["rustfmt", "--check", "--edition=2021", "--config", "reorder_modules=false,skip_children=true", *value["rust_sources"]], env=n.environment())
    value["no_std"] = []
    for i, file in enumerate(["src/network/standalone.rs", "src/network_runtime/harness.rs", "src/user_runtime/harness.rs"]):
        value["no_std"].append(n.run(["rustc", "--edition=2021", "--crate-type=lib", "--crate-name", "elara_http_ports_"+str(i), "-D", "warnings", *flags, ROOT / file, "-o", out / ("no-std-"+str(i)+".rlib")], env=n.environment(), timeout=600))
    binary = out / "shared-tests.exe"
    value["build"] = n.run(["rustc", "--edition=2021", "--test", "-D", "warnings", *flags, ROOT / "src/network_runtime/harness.rs", "-o", binary], env=n.environment(), timeout=600)
    value["list"] = n.run([binary, "--list"], env=n.environment(), timeout=600)
    value["run"] = n.run([binary, "--test-threads=1"], env=n.environment(), timeout=600)
    value["identities"] = prior.names(value["run"])
    prior.save(out / "acceptance.json", value)
    value["controls"] = controls(flags, out)
    value["clippy"] = n.run(["cargo", "clippy", "--offline", "--locked", "--all-targets", "--target-dir", build_cache.CACHE_ROOT / "native", "--", "-D", "warnings"], env=n.environment(), timeout=1200)
    value["diff_check"] = n.run(["git", "-c", "core.whitespace=cr-at-eol", "diff", "--check"], env=n.environment())
    paths = [binary] + [out / ("no-std-"+str(i)+".rlib") for i in range(3)] + [out / (case[0]+".exe") for case in cases()]
    value["artifacts"] = [dict(path=p.relative_to(ROOT).as_posix(), sha256=sha(p)) for p in paths]
    value["status"] = "native_development_passed"; verify(value)
    prior.save(out / "acceptance.json", value)
    print("HTTP_TCP_SHARED_OK shared=" + str(len(value["identities"])) + " retained=1027 controls=16 no_std=3 windows_network_changes=0", flush=True)


if __name__ == "__main__":
    main()
