"""Private in-process DHCP production tests; never opens/configures host networking.

Build artifacts stay in target/. Negative-control sources remain in memory and
are compiled through stdin, without modifying the worktree or old receipts.
First build the pinned dependency with cargo test --offline --locked --lib dhcp
--target-dir target/network-dhcp. Then run this script with Python -X utf8 -B -u.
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

sys.dont_write_bytecode = True
import acceptance as original

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src/network"
OUT = ROOT / "target/network-dhcp"
PREFIX = "network::dhcp::tests::"


def run(args, *, source=None, expected=0):
    args = [str(arg) for arg in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    temporary = OUT / "compiler-temp"
    temporary.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary))
    child = subprocess.Popen(args, cwd=ROOT, env=env, stdin=subprocess.PIPE if source else None,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="strict")
    if source:
        child.stdin.write(source)
        child.stdin.close()
    lines = []
    for line in child.stdout:
        print(line, end="", flush=True)
        lines.append(line)
    code, output = child.wait(), "".join(lines)
    print("COMMAND_EXIT", code, flush=True)
    original.require(code == expected, f"expected exit {expected}, got {code}")
    return {"command": args, "exit": code, "output": output}


def controls(flags, sources):
    cases = [
        ("response-before-handoff", "engine/dhcp/mod.rs", "if client.state.transmissions == 0 {", "if false {",
         "dhcp_offer_and_ack_require_actual_backend_commit"),
        ("probe-before-handoff", "engine/dhcp/mod.rs", "&& client.state.transmissions != 0", "&& true",
         "dhcp_probe_wait_starts_only_after_backend_acceptance_and_next_clock"),
        ("active-transport", "engine/dhcp/mod.rs", "if changed && self.interface(at).tcp_active {", "if changed && false {",
         "dhcp_active_tcp_blocks_address_change_without_destroying_transport"),
        ("lease-expiry", "engine.rs", "self.expire_dhcp(now);", "if now == u64::MAX { self.expire_dhcp(now); }",
         "dhcp_expiry_via_regular_time_gate_preserves_ipv6_identity_queue_and_socket"),
        ("ipv4-handle-revocation", "engine/dhcp/mod.rs", "self.clear_ipv4(at, id, true);", "self.clear_ipv4(at, id, false);",
         "dhcp_expiry_via_regular_time_gate_preserves_ipv6_identity_queue_and_socket"),
        ("route-atomicity", "engine/dhcp/mod.rs", ".ok_or(Error::RouteFull)?", ".unwrap_or(0)",
         "dhcp_route_capacity_blocks_atomic_application_until_capacity_returns"),
        ("icmp-revocation", "engine/dhcp/mod.rs", "self.revoke_deferred(id, icmp::ErrorRevocation::Ipv4Reconfigured);",
         "if false { self.revoke_deferred(id, icmp::ErrorRevocation::Ipv4Reconfigured); }",
         "dhcp_withdrawal_revokes_deferred_icmp_with_accurate_reason"),
        ("blocked-candidate-conflict", "engine/dhcp/mod.rs",
         "if !matches!(client.state.phase, Phase::Probing | Phase::ApplyBlocked)",
         "if client.state.phase != Phase::Probing",
         "dhcp_applyblocked_conflict_must_not_bind_duplicate_address"),
        ("same-renewal-provenance", "engine/dhcp/mod.rs",
         "|| !client.candidate_check.monitors_conflicts()", "|| false",
         "dhcp_same_configuration_blocked_renewal_does_not_monitor_new_address_conflicts"),
        ("blocked-link-proof-reset", "engine/dhcp/mod.rs",
         "if matches!(client.state.phase, Phase::Probing | Phase::ApplyBlocked)",
         "if client.state.phase == Phase::Probing",
         "dhcp_blocked_probe_proof_is_invalidated_by_link_down"),
    ]
    reports = []
    for name, file, old, new, test in cases:
        original.require(sources[file].count(old) == 1, "exact mutation anchor required: " + name)
        changed = dict(sources)
        changed[file] = changed[file].replace(old, new, 1)
        binary = OUT / ("control-dhcp-" + name + ".exe")
        build = run(["rustc", "--edition=2021", "-D", "warnings", "--test", "--crate-name", "dhcp_control",
                     *flags, "-", "-o", binary], source=original.inline_source(changed))
        result = run([binary, PREFIX + test, "--exact", "--nocapture"], expected=101)
        original.require("assertion" in result["output"] and "0 passed; 1 failed" in result["output"],
                         "negative control must fail its named assertion: " + name)
        reports.append({"name": name, "build": build, "test": result})
    return reports


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dep-dir", type=Path, default=OUT / "debug/deps")
    parser.add_argument("--out-dir", type=Path, default=OUT)
    parser.add_argument("--skip-controls", action="store_true")
    args = parser.parse_args()
    OUT = args.out_dir.resolve()
    output = OUT / "dhcp-acceptance.json"
    original.require(not output.exists(), "never overwrite an existing DHCP receipt; select a new --out-dir")
    libraries = list(args.dep_dir.resolve().glob("libsmoltcp-*.rlib"))
    original.require(len(libraries) == 1, "one built pinned smoltcp rlib is required; build cargo dependency first")
    library = libraries[0]
    flags = ["--extern", "smoltcp=" + str(library), "-L", "dependency=" + str(library.parent)]
    sources = {p.relative_to(SOURCE).as_posix(): p.read_text(encoding="utf-8") for p in SOURCE.rglob("*.rs")}
    before = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in sources}
    OUT.mkdir(parents=True, exist_ok=True)
    no_std = run(["rustc", "--edition=2021", "-D", "warnings", "--crate-type", "rlib", "--crate-name", "elara_dhcp_core",
                  *flags, SOURCE / "standalone.rs", "-o", OUT / "libelara_dhcp_core.rlib"])
    binary = OUT / "network-dhcp-tests.exe"
    compiled = run(["rustc", "--edition=2021", "-D", "warnings", "--test", *flags,
                    SOURCE / "standalone.rs", "-o", binary])
    tests = run([binary, "--test-threads=1"])
    expected = {PREFIX + name for name in re.findall(r"^fn (dhcp_\w+)\(", sources["dhcp/tests.rs"], re.M)}
    passed = set(re.findall(r"^test (network::\S+) \.\.\. ok$", tests["output"], re.M))
    original.require(expected and expected.issubset(passed), "every named DHCP production test must run")
    mutations = [] if args.skip_controls else controls(flags, sources)
    after = {p.relative_to(SOURCE).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in SOURCE.rglob("*.rs")}
    original.require(before == after, "production sources changed during acceptance")
    report = {"schema": 1, "backend": "private_in_process", "host_network_modified": False,
              "sources": before, "smoltcp_sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
              "no_std": no_std, "compiled": compiled, "tests": tests,
              "dhcp_tests": sorted(expected), "network_tests": len(passed), "controls": mutations}
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    imported = json.loads(output.read_text(encoding="utf-8"))
    original.require(imported == report, "receipt JSON roundtrip")
    print(f"DHCP_ACCEPTANCE_OK tests={len(expected)} network={len(passed)} controls={len(mutations)} receipt={output}", flush=True)


if __name__ == "__main__":
    main()
