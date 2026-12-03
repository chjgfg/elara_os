"""Mainline IPv4 UDP RX ownership: native guards and two isolated guest boots.

QEMU hubport only; host sockets serve loopback UART control only.
Never configures Windows adapters, routes, DNS, firewall, proxy or services.
Raw observations and native executables remain available for independent replay.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import rx_owner_acceptance as rx

s, n = rx.s, rx.s.n
ROOT = rx.ROOT
SCHEMA = "elara.network-rx-owner-integration.v1"
RECEIPT = ROOT / "docs/network-rx-owner-acceptance-2026-12-03.json"
GUARDS = {
    s.NET + "ipv4_rx_charges_exact_readable_socket_and_wait_keeps_the_original_frame",
    s.USER + "ownership_tests::only_owned_authorized_network_references_can_supply_a_task",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8")) == value,
              "RX evidence durable JSON round trip")


def histories(receipt):
    return {p.relative_to(ROOT).as_posix(): sha(p)
            for p in sorted((ROOT / "docs").glob("network*acceptance*.json"))
            if p.resolve() != receipt.resolve()}


def audit(value, path):
    n.require(value["schema"] == SCHEMA and value["status"] == "milestone_passed",
              "bounded RX integration status")
    n.require(value["source"] == s.u.snapshot(), "exact current RX execution source")
    n.require(value["historical_receipts"] == histories(path), "historical evidence unchanged")
    n.require(value["scope"] == "IPv4 unfragmented connected UDP only"
              and value["host_network_configuration_changes"] == 0
              and value["host_socket_operations"] == "loopback UART control only",
              "explicit RX scope and host boundary")
    for stage in ["formatting", "test_build", "no_std", "clippy"]:
        n.require(value[stage]["exit"] == 0, "successful RX stage " + stage)
    n.require(value["guest_command"]["exit"] == 0, "successful complete RX guest command")
    shared = value["shared"]
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", shared["listing"]["output"], re.M)
    n.require(names == shared["identities"] and len(names) == len(set(names))
              and len(names) >= 915 and GUARDS.issubset(names), "unique full RX harness identities")
    n.require(shared["run"]["exit"] == shared["listing"]["exit"] == 0
              and re.search(rf"test result: ok\. {len(names)} passed; 0 failed; 0 ignored;",
                            shared["run"]["output"]), "complete unfiltered current RX harness")
    controls = value["controls"]["controls"]
    n.require([c["name"] for c in controls] == ["original-worker-charge",
              "foreign-peer-attribution", "write-only-read-owner"], "three exact RX necessity controls")
    for item in controls:
        n.require(item["build"]["exit"] == 0 and item["test"]["exit"] == 101
                  and item["guard"] in item["test"]["output"]
                  and "0 passed; 1 failed" in item["test"]["output"], "compiled designated RX failure")
    build = value["kernel_build"]
    n.require(build["build"]["exit_code"] == build["clippy"]["exit_code"] == 0,
              "strict real RX kernel build")
    kernel = ROOT / value["kernel_elf"]
    n.require(s.entry_layout(kernel) == value["entry_layout"], "original linked IRQ and context entry layout")
    result = value["guests"]
    raw = ROOT / value["raw_guests"]["path"]
    n.require(sha(raw) == value["raw_guests"]["sha256"], "original immediate raw observations")
    captures = json.loads(raw.read_text(encoding="utf-8"))
    n.require(len(captures) == len(result["runs"]) == 2
              and result["mode"] == "intx" and result["cpu"] == "max"
              and result["failure"] is None, "two complete private-hub RX boots")
    a = rx.users(Path(value["qemu"]), Path(value["zig"]))
    scenarios = a.SCENARIOS.copy()
    scenarios.insert(scenarios.index("smp_ring3_preemption_migration_reclaim") + 1, s.u.ASYNC)
    extras = [*s.u.EXTRA, rx.MARKER]
    n.require(result["scenarios"] == scenarios and result["extra"] == extras,
              "original complete guest scenario contract")
    for index, (recorded, run) in enumerate(zip(captures, result["runs"])):
        n.require(set(recorded) == {"command", "exit_code", "stdout", "seconds",
                                   "uart_commands", "uart_controls"}
                  and recorded == {k: run[k] for k in recorded}, "raw capture exact identity and keys")
        n.require(run["uart_commands"] == a.UART_COMMANDS
                  and run["uart_controls"] == list(range(len(a.UART_EVENTS))),
                  "original interactive command and control sequences")
        out = run["stdout"]
        command = run["command"]
        n.require(run["exit_code"] == 33 and "USER_ACCEPTANCE_OK" in out
                  and not a.kernel_failed(out), "complete successful RX guest")
        n.require(command.count("-netdev") == 2 and "-smp" in command
                  and command[command.index("-smp") + 1] == "2"
                  and all(command[i + 1].startswith("hubport,")
                          for i, arg in enumerate(command) if arg == "-netdev"),
                  "two private hub NICs and actual dual-core guest")
        passes = re.findall(r"^PASS (\S+)", out, re.M)
        n.require([p for p in passes if p not in extras] == scenarios
                  and all(passes.count(p) == 1 for p in extras), "all original guest passes")
        n.require("DEVICE_ASYNC_SUBMITTED 2" in out
                  and "DEVICE_ASYNC_COMPLETED 2 irq=" in out
                  and ("DATA_CREATED" if index == 0 else "DATA_RETAINED") in out
                  and "CONTEXT_MODE xsave-avx" in out, "original block persistence and CPU context gates")
        n.require(run["independent_wire"] == {"raw_irq": s.u.wire(out, "intx"),
                  "socket": rx.wire(out)}, "independent RX wire and ownership replay")
    for relative, digest in value["artifacts"].items():
        p = (ROOT / relative).resolve()
        n.require(p.is_relative_to((ROOT / "target").resolve()) and p.is_file()
                  and sha(p) == digest, "actual unchanged RX artifact " + relative)


def verify(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    audit(value, path)
    print(f"RX_OWNER_INTEGRATION_RECEIPT_OK shared={len(value['shared']['identities'])} boots=2 controls=3 fresh_boots=0", flush=True)


def main():
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "target/network-rx-mainline-r1")
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--qemu", type=Path, default=platform / "qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--zig", type=Path, default=platform / "zig-x86_64-windows-0.14.1/zig.exe")
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve())
        return
    out = args.output_dir.resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists()
              and not args.receipt.exists() and args.qemu.is_file() and args.zig.is_file(),
              "fresh target output and receipt with actual tools")
    out.mkdir(parents=True)
    before = s.u.snapshot()
    value = {"schema": SCHEMA, "status": "milestone_passed", "source": before,
             "historical_receipts": histories(args.receipt),
             "scope": "IPv4 unfragmented connected UDP only",
             "host_network_configuration_changes": 0,
             "host_socket_operations": "loopback UART control only",
             "qemu": str(args.qemu), "zig": str(args.zig),
             "not_verified": ["TCP/IPv6 RX attribution", "fragment reassembly owner costs",
                              "multiqueue/SMP network scheduling", "physical NIC", "public access"]}
    rust = [ROOT / p for p in ["src/network/engine.rs", "src/network_runtime/mod.rs",
        "src/network_runtime/sockets/mod.rs", "src/network_runtime/sockets/tests.rs",
        "src/user_runtime/baremetal/main.rs", "src/user_runtime/baremetal/socket_probe.rs",
        "src/user_runtime/sockets/ownership/mod.rs", "src/user_runtime/sockets/ownership/tests.rs"]]
    value["formatting"] = n.run(["rustfmt", "--check", "--edition=2021", "--config",
        "reorder_modules=false,skip_children=true", *rust], env=n.environment())
    dependency, flags = s.core.protocol_dependency()
    value["dependency"] = dependency
    binary = out / "shared-tests.exe"
    value["test_build"] = n.run(["rustc", "--edition=2021", "--test", "-D", "warnings",
        *flags, ROOT / "src/network_runtime/harness.rs", "-o", binary], env=n.environment())
    listing = n.run([binary, "--list", "--format", "terse"], env=n.environment())
    identities = re.findall(r"^([A-Za-z0-9_:]+): test$", listing["output"], re.M)
    n.require(len(identities) == len(set(identities)) and len(identities) >= 915
              and GUARDS.issubset(identities), "full RX harness and designated guards before guest build")
    value["shared"] = {"listing": listing, "identities": identities,
        "run": n.run([binary, "--test-threads=1", "--quiet"], env=n.environment())}
    value["no_std"] = n.run(["rustc", "--edition=2021", "--crate-type", "lib", "-D", "warnings",
        *flags, ROOT / "src/network_runtime/harness.rs", "-o", out / "network-runtime.rlib"], env=n.environment())
    value["controls"] = rx.controls(out)
    value["clippy"] = n.run(["cargo", "clippy", "--all-targets", "--", "-D", "warnings"],
        env=dict(n.environment(), CARGO_TARGET_DIR=str(ROOT / "target/network-rx-cargo")), timeout=1800)
    value["guest_command"] = n.run([sys.executable, "-X", "utf8", "-B", "-u",
        ROOT / "tools/network/rx_owner_acceptance.py", "--qemu", args.qemu, "--zig", args.zig,
        "--output", out / "guest"], env=n.environment(), timeout=1800)
    evidence = json.loads((out / "guest/acceptance.json").read_text(encoding="utf-8"))
    n.require(evidence["source"] == before and evidence["status"] == "development_guest_passed",
              "same-source current RX guest execution")
    value["guests"] = evidence["result"]
    value["kernel_build"] = json.loads((out / "guest/kernel-build.json").read_text(encoding="utf-8"))
    kernel = out / "guest/kernel/x86_64-unknown-none/release/elara-user-kernel"
    value["kernel_elf"] = kernel.relative_to(ROOT).as_posix()
    value["entry_layout"] = s.entry_layout(kernel)
    raw = out / "guest/raw-guests.json"
    value["raw_guests"] = {"path": raw.relative_to(ROOT).as_posix(), "sha256": sha(raw)}
    files = [binary, out / "network-runtime.rlib", kernel, out / "guest/kernel.bin", raw,
             out / "guest/unified-irq.raw",
             out / "guest/kernel-build.json", *sorted((out / "guest/users").glob("*")),
             *sorted((out / "controls").glob("*/tests.exe"))]
    value["artifacts"] = {p.relative_to(ROOT).as_posix(): sha(p) for p in files if p.is_file()}
    audit(value, args.receipt)
    save(args.receipt, value)
    verify(args.receipt)
    print(f"RX_OWNER_INTEGRATION_OK shared={len(identities)} boots=2 controls=3", flush=True)


if __name__ == "__main__":
    main()
