"""Mainline exact-DHCP-DNS integration; QEMU user backend only.

Never changes host adapters, routes, DNS, firewall, proxy, services or drivers.
Native models, complete guest boots and synthetic oracle controls stay separate.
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
import dhcp_dns_resolver_acceptance as native
import dhcp_dns_ring3_acceptance as guest

ROOT = native.ROOT
n = guest.nic
SCHEMA = "elara.network-dhcp-dns-integration.v1"
RECEIPT = ROOT / "docs/network-dhcp-dns-binding-acceptance-2026-12-03.json"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def histories(receipt):
    return {p.relative_to(ROOT).as_posix(): sha(p)
            for p in sorted((ROOT / "docs").glob("network*acceptance*.json"))
            if p.resolve() != receipt.resolve()}


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8")) == value,
              "durable evidence JSON round trip")


def audit(value, path):
    n.require(value["schema"] == SCHEMA
              and value["status"] == "milestone_passed", "bounded integration status")
    n.require(value["source"] == guest.unified.snapshot(), "exact current execution source")
    n.require(value["historical_receipts"] == histories(path), "historical evidence unchanged")
    n.require(value["host_network_configuration_changes"] == 0
              and value["host_socket_operations"] == 0, "no host networking operations")
    receipt = ROOT / value["native_receipt"]["path"]
    n.require(sha(receipt) == value["native_receipt"]["sha256"], "actual native receipt")
    native.verify(receipt)
    count = value["shared"]["count"]
    n.require(count >= 915 and len(set(value["shared"]["identities"])) == count,
              "complete current shared test identities")
    n.require(re.search(rf"test result: ok\. {count} passed; 0 failed;",
                        value["shared"]["run"]["output"]), "actual unfiltered shared execution")
    for stage in ["native_command", "clippy", "formatting"]:
        n.require(value[stage]["exit"] == 0, "successful current-source stage " + stage)
    for relative, digest in value["artifacts"].items():
        artifact = (ROOT / relative).resolve()
        n.require(artifact.is_relative_to((ROOT / "target").resolve())
                  and artifact.is_file() and sha(artifact) == digest, "actual artifact " + relative)
    boots = value["boots"]
    n.require([b["mode"] for b in boots] == ["intx", "msix"], "two explicit IRQ modes")
    for item in boots:
        boot = item["boot"]
        n.require(item["build"]["build"]["exit_code"] == 0
                  and item["build"]["clippy"]["exit_code"] == 0
                  and boot["exit_code"] == 33, "strict build and complete successful guest")
        n.require(guest.verify_wire(boot["stdout"]) == boot["independent_wire"],
                  "independent DHCP and DNS frame replay")
        n.require(guest.wire_controls(boot["stdout"]) == boot["wire_necessity_controls"],
                  "checksum-valid old-request injection controls")
        n.require("RING3_DHCP_DNS_ACCEPTANCE_OK" in boot["stdout"]
                  and "USER_ACCEPTANCE_OK" in boot["stdout"], "full Ring3 success markers")


def verify(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    audit(value, path)
    print(f"DHCP_DNS_INTEGRATION_RECEIPT_OK shared={value['shared']['count']} boots=2 controls=17 wire_controls=6 fresh_boots=0", flush=True)


def main():
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "target/network-dhcp-dns-integration-r1")
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--qemu", type=Path, default=platform / "qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--zig", type=Path, default=platform / "zig-x86_64-windows-0.14.1/zig.exe")
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve())
        return
    out = args.output_dir.resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists(), "fresh target output")
    n.require(not args.receipt.exists() and args.qemu.is_file() and args.zig.is_file(), "fresh receipt and real tools")
    out.mkdir(parents=True)
    before = guest.unified.snapshot()
    value = {"schema": SCHEMA, "status": "milestone_passed", "source": before,
             "historical_receipts": histories(args.receipt), "host_network_configuration_changes": 0,
             "host_socket_operations": 0, "backend": "QEMU in-process user network",
             "not_verified": ["NSS auto-install", "DHCP HTTP", "TLS/HTTPS", "DNSSEC",
                              "physical NIC", "long lease renewal", "full network coverage"]}
    rust = [ROOT / p for p in ["src/network_runtime/mod.rs",
        "src/network_runtime/sockets/dns_binding/mod.rs", "src/network_runtime/sockets/dns_publication/mod.rs",
        "src/network_runtime/sockets/dns_query/mod.rs", "src/network_runtime/sockets/dns_query/tests.rs",
        "src/network_runtime/sockets/fair/mod.rs", "src/network_runtime/sockets/mod.rs",
        "src/network_runtime/sockets/tests.rs", "src/network_runtime/sockets/udp6/mod.rs",
        "src/network_runtime/sockets/wire/mod.rs", "src/user_runtime/baremetal/external/mod.rs",
        "src/user_runtime/baremetal/main.rs", "src/user_runtime/process.rs",
        "src/user_runtime/sockets/dns_query/mod.rs", "src/user_runtime/sockets/mod.rs", "src/user_runtime/syscall.rs"]]
    value["formatting"] = n.run(["rustfmt", "--check", "--edition=2021", "--config",
        "reorder_modules=false,skip_children=true", *rust], env=n.environment())
    value["native_command"] = n.run([sys.executable, "-X", "utf8", "-B", "-u",
        ROOT / "tools/network/dhcp_dns_resolver_acceptance.py", "--out-dir", out / "native",
        "--cargo-target-dir", ROOT / "target/network-dhcp", "--zig", args.zig],
        env=n.environment(), timeout=1800)
    receipt = out / "native/dhcp-dns-lookup.json"
    native.verify(receipt)
    value["native_receipt"] = {"path": receipt.relative_to(ROOT).as_posix(), "sha256": sha(receipt)}
    exe = out / "native/binding-runtime.exe"
    listing = n.run([exe, "--list", "--format", "terse"], env=n.environment())
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", listing["output"], re.M)
    shared = n.run([exe, "--test-threads=1", "--quiet"], env=n.environment())
    value["shared"] = {"count": len(names), "identities": names, "listing": listing, "run": shared}
    value["clippy"] = n.run(["cargo", "clippy", "--all-targets", "--", "-D", "warnings"],
        env=dict(n.environment(), CARGO_TARGET_DIR=str(ROOT / "target/network-dhcp")), timeout=1800)
    value["boots"] = []
    for mode in ["intx", "msix"]:
        guest.OUT = out / mode
        app = guest.users(args.qemu, args.zig)
        app.QEMU, app.ZIG = args.qemu, args.zig
        features = ["network-dhcp-dns-probe"] + (["network-msix-probe"] if mode == "msix" else [])
        binary = app.build_kernel(output=guest.OUT, features=features)
        manifest = json.loads((guest.OUT / "kernel-build.json").read_text(encoding="utf-8"))
        boot = guest.boot(app, binary, guest.OUT)
        save(guest.OUT / "raw-boot.json", boot)
        value["boots"].append({"mode": mode, "build": manifest, "boot": boot})
        n.require(guest.unified.snapshot() == before, "source fixed through each complete boot")
    value["artifacts"] = {p.relative_to(ROOT).as_posix(): sha(p) for p in out.rglob("*")
                          if p.is_file() and (p.suffix in {".exe", ".elf"}
                          or p.name in {"kernel.bin", "network", "raw-boot.json"})
                          and not any(x in p.parts for x in ["zig-global-cache", "zig-local-cache", "cargo"])}
    n.require(guest.unified.snapshot() == before, "same complete source at finalization")
    audit(value, args.receipt)
    save(args.receipt, value)
    verify(args.receipt)
    print(f"DHCP_DNS_INTEGRATION_OK shared={len(names)} boots=2 controls=17 wire_controls=6", flush=True)


if __name__ == "__main__":
    main()
