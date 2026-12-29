"""Strictly compiled mechanism removals for manual Service configuration.

All mutations remain in memory; frozen sources and evidence are under target.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import tcp_retirement_acceptance as retirement
from manual_config_service_acceptance import execute

ROOT = retirement.ROOT
MANUAL = "src/network_runtime/sockets/manual_config/mod.rs"
ECHO = "src/network_runtime/sockets/echo/lifecycle/mod.rs"
DNS = "src/network_runtime/sockets/dns_publication/mod.rs"


def run(out, dependency_receipt):
    out = out.resolve()
    if not out.is_relative_to(ROOT / "target") or out.exists():
        raise ValueError("use a new target control directory")
    dependency = json.loads(dependency_receipt.read_text(encoding="utf-8"))["dependency"]
    library = ROOT / dependency["path"]
    if hashlib.sha256(library.read_bytes()).hexdigest() != dependency["sha256"]:
        raise AssertionError("pinned smoltcp dependency")
    tree = retirement.sources()
    tree.update({p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8")
                 for p in (ROOT / "tests").rglob("*.rs")})
    echo_old = ("configuration_generation: self\n"
                "                .network\n"
                "                .ipv4_configuration_generation(interface)\n"
                "                .map_err(errno)?,")
    cases = [
        ("preflight-before-clock", MANUAL,
         "        let progress = self.network.apply_manual_config(interface, config, now)?;",
         "        self.advance(now)?;\n        let progress = self.network.apply_manual_config(interface, config, now)?;",
         "manual_config_failure_does_not_advance_service_or_expire_applied_dhcp",
         "invalid manual request must not advance Service clock"),
        ("immediate-refresh", MANUAL, "        self.advance(now)?;",
         "        self.now_ms = now;",
         "manual_config_replacement_revokes_dns_udp_and_same_address_echo_without_consuming_references",
         "manual commit immediately retires DNS UDP without lazy API access"),
        ("echo-configuration-generation", ECHO, echo_old, "configuration_generation: 0,",
         "manual_config_replacement_revokes_dns_udp_and_same_address_echo_without_consuming_references",
         "same-address manual commit immediately retires Echo by configuration generation"),
        ("dns-configuration-generation", DNS, "configuration_generation: generation,",
         "configuration_generation: { let _ = generation; 0 },",
         "manual_config_route_only_change_invalidates_dns_identity_and_no_servers_never_falls_back",
         "route-only commit must invalidate the old DNS identity"),
    ]
    out.mkdir(parents=True)
    os.environ["RUST_MIN_STACK"] = "16777216"
    controls = []
    for name, path, old, new, guard, assertion in cases:
        if tree[path].count(old) != (2 if name == "immediate-refresh" else 1):
            raise AssertionError("exact production gate: " + name)
        mutated = dict(tree)
        mutated[path] = tree[path].replace(old, new, 1)
        encoded = retirement.inline(mutated, focused=False).encode("utf-8")
        source = out / (name + ".rs")
        source.write_bytes(encoded)
        binary = out / (name + ".exe")
        build = execute(["rustc", "--edition=2021", "-D", "warnings", "--cfg",
                         "feature=\"large-exec\"", "--extern", "smoltcp=" + str(library),
                         "-L", "dependency=" + str(library.parent), "--test",
                         "--crate-name", "manual_service_control", "-", "-o", binary], encoded)
        record = dict(name=name, path=path, old=old, replacement=new, compile=build,
                      source_sha256=hashlib.sha256(encoded).hexdigest())
        controls.append(record)
        (out / (name + ".json")).write_text(json.dumps(record, indent=2), encoding="utf-8")
        if build["exit_code"]:
            raise AssertionError("control must strictly compile: " + name)
        listing = subprocess.check_output([binary, "--list", "--format", "terse"], cwd=ROOT, text=True)
        selected = [line[:-6] for line in listing.splitlines()
                    if line.endswith("::" + guard + ": test")]
        if len(selected) != 1:
            raise AssertionError("one exact designated guard: " + name)
        identity = selected[0]
        print("CONTROL_IDENTITY", identity, "ascii_hex=" + identity.encode("ascii").hex(), flush=True)
        tested = execute([binary, identity, "--exact", "--nocapture", "--test-threads=1"])
        record.update(test=tested, identity=identity, assertion=assertion,
                      binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        proven = (tested["exit_code"] == 101 and assertion in tested["stderr"]
                  and "0 passed; 1 failed;" in tested["stdout"])
        record["mechanism_removal_proven"] = proven
        (out / (name + ".json")).write_text(json.dumps(record, indent=2), encoding="utf-8")
        if not proven:
            raise AssertionError("designated business failure: " + name)
    value = dict(schema="elara.manual-config-service-controls.v1", formal_acceptance=False,
                 controls=controls, windows_configuration_changes=0)
    path = out / "controls.json"
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    if json.loads(path.read_text(encoding="utf-8")) != value:
        raise AssertionError("control evidence JSON roundtrip")
    print("MANUAL_CONFIG_SERVICE_CONTROLS_OK compiled=4 designated_failures=4 formal=false", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--dependency-receipt", type=Path,
                        default=ROOT / "target/network-manual-config/native-r2/native.json")
    args = parser.parse_args()
    run(args.out_dir, args.dependency_receipt)
