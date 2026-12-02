"""Applied DHCP DNS publication in the actual shared Rust Service/Runtime.

Uses no host sockets, NIC configuration, QEMU, or user DNS ABI. Mutation sources
stay in memory; all build products and immutable receipts stay under target.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dhcp_acceptance", ROOT / "tools/network/dhcp_control_acceptance.py")
dhcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dhcp)
base = dhcp.base
require, run = base.require, base.run


def hashes():
    result = dhcp.hashes()
    for path in [Path(__file__), ROOT / "Cargo.toml", ROOT / "Cargo.lock"]:
        result[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return dict(sorted(result.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--cargo-target-dir", type=Path, default=Path("target/network-dhcp"))
    parser.add_argument("--quick", action="store_true", help="development only; no formal receipt")
    args = parser.parse_args()
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to((ROOT / "target").resolve()), "products only in target")
    out.mkdir(parents=True, exist_ok=True)
    base.OUT = out
    receipt = out / "dns-publication-acceptance.json"
    require(not receipt.exists(), "never overwrite an acceptance receipt")
    before = hashes()
    dependency, external = base.protocol_dependency(args.cargo_target_dir, None)
    flags = ["--edition=2021", "-D", "warnings", *external]
    executable = out / "publication.exe"
    evidence = {"scope": "actual shared Network/Service/Runtime; no user DNS ABI or Ring3/NIC wiring", "host_network_operations": 0, "dependency": dependency}
    evidence["build"] = run(["rustc", *flags, "--test", "-", "-o", executable], source=base.harness())
    evidence["publication"] = run([executable, "dns_publication_", "--test-threads=1", "--nocapture"])
    if args.quick:
        print("DNS_PUBLICATION_DEVELOPMENT_OK no_formal_receipt=1", flush=True)
        return
    evidence["all"] = run([executable, "--test-threads=1", "--quiet"])
    evidence["no_std"] = run(["rustc", *flags, "--crate-type", "lib", "-", "-o", out / "publication.rlib"], source=base.harness())
    controls = [
        ("applied-lease", "src/network_runtime/sockets/dns_publication/mod.rs", "if let Some(lease) = state.lease {", "if let Some(lease) = state.lease.or(state.candidate) {", "dns_publication_applied_lease_only_and_stable_reads_keep_identity", "candidate must not publish DNS"),
        ("full-lease-change", "src/network_runtime/sockets/dns_publication/mod.rs", "e.interface == interface && e.observed == observed", "e.interface == interface", "dns_publication_same_address_dns_and_expiry_changes_revoke_old_tickets", "same address DNS renewal must change identity"),
        ("service-identity", "src/network_runtime/sockets/dns_publication/mod.rs", "publication.publisher != self.dns_publications.identity", "false", "dns_publication_complete_interface_and_service_identity_reject_foreign_copies", "foreign Service must reject before observing interfaces"),
        ("no-wrap", "src/network_runtime/sockets/dns_publication/mod.rs", "self.generations[at].checked_add(1)", "Some(self.generations[at].wrapping_add(1))", "dns_publication_generation_exhaustion_is_permanent_and_fail_closed", "generation exhaustion must remain blocked"),
        ("advance-revocation", "src/network_runtime/sockets/mod.rs", "self.now_ms = now_ms;\n        self.refresh_dns_publications();", "self.now_ms = now_ms;", "dns_publication_stop_expiry_and_negative_ack_withdraw_before_next_query", "mutation hook must withdraw without a DNS read"),
        ("ingress-refresh", "src/network_runtime/sockets/mod.rs", ".map_err(OpenError::Network);\n        self.refresh_dns_publications();\n        result", ".map_err(OpenError::Network);\n        result", "dns_publication_refreshes_renewal_at_ingress_without_a_read", "ingress must refresh already published identity"),
    ]
    evidence["controls"] = []
    for name, relative, old, new, test, assertion in controls:
        path = ROOT / relative
        source = path.read_text(encoding="utf-8")
        require(source.count(old) == 1, "one production gate " + name)
        binary = out / (name + ".exe")
        build = run(["rustc", *flags, "--test", "-", "-o", binary], source=base.harness(path, source.replace(old, new, 1)))
        exact = "network_runtime::sockets::dns_publication::tests::" + test
        failed = run([binary, exact, "--exact", "--nocapture"], expected=101)
        require("0 passed; 1 failed" in failed["output"] and assertion in failed["output"], "designated assertion fails " + name)
        evidence["controls"].append({"name": name, "test": exact, "build": build, "failed": failed})
    require(hashes() == before, "frozen shared-source closure has no drift")
    evidence["sources"] = before
    evidence["source_drift"] = 0
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("DNS_PUBLICATION_ACCEPTANCE_OK controls=6 host_network_operations=0 receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
