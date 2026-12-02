"""Actual native TCP Pool attachment ownership and unchanged Service gates.

No host networking, QEMU, Windows configuration or user ABI changes. Mutation
sources stay in memory; build products and immutable receipts stay under target.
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
    receipt = out / "tcp-attachment-acceptance.json"
    require(not receipt.exists(), "never overwrite an acceptance receipt")
    before = hashes()
    dependency, external = base.protocol_dependency(args.cargo_target_dir, None)
    flags = ["--edition=2021", "-D", "warnings", *external]
    executable = out / "attachment.exe"
    evidence = {"scope": "actual native Network/Service/Runtime attachment; no detach/rebuild/ABI/Ring3 NIC wiring", "host_network_operations": 0, "dependency": dependency}
    evidence["build"] = run(["rustc", *flags, "--test", "-", "-o", executable], source=base.harness())
    evidence["attachment"] = run([executable, "tcp_attachment_", "--test-threads=1", "--nocapture"])
    require("9 passed; 0 failed" in evidence["attachment"]["output"], "all nine actual attachment tests")
    if args.quick:
        print("TCP_ATTACHMENT_DEVELOPMENT_OK tests=9 no_formal_receipt=1", flush=True)
        return
    evidence["all"] = run([executable, "--test-threads=1", "--quiet"])
    evidence["no_std"] = run(["rustc", *flags, "--crate-type", "lib", "-", "-o", out / "attachment.rlib"], source=base.harness())
    controls = [
        ("requested-interface", "self.network.config(id).map_err(TcpAttachError::Interface)?;", "let _ = id;", "tcp_attachment_invalid_interface_keeps_live_pool_queue_identity_and_budget", "requested interface gate must reject before moving the pool"),
        ("pool-identity", "let actual = pool\n            .interface_id(&self.network)\n            .map_err(TcpAttachError::Pool)?;", "let actual = { let _ = pool; id };", "tcp_attachment_foreign_service_returns_original_pool_with_its_queue_intact", "foreign Pool must keep the original transport error"),
        ("interface-mismatch", "if actual != id {", "if false {", "tcp_attachment_interface_mismatch_returns_pool_for_correct_retry", "matching Network is insufficient for a different live interface"),
        ("already-attached", "if self.tcp_pools.iter().flatten().any(|(old, _)| *old == id) {", "if false {", "tcp_attachment_already_attached_preserves_both_pools_and_active_candidate", "AlreadyAttached must not overwrite the original Service slot"),
        ("legacy-bad-handle", "Self::Pool(error) => tcp_errno(error),", "Self::Pool(_) => Errno::Invalid,", "tcp_attachment_closed_pool_returns_bad_handle_without_losing_the_input", "closed Pool must preserve legacy BadHandle mapping"),
        ("no-memory", ".ok_or(TcpAttachError::NoMemory)", ".ok_or(TcpAttachError::AlreadyAttached { interface: id })", "tcp_attachment_full_service_returns_no_memory_and_recoverable_live_pool", "full attachment array must preserve NoMemory and the rejected input"),
        ("rejection-preserves-pool", "Err(reason) => TcpAttachment::Rejected { pool, reason },", "Err(reason) => { let mut pool = pool; let _ = pool.shutdown(&mut self.network); TcpAttachment::Rejected { pool, reason } },", "tcp_attachment_invalid_interface_keeps_live_pool_queue_identity_and_budget", "rejected live pool must retain full identity"),
    ]
    evidence["controls"] = []
    path = ROOT / "src/network_runtime/sockets/tcp_attachment/mod.rs"
    for name, old, new, test, assertion in controls:
        source = path.read_text(encoding="utf-8")
        require(source.count(old) == 1, "one production gate " + name)
        binary = out / (name + ".exe")
        build = run(["rustc", *flags, "--test", "-", "-o", binary], source=base.harness(path, source.replace(old, new, 1)))
        exact = "network_runtime::sockets::tcp_attachment::tests::" + test
        failed = run([binary, exact, "--exact", "--nocapture"], expected=101)
        require("0 passed; 1 failed" in failed["output"] and assertion in failed["output"], "designated assertion fails " + name)
        evidence["controls"].append({"name": name, "test": exact, "build": build, "failed": failed})
    require(hashes() == before, "frozen shared-source closure has no drift")
    evidence["sources"] = before
    evidence["source_drift"] = 0
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("TCP_ATTACHMENT_ACCEPTANCE_OK tests=9 controls=7 host_network_operations=0 receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
