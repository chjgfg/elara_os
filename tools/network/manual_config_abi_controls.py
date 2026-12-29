"""Development necessity controls for op15 authority, output pin and budget.

No Ring3 or formal milestone completion is claimed.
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


def run(out, dependency_receipt):
    out = out.resolve()
    if not out.is_relative_to(ROOT / "target") or out.exists():
        raise ValueError("new ABI control directory under target")
    dependency = json.loads(dependency_receipt.read_text(encoding="utf-8"))["dependency"]
    library = ROOT / dependency["path"]
    if hashlib.sha256(library.read_bytes()).hexdigest() != dependency["sha256"]:
        raise AssertionError("pinned smoltcp")
    tree = retirement.sources()
    tree.update({p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8")
                 for p in (ROOT / "tests").rglob("*.rs")})
    config = "src/user_runtime/sockets/dhcp_control/mod.rs"
    cases = [
        ("independent-authority", "src/network_runtime/sockets/manual_config/control/mod.rs",
         [(".and_then(|d| d.manual)", ".and_then(|d| d.manual.or(d.dhcp))")],
         "manual_config_abi_requires_separate_exact_process_authority_and_roundtrips_sparse_routes",
         ["left: Return(256)", "right: Error(Permission)"]),
        ("non-inheritance", "src/network_runtime/sockets/mod.rs",
         [("manual: None,", "manual: parent.manual,")],
         "manual_config_abi_authority_is_not_inherited_and_exit_revokes_it_without_clearing_configuration",
         ["left: Ok(())", "right: Err(Permission)"]),
        ("writable-complete-output", config,
         [(".check_access(space, address, DHCP_CONTROL_BYTES, Access::Write)",
           ".check_access(space, address, DHCP_CONTROL_BYTES, Access::Read)"),
          (".pin_access(space, page, Access::Write)", ".pin_access(space, page, Access::Read)")],
         "manual_config_abi_rejects_bad_input_and_complete_output_before_effect_or_charge",
         ["left: (256, 256)", "right: (0, 0)"]),
        ("original-budget", config,
         [(".admit(task, DHCP_CONTROL_BYTES as u64, r.now())", ".admit(task, 1, r.now())"),
          ("if controlled.is_ok() {\n                DHCP_CONTROL_BYTES as u64",
           "if controlled.is_ok() {\n                1")],
         "manual_config_abi_original_budget_denial_wait_and_provider_identity_preserve_state",
         ["left: Return(256)", "right: Error(Permission)"]),
    ]
    out.mkdir(parents=True)
    os.environ["RUST_MIN_STACK"] = "16777216"
    records = []
    for name, path, replacements, guard, diagnostics in cases:
        mutated = dict(tree)
        for old, new in replacements:
            if mutated[path].count(old) != 1:
                raise AssertionError("unique production gate: " + name)
            mutated[path] = mutated[path].replace(old, new, 1)
        encoded = retirement.inline(mutated, focused=False).encode("utf-8")
        (out / (name + ".rs")).write_bytes(encoded)
        binary = out / (name + ".exe")
        build = execute(["rustc", "--edition=2021", "-D", "warnings", "--cfg",
            "feature=\"large-exec\"", "--extern", "smoltcp=" + str(library), "-L",
            "dependency=" + str(library.parent), "--test", "--crate-name", "manual_abi_control",
            "-", "-o", binary], encoded)
        record = dict(name=name, path=path, replacements=replacements, compile=build,
                      source_sha256=hashlib.sha256(encoded).hexdigest())
        record["replacements"] = [list(pair) for pair in replacements]
        records.append(record)
        receipt = out / (name + ".json")
        receipt.write_text(json.dumps(record, indent=2), encoding="utf-8")
        if build["exit_code"]:
            raise AssertionError("strictly compiled control: " + name)
        listing = subprocess.check_output([binary, "--list", "--format", "terse"], cwd=ROOT, text=True)
        selected = [line[:-6] for line in listing.splitlines() if line.endswith("::" + guard + ": test")]
        if len(selected) != 1:
            raise AssertionError("one designated test: " + name)
        identity = selected[0]
        print("CONTROL_IDENTITY", identity, "ascii_hex=" + identity.encode("ascii").hex(), flush=True)
        tested = execute([binary, identity, "--exact", "--nocapture", "--test-threads=1"])
        proven = (tested["exit_code"] == 101 and "0 passed; 1 failed;" in tested["stdout"]
                  and all(item in tested["stderr"] for item in diagnostics))
        record.update(identity=identity, test=tested, diagnostics=diagnostics, mechanism_removal_proven=proven,
                      binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        receipt.write_text(json.dumps(record, indent=2), encoding="utf-8")
        if not proven:
            raise AssertionError("designated business failure, not a billing invariant: " + name)
    value = dict(schema="elara.manual-config-abi-controls.v1", formal_acceptance=False,
                 controls=records, windows_configuration_changes=0)
    receipt = out / "controls.json"
    receipt.write_text(json.dumps(value, indent=2), encoding="utf-8")
    if json.loads(receipt.read_text(encoding="utf-8")) != value:
        raise AssertionError("ABI controls JSON roundtrip")
    print("MANUAL_CONFIG_ABI_CONTROLS_OK compiled=4 designated_failures=4 formal=false", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--dependency-receipt", type=Path, default=ROOT / "target/network-manual-config/native-r4/native.json")
    args = parser.parse_args()
    run(args.out_dir, args.dependency_receipt)
