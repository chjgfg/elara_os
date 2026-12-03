"""Integrate explicit DHCP/fixed NSS with complete same-source regressions.

Run the real selected worker twice and the original fixed/denied NSS four times.
Private QEMU hub/user backends only; never changes Windows network settings.
All raw observations, source identities and executable hashes remain replayable.
"""
from __future__ import annotations

import argparse
import copy
import io
import json
from pathlib import Path
import re
import sys
import tarfile

sys.dont_write_bytecode = True
import rx_owner_integration as rx
import user_nss_edns_acceptance as edns
import user_nss_integration as legacy
import user_nss_selected_acceptance as selected_native
import user_nss_selected_ring3_acceptance as selected

s, n, ROOT = rx.s, rx.n, rx.ROOT
SCHEMA = "elara.network-nss-selected-integration.v1"
RECEIPT = ROOT / "docs/network-nss-selected-acceptance-2026-12-03.json"
PRIOR = "docs/network-ipv6-mainline-verification-2026-12-03.json"
MARKER = "ring3_dhcp_dns_applied_query_binding_revocation"
RAW_KEYS = {"command", "exit_code", "seconds", "stdout", "uart_commands", "uart_controls"}
NOT_VERIFIED = [
    "interactive getent/curl selected-DHCP integration",
    "automatic NSS reload and independent netd supervision",
    "mixed fixed/DHCP CLI ELF", "DHCP-selected EDNS or TCP fallback",
    "TLS/HTTPS and DNSSEC", "public origin access",
    "autonomous IPv6 Ring3/NIC", "physical NIC", "complete network subsystem",
]
CONTROL_NAMES = ["selector-required", "explicit-slot",
                 "no-server-not-nxdomain", "preserve-close"]
CONTROL_ASSERTIONS = [
    "missing or denied selector never defaults",
    "op10 binds selected interface, DNS slot, rights and port",
    "absent slot never falls back", "DHCP errors never hide behind files",
]


def history(receipt):
    """Preserve every existing formal network JSON, including verification files."""
    return {p.relative_to(ROOT).as_posix(): rx.sha(p)
            for p in sorted((ROOT / "docs").glob("network*.json"))
            if p.resolve() != receipt.resolve()}


def reference(path):
    return {"path": path.relative_to(ROOT).as_posix(), "sha256": rx.sha(path)}


def read_reference(item):
    path = (ROOT / item["path"]).resolve()
    n.require(path.is_relative_to((ROOT / "target").resolve())
              and path.is_file() and rx.sha(path) == item["sha256"],
              "exact preserved component receipt")
    return path, json.loads(path.read_text(encoding="utf-8"))


def artifacts(out):
    """Inventory actual executables, boot disks and observations, excluding caches."""
    result = {}
    for p in sorted(out.rglob("*")):
        if not p.is_file():
            continue
        parts = p.relative_to(out).parts
        cache = {"cargo", "kernel", "zig-local-cache", "compiler-temp"}.intersection(parts)
        final_kernel = p.name == "elara-user-kernel"
        if cache and not final_kernel:
            continue
        if (p.suffix in {".exe", ".elf", ".rlib", ".bin", ".json", ".raw", ".o"}
                or p.parent.name == "users" or final_kernel or p.name == "nss-edns-link-probe"):
            result[p.relative_to(ROOT).as_posix()] = rx.sha(p)
    return result


def audit_native(value, out):
    """Check actual native assertions, four removed gates and strict worker ELF."""
    n.require(value["scope"] == "native_development_passed"
              and value["fresh_boots"] == value["host_network_operations"] == 0,
              "selected native model scope")
    n.require(value["sources"] == selected_native.hashes(), "exact selected native inputs")
    n.require(value["build"]["exit"] == value["native"]["exit"] == 0
              and "NSS_SELECTED_NATIVE_OK cases=81 checks=2093 transport=modeled_only"
              in value["native"]["output"], "actual 81 selected cases and 2093 checks")
    n.require([c["name"] for c in value["controls"]] == CONTROL_NAMES
              and [c["assertion"] for c in value["controls"]] == CONTROL_ASSERTIONS,
              "exact four selected production controls")
    for c in value["controls"]:
        n.require(c["build"]["exit"] == 0 and c["failure"]["exit"] == 1
                  and c["assertion"] in c["failure"]["output"],
                  "compiled designated selected failure " + c["name"])
    n.require(len(value["object_builds"]) == 12
              and all(c["exit"] == 0 for c in value["object_builds"])
              and value["elf_build"]["exit"] == 0, "strict actual application link")
    n.require(selected.native.elf_report(out / "nss-selected.elf") == value["elf"]
              and value["elf"]["bytes"] <= 16384, "unchanged original ELF gate")
    actual = {p.name: rx.sha(p) for p in out.iterdir() if p.suffix in {".exe", ".elf"}}
    n.require(actual == value["artifacts"] and len(actual) == 6,
              "all actual selected native and control artifacts")


def audit_selected(value, out):
    """Replay full original guest scenarios as well as the new DHCP wire gate."""
    n.require(value["schema"] == "elara.network-nss-selected-ring3.v1"
              and value["scope"] == "development_passed"
              and value["source"] == s.u.snapshot()
              and value["fresh_boots"] == len(value["boots"]) == 2,
              "same-source two actual selected boots")
    n.require(value["mode"] == "intx"
              and value["host_network_configuration_changes"] is False
              and value["backend"] == "QEMU user only", "selected backend boundary")
    build = value["build"]
    n.require(build["build"]["exit_code"] == build["clippy"]["exit_code"] == 0
              and build["source"] == value["source"]
              and build["features"] == ["network-dhcp-dns-probe"],
              "same-source strict selected kernel build")
    n.require(selected.native.elf_report(out / "users/network") == value["elf"]
              and rx.sha(out / "kernel.bin") == value["kernel_sha256"],
              "exact executed selected worker and kernel")
    app = selected.users(Path("unused-qemu"), Path("unused-zig"))
    scenarios = app.SCENARIOS.copy()
    scenarios.insert(scenarios.index("smp_ring3_preemption_migration_reclaim") + 1, s.u.ASYNC)
    expected = scenarios.copy()
    expected.insert(expected.index("interactive_user_shell_uart_cat_spawn_exec"), MARKER)
    disk = out / "unified-irq.raw"
    with disk.open("rb") as stream:
        stream.seek(1024 * 1024)
        volume = stream.read(1024 * 1024)
    configs = {
        "etc/nss-dns.conf": (b"dhcp 1 0\n", 0o444),
        "etc/nsswitch.conf": (b"hosts: files dns\n", 0o444),
        "etc/hosts": (b"203.0.113.9 local.elara\n", 0o444),
        "etc/resolv.conf": (b"INVALID MUST NOT BE READ\n", 0),
        "bin/network": ((out / "users/network").read_bytes(), 0o111),
    }
    with tarfile.open(fileobj=io.BytesIO(volume), mode="r:") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        n.require(len(names) == len(set(names)), "unambiguous boot archive entries")
        for name, (body, mode) in configs.items():
            n.require(names.count(name) == 1, "one actual boot entry " + name)
            member = archive.getmember(name)
            n.require(member.isfile() and member.mode == mode
                      and archive.extractfile(member).read() == body,
                      "actual selected boot bytes and VFS mode " + name)
    for index, boot in enumerate(value["boots"], 1):
        raw = json.loads((out / f"raw-boot-{index}.json").read_text(encoding="utf-8"))
        n.require(set(raw) == RAW_KEYS and {k: boot[k] for k in RAW_KEYS} == raw,
                  "complete immediate original raw observation")
        text, command = raw["stdout"], raw["command"]
        n.require(Path(command[command.index("-kernel") + 1]).resolve() == out / "kernel.bin"
                  and command[command.index("-drive") + 1] ==
                  f"file={disk},format=raw,if=none,id=asyncblock,cache=writeback",
                  "raw command bound to audited kernel and boot archive")
        n.require(raw["exit_code"] == 33 and "USER_ACCEPTANCE_OK" in text
                  and not app.kernel_failed(text)
                  and re.findall(r"^PASS (\S+)", text, re.M) == expected,
                  "all original Ring3/Shell/SMP scenarios plus selected DHCP")
        for marker in ["DEVICE_ASYNC_SUBMITTED 2", "DEVICE_ASYNC_COMPLETED 2 irq=",
                       "CONTEXT_MODE xsave-avx", "DATA_CREATED",
                       "EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0",
                       "EXTERNAL_DMA_RECLAIM pages=3"]:
            n.require(marker in text, "original guest resource gate " + marker)
        n.require(command.count("-netdev") == 1
                  and command[command.index("-smp") + 1] == "2"
                  and command[command.index("-netdev") + 1] ==
                  "user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off"
                  and command[command.index("-nic") + 1] == "none",
                  "explicit private QEMU backend and dual-core guest")
        n.require(raw["uart_commands"] == app.UART_COMMANDS
                  and raw["uart_controls"] == list(range(len(app.UART_EVENTS))),
                  "all original interactive shell commands and job controls")
        n.require(boot["selected_wire"] == selected.wire(text)
                  and boot["wire_controls"] == selected.controls(text),
                  "raw DHCP/DNS/withdrawal wire replay and designated controls")


def audit(value, path):
    """Verify current source, immutable history, exact cases and raw artifacts."""
    n.require(value["schema"] == SCHEMA and value["status"] == "milestone_passed",
              "completed bounded selected integration")
    n.require(value["source"] == s.u.snapshot(), "exact current execution source")
    n.require(value["historical_receipts"] == history(path), "all formal history unchanged")
    n.require(value["full_guest_boots"] == 6 and value["public_origin_access_proven"] is False
              and value["host_network_configuration_changes"] == 0
              and value["host_socket_scope"] == "QEMU user backend and loopback UART control"
              and value["not_verified"] == NOT_VERIFIED, "precise bounded integration scope")
    n.require(set(value["components"]) == {"native", "legacy", "edns", "selected"},
              "all four actual component receipts")
    components = {k: read_reference(v) for k, v in value["components"].items()}
    out = (ROOT / value["output_dir"]).resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve())
              and all(p.parent == out / name for name, (p, _) in components.items()),
              "one current integration execution directory")
    audit_native(components["native"][1], components["native"][0].parent)
    audit_selected(components["selected"][1], components["selected"][0].parent)
    old = components["legacy"][1]
    legacy.validate({"status": "milestone_passed", "executed": old,
                     "source": value["source"],
                     "historical_receipts": value["historical_receipts"],
                     "full_guest_boots": 4, "host_network_configuration_changes": False})
    for g in old["evidence"]["guests"]:
        for index, boot in enumerate(g["boots"]["runs"]):
            text = boot["stdout"]
            n.require("DEVICE_ASYNC_SUBMITTED 2" in text
                      and "DEVICE_ASYNC_COMPLETED 2 irq=" in text
                      and "CONTEXT_MODE xsave-avx" in text
                      and ("DATA_CREATED" if index == 0 else "DATA_RETAINED") in text,
                      "legacy original CPU/block/reboot gates")
    edns.verify(components["edns"][0])
    prior = json.loads((ROOT / PRIOR).read_text(encoding="utf-8"))
    shared = value["shared"]
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", shared["listing"]["output"], re.M)
    n.require(shared["identities"] == names and len(names) == len(set(names))
              and set(names) == set(prior["retirement"]["test_identities"]),
              "all previous shared test identities retained exactly")
    n.require(shared["listing"]["exit"] == shared["run"]["exit"] == 0
              and re.search(rf"test result: ok\. {len(names)} passed; 0 failed; 0 ignored;",
                            shared["run"]["output"]), "actual complete shared harness")
    for stage in ["test_build", "no_std", "clippy"]:
        n.require(value[stage]["exit"] == 0, "strict shared compatibility " + stage)
    n.require(set(value["commands"]) == set(value["components"])
              and all(c["exit"] == 0 for c in value["commands"].values()),
              "all actual component commands completed")
    n.require(value["artifacts"] and artifacts(out) == value["artifacts"],
              "complete unchanged execution artifact inventory")


def controls(value, path):
    """Require each falsified claim to fail the production evidence auditor."""
    changes = [
        ("status", lambda d: d.update(status="development_passed")),
        ("source", lambda d: d["source"].update(sha256="0" * 64)),
        ("history", lambda d: d["historical_receipts"].pop(PRIOR)),
        ("boot-count", lambda d: d.update(full_guest_boots=5)),
        ("host-config", lambda d: d.update(host_network_configuration_changes=1)),
        ("host-socket-scope", lambda d: d.update(host_socket_scope="no host sockets")),
        ("public-origin", lambda d: d.update(public_origin_access_proven=True)),
        ("scope", lambda d: d["not_verified"].remove("TLS/HTTPS and DNSSEC")),
        ("missing-component", lambda d: d["components"].pop("selected")),
        ("component-hash", lambda d: d["components"]["native"].update(sha256="0" * 64)),
        ("component-failure", lambda d: d["commands"]["native"].update(exit=1)),
        ("shared-identity", lambda d: d["shared"]["identities"].pop()),
        ("shared-failure", lambda d: d["shared"]["run"].update(exit=101)),
        ("strict-build", lambda d: d["no_std"].update(exit=101)),
        ("artifact-hash", lambda d: d["artifacts"].__setitem__(next(iter(d["artifacts"])), "0" * 64)),
        ("missing-artifact", lambda d: d["artifacts"].pop(next(iter(d["artifacts"])))),
    ]
    result = []
    for name, change in changes:
        changed = copy.deepcopy(value)
        change(changed)
        n.require(changed != value, "actual receipt mutation " + name)
        try:
            audit(changed, path)
        except AssertionError as error:
            result.append({"name": name, "rejected": str(error)})
        else:
            raise AssertionError("accepted falsified receipt " + name)
    return result


def verify(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    audit(value, path)
    n.require(value["receipt_controls"] == controls(value, path),
              "replayed receipt falsification controls")
    print(f"NSS_SELECTED_INTEGRATION_VERIFIED shared={len(value['shared']['identities'])} "
          "selected=81 controls=4 boots=6 fresh_boots=0 public_origin=false", flush=True)


def main():
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "target/network-nss-selected-mainline-r1")
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--zig", type=Path, default=platform / "zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu", type=Path, default=platform / "qemu-20260811/qemu-system-x86_64.exe")
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve())
        return
    out, receipt = args.output_dir.resolve(), args.receipt.resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists()
              and not receipt.exists() and args.zig.is_file() and args.qemu.is_file(),
              "fresh execution and receipt with existing compiler/QEMU")
    out.mkdir(parents=True)
    value = {"schema": SCHEMA, "status": "milestone_passed", "source": s.u.snapshot(),
             "output_dir": out.relative_to(ROOT).as_posix(),
             "historical_receipts": history(receipt), "full_guest_boots": 6,
             "host_network_configuration_changes": 0,
             "host_socket_scope": "QEMU user backend and loopback UART control",
             "public_origin_access_proven": False, "not_verified": NOT_VERIFIED,
             "commands": {}, "components": {}}
    rx.save(out / "source-freeze.json", value["source"])
    dependency, flags = s.core.protocol_dependency()
    value["dependency"] = dependency
    binary = out / "shared-tests.exe"
    value["test_build"] = n.run(["rustc", "--edition=2021", "--test", "-D", "warnings",
        *flags, ROOT / "src/network_runtime/harness.rs", "-o", binary], env=n.environment())
    listing = n.run([binary, "--list", "--format", "terse"], env=n.environment())
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", listing["output"], re.M)
    value["shared"] = {"listing": listing, "identities": names,
        "run": n.run([binary, "--test-threads=1", "--quiet"], env=n.environment())}
    value["no_std"] = n.run(["rustc", "--edition=2021", "--crate-type", "lib", "-D", "warnings",
        *flags, ROOT / "src/network_runtime/harness.rs", "-o", out / "network-runtime.rlib"],
        env=n.environment())
    value["clippy"] = n.run(["cargo", "clippy", "--all-targets", "--", "-D", "warnings"],
        env=dict(n.environment(), CARGO_TARGET_DIR=str(out / "cargo")), timeout=1800)
    stages = [
        ("native", "user_nss_selected_acceptance.py", "--out-dir",
         ["--application", "--separate-objects"], "native.json"),
        ("edns", "user_nss_edns_acceptance.py", "--output-dir", [], "native.json"),
        ("legacy", "user_nss_acceptance.py", "--output-dir",
         ["--mode", "intx", "--qemu", args.qemu], "intx.json"),
        ("selected", "user_nss_selected_ring3_acceptance.py", "--out-dir",
         ["--mode", "intx", "--qemu", args.qemu], "acceptance.json"),
    ]
    for name, script, output_flag, extra, filename in stages:
        value["commands"][name] = n.run([sys.executable, "-X", "utf8", "-B", "-u",
            ROOT / "tools/network" / script, output_flag, out / name,
            "--zig", args.zig, *extra], env=n.environment(), timeout=3600)
        value["components"][name] = reference(out / name / filename)
        n.require(s.u.snapshot() == value["source"], "same source after component " + name)
    value["artifacts"] = artifacts(out)
    audit(value, receipt)
    value["receipt_controls"] = controls(value, receipt)
    rx.save(receipt, value)
    verify(receipt)
    print(f"NSS_SELECTED_INTEGRATION_OK shared={len(names)} selected=81 controls=4 "
          "boots=6 windows_network_changes=0", flush=True)


if __name__ == "__main__":
    main()
