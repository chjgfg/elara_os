"""Integrate explicit IPv6 autoconfiguration without losing DHCP/RX gates.

Core and Service evidence stays distinct from the four IPv4 regression boots.
No autonomous IPv6 Ring3/NIC or public IPv6 success is inferred from them.
Only QEMU private hubs/user networking and loopback UART sockets are used;
Windows adapters, routes, DNS, firewall, proxy, services and drivers stay intact.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import dhcp_dns_integration as dhcp
import rx_owner_integration as rx

ROOT = rx.ROOT
n = rx.n
SCHEMA = "elara.network-ipv6-mainline.v1"
# A verification publication is separate from the historical acceptance inputs,
# so component verifiers do not acquire a circular hash of their own wrapper.
RECEIPT = ROOT / "docs/network-ipv6-mainline-verification-2026-12-03.json"
HISTORICAL_RA = ROOT / "docs/network-ipv6-autoconfig-acceptance-2026-12-03.json"
HISTORICAL_RX = ROOT / "docs/network-rx-owner-acceptance-2026-12-03.json"
GROUPS = ["negative_controls", "udp_regression_controls",
          "candidate_regression_controls", "ra_regression_controls",
          "rs_regression_controls"]


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources(entries):
    for relative, expected in entries.items():
        path = (ROOT / relative).resolve()
        n.require(path.is_relative_to(ROOT.resolve()) and path.is_file()
                  and sha(path) == expected, "same current source: " + relative)


def successful(result, label):
    n.require(result["exit"] == 0, "successful stage: " + label)


def full_tests(result, identities, label):
    successful(result, label)
    n.require(len(identities) == len(set(identities)) and identities,
              "unique nonempty identities: " + label)
    actual = re.findall(r"^test ([A-Za-z0-9_:]+) \.\.\. ok$",
                        result["output"], re.M)
    n.require(actual == identities and re.search(
        rf"test result: ok\. {len(identities)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
        result["output"]), "complete unfiltered execution: " + label)


def controls(items, label):
    for item in items:
        guard, out = item["guard"], item["test"]["output"]
        n.require(item["build"]["exit"] == 0 and item["test"]["exit"] == 101
                  and "panicked at " in out and "0 passed; 1 failed" in out
                  and f"test {guard} ... FAILED" in out,
                  "compiled designated business failure: " + label + " / " + guard)


def audit_native(core, retirement):
    old = load(HISTORICAL_RA)["evidence"]
    prior_rx = set(load(HISTORICAL_RX)["shared"]["identities"])
    expected = prior_rx | set(old["retirement"]["identities"])
    n.require(core["status"] == "bounded_core_tcp_data_plane_passed"
              and retirement["status"] == "bounded_service_retirement_passed",
              "bounded core and Service evidence")
    sources(core["source"])
    sources(retirement["source"])
    full_tests(core["tests"], core["test_identities"], "network core")
    full_tests(retirement["shared_tests"], retirement["test_identities"], "shared harness")
    n.require(set(core["test_identities"]) == set(old["slaac_tcp"]["test_identities"])
              and set(retirement["test_identities"]) == expected,
              "exact union of delivered RA and newer DHCP/RX test contracts")
    n.require(set(core["tcp_test_identities"]) == set(old["slaac_tcp"]["tcp_test_identities"])
              and set(retirement["retirement_test_identities"]) == set(old["retirement"]["retirement_identities"]),
              "all original autonomous TCP and retirement identities")
    for group in GROUPS:
        current, previous = core[group], old["slaac_tcp"][group]
        n.require([(x["name"], x["guard"]) for x in current]
                  == [(x["name"], x["guard"]) for x in previous],
                  "all original mechanism controls: " + group)
        controls(current, group)
    controls([core["resources"]["capacity_control"]], "official cap-2")
    controls(retirement["negative_controls"], "Service retirement")
    n.require([(x["name"], x["guard"]) for x in retirement["negative_controls"]]
              == [(x["name"], x["guard"]) for x in old["retirement"]["negative_controls"]],
              "all original retirement controls")
    for key in ["no_std", "all_targets_clippy"]:
        successful(core[key], "core " + key)
        successful(retirement[key], "retirement " + key)
    for label, item in core["baremetal_strict_builds"].items():
        successful(item["build"], label + " build")
        successful(item["clippy"], label + " Clippy")
    n.require(set(core["baremetal_strict_builds"]) == {"device", "user", "user_fixture"},
              "actual device/user ELF and original user fixture")
    root_tests = retirement["root_library_tests"]
    n.require(set(root_tests) == {"network::", "network_runtime::", "user_runtime::"},
              "three exact root-library regression groups")
    for prefix, item in root_tests.items():
        successful(item["test"], "root library " + prefix)
        names = set(item["test_identities"])
        base = {name for name in expected if name.startswith(prefix)}
        if prefix == "user_runtime::":
            text = (ROOT / "src/user_runtime/host_tests.rs").read_text(encoding="utf-8")
            base |= {"user_runtime::tests::service_tests::host_tests::" + name
                     for name in re.findall(r"#\[test\]\s+fn (\w+)\(", text)}
        n.require(names == base, "exact current root-library identities: " + prefix)
    return expected


def audit(value, path):
    n.require(value["schema"] == SCHEMA
              and value["status"] == "bounded_core_integration_passed", "bounded integration status")
    n.require(value["source"] == rx.s.u.snapshot(), "exact current execution closure")
    n.require(value["historical_acceptance_receipts"] == rx.histories(path),
              "all historical acceptance JSON bytes preserved")
    names = audit_native(value["core"], value["retirement"])
    rx_path, dhcp_path = (ROOT / value[key]["path"] for key in ["rx_receipt", "dhcp_receipt"])
    for key, component in [("rx_receipt", rx_path), ("dhcp_receipt", dhcp_path)]:
        n.require(component.is_relative_to((ROOT / "target").resolve())
                  and sha(component) == value[key]["sha256"], "frozen component: " + key)
        successful(value[key]["command"], key + " complete command")
    r, d = load(rx_path), load(dhcp_path)
    rx.audit(r, rx_path)
    dhcp.audit(d, dhcp_path)
    n.require(set(r["shared"]["identities"]) == set(d["shared"]["identities"]) == names,
              "all four real regression boots use the complete same-source shared contract")
    n.require(value["fresh_qemu_boots"] == 4
              and value["autonomous_ipv6_ring3_proven"] is False
              and value["public_ipv6_proven"] is False
              and value["host_network_configuration_changes"] == 0
              and value["host_socket_scope"] == "loopback UART and QEMU user backend connections",
              "four IPv4 regression boots and explicit IPv6/host boundaries")


def verify(path):
    value = load(path)
    audit(value, path)
    print("IPV6_MAINLINE_VERIFIED", "core=" + str(len(value["core"]["test_identities"])),
          "shared=" + str(len(value["retirement"]["test_identities"])),
          "boots=4 controls=80+1+11+3+17 fresh_boots=0 autonomous_ipv6_ring3=false", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "target/network-ipv6-mainline-r1")
    parser.add_argument("--core-receipt", type=Path,
                        default=ROOT / "target/network-ra-integrated-r3/slaac-tcp.json")
    parser.add_argument("--retirement-receipt", type=Path,
                        default=ROOT / "target/network-ra-integrated-r3/retirement.json")
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve())
        return
    out, path = args.output_dir.resolve(), args.receipt.resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists()
              and path.is_relative_to(ROOT.resolve()) and not path.exists()
              and "acceptance" not in path.name, "fresh integration output and noncircular publication")
    core, retirement = load(args.core_receipt), load(args.retirement_receipt)
    audit_native(core, retirement)
    out.mkdir(parents=True)
    value = dict(schema=SCHEMA, status="bounded_core_integration_passed",
                 source=rx.s.u.snapshot(), historical_acceptance_receipts=rx.histories(path),
                 core=core, retirement=retirement, fresh_qemu_boots=4,
                 autonomous_ipv6_ring3_proven=False, public_ipv6_proven=False,
                 host_network_configuration_changes=0,
                 host_socket_scope="loopback UART and QEMU user backend connections",
                 component_legacy_counter_note="DHCP host_socket_operations=0 excludes its UART/QEMU connections; it is not a total host socket count",
                 not_verified=["autonomous IPv6 ABI/NIC/public access", "default boot IPv6 policy",
                               "full NUD/MLD, privacy/SEND or trusted entropy", "DHCP-to-HTTP/HTTPS",
                               "TCP/IPv6/fragment RX attribution or multiqueue/SMP network work"])
    for name, script in [("rx", "rx_owner_integration.py"), ("dhcp", "dhcp_dns_integration.py")]:
        receipt = out / (name + ".json")
        result = n.run_chain([sys.executable, "-X", "utf8", "-B", "-u",
                              ROOT / "tools/network" / script, "--output-dir", out / name,
                              "--receipt", receipt], env=n.environment(), silence_timeout=600)
        value[name + "_receipt"] = dict(path=receipt.relative_to(ROOT).as_posix(),
                                         sha256=sha(receipt), command=result)
    n.require(value["source"] == rx.s.u.snapshot(), "execution source unchanged throughout integration")
    audit(value, path)
    rx.save(path, value)
    verify(path)
    print("IPV6_MAINLINE_INTEGRATION_OK boots=4 autonomous_ipv6_ring3=false host_network_changes=0", flush=True)


if __name__ == "__main__":
    main()
