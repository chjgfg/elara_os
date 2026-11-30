"""In-process network-core acceptance. Does not configure or open host networking.

Compilers and test binaries are the only child processes. Mutation sources stay
in memory and reach rustc through stdin; executable build products stay in target/.
Run with Python -X utf8 -u. No third-party Python dependencies are needed.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/network"
SOURCE = ROOT / "src/network"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(args, *, source=None, expected=0):
    args = [str(arg) for arg in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    start = time.monotonic()
    if source is not None:
        result = subprocess.run(args, input=source, text=True, encoding="utf-8", cwd=ROOT)
        code, output = result.returncode, ""
    else:
        child = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="strict")
        lines = []
        for line in child.stdout:
            print(line, end="", flush=True)
            lines.append(line)
        code, output = child.wait(), "".join(lines)
    seconds = round(time.monotonic() - start, 3)
    print("COMMAND_EXIT", code, "seconds", seconds, flush=True)
    require(code == expected, f"expected exit {expected}, got {code}: {args[0]}")
    return {"command": args, "exit": code, "seconds": seconds, "output": output}


def snapshot():
    paths = sorted([*SOURCE.rglob("*.rs"), *ROOT.glob("tests/**/*.rs"),
                    *ROOT.glob("src/**/*.rs"), ROOT / "Cargo.toml", ROOT / "Cargo.lock",
                    Path(__file__), ROOT / "README.md", ROOT / "docs/network.md"],
                   key=lambda p: p.relative_to(ROOT).as_posix())
    rows = {}
    for path in paths:
        rows[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"files": len(rows), "sha256": digest, "entries": rows}


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def udp_frame(source, destination, source_port, destination_port, payload):
    udp = struct.pack("!HHHH", source_port, destination_port, len(payload) + 8, 0) + payload
    pseudo = source + destination + struct.pack("!BBH", 0, 17, len(udp))
    check = checksum(pseudo + udp) or 65535
    udp = udp[:6] + struct.pack("!H", check) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, 17, 0, source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + udp
    ethernet = bytes([2, 0, 0, 0, 0, destination[-1], 2, 0, 0, 0, 0, source[-1]]) + b"\x08\x00" + ip
    return ethernet.ljust(60, b"\0")


def independent_wire(harness):
    payload = b"independent\0vector\xff"
    a, b = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
    am, bm = bytes([2, 0, 0, 0, 0, 1]), bytes([2, 0, 0, 0, 0, 2])
    frame = udp_frame(a, b, 1234, 4321, payload)
    arp = bm + am + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + am + a + bm + b
    result = run([harness, "--wire", frame.hex(), arp.ljust(60, b"\0").hex()])
    values = dict(line.split("=", 1) for line in result["output"].splitlines() if "_HEX=" in line)
    require(bytes.fromhex(values["RECEIVED_HEX"]) == payload, "independent inbound payload")
    emitted = bytes.fromhex(values["UDP_HEX"])
    require(emitted == udp_frame(b, a, 4321, 1234, payload), "independent outbound Ethernet/IP/UDP byte identity")
    require(checksum(emitted[14:34]) == 0, "independent IPv4 checksum")
    length = struct.unpack_from("!H", emitted, 38)[0]
    require(checksum(b + a + struct.pack("!BBH", 0, 17, length) + emitted[34:34+length]) == 0, "independent UDP checksum")
    request = bytes.fromhex(values["ARP_HEX"])
    expected = b"\xff" * 6 + bm + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bm + b + b"\0" * 6 + a
    require(request == expected.ljust(60, b"\0"), "independent ARP request byte identity")
    result["vector"] = {"input_sha256": hashlib.sha256(frame).hexdigest(), "payload_hex": payload.hex(),
                        "outbound_sha256": hashlib.sha256(emitted).hexdigest()}
    return result


def independent_dns(harness):
    name = b"\x07example\x04test\0"
    alias = b"\x05alias\x04test\0"
    question = name + struct.pack("!HH", 1, 1)
    query = struct.pack("!HHHHHH", 0x1234, 0x100, 1, 0, 0, 0) + question
    cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
    alias_at = len(query) + 12
    record = struct.pack("!HHHIH", 0xc000 | alias_at, 1, 1, 30, 4) + bytes([10, 9, 8, 7])
    response = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0) + question + cname + record
    result = run([harness, "--dns", response.hex()])
    values = dict(line.split("=", 1) for line in result["output"].splitlines() if "_HEX=" in line)
    require(bytes.fromhex(values["DNS_QUERY_HEX"]) == query, "independent DNS query byte identity")
    require(bytes.fromhex(values["DNS_CANONICAL_HEX"]) == alias, "independent compressed CNAME answer")
    require("DNS_RESOLVER_OK address=10.9.8.7 ttl_ms=30000 cache_hit=true" in result["output"], "DNS end-to-end result and TTL")
    result["vector"] = {"query_sha256": hashlib.sha256(query).hexdigest(),
                        "response_sha256": hashlib.sha256(response).hexdigest(), "canonical_hex": alias.hex()}
    return result


def inline_source(sources):
    module = sources["mod.rs"]
    dns = sources["dns/mod.rs"].replace("mod wire;", "mod wire {\n" + sources["dns/wire.rs"] + "\n}")
    dns = dns.replace("mod tests;", "mod tests {\n" + sources["dns/tests.rs"] + "\n}")
    module = module.replace("pub mod dns;", "pub mod dns {\n" + dns + "\n}")
    for name in ["engine", "filter", "queue", "types", "wire"]:
        module = module.replace(f"mod {name};", f"mod {name} {{\n" + sources[name + ".rs"] + "\n}")
    tests = sources["tests/mod.rs"]
    for name in ["packets", "lifecycle", "protocols", "filters"]:
        tests = tests.replace(f"mod {name};", f"mod {name} {{\n" + sources["tests/" + name + ".rs"] + "\n}")
    module = module.replace("mod tests;", "mod tests {\n" + tests + "\n}")
    return "#![no_std]\n#![forbid(unsafe_code)]\npub mod network {\n" + module + "\n}\n"


def controls():
    originals = {path.relative_to(SOURCE).as_posix(): path.read_text(encoding="utf-8") for path in SOURCE.rglob("*.rs")}
    cases = [
        ("ipv4-checksum", "wire.rs", "if checksum(&bytes[..header]) != 0", "if false", "packets::ipv4_checksum_is_required"),
        ("udp-checksum", "wire.rs", "if word(bytes, 6) != 0 && udp_checksum(ip.source, ip.destination, bytes) != 0", "if false", "packets::udp_payload_corruption_is_rejected"),
        ("icmp-checksum", "engine.rs", "if wire::checksum(ip.data) != 0", "if false", "packets::icmp_checksum_is_required"),
        ("fragment-gate", "wire.rs", "if word(bytes, 6) & 0xbfff != 0", "if false", "packets::fragments_are_rejected_even_with_valid_checksums"),
        ("interface-instance", "engine.rs", "if id.instance != self.instance\n            || self.interface_generations", "if false\n            || self.interface_generations", "lifecycle::foreign_interface_and_socket_ids_are_rejected"),
        ("socket-generation", "engine.rs", "|| self.socket_generations.get(id.slot) != Some(&id.generation)", "|| false", "lifecycle::reused_interface_and_socket_slots_do_not_revive_old_ids"),
        ("byte-credit", "types.rs", "*left -= bytes;", "let _uncharged_bytes = (left, bytes);", "lifecycle::receive_credit_is_shared_and_malformed_input_still_costs"),
        ("packet-credit", "types.rs", "self.remaining.packets -= 1;", "", "lifecycle::one_packet_credit_cannot_be_spent_twice_across_interfaces"),
        ("arp-sender-binding", "engine.rs", "arp.sender_mac != source", "(arp.sender_mac != source && false)", "packets::ethernet_source_and_arp_shape_are_checked"),
        ("longest-prefix", "engine.rs", "route.prefix > prefix ||", "false ||", "protocols::route_longest_prefix_and_metric_select_gateway_without_changing_ip_destination"),
        ("expired-slot-owner", "engine.rs", "address == hop && now < expires", "address != hop || now < expires", "protocols::neighbor_capacity_and_expiration_are_explicit"),
        ("queue-backpressure", "queue.rs", "self.len == N", "false", "lifecycle::transmit_queue_backpressure_preserves_fifo"),
        ("direct-onlink-route", "engine.rs", "route.gateway.is_none()", "(route.gateway.is_none() && false)", "protocols::direct_onlink_route_outside_connected_prefix_exchanges_arp_and_udp"),
        ("driver-backpressure-commit", "engine.rs", "if matches!(status, TransmitStatus::Accepted) {", "if true {", "lifecycle::driver_backpressure_preserves_head_credit_and_stats"),
        ("driver-budget-preflight", "engine.rs", "budget.check(false, frame.len)?;", "", "lifecycle::driver_is_not_called_without_byte_or_packet_admission"),
        ("driver-accepted-commit", "engine.rs", "self.take_transmit(interface, budget)?;", "let _not_committed = ();", "lifecycle::driver_acceptance_dequeues_and_charges_exactly_once"),
        ("filter-ingress", "engine.rs", "if decision.action == Action::Drop {\n            return Ok(Receive::Ignored(Ignore::Filtered));", "if false {\n            return Ok(Receive::Ignored(Ignore::Filtered));", "filters::ingress_denial_charges_received_bytes_without_delivery_or_reply"),
        ("filter-egress-auto-reply", "engine.rs", "if decision.action == Action::Drop {\n            self.interface_mut(at)", "if false {\n            self.interface_mut(at)", "filters::automatic_icmp_reply_cannot_bypass_egress_policy"),
        ("filter-before-arp", "engine.rs", "if decision.action == Action::Drop {\n            let stats", "if { let _ = decision; false } {\n            let stats", "filters::rejected_ip_send_cannot_publish_arp_or_neighbor_state"),
        ("filter-queue-revocation", "engine.rs", "if decision.action == Action::Allow {", "if true {", "filters::policy_replacement_purges_forbidden_queue_and_preserves_survivor_order"),
        ("filter-source-prefix", "filter.rs", "prefix.contains(s)", "{ let _ = (prefix, s); true }", "filters::source_prefix_destination_prefix_and_udp_port_ranges_are_enforced"),
        ("filter-port-range", "filter.rs", "range.contains(d)", "{ let _ = (range, d); true }", "filters::ordered_first_match_and_explicit_defaults_are_effective"),
        ("dns-source", "dns/mod.rs", "info.source != self.config.server", "false", "dns::tests::mismatched_source_id_question_and_class_cannot_complete"),
        ("dns-id", "dns/wire.rs", "word(bytes, 0)? != id", "{ let _ = id; false }", "dns::tests::parser_requires_expected_transaction_question_type_and_class"),
        ("dns-question", "dns/wire.rs", "name(bytes, &mut cursor)? != wanted", "{ let _ = name(bytes, &mut cursor)?; false }", "dns::tests::parser_requires_expected_transaction_question_type_and_class"),
        ("dns-expiration", "dns/mod.rs", "now < e.answer.valid_until_ms", "true", "dns::tests::actual_udp_query_answer_and_cache_expiration"),
        ("dns-pointer", "dns/wire.rs", "next < 12 || next >= at", "next < 12", "dns::tests::forward_compression_pointer_is_rejected_even_if_name_would_decode"),
        ("dns-negative-ttl", "dns/wire.rs", "record.ttl.min(ttl(bytes, record.end - 4)?).min(minimum)", "record.ttl.min(minimum)", "dns::tests::soa_negative_ttl_is_minimum_and_unrelated_zone_cannot_cache"),
        ("dns-cancel-purge", "dns/mod.rs", "self.purge(network, self.pending[slot].expect(\"validated query\").nonce)?;", "let _ = network;", "dns::tests::per_query_purge_preserves_other_query_and_unrelated_fifo"),
        ("udp-close-purge", "engine.rs", "self.purge_udp_transmit(socket, |_| true)?;", "", "dns::tests::cancel_and_close_purge_owned_packets_preserve_other_fifo"),
    ]
    results = []
    for name, file, old, new, test in cases:
        require(originals[file].count(old) == 1, "mutation anchor drift: " + name)
        changed = dict(originals)
        changed[file] = changed[file].replace(old, new, 1)
        executable = OUTPUT / ("control-" + name + ".exe")
        compile_result = run(["rustc", "--edition=2021", "--test", "--crate-name", "network_control",
                              "-D", "warnings", "-", "-o", executable], source=inline_source(changed))
        test_name = "network::" + test if test.startswith("dns::") else "network::tests::" + test
        result = run([executable, test_name, "--exact", "--nocapture"], expected=101)
        require("assertion" in result["output"] and "0 passed; 1 failed" in result["output"], "control failed outside expected assertion: " + name)
        results.append({"name": name, "file": "src/network/" + file, "guard": test_name,
                        "compile_exit": compile_result["exit"], "test_exit": result["exit"], "output": result["output"]})
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt", type=Path, default=Path("target/network/acceptance.json"))
    parser.add_argument("--core-only", action="store_true", help="skip Cargo integration; never a full integration receipt")
    args = parser.parse_args()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    before = snapshot()
    commands = []
    commands.append(run(["rustfmt", "--check", "--edition", "2021", SOURCE / "mod.rs", SOURCE / "standalone.rs", SOURCE / "harness.rs"]))
    library = OUTPUT / "libelara_network.rlib"
    commands.append(run(["rustc", "--edition=2021", "--crate-type", "lib", "--crate-name", "elara_network",
                         SOURCE / "standalone.rs", "-D", "warnings", "-o", library]))
    tests = OUTPUT / "network-tests.exe"
    commands.append(run(["rustc", "--edition=2021", "--test", "--crate-name", "elara_network",
                         SOURCE / "standalone.rs", "-D", "warnings", "-o", tests]))
    result = run([tests, "--test-threads=1", "--nocapture"])
    require(re.search(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored", result["output"]), "unit test summary missing")
    unit_count = int(re.search(r"test result: ok\. (\d+) passed", result["output"])[1])
    commands.append(result)
    harness = OUTPUT / "network-demo.exe"
    commands.append(run(["rustc", "--edition=2021", "--crate-name", "network_demo", SOURCE / "harness.rs",
                         "--extern", "elara_network=" + str(library), "-D", "warnings", "-o", harness]))
    result = run([harness])
    require(all(marker in result["output"] for marker in ["LOOPBACK_ICMP_UDP_OK", "ETHERNET_ARP_UDP_ICMP_OK", "NETWORK_FILTER_OK", "DNS_RESOLVER_OK", "backend=in_process"]), "demo markers missing")
    commands.append(result)
    commands.append(independent_wire(harness))
    commands.append(independent_dns(harness))
    negative = controls()
    if not args.core_only:
        commands.append(run(["cargo", "test", "--offline", "--lib", "network::", "--target-dir", "target/network-cargo", "--", "--test-threads=1"]))
        commands.append(run(["cargo", "clippy", "--offline", "--all-targets", "--target-dir", "target/network-cargo", "--", "-D", "warnings"]))
        commands.append(run(["cargo", "build", "--offline", "--target-dir", "target/network-cargo"]))
    after = snapshot()
    require(before == after, "source changed during acceptance")
    receipt = {"schema": "elara.network-core.v4", "date": "2026-11-30", "utc": datetime.now(timezone.utc).isoformat(),
               "scope": "in-process IPv4/ARP/ICMP/UDP, TX handoff, filtering and bounded DNS over own UDP; no hardware or Ring3 integration",
               "status": "core_only" if args.core_only else "milestone_passed", "unit_tests": unit_count,
               "negative_controls": negative, "source": after, "commands": commands,
               "host_network_configuration_changes": 0, "host_network_socket_operations": 0,
               "host_network_evidence": "reviewed command set and in-process source boundary, not OS-wide activity monitoring",
               "not_verified": ["physical or virtual NIC driver", "Ring3 network ABI", "Shell commands", "Linux execution", "TCP", "IPv6 connectivity", "fragment reassembly", "DNS TCP fallback/EDNS/DNSSEC/OS entropy and permissions", "DHCP/TLS"]}
    path = ROOT / args.receipt
    require(path.resolve().is_relative_to(ROOT.resolve()), "receipt must stay in this worktree")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    require(json.loads(path.read_text(encoding="utf-8")) == receipt, "receipt JSON roundtrip")
    print("NETWORK_ACCEPTANCE_OK", "tests=" + str(unit_count), "controls=" + str(len(negative)),
          "source=" + after["sha256"], "receipt=" + str(path), flush=True)


if __name__ == "__main__":
    main()
