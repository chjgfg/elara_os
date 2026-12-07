"""Join frozen shared, C and real Ring3 HTTP/port evidence; replay before release."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import tcp_http_ports_shared as shared
import tcp_ports_acceptance as ports
import tcp_ports_ring3_acceptance as ports_guest
import user_http11_acceptance as http
import user_http11_ring3_acceptance as http_guest

ROOT, require = shared.ROOT, shared.n.require
SCHEMA = "elara.http-tcp-ports-mainline.v1"
LIMITS = ["16 lifetime CLI source ports without reuse", "no TIME-WAIT port recycling",
          "private fixture does not prove public Internet", "no TLS/HTTPS",
          "no redirects/compression/keep-alive", "no DHCP DNS HTTP integration",
          "complete network subsystem still unfinished"]
VALIDATORS = {"shared": shared.verify, "http_native": http.verify_value,
              "http_guest": http_guest.validate, "ports_native": ports.validate,
              "ports_guest": ports_guest.validate}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def ref(path):
    path = path.resolve()
    require(path.is_relative_to((ROOT / "target").resolve()) and path.is_file(), "saved owned evidence")
    return dict(path=path.relative_to(ROOT).as_posix(), sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def deref(value):
    require(set(value) == {"path", "sha256"}, "exact evidence reference")
    path = (ROOT / value["path"]).resolve()
    require(ref(path) == value, "actual evidence SHA identity")
    return path


def evidence(value):
    return {name: read(deref(value["evidence"][name])) for name in VALIDATORS}


def counts(rows):
    return dict(shared=len(rows["shared"]["identities"]), retained=1027,
                shared_controls=len(rows["shared"]["controls"]), no_std=3,
                http_controls=len(rows["http_native"]["controls"]),
                http_guest_boots=rows["http_guest"]["fresh_boots"],
                ports_guest_boots=rows["ports_guest"]["fresh_boots"],
                same_boot_requests=len(rows["ports_guest"]["boots"][0]["wire"]["exchanges"]))


def guard(value, replay=True):
    require(value["schema"] == SCHEMA and value["status"] == "milestone_passed"
            and value["base"] == shared.BASE, "exact completed limited milestone")
    require(value["source"] == shared.prior.unified.snapshot()
            and value["documents"] == ports.documented_sources(), "all current executable and documented inputs frozen")
    require(value["limits"] == LIMITS and value["windows_network_changes"] == value["public_connections"] == 0, "precise milestone scope")
    require(set(value["evidence"]) == set(VALIDATORS), "all five independent evidence layers")
    rows = evidence(value); source = value["source"]
    require(rows["shared"]["source"] == rows["ports_native"]["source"]
            == rows["ports_guest"]["source"] == rows["http_native"]["source"]["code"]["code"]
            == rows["http_guest"]["source"]["code"]["code"] == source, "same exact full C/H/Rust/tools/test source for every build and boot")
    require(rows["http_guest"]["native_receipt"] == value["evidence"]["http_native"]["path"]
            and rows["ports_guest"]["native_receipt"] == value["evidence"]["ports_native"]["path"], "guest receipts bind the actual joined native receipts")
    require(value["counts"] == counts(rows) and value["counts"]["http_guest_boots"] == 8
            and value["counts"]["ports_guest_boots"] == value["counts"]["same_boot_requests"] == 3, "all eleven complete boots and three real same-boot requests")
    if replay:
        for name, validator in VALIDATORS.items(): validator(rows[name])
        require(rows["ports_guest"]["receipt_controls"] == ports_guest.tamper(rows["ports_guest"]), "independent ports receipt rejection controls")
    return rows


def controls(value):
    variants = []
    for name, key, new in [("unfinished", "status", "running"), ("base", "base", "0"*40),
                           ("host-network", "windows_network_changes", 1), ("public", "public_connections", 1),
                           ("unlimited", "limits", LIMITS[1:])]:
        row = copy.deepcopy(value); row[key] = new; variants.append((name, row))
    for key in value["counts"]:
        row = copy.deepcopy(value); row["counts"][key] += 1; variants.append(("count-"+key, row))
    for key in VALIDATORS:
        row = copy.deepcopy(value); row["evidence"][key]["sha256"] = "0"*64; variants.append(("sha-"+key, row))
    row = copy.deepcopy(value); row["source"]["sha256"] = "0"*64; variants.append(("source", row))
    rejected = []
    for name, row in variants:
        try: guard(row, replay=False)
        except (AssertionError, KeyError, ValueError, OSError): rejected.append(name)
        else: raise AssertionError("accepted forged completed milestone: " + name)
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in VALIDATORS: parser.add_argument("--"+name.replace("_", "-"), type=Path)
    parser.add_argument("--write-receipt", type=Path); parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        require(args.write_receipt is None and all(getattr(args, key) is None for key in VALIDATORS), "read-only replay mode")
        value = read(args.verify_receipt.resolve()); guard(value)
        require(value["receipt_controls"] == controls(value), "all receipt controls replay")
    else:
        require(args.write_receipt is not None and all(getattr(args, key) for key in VALIDATORS), "five complete receipts required")
        value = dict(schema=SCHEMA, status="milestone_passed", base=shared.BASE,
                     source=shared.prior.unified.snapshot(), documents=ports.documented_sources(), limits=LIMITS,
                     windows_network_changes=0, public_connections=0,
                     evidence={key: ref(getattr(args, key)) for key in VALIDATORS})
        value["counts"] = counts(evidence(value)); guard(value)
        value["receipt_controls"] = controls(value)
        destination = args.write_receipt.resolve()
        require(destination.parent == (ROOT / "docs").resolve() and not destination.exists(), "new formal receipt under docs")
        destination.write_text(json.dumps(value, ensure_ascii=False, indent=2)+chr(10), encoding="utf-8", newline=chr(10))
        require(read(destination) == value, "formal receipt JSON roundtrip")
    print("HTTP_TCP_PORTS_MAINLINE_OK " + " ".join(str(k)+"="+str(v) for k,v in value["counts"].items())
          + " fresh_boots=0 windows_network_changes=0 public_connections=0", flush=True)


if __name__ == "__main__": main()
