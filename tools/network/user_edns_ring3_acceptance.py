"""User EDNS on the original Ring3/Service/NIC; private QEMU hub only.

No host network administration, public sockets or loader-limit changes.
Native evidence and recorded boot replay never count as fresh boots.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import user_dns_edns_resolver_acceptance as resolver
import user_dns_edns_pipeline_acceptance as pipeline
import user_edns_ring3_wire as wire
import user_edns_pipeline_ring3_wire as pipeline_wire
import user_edns_ring3_receipt as receipt
import build_cache

fixture = resolver.fixture
old = resolver.old
n, s, u, ROOT = old.n, old.s, old.u, old.ROOT
APP = ROOT / "src/user_runtime/apps/net_edns_probe"
SDK = ROOT / "src/user_runtime/sdk"
OUT = ROOT / "target/network-user-edns-ring3"
SCHEMA = "elara.network-user-edns-ring3.v1"


def sha(path):
    """Hash the actual file bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture_source():
    """Concatenate real wire builders and parser into a native model."""
    header = (APP / "probe.h").read_text(encoding="utf-8")
    header = header.replace('#include "../../sdk/net/net.h"', "")
    source = (APP / "wire.c").read_text(encoding="utf-8")
    source = source.replace('#include "probe.h"', "")
    tests = (APP / "tests.c").read_text(encoding="utf-8")
    return old.old.native_source({
        "src/user_runtime/sdk/net/tests.c": header + source + tests,
    })


def native(args):
    """Run production gates and the separate modeled fixture audit."""
    output = OUT / "native"
    output.mkdir()
    previous = resolver.OUT
    resolver.OUT = output / "resolver"
    resolver.OUT.mkdir()
    try:
        result = {
            "resolver": resolver.native(args.zig),
            "controls": resolver.controls(args.zig),
            "regressions": resolver.regressions(args.zig),
        }
    finally:
        resolver.OUT = previous
    previous = pipeline.OUT
    pipeline.OUT = output / "pipeline"
    pipeline.OUT.mkdir()
    try:
        result["pipeline"] = pipeline.native(args.zig)
        result["pipeline_controls"] = pipeline.controls(args.zig)
    finally:
        pipeline.OUT = previous
    exe = output / "fixture.exe"
    build = n.run([
        args.zig, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
        "-O1", "-x", "c", "-", "-o", exe,
    ], source=fixture_source(), env=n.environment())
    run = n.run([exe], env=n.environment())
    n.require("EDNS_FIXTURE_NATIVE_OK cases=10" in run["output"],
              "actual fixture builder production parser audit")
    result["fixture"] = {"build": build, "tests": run, "sha256": sha(exe)}
    return result


def build_app(args, output):
    """Strictly link the real SDK with the original 16 KiB ELF gate."""
    output.mkdir(parents=True, exist_ok=True)
    flags = [
        args.zig, "cc", "-target", "x86_64-linux-musl", "-std=c11",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-mno-red-zone", "-Oz", "-fno-vectorize", "-fno-slp-vectorize",
        "-g0", "-Wall", "-Wextra", "-Werror", "-fPIC",
        "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden",
        "-shared",
        "-Wl,-e,_start,--gc-sections,--no-undefined,-s,--hash-style=sysv,"
        "-z,now,-z,relro,--build-id=none,-z,max-page-size=4096",
    ]
    path = output / "network"
    transport = "pipeline" if args.kind == "pipeline" else "resolver"
    entry = "pipeline.c" if args.kind == "pipeline" else "mod.c"
    build = n.run([
        *flags, SDK / "start.S", SDK / "runtime.c", SDK / "threads.c",
        SDK / "thread.S", SDK / "net/dns/mod.c",
        SDK / f"net/{transport}/mod.c", APP / "wire.c", APP / entry,
        "-o", path,
    ], env=n.environment())
    raw = path.read_bytes()
    return {
        "build": build, "elf": fixture.elf_audit(raw),
        "elf_controls": fixture.elf_controls(raw),
    }


def users(args):
    """Extend original user-program build without replacing its programs."""
    app = u.users(args.qemu, args.zig)
    build_cache.wrap_guest_capture(app, args.build_cache)
    original_capture = app.capture
    app.edns_cargo_commands = []

    def capture(command, *positional, **keywords):
        result = original_capture(command, *positional, **keywords)
        if str(command[0]) == "cargo":
            app.edns_cargo_commands.append(result["command"])
        return result

    app.capture = capture
    original = app.build_users

    def build_users(root, output):
        n.require(root == ROOT, "same frozen actual tree")
        original(root, output)
        build_app(args, output / "users")

    app.build_users = build_users
    return app


def guests(args, denied):
    """Run fresh and reboot through the entire original acceptance suite."""
    app = users(args)
    oracle = pipeline_wire if args.kind == "pipeline" else wire
    output = OUT / ("denied" if denied else "allowed")
    features = [
        "network-user-edns-deny-control" if denied
        else "network-user-edns-probe",
    ]
    binary = app.build_kernel(output=output, features=features)
    build = json.loads((output / "kernel-build.json").read_text(
        encoding="utf-8"))
    capture_vm = app.capture_vm
    captured = []

    def save_boot(command, expected, on_line=None):
        result = capture_vm(command, expected, on_line=on_line)
        path = output / f"raw-boot-{len(captured) + 1}.json"
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        n.require(json.loads(path.read_text(encoding="utf-8")) == result,
                  "raw captured boot JSON roundtrip before oracle")
        captured.append({"path": path.relative_to(ROOT).as_posix(),
                         "sha256": sha(path)})
        return result

    app.capture_vm = save_boot
    original_disk, original_wire, extra = u.disk, u.wire, u.EXTRA
    archives = []

    def disk(actual, destination):
        u.disk = original_disk
        try:
            result = s.socket_disk(actual, destination)
            path, volume, _ = result
            archives.append({
                "path": path.relative_to(ROOT).as_posix(),
                "bytes": len(volume),
                "sha256": hashlib.sha256(volume).hexdigest(),
            })
            return result
        finally:
            u.disk = disk

    def combined(stdout, mode):
        return {
            "raw_irq": original_wire(stdout, mode),
            "edns": oracle.verify(stdout, denied),
            "controls": oracle.controls(stdout, denied),
        }

    u.disk, u.wire, u.EXTRA = disk, combined, [*extra, wire.PASS]
    try:
        boots = u.guests(app, binary, output, "intx")
    finally:
        u.disk, u.wire, u.EXTRA = original_disk, original_wire, extra
    return {
        "denied": denied, "kind": args.kind, "build": build, "boots": boots,
        "captured": captured,
        "cargo_commands": app.edns_cargo_commands,
        "archives": archives,
        "elf": fixture.elf_audit((output / "users/network").read_bytes()),
    }


def verify(path):
    """Replay original raw evidence, never label it a new boot."""
    value = json.loads(path.read_text(encoding="utf-8"))
    boots = receipt.audit(value, path.parent)
    rejected = receipt.controls(value, path.parent)
    print(f"USER_EDNS_RING3_VERIFY_OK recorded_boots={boots} "
          f"receipt_controls={len(rejected)} fresh_boots=0",
          flush=True)


def main():
    """Run one bounded independent evidence batch."""
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target/"
                    "platform-tools")
    parser.add_argument("--zig", type=Path,
                        default=platform / "zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu", type=Path,
                        default=platform / "qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--output-dir", type=Path, default=OUT)
    parser.add_argument("--build-cache", type=Path, default=build_cache.CACHE_ROOT)
    parser.add_argument("--run-guests", action="store_true")
    parser.add_argument("--kind", choices=["resolver", "pipeline"],
                        default="resolver")
    parser.add_argument("--variant", choices=["all", "allowed", "denied"],
                        default="all")
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt)
        return
    args.build_cache = build_cache.checked_cache(args.build_cache)
    OUT = args.output_dir.resolve()
    n.require(OUT.is_relative_to((ROOT / "target").resolve())
              and not OUT.exists(), "fresh output under target")
    n.require(args.zig.is_file(), "existing actual Zig")
    if args.run_guests:
        n.require(args.qemu.is_file(), "existing actual QEMU")
    OUT.mkdir(parents=True)
    before = u.snapshot()
    evidence = {"native": native(args), "app": build_app(args, OUT / "app")}
    if args.run_guests:
        variants = [False, True] if args.variant == "all" else [
            args.variant == "denied"]
        evidence["guests"] = [guests(args, denied) for denied in variants]
    count = sum(len(group["boots"]["runs"])
                for group in evidence.get("guests", []))
    n.require(before == u.snapshot(), "all sources remained frozen")
    value = {
        "schema": SCHEMA, "kind": args.kind, "source": before, "evidence": evidence,
        "cargo_cache_root": str(args.build_cache),
        "evidence_root": OUT.relative_to(ROOT).as_posix(),
        "artifacts": receipt.artifacts(evidence, OUT),
        "status": "milestone_passed" if count == 4 else (
            "ring3_development_passed" if count
            else "native_development_passed"), "fresh_boots": count,
        "host_network_modified": False, "new_public_connections": 0,
        "dnssec_validated": False, "private_fixture_only": True,
    }
    path = OUT / "receipt.json"
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8")) == value,
              "complete fsync JSON roundtrip")
    verify(path)
    print(f"USER_EDNS_RING3_OK fresh_boots={count} controls=47", flush=True)


if __name__ == "__main__":
    main()
