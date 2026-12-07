"""Independent current-source, executable, archive and raw-boot audit."""
from __future__ import annotations

import ast
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

import user_dns_edns_resolver_acceptance as resolver
import user_dns_edns_pipeline_acceptance as pipeline
import user_edns_ring3_wire as wire
import user_edns_pipeline_ring3_wire as pipe_wire
import build_cache

n, u, ROOT = resolver.old.n, resolver.old.u, resolver.old.ROOT
fixture = resolver.fixture


def sha(data):
    """Hash original bytes."""
    return hashlib.sha256(data).hexdigest()


def inside(name):
    """Resolve evidence only under this tree's existing target directory."""
    path = (ROOT / name).resolve()
    n.require(path.is_relative_to((ROOT / "target").resolve())
              and path.is_file(), "existing bounded actual artifact")
    return path


def artifacts(evidence, parent):
    """Bind every actually executed native image plus real guest images."""
    paths = set()

    def visit(value):
        if isinstance(value, dict):
            command = value.get("command", [])
            if command:
                path = Path(command[0]).resolve()
                if path.is_relative_to((ROOT / "target").resolve()):
                    n.require(path.is_file(), "actual executed binary exists")
                    paths.add(path)
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(evidence["native"])
    paths.add(inside(parent / "app/network"))
    for group in evidence.get("guests", []):
        kernel = inside(group["build"]["artifact"]["path"])
        paths.add(kernel)
        paths.add(inside(kernel.parent / "users/network"))
    return {path.relative_to(ROOT).as_posix(): {
        "bytes": path.stat().st_size, "sha256": sha(path.read_bytes()),
    } for path in sorted(paths)}


def scenarios():
    """Read the original literal scenario set, never trust a receipt list."""
    tree = ast.parse((ROOT / "tools/user_runtime/acceptance.py").read_text(
        encoding="utf-8"))
    found = [node for node in tree.body if isinstance(node, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == "SCENARIOS"
                     for t in node.targets)]
    n.require(len(found) == 1, "one original scenario authority")
    expected = ast.literal_eval(found[0].value)
    index = expected.index("smp_ring3_preemption_migration_reclaim") + 1
    expected.insert(index, u.ASYNC)
    return expected


def audit_native(evidence):
    """Require all executed production models and 47 compiled controls."""
    resolver.require_run(evidence["resolver"], resolver.MARK)
    resolver.require_run(evidence["pipeline"], pipeline.MARK)
    resolver.require_run(evidence["fixture"],
                         "EDNS_FIXTURE_NATIVE_OK cases=10 assertions=72")
    reg = evidence["regressions"]
    legacy = reg["legacy"]
    for entry, marker in [
        (reg["parser"], resolver.parser.MARK),
        (legacy["native"], "USER_DNS_PIPE_NATIVE_OK cases=78"),
        (legacy["oneshot"], "USER_DNS_NATIVE_OK cases=20"),
        (legacy["oneshot"]["legacy"], "NET_NATIVE_TESTS_OK groups=5"),
        (reg["fixture"], "DNS_PIPE_FIXTURE_NATIVE_OK cases=26"),
        (reg["fixture"]["server_lifecycle"],
         "DNS_PIPE_SERVER_NATIVE_OK scenarios=4 checks=502"),
    ]:
        resolver.require_run(entry, marker)
    groups = [
        (evidence["controls"], 15),
        (evidence["pipeline_controls"], 12),
        (reg["parser_controls"], 10), (legacy["controls"], 8),
        ([reg["fixture"]["server_lifecycle_control"],
          reg["diagnostic_control"]], 2),
    ]
    for controls, count in groups:
        n.require(len(controls) == count
                  and len({row["name"] for row in controls}) == count,
                  "all named original production controls")
        for item in controls:
            n.require(item["build"]["exit"] == 0
                      and item["tests"]["exit"] == 1
                      and item["guard"] in item["tests"]["output"],
                      "compiled designated production assertion")


def audit_archive(group):
    """Check the exact booted archive and unique installed network ELF."""
    n.require(len(group["archives"]) == 1, "one original boot archive")
    archive = group["archives"][0]
    disk = inside(archive["path"])
    n.require(0 < archive["bytes"] <= 1024 * 1024,
              "original one-MiB archive limit")
    with disk.open("rb") as stream:
        stream.seek(1024 * 1024)
        volume = stream.read(archive["bytes"])
    n.require(sha(volume) == archive["sha256"]
              == group["boots"]["boot_volume_sha256"],
              "same original read-only boot archive")
    with tarfile.open(fileobj=io.BytesIO(volume), mode="r:") as tar:
        entries = [m for m in tar.getmembers() if m.name == "bin/network"]
        n.require(len(entries) == 1 and entries[0].mode == 0o111,
                  "one explicitly installed executable network program")
        raw = tar.extractfile(entries[0]).read()
    app = inside(disk.parent / "users/network")
    n.require(raw == app.read_bytes()
              and fixture.elf_audit(raw) == group["elf"],
              "archive actually contains the strictly audited program")


def audit_boot(group, index, run):
    """Validate original captured console, full PASS set and closed NICs."""
    captured = group["captured"][index]
    path = inside(captured["path"])
    n.require(sha(path.read_bytes()) == captured["sha256"],
              "unchanged separately captured raw boot")
    raw = json.loads(path.read_text(encoding="utf-8"))
    n.require(raw == {k: v for k, v in run.items()
                      if k != "independent_wire"}, "original raw boot equality")
    n.require(run["exit_code"] == 33, "real QEMU successful exit")
    command = run["command"]
    netdevs = [command[i + 1] for i, word in enumerate(command)
               if word == "-netdev"]
    n.require(netdevs == ["hubport,id=n0,hubid=0", "hubport,id=n1,hubid=0"]
              and command[command.index("-nic") + 1] == "none",
              "closed private hub; loopback UART is a console")
    stdout = run["stdout"]
    extras = [*u.EXTRA, wire.PASS]
    passes = re.findall(r"^PASS (\S+)$", stdout, re.M)
    n.require([p for p in passes if p not in extras] == scenarios()
              and all(passes.count(p) == 1 for p in extras),
              "complete unchanged original Ring3 scenario identities")
    n.require(("DATA_CREATED" if index == 0 else "DATA_RETAINED") in stdout
              and "DEVICE_ASYNC_SUBMITTED 2" in stdout
              and "DEVICE_ASYNC_COMPLETED 2 irq=" in stdout
              and "CONTEXT_MODE xsave-avx" in stdout,
              "fresh/reboot original storage, block IRQ and SMP context")
    oracle = pipe_wire if group["kind"] == "pipeline" else wire
    n.require(u.wire(stdout, "intx") == run["independent_wire"]["raw_irq"]
              and oracle.verify(stdout, group["denied"])
              == run["independent_wire"]["edns"]
              and oracle.controls(stdout, group["denied"])
              == run["independent_wire"]["controls"],
              "independent replay of actual wire and necessary trace guards")


def audit(value, parent):
    """Audit all layers without running a compiler, app or VM."""
    evidence_root = (ROOT / value["evidence_root"]).resolve()
    n.require(evidence_root.is_relative_to((ROOT / "target").resolve())
              and evidence_root.is_dir(), "evidence stays in this worktree target")
    n.require(value["schema"] == "elara.network-user-edns-ring3.v1"
              and value["source"] == u.snapshot(), "same full source")
    n.require(Path(value["cargo_cache_root"]).resolve()
              == build_cache.checked_cache(build_cache.CACHE_ROOT),
              "only the existing D-drive shared Cargo cache")
    n.require(value["kind"] in ["resolver", "pipeline"], "explicit API")
    evidence = value["evidence"]
    audit_native(evidence["native"])
    n.require(value["artifacts"] == artifacts(evidence, evidence_root),
              "exact actual executed binary and guest image identities")
    raw = inside(evidence_root / "app/network").read_bytes()
    app = evidence["app"]
    n.require(app["build"]["exit"] == 0
              and app["elf"] == fixture.elf_audit(raw)
              and app["elf_controls"] == fixture.elf_controls(raw),
              "strict original loader, W^X and no-undefined gates")
    groups = evidence.get("guests", [])
    n.require(len(groups) in [0, 1, 2], "bounded variant count")
    if len(groups) == 2:
        n.require([g["denied"] for g in groups] == [False, True],
                  "separate real allowed and refused variants")
    for group in groups:
        n.require(group["kind"] == value["kind"]
                  and type(group["denied"]) is bool, "exact guest variant")
        build = group["build"]
        features = ["network-user-edns-deny-control" if group["denied"]
                    else "network-user-edns-probe"]
        n.require(build["source"] == value["source"]
                  and build["features"] == features
                  and build["build"]["exit_code"] == 0
                  and build["clippy"]["exit_code"] == 0,
                  "same frozen kernel and strict compile/clippy")
        cargo_commands = group["cargo_commands"]
        n.require(len(cargo_commands) >= 5, "all original Cargo cache commands recorded")
        components = set()
        for command in cargo_commands:
            n.require(command[0] == "cargo" and "--target-dir" in command,
                      "explicit Cargo target directory recorded")
            target = Path(command[command.index("--target-dir") + 1]).resolve()
            n.require(target.parent == build_cache.checked_cache(build_cache.CACHE_ROOT)
                      and target.name in build_cache.FINAL_NAMES,
                      "Cargo target redirected into the existing D-drive cache")
            components.add(target.name)
        n.require(components == set(build_cache.FINAL_NAMES),
                  "app, kernel and shell-contract cache partitions used")
        n.require(sha(inside(build["artifact"]["path"]).read_bytes())
                  == build["artifact"]["sha256"]
                  == group["boots"]["kernel_sha256"], "actual kernel bytes")
        n.require(len(group["boots"]["runs"]) == 2
                  and len(group["captured"]) == 2, "fresh plus reboot")
        audit_archive(group)
        for index, run in enumerate(group["boots"]["runs"]):
            audit_boot(group, index, run)
    count = 2 * len(groups)
    status = "milestone_passed" if count == 4 else (
        "ring3_development_passed" if count else "native_development_passed")
    n.require(value["fresh_boots"] == count and value["status"] == status,
              "exact new boot count and evidence grade")
    n.require(value["host_network_modified"] is False
              and value["new_public_connections"] == 0
              and value["dnssec_validated"] is False
              and value["private_fixture_only"] is True,
              "precise private fixture scope; DO/AD are not DNSSEC")
    return count


def controls(value, parent):
    """Require mutated receipts to fail without editing any file."""
    mutations = {}
    for name, key, changed in [
        ("boot-census", "fresh_boots", -1),
        ("grade", "status", "complete_network"),
        ("host", "host_network_modified", True),
        ("public", "new_public_connections", 1),
        ("dnssec", "dnssec_validated", True),
        ("private", "private_fixture_only", False),
    ]:
        candidate = deepcopy(value)
        candidate[key] = changed
        mutations[name] = candidate
    candidate = deepcopy(value)
    candidate["source"]["sha256"] = "0" * 64
    mutations["source"] = candidate
    candidate = deepcopy(value)
    candidate["artifacts"] = {}
    mutations["artifact"] = candidate
    candidate = deepcopy(value)
    candidate["evidence"]["native"]["controls"] = []
    mutations["production-controls"] = candidate
    rejected = []
    for name, candidate in mutations.items():
        try:
            audit(candidate, parent)
        except (AssertionError, KeyError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError("ineffective receipt guard " + name)
    return rejected
