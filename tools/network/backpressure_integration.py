"""Integrate external TX preflight wait with full shared and DHCP regressions.

One designated failing kernel precedes one successful slow-response kernel;
two complete selected-DHCP boots exercise the current configuration path.
Only private QEMU user/guestfwd and loopback UART/server sockets are used.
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
import external_backpressure_acceptance as back
import nss_selected_integration as selected

s, n, ROOT = selected.s, selected.n, selected.ROOT
SCHEMA = "elara.network-backpressure-integration.v1"
RECEIPT = ROOT / "docs/network-backpressure-acceptance-2026-12-03.json"
PRIOR = "docs/network-nss-selected-acceptance-2026-12-03.json"
SCOPE = "external TX preflight wait/retry with original limits, costs and deadlines"
COMPONENT_NAMES = {"cli", "selected_native", "edns", "backpressure", "selected"}
NSS = "src/user_runtime/sdk/net/nss/mod.c"
NSS_BASE = "aafa1730a7bd3a39ddd0d764049ccdf7946a7388"
NOT_VERIFIED = ["successful slow HTTP body", "public origin access", "TLS/HTTPS",
                "DHCP interactive CLI integration", "complete network subsystem"]


def capacity_command(cli_value, source, destination):
    command = cli_value["evidence"]["freestanding"]["build"]["command"].copy()
    n.require(command.count(str(ROOT / NSS)) == 1 and command.count("-o") == 1,
              "one actual complete CLI source and output")
    command[command.index(str(ROOT / NSS))] = str(source)
    command[command.index("-o") + 1] = str(destination)
    return command


def audit_capacity(value, cli_value, out):
    item = value["capacity_control"]
    directory = out / "capacity-control"
    old = directory / "net/nss/mod.c"
    binary = directory / "net-cli-original"
    n.require(old.read_bytes() == back.nss.cli.git_bytes(NSS_BASE, NSS),
              "actual preceding NSS resolver storage layout")
    for name in ["net/net.h", "elara.h"]:
        n.require((directory / name).read_bytes() ==
                  (ROOT / "src/user_runtime/sdk" / name).read_bytes(),
                  "unchanged original NSS header " + name)
    n.require(item["build"]["exit"] == 0 and item["build"]["command"] ==
              capacity_command(cli_value, old, binary), "only NSS layout differs at strict link")
    raw = binary.read_bytes()
    n.require(item["bytes"] == len(raw) > 16384 and
              item["sha256"] == back.digest(raw), "original complete CLI exceeds original capacity")
    try:
        back.nss.cli.fixture.elf_audit(raw)
    except AssertionError as error:
        n.require(str(error) == item["rejected"] == "unchanged 16KiB LE ELF64 gate",
                  "designated original capacity failure")
    else:
        raise AssertionError("original layout unexpectedly passed unchanged ELF gate")


def audit_backpressure(value):
    """Add complete original guest and exact executable/archive gates."""
    back.validate(value)
    app = back.sh.users(Path("unused-qemu"), Path("unused-zig"))
    expected = app.SCENARIOS.copy()
    expected.insert(expected.index("smp_ring3_preemption_migration_reclaim") + 1, s.u.ASYNC)
    expected.insert(expected.index("interactive_user_shell_uart_cat_spawn_exec"),
                    "ring3_shell_getent_curl_inherited_network")
    image = value["image"]
    actual_image = ROOT / image["artifact"]
    raw_image = actual_image.read_bytes()
    n.require(image["build"]["exit"] == 0
              and back.digest(raw_image) == image["sha256"]
              and len(raw_image) == image["bytes"] <= 16384
              and back.nss.cli.fixture.elf_audit(raw_image) == image["elf"],
              "strict actual bounded fixed-NSS executable")
    fixed = {"etc/nsswitch.conf": (b"hosts: files dns\n", 0o444),
             "etc/hosts": (b"10.0.2.100 www.baidu.com\n", 0o444),
             "etc/resolv.conf": (b"nameserver 10.0.2.3\n", 0o444),
             "bin/getent": (raw_image, 0o111), "bin/curl": (raw_image, 0o111)}
    for boot in value["boots"]:
        result, command = boot["result"], boot["result"]["command"]
        text = result["stdout"]
        out = (ROOT / boot["disk"]).parent
        observed = json.loads((out / "observed.json").read_text(encoding="utf-8"))
        n.require(observed == {"result": result, "server": boot["server"],
                  "errors": [], "volume": boot["volume"]},
                  "complete immediate raw backpressure observation")
        stages = [boot["build"]["build"], boot["build"]["clippy"]]
        n.require(all(stage["command"].count("--features") == 1
                      and stage["command"][stage["command"].index("--features") + 1]
                      == "network-shell-probe" for stage in stages)
                  and command.count("-netdev") == 1
                  and command[command.index("-smp") + 1] == "2"
                  and command[command.index("-nic") + 1] == "none",
                  "original feature, explicit NIC and dual-core guest")
        n.require(result["uart_controls"] == ([] if boot["control"] else
                  list(range(len(app.UART_EVENTS))))
                  and result["uart_commands"] == (back.COMMANDS[:2] if boot["control"]
                  else back.COMMANDS + app.UART_COMMANDS),
                  "exact failed command boundary or complete original UART commands")
        with (ROOT / boot["disk"]).open("rb") as stream:
            stream.seek(1024 * 1024)
            volume = stream.read(boot["volume"]["bytes"])
        with tarfile.open(fileobj=io.BytesIO(volume), mode="r:") as archive:
            names = archive.getnames()
            n.require(len(names) == len(set(names)), "unique actual boot entries")
            for name, (body, mode) in fixed.items():
                member = archive.getmember(name)
                n.require(member.isfile() and member.mode == mode
                          and archive.extractfile(member).read() == body,
                          "exact actual fixed-NSS entry " + name)
        if boot["control"]:
            n.require("EXTERNAL_NETWORK_TX Err(Network(SentHistoryFull))" in text
                      and "USER_ACCEPTANCE_OK" not in text,
                      "removed production wait reaches designated panic")
            continue
        n.require(re.findall(r"^PASS (\S+)", text, re.M) == expected
                  and not app.kernel_failed(text), "complete original successful guest scenarios")
        for marker in ["DEVICE_ASYNC_SUBMITTED 2", "DEVICE_ASYNC_COMPLETED 2 irq=",
                       "CONTEXT_MODE xsave-avx", "DATA_CREATED", "EXTERNAL_DMA_RECLAIM pages=3"]:
            n.require(marker in text, "original positive guest gate " + marker)


def audit(value, path):
    n.require(value["schema"] == SCHEMA and value["status"] == "milestone_passed",
              "completed bounded backpressure integration")
    n.require(value["source"] == s.u.snapshot()
              and value["historical_receipts"] == selected.history(path),
              "current exact source and immutable formal history")
    n.require(value["scope"] == SCOPE and value["not_verified"] == NOT_VERIFIED
              and value["successful_full_guest_boots"] == 3
              and value["designated_failure_guest_boots"] == 1
              and value["fresh_guest_boots"] == 4
              and value["public_origin_access_proven"] is False
              and value["host_network_configuration_changes"] == 0
              and value["host_socket_scope"] == "QEMU private user/guestfwd and loopback UART/server",
              "precise successful, failing and host scope")
    shared = value["shared"]
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", shared["listing"]["output"], re.M)
    prior = json.loads((ROOT / PRIOR).read_text(encoding="utf-8"))
    n.require(names == shared["identities"] and len(names) == len(set(names))
              and set(names) == set(prior["shared"]["identities"]),
              "all preceding shared identities retained exactly")
    n.require(shared["listing"]["exit"] == shared["run"]["exit"] == 0
              and re.search(rf"test result: ok\. {len(names)} passed; 0 failed; 0 ignored;",
                            shared["run"]["output"]), "complete actual shared harness")
    for stage in ["formatting", "test_build", "no_std", "clippy"]:
        n.require(value[stage]["exit"] == 0, "strict shared stage " + stage)
    n.require(set(value["components"]) == set(value["commands"]) == COMPONENT_NAMES
              and all(c["exit"] == 0 for c in value["commands"].values()),
              "complete actual component commands")
    out = (ROOT / value["output_dir"]).resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve()), "owned integration output")
    for name, item in value["components"].items():
        component, content = selected.read_reference(item)
        n.require(component.parent == out / name, "exact component location " + name)
        if name == "backpressure":
            audit_backpressure(content)
        elif name == "selected":
            selected.audit_selected(content, component.parent)
        elif name == "selected_native":
            selected.audit_native(content, component.parent)
        elif name == "cli":
            back.nss.cli.verify(component)
            audit_capacity(value, content, out)
        else:
            selected.edns.verify(component)
    n.require(value["artifacts"] and selected.artifacts(out) == value["artifacts"],
              "all immutable actual kernels, disks, native executables and raw observations")


def controls(value, path):
    changes = [
        ("status", lambda d: d.update(status="development_passed")),
        ("source", lambda d: d["source"].update(sha256="0" * 64)),
        ("history", lambda d: d["historical_receipts"].pop(PRIOR)),
        ("scope", lambda d: d.update(scope="successful unlimited HTTP")),
        ("successful-boots", lambda d: d.update(successful_full_guest_boots=4)),
        ("failure-boots", lambda d: d.update(designated_failure_guest_boots=0)),
        ("boot-total", lambda d: d.update(fresh_guest_boots=3)),
        ("host-config", lambda d: d.update(host_network_configuration_changes=1)),
        ("host-sockets", lambda d: d.update(host_socket_scope="no host sockets")),
        ("public-origin", lambda d: d.update(public_origin_access_proven=True)),
        ("limits", lambda d: d["not_verified"].remove("successful slow HTTP body")),
        ("missing-component", lambda d: d["components"].pop("selected")),
        ("missing-cli", lambda d: d["components"].pop("cli")),
        ("missing-selected-native", lambda d: d["components"].pop("selected_native")),
        ("missing-edns", lambda d: d["components"].pop("edns")),
        ("capacity-rejection", lambda d: d["capacity_control"].update(rejected="unrelated failure")),
        ("component-hash", lambda d: d["components"]["backpressure"].update(sha256="0" * 64)),
        ("command-failure", lambda d: d["commands"]["backpressure"].update(exit=1)),
        ("shared-identity", lambda d: d["shared"]["identities"].pop()),
        ("strict-build", lambda d: d["no_std"].update(exit=101)),
        ("artifact", lambda d: d["artifacts"].pop(next(iter(d["artifacts"])))),
    ]
    result = []
    for name, change in changes:
        altered = copy.deepcopy(value)
        change(altered)
        n.require(altered != value, "actual receipt mutation " + name)
        try:
            audit(altered, path)
        except AssertionError as error:
            result.append({"name": name, "rejected": str(error)})
        else:
            raise AssertionError("accepted falsified backpressure receipt " + name)
    return result


def verify(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    audit(value, path)
    n.require(value["receipt_controls"] == controls(value, path), "replayed receipt controls")
    print(f"BACKPRESSURE_INTEGRATION_VERIFIED shared={len(value['shared']['identities'])} "
          "successful_boots=3 failure_boots=1 fresh_boots=0 public_origin=false", flush=True)


def main():
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "target/network-backpressure-mainline-r1")
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--cargo-cache", type=Path)
    parser.add_argument("--zig", type=Path, default=platform / "zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu", type=Path, default=platform / "qemu-20260811/qemu-system-x86_64.exe")
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve())
        return
    out, receipt = args.output_dir.resolve(), args.receipt.resolve()
    n.require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists()
              and not receipt.exists() and args.zig.is_file() and args.qemu.is_file(),
              "fresh output, formal receipt and existing tools")
    cache = args.cargo_cache.resolve() if args.cargo_cache else out / "cargo"
    n.require(cache.is_relative_to((ROOT / "target").resolve()), "owned Cargo build cache")
    out.mkdir(parents=True)
    value = {"schema": SCHEMA, "status": "milestone_passed", "source": s.u.snapshot(),
             "historical_receipts": selected.history(receipt), "scope": SCOPE,
             "not_verified": NOT_VERIFIED, "successful_full_guest_boots": 3,
             "designated_failure_guest_boots": 1, "fresh_guest_boots": 4,
             "public_origin_access_proven": False, "host_network_configuration_changes": 0,
             "host_socket_scope": "QEMU private user/guestfwd and loopback UART/server",
             "output_dir": out.relative_to(ROOT).as_posix(), "commands": {}, "components": {}}
    selected.rx.save(out / "source-freeze.json", value["source"])
    value["formatting"] = n.run(["rustfmt", "--edition", "2021", "--check", "--config",
        "skip_children=true", ROOT / "src/network_runtime/tests.rs", ROOT / back.PUMP], env=n.environment())
    env = dict(n.environment(), CARGO_TARGET_DIR=str(cache))
    native_stages = [
        ("cli", "user_net_cli_nss_acceptance.py", "--output-dir", []),
        ("selected_native", "user_nss_selected_acceptance.py", "--out-dir",
         ["--application", "--separate-objects"]),
        ("edns", "user_nss_edns_acceptance.py", "--output-dir", []),
    ]
    for name, script, flag, extra in native_stages:
        value["commands"][name] = n.run([sys.executable, "-X", "utf8", "-B", "-u",
            ROOT / "tools/network" / script, flag, out / name, "--zig", args.zig, *extra],
            env=env, timeout=1800)
        value["components"][name] = selected.reference(out / name / "native.json")
        n.require(s.u.snapshot() == value["source"], "same source after native " + name)
        if name == "cli":
            directory = out / "capacity-control"
            source = directory / "net/nss/mod.c"
            source.parent.mkdir(parents=True)
            source.write_bytes(back.nss.cli.git_bytes(NSS_BASE, NSS))
            for header in ["net/net.h", "elara.h"]:
                (directory / header).write_bytes(
                    (ROOT / "src/user_runtime/sdk" / header).read_bytes())
            binary = directory / "net-cli-original"
            cli_value = json.loads((out / name / "native.json").read_text(encoding="utf-8"))
            build = n.run(capacity_command(cli_value, source, binary), env=env)
            raw = binary.read_bytes()
            value["capacity_control"] = {"build": build, "bytes": len(raw),
                "sha256": back.digest(raw), "rejected": "unchanged 16KiB LE ELF64 gate"}
            audit_capacity(value, cli_value, out)
            print("NSS_ORIGINAL_LAYOUT_REJECTED bytes=" + str(len(raw)), flush=True)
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
                            env=env, timeout=1800)
    stages = [("backpressure", "external_backpressure_acceptance.py", "--output-dir", "receipt.json"),
              ("selected", "user_nss_selected_ring3_acceptance.py", "--out-dir", "acceptance.json")]
    for name, script, flag, filename in stages:
        value["commands"][name] = n.run([sys.executable, "-X", "utf8", "-B", "-u",
            ROOT / "tools/network" / script, flag, out / name, "--zig", args.zig,
            "--qemu", args.qemu], env=env, timeout=3600)
        value["components"][name] = selected.reference(out / name / filename)
        n.require(s.u.snapshot() == value["source"], "same source after component " + name)
    value["artifacts"] = selected.artifacts(out)
    audit(value, receipt)
    value["receipt_controls"] = controls(value, receipt)
    selected.rx.save(receipt, value)
    verify(receipt)
    print(f"BACKPRESSURE_INTEGRATION_OK shared={len(names)} successful_boots=3 "
          "failure_boots=1 windows_network_changes=0", flush=True)


if __name__ == "__main__":
    main()
