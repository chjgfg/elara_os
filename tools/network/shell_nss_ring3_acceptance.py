"""Ring3 Shell NSS command acceptance using QEMU's isolated user backend.

This proves fixed VFS NSS configuration reaches real getent/curl processes. It
does not claim DHCP-published DNS integration or change Windows networking.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

sys.dont_write_bytecode = True
import shell_acceptance as sh
import user_net_cli_nss_acceptance as cli

ROOT = sh.ROOT
OUT = ROOT / "target/network-shell-nss-ring3"
SCHEMA = "elara.network-shell-nss-ring3.v1"
CONFIG = [
    ("etc/nsswitch.conf", b"hosts: files dns\n", 0o444),
    ("etc/hosts", b"203.0.113.9 local.elara\n", 0o444),
    ("etc/resolv.conf", b"nameserver 10.0.2.3\n", 0o444),
]
HOSTS = ["www.baidu.com", "www.youtube.com"]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def nss_cli_image(zig: Path, output: Path, *, tcp_port_profile=None) -> dict:
    """Strictly link the exact staged NSS production command and audit ELF."""
    previous = cli.OUT
    cli.OUT = output
    output.mkdir(parents=True, exist_ok=False)
    try:
        result = cli.freestanding(zig, ROOT / "src/user_runtime/sdk/runtime.c",
                                  tcp_port_profile=tcp_port_profile)
        built = output / "net-cli"
        destination = output / "net_cli"
        shutil.copyfile(built, destination)
        raw = destination.read_bytes()
        return {
            "build": result["build"],
            "artifact": destination.relative_to(ROOT).as_posix(),
            "bytes": len(raw),
            "sha256": digest(raw),
            "elf": cli.fixture.elf_audit(raw),
            "elf_controls": cli.fixture.elf_controls(raw),
            "runtime": cli.fixture.runtime_identity(ROOT / "src/user_runtime/sdk/runtime.c"),
            "http_worker": result["http_worker"],
        }
    finally:
        cli.OUT = previous


def install_users(a, zig: Path, image: Path, image_info: dict) -> None:
    """Preserve the original user fixture builder and add the one NET ELF."""
    original = a.build_users

    def build_users(root: Path, output: Path) -> None:
        original(root, output)
        destination = output / "users/net_cli"
        shutil.copyfile(image, destination)
        raw = destination.read_bytes()
        sh.n.require(digest(raw) == image_info["sha256"] and len(raw) == image_info["bytes"],
                     "same strictly linked NSS ELF enters the Ring3 image")
        a.nss_cli_image = image_info
        a.nss_cli_artifact = destination
        a.nss_build_output = output
        worker = image_info["http_worker"]
        worker_destination = output / "users/net_http"
        shutil.copyfile(ROOT / worker["artifact"], worker_destination)
        sh.n.require(cli.fixture.elf_audit(worker_destination.read_bytes()) == worker["elf"],
                     "same strictly linked HTTP worker enters the Ring3 image")
        a.nss_http_artifact = worker_destination

    a.build_users = build_users


def disk(a, output: Path) -> tuple[Path, dict]:
    """Add the exact fixed NSS files and multicall commands to the guest volume."""
    build_output = Path(getattr(a, "nss_build_output", output))
    base_path, old_volume, fixture = sh.u.disk(a, build_output)
    path = output / "shell-nss.raw"
    shutil.copyfile(base_path, path)
    cli_artifact = Path(getattr(a, "nss_cli_artifact", build_output / "users/net_cli"))
    sh.n.require(cli_artifact.is_file(), "built NSS CLI is available for the guest image")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(old_volume), mode="r") as original:
            existing = {member.name for member in original.getmembers()}
            for member in original.getmembers():
                source = original.extractfile(member) if member.isfile() else None
                archive.addfile(member, source)
        for command in ["getent", "curl"]:
            name = "bin/" + command
            sh.n.require(name not in existing, "NSS command path is new in the original volume: " + name)
            raw = cli_artifact.read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), 0o111, 0
            archive.addfile(info, io.BytesIO(raw))
        for command in ["compiler_memory", "compiler_memory_override"]:
            name = "bin/" + command
            sh.n.require(name not in existing, "compiler-memory command path is new in the original volume: " + name)
            raw = (build_output / "users" / command).read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), 0o111, 0
            archive.addfile(info, io.BytesIO(raw))
        name = "lib/net-http"
        sh.n.require(name not in existing, "HTTP worker path is new in the original volume")
        worker_artifact = Path(getattr(a, "nss_http_artifact", build_output / "users/net_http"))
        worker_bytes = worker_artifact.read_bytes()
        info = tarfile.TarInfo(name)
        info.size, info.mode, info.mtime = len(worker_bytes), 0o111, 0
        archive.addfile(info, io.BytesIO(worker_bytes))
        for name, raw, mode in CONFIG:
            sh.n.require(name not in existing, "fixed NSS configuration path is new: " + name)
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), mode, 0
            archive.addfile(info, io.BytesIO(raw))
    volume = stream.getvalue()
    sh.n.require(len(volume) <= 1024 * 1024, "original one-MiB boot archive limit")
    with path.open("r+b") as handle:
        handle.seek(1024 * 1024)
        handle.write(volume)
        handle.write(bytes(1024 * 1024 - len(volume)))
        handle.seek(-512, os.SEEK_END)
        handle.write(fixture)
    cli_bytes = cli_artifact.read_bytes()
    entries = {
        name: {"bytes": len(raw), "mode": mode, "sha256": digest(raw)}
        for name, raw, mode in CONFIG
    }
    entries.update({
        "bin/getent": {"bytes": len(cli_bytes), "mode": 0o111,
                          "sha256": digest(cli_bytes)},
        "bin/curl": {"bytes": len(cli_bytes), "mode": 0o111,
                       "sha256": digest(cli_bytes)},
        "lib/net-http": {"bytes": len(worker_bytes), "mode": 0o111,
                         "sha256": digest(worker_bytes)},
    })
    return path, {"bytes": len(volume), "sha256": digest(volume), "entries": entries,
                  "fixture_sha256": digest(fixture)}


def commands(host: str) -> list[str]:
    return [
        "echo NET_SHELL_GETENT_BEGIN", "/bin/getent hosts " + host, "status",
        "echo NET_SHELL_GETENT_END", "echo NET_SHELL_REJECT_BEGIN",
        "/bin/curl https://" + host + "/", "status", "echo NET_SHELL_REJECT_END",
        "echo NET_SHELL_CURL_BEGIN", "/bin/curl -i http://" + host + "/robots.txt",
        "status", "echo NET_SHELL_CURL_END",
    ]


def qemu_args(a, binary: Path, path: Path) -> list[str | Path]:
    return [
        a.QEMU, "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "20M",
        "-object", "memory-backend-ram,id=mem0,size=10M", "-object", "memory-backend-ram,id=mem1,size=10M",
        "-numa", "node,nodeid=0,cpus=0,memdev=mem0", "-numa", "node,nodeid=1,cpus=1,memdev=mem1",
        "-numa", "dist,src=0,dst=1,val=21",
        "-drive", f"file={path},format=raw,if=none,id=asyncblock,cache=writeback",
        "-device", "virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4",
        "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-nic", "none",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", binary,
        "-netdev", "user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off",
        "-device", "virtio-net-pci,disable-legacy=on,netdev=external,mac=02:00:00:00:00:01,addr=5",
    ]


def boot(a, binary: Path, output: Path, host: str, denied: bool) -> dict:
    path, volume = disk(a, output)
    before = sh.u.snapshot()
    previous = a.UART_COMMANDS
    a.UART_COMMANDS = commands(host) + previous
    try:
        result = a.capture_vm(qemu_args(a, binary, path), 33)
    finally:
        a.UART_COMMANDS = previous
    raw = result["stdout"]
    sh.n.require(sh.u.snapshot() == before, "source stays unchanged during the actual guest boot")
    sh.n.require("EXTERNAL_DMA_RECLAIM pages=3" in raw and "USER_ACCEPTANCE_OK" in raw,
                 "complete original Ring3 Shell, network and DMA lifecycle")
    sh.n.require(re.search(r"(?m)^2$", sh.shell_wire.segment(raw, "REJECT"))
                 and "HTTP only; HTTPS/TLS is unavailable." in raw,
                 "HTTPS remains explicitly rejected before network access")
    reject = sh.shell_wire.segment(raw, "REJECT")
    sh.n.require(not re.search(r"EXTERNAL_NIC_(TX|RX) hex=", reject),
                 "unsupported HTTPS emits no NIC traffic")
    if denied:
        sh.n.require("SHELL_NETWORK_GRANT denied" in raw and "EXTERNAL_NIC_" not in raw,
                     "denied image emits no network frames")
        for name in ["GETENT", "CURL"]:
            part = sh.shell_wire.segment(raw, name)
            sh.n.require("net: dns error=10\n" in part and re.search(r"(?m)^1$", part),
                         "real NSS command reports permission failure: " + name)
        scope = {"network_grant": "denied", "frames": 0}
        oracle = None
    else:
        sh.n.require("PASS ring3_shell_getent_curl_inherited_network" in raw,
                     "real Shell network grant and inherited command path")
        oracle = sh.shell_wire.verify(raw, host)
        controls = sh.shell_wire.controls(raw, host)
        sh.n.require(len(controls) == 5, "all independent wire oracle mutations are rejected")
        scope = {"network_grant": "explicit udp53/tcp80", "frames": oracle["frames"]}
    with path.open("rb") as handle:
        handle.seek(1024 * 1024)
        archive_bytes = handle.read(volume["bytes"])
        sh.n.require(digest(archive_bytes) == volume["sha256"], "exact immutable NSS boot volume")
        handle.seek(-512, os.SEEK_END)
        sh.n.require(digest(handle.read(512)) == volume["fixture_sha256"], "original async block fixture preserved")
    return {"host": host, "denied": denied, "result": result, "volume": volume,
            "scope": scope, "wire": oracle}


def validate(value: dict) -> None:
    sh.n.require(value["schema"] == SCHEMA and value["source"] == sh.u.snapshot(),
                 "exact current source closure")
    sh.n.require(value["host_network_configuration_changes"] is False
                 and value["backend"] == "qemu-user" and value["dhcp_dns_integrated"] is False
                 and value["tls_verified"] is False, "precise fixed-NSS evidence scope")
    image = value["nss_cli_image"]
    binary = (ROOT / image["artifact"]).resolve()
    sh.n.require(binary.is_relative_to((ROOT / "target").resolve())
                 and binary.stat().st_size == image["bytes"]
                 and digest(binary.read_bytes()) == image["sha256"]
                 and cli.fixture.elf_audit(binary.read_bytes()) == image["elf"]
                 and cli.fixture.elf_controls(binary.read_bytes()) == image["elf_controls"],
                 "exact production NSS CLI ELF")
    sh.n.require(image["runtime"] == cli.fixture.runtime_identity(
                     ROOT / "src/user_runtime/sdk/runtime.c"),
                 "exact shared SDK runtime inputs")
    worker = image["http_worker"]
    worker_path = (ROOT / worker["artifact"]).resolve()
    sh.n.require(worker_path.is_relative_to((ROOT / "target").resolve())
                 and worker["build"]["exit"] == 0
                 and cli.fixture.elf_audit(worker_path.read_bytes()) == worker["elf"]
                 and cli.fixture.elf_controls(worker_path.read_bytes()) == worker["elf_controls"]
                 and worker["runtime"] == image["runtime"], "exact shared HTTP helper ELF and runtime")
    native_path = (ROOT / value["native_receipt"]).resolve()
    sh.n.require(native_path.is_relative_to((ROOT / "target").resolve())
                 and native_path.is_file()
                 and digest(native_path.read_bytes()) == value["native_receipt_sha256"],
                 "exact referenced current-source NSS native receipt")
    native = sh.n.run([sys.executable, "-X", "utf8", "-B", "-u",
                       ROOT / "tools/network/user_net_cli_nss_acceptance.py",
                       "--verify-receipt", native_path], env=sh.n.environment())
    sh.n.require("USER_NET_CLI_NSS_RECEIPT_OK cases=300" in native["output"],
                 "referenced NSS native receipt independently replays")
    boots = value["boots"]
    sh.n.require({(item["host"], item["denied"]) for item in boots}
                 == {(host, denied) for host in HOSTS for denied in [False, True]},
                 "both requested domains in allowed and denied real guest images")
    for item in boots:
        result = item["result"]
        output = result["stdout"]
        build = item["build"]
        sh.n.require(build["source"] == value["source"]
                     and build["features"] == [
                         "network-shell-denied-control" if item["denied"]
                         else "network-shell-probe"]
                     and build["build"]["exit_code"] == 0
                     and build["clippy"]["exit_code"] == 0,
                     "actual frozen-source strict kernel build and intended feature")
        artifact = build["artifact"]
        kernel = (ROOT / artifact["path"]).resolve()
        sh.n.require(kernel.is_relative_to((ROOT / "target").resolve())
                     and digest(kernel.read_bytes()) == artifact["sha256"],
                     "exact kernel artifact used for the recorded build")
        sh.n.require(result["exit_code"] == 33 and "USER_ACCEPTANCE_OK" in output
                     and "FAIL " not in output, "full actual Ring3 boot")
        sh.n.require(item["volume"]["entries"] == value["config_entries"],
                     "same exact CLI and fixed configuration permissions")
        if item["denied"]:
            sh.n.require(item["scope"] == {"network_grant": "denied", "frames": 0}
                         and "EXTERNAL_NIC_" not in output, "denied path emits zero NIC frames")
        else:
            sh.n.require(item["wire"] == sh.shell_wire.verify(output, item["host"]),
                         "independent DNS/HTTP wire and command stdout replay")
    sh.n.require(value["fresh_boots"] == 4 and value["status"] == "ring3_development_passed",
                 "exact four actual allowed/denied domain boots")


def main() -> None:
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    tools = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser.add_argument("--zig", type=Path, default=tools / "zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu", type=Path, default=tools / "qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--output-dir", type=Path, default=OUT)
    parser.add_argument("--native-receipt", type=Path, default=ROOT / "target/network-user-cli-nss-ring3-r2/native.json")
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    OUT = args.output_dir.resolve()
    if args.verify_receipt:
        value = json.loads(args.verify_receipt.read_text(encoding="utf-8"))
        validate(value)
        print("SHELL_NSS_RING3_RECEIPT_OK boots=4 fresh_boots=0 sha256=" + digest(args.verify_receipt.read_bytes()), flush=True)
        return
    sh.n.require(args.zig.is_file() and args.qemu.is_file(), "existing local Zig and QEMU tools")
    sh.n.require(not OUT.exists() and OUT.is_relative_to((ROOT / "target").resolve()),
                 "fresh receipt and build output under target/")
    sh.n.require(args.native_receipt.is_file(), "actual NSS native receipt exists")
    verify = sh.n.run([sys.executable, "-X", "utf8", "-B", "-u",
                       ROOT / "tools/network/user_net_cli_nss_acceptance.py",
                       "--verify-receipt", args.native_receipt], env=sh.n.environment())
    sh.n.require("USER_NET_CLI_NSS_RECEIPT_OK cases=300" in verify["output"],
                 "same-source NSS native acceptance independently verifies")
    OUT.mkdir(parents=True)
    output = OUT / "production"
    (output / "users").mkdir(parents=True)
    source = sh.u.snapshot()
    image = nss_cli_image(args.zig, OUT / "cli-link")
    raw_image = ROOT / image["artifact"]
    boots = []
    for denied in [False, True]:
        group = output / ("denied" if denied else "allowed")
        group.mkdir(parents=True)
        a = sh.users(args.qemu, args.zig)
        install_users(a, args.zig, raw_image, image)
        feature = "network-shell-denied-control" if denied else "network-shell-probe"
        binary = a.build_kernel(output=group, features=[feature])
        build = json.loads((group / "kernel-build.json").read_text(encoding="utf-8"))
        sh.n.require(build["source"] == source and build["build"]["exit_code"] == build["clippy"]["exit_code"] == 0,
                     "strict kernel build from frozen NSS source")
        for host in HOSTS:
            boot_dir = group / host
            boot_dir.mkdir(parents=True)
            item = boot(a, binary, boot_dir, host, denied)
            item["build"] = build
            boots.append(item)
    value = {
        "schema": SCHEMA, "status": "ring3_development_passed", "source": source,
        "backend": "qemu-user", "host_network_configuration_changes": False,
        "dhcp_dns_integrated": False, "tls_verified": False,
        "fresh_boots": len(boots), "nss_cli_image": image,
        "config_entries": {**{name: {"bytes": len(raw), "mode": mode, "sha256": digest(raw)}
                                   for name, raw, mode in CONFIG},
                             **{"bin/" + name: {"bytes": image["bytes"], "mode": 0o111,
                                                  "sha256": image["sha256"]}
                                for name in ["getent", "curl"]},
                             "lib/net-http": {"bytes": image["http_worker"]["elf"]["bytes"],
                                               "mode": 0o111,
                                               "sha256": image["http_worker"]["elf"]["sha256"]}},
        "native_receipt": args.native_receipt.relative_to(ROOT).as_posix(),
        "native_receipt_sha256": digest(args.native_receipt.read_bytes()),
        "boots": boots,
    }
    sh.n.require(sh.u.snapshot() == source, "all production inputs remain frozen after four real boots")
    validate(value)
    receipt = OUT / "ring3.json"
    with receipt.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    sh.n.require(json.loads(receipt.read_text(encoding="utf-8")) == value,
                 "complete durable Ring3 receipt JSON roundtrip")
    print("SHELL_NSS_RING3_ACCEPTANCE_OK boots=4 sites=baidu,youtube dhcp_dns_integrated=false", flush=True)


if __name__ == "__main__":
    main()
