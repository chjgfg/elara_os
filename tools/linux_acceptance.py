"""Portable Linux acceptance on an isolated QEMU disk; never changes host settings.

Run with Python -u. Downloads, compiler caches, images and JSON receipts stay in
target/. The guest has no host-directory share or external network access.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "target/platform-tools"
TARGET = "x86_64-unknown-linux-gnu"
GUEST = "/home/ubuntu/elara"
DEBUG = ROOT / "target" / TARGET / "debug"
ZIG = TOOLS / "zig-x86_64-windows-0.14.1/zig.exe"
QEMU = TOOLS / "qemu-20260811"
BASE = TOOLS / "ubuntu-24.04-minimal-cloudimg-amd64.img"
BUILD = TOOLS / "linux-build.json"
HELPER = "filesystem::tests::domain_powercut::domain_vm_powercut_helper"
DOWNLOADS = [
    ("https://ziglang.org/download/0.14.1/zig-x86_64-windows-0.14.1.zip",
     "sha256", "554f5378228923ffd558eac35e21af020c73789d87afeabf4bfd16f2e6feed2c"),
    ("https://github.com/ip7z/7zip/releases/download/26.06/7zr.exe",
     "sha256", "e80db2dad715a6c5adabe292d31ed54e11f4e9b99ca349827b50573b175891bc"),
    ("https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe",
     "sha256", "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec"),
    ("https://qemu.weilnetz.de/w64/qemu-w64-setup-20260811.exe",
     "sha512", "5bcf9eed634e8575a37b74f445af41a2fe4106da512d0c30c368301d4c105037fdfab40a5287367a28a957624cddebbc8c07e16c88ab6634f554cdf3d16bf543"),
    ("https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261124/ubuntu-24.04-minimal-cloudimg-amd64.img",
     "sha256", "d80fe50055e780901549d0dfab203551d79e31cb0fa9ac2b4d45efa1e8a51052"),
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def source_hash():
    files = [p for folder in (ROOT / "src", ROOT / "tests") for p in folder.rglob("*.rs")]
    files += [ROOT / "Cargo.toml", ROOT / "Cargo.lock"]
    rows = [f"{p.relative_to(ROOT).as_posix()}:{p.stat().st_size}:{digest(p)}"
            for p in sorted(files, key=lambda p: p.relative_to(ROOT).as_posix())]
    return {"files": len(files), "sha256": hashlib.sha256("\n".join(rows).encode()).hexdigest()}


def save_json(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    require(json.loads(Path(path).read_text(encoding="utf-8")) == value, "JSON roundtrip")


def run(args, *, env=None, timeout=None, check=True):
    print("COMMAND", subprocess.list2cmdline([str(a) for a in args]), flush=True)
    start = time.monotonic()
    result = subprocess.run([str(a) for a in args], cwd=ROOT, env=env, timeout=timeout)
    print("COMMAND_EXIT", result.returncode, "seconds", round(time.monotonic() - start, 2), flush=True)
    if check:
        require(result.returncode == 0, f"command failed: {args[0]} ({result.returncode})")
    return result


def prepare():
    import urllib.request
    TOOLS.mkdir(parents=True, exist_ok=True)
    receipts = []
    for url, algorithm, expected in DOWNLOADS:
        path = TOOLS / url.rsplit("/", 1)[1]
        if not path.is_file() or digest(path, algorithm) != expected:
            print("DOWNLOAD", url, flush=True)
            with urllib.request.urlopen(url, timeout=60) as response, path.open("wb") as out:
                size, mark = 0, 0
                for chunk in iter(lambda: response.read(1024 * 1024), b""):
                    out.write(chunk)
                    size += len(chunk)
                    if size >= mark:
                        print("DOWNLOAD_BYTES", path.name, size, flush=True)
                        mark = size + 32 * 1024 * 1024
        require(digest(path, algorithm) == expected, f"digest mismatch: {path.name}")
        receipts.append(dict(url=url, algorithm=algorithm, digest=expected, bytes=path.stat().st_size))
        print("DOWNLOAD_VERIFIED", path.name, expected, flush=True)
    if not ZIG.is_file():
        with zipfile.ZipFile(TOOLS / DOWNLOADS[0][0].rsplit("/", 1)[1]) as archive:
            for item in archive.infolist():
                require((TOOLS / item.filename).resolve().is_relative_to(TOOLS.resolve()), "zip traversal")
            archive.extractall(TOOLS)
    seven = TOOLS / "7zip-26.06/7z.exe"
    if not seven.is_file():
        run([TOOLS / "7zr.exe", "x", TOOLS / "7z2606-x64.exe", "-o" + str(seven.parent), "-y", "-bsp0", "-bso0"])
    if not (QEMU / "qemu-system-x86_64.exe").is_file():
        run([seven, "x", TOOLS / "qemu-w64-setup-20260811.exe", "-o" + str(QEMU), "-y", "-bsp0", "-bso0"])
    if not (TOOLS / "python/pycdlib").is_dir():
        run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-compile",
             "--target", TOOLS / "python", "pycdlib==1.14.0"])
    save_json(TOOLS / "linux-toolchain.json", receipts)


def cross_env(*, guest_paths=True):
    require(ZIG.is_file(), "run prepare first")
    cc, ar, wrapper = (TOOLS / name for name in ("linux-cc.cmd", "linux-ar.cmd", "linux-rustc.cmd"))
    cc.write_text(f'@echo off\n"{ZIG}" cc -target x86_64-linux-gnu.2.31 %*\n', encoding="utf-8")
    ar.write_text(f'@echo off\n"{ZIG}" ar %*\n', encoding="utf-8")
    wrapper.write_text(f'@echo off\n"{sys.executable}" -X utf8 "{Path(__file__).resolve()}" rustc-wrapper %*\n', encoding="utf-8")
    env = os.environ.copy()
    env.update({"CC_x86_64_unknown_linux_gnu": str(cc), "AR_x86_64_unknown_linux_gnu": str(ar),
                "CRATE_CC_NO_DEFAULTS": "1", "CFLAGS_x86_64_unknown_linux_gnu": "-fPIC",
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": str(cc),
                "CARGO_INCREMENTAL": "0",
                "ZIG_LOCAL_CACHE_DIR": str(TOOLS / "zig-cache"),
                "ZIG_GLOBAL_CACHE_DIR": str(TOOLS / "zig-global-cache")})
    if guest_paths:
        env["RUSTC_WRAPPER"] = str(wrapper)
    return env


def rustc_wrapper(args):
    env = os.environ.copy()
    if env.get("CARGO_PKG_NAME") == "elara-os" and TARGET in args:
        env["CARGO_MANIFEST_DIR"] = GUEST
        env["CARGO_BIN_EXE_elara-host"] = GUEST + "/target/debug/elara-host"
    return subprocess.run(args, env=env).returncode


def cross_check():
    run(["cargo", "clippy", "--offline", "--locked", "--target", TARGET, "--all-targets", "--", "-D", "warnings"], env=cross_env(guest_paths=False))


def build():
    before = source_hash()
    env = cross_env()
    run(["cargo", "test", "--offline", "--locked", "--target", TARGET, "--lib", "--no-run"], env=env)
    run(["cargo", "test", "--offline", "--locked", "--target", TARGET, "--test", "domain_network_cli",
         "--test", "sealed_shared_cli", "--no-run"], env=env)
    artifacts = {"elara-host": DEBUG / "elara-host"}
    for prefix in ("elara_os", "domain_network_cli", "sealed_shared_cli"):
        choices = []
        for path in (DEBUG / "deps").glob(prefix + "-*"):
            if path.is_file() and path.suffix == "":
                with path.open("rb") as file:
                    if file.read(4) == b"\x7fELF":
                        choices.append(path)
        require(bool(choices), f"missing ELF: {prefix}")
        artifacts[prefix] = max(choices, key=lambda p: p.stat().st_mtime_ns)
    require(before == source_hash(), "source changed during build")
    manifest = {"source": before, "guest_root": GUEST, "artifacts": {
        key: {"path": str(path), "sha256": digest(path), "bytes": path.stat().st_size}
        for key, path in artifacts.items()}}
    save_json(BUILD, manifest)
    print("LINUX_BUILD_OK", json.dumps(manifest), flush=True)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class VM:
    def __init__(self, directory, *, resume=False):
        self.directory = directory
        self.port = free_port()
        self.process = None
        self.console = None
        self.boots = 0
        self.boot_ids = []
        self.key = directory / "test_ed25519"
        self.ssh_options = ["-q", "-F", "NUL", "-i", str(self.key), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                            "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + str(directory / "known_hosts"),
                            "-o", "ConnectTimeout=10"]
        codes = list(QEMU.rglob("edk2-x86_64-code.fd"))
        variables = list(QEMU.rglob("edk2-i386-vars.fd"))
        require(len(codes) == len(variables) == 1, "missing or ambiguous UEFI firmware")
        self.code = codes[0]
        self.overlay = directory / "system.qcow2"
        if resume:
            for name in ("test_ed25519", "seed.iso", "vars.fd", "system.qcow2"):
                require((directory / name).is_file(), "incomplete VM fixture: " + name)
            print("VM_RESUME_BEFORE_TESTS", str(directory), flush=True)
            return
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "elara-acceptance", "-f", self.key])
        sys.path.insert(0, str(TOOLS / "python"))
        import pycdlib
        iso = pycdlib.PyCdlib()
        iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
        public = self.key.with_suffix(".pub").read_text(encoding="ascii").strip()
        user = ("#cloud-config\nusers: [default]\nssh_authorized_keys:\n  - " + public
                + "\nssh_pwauth: false\nssh_genkeytypes: [ed25519]\npackage_update: false\npackage_upgrade: false\n"
                + "write_files:\n  - path: /etc/default/grub.d/99-elara-console.cfg\n"
                + "    content: |\n      GRUB_CMDLINE_LINUX_DEFAULT=\"quiet loglevel=3\"\n"
                + "runcmd:\n  - [update-grub]\n")
        metadata = f"instance-id: elara-{directory.name}\nlocal-hostname: elara-acceptance\n"
        for name, content in (("user-data", user), ("meta-data", metadata)):
            data = content.encode()
            iso.add_fp(io.BytesIO(data), len(data), iso_path="/" + name.replace("-", "").upper() + ".;1",
                       rr_name=name, joliet_path="/" + name)
        iso.write(str(directory / "seed.iso"))
        iso.close()
        shutil.copyfile(variables[0], directory / "vars.fd")
        run([QEMU / "qemu-img.exe", "create", "-f", "qcow2", "-F", "qcow2", "-b", BASE, self.overlay, "6G"])

    def ssh_args(self, command):
        return ["ssh", *self.ssh_options, "-p", str(self.port), "ubuntu@127.0.0.1", command]

    def ssh(self, command, *, check=True, timeout=1800):
        return run(self.ssh_args(command), timeout=timeout, check=check)

    def start(self):
        require(self.process is None or self.process.poll() is not None, "VM already running")
        args = [QEMU / "qemu-system-x86_64.exe", "-machine", "q35", "-accel", "tcg,thread=multi", "-cpu", "max",
                "-smp", "2", "-m", "1536", "-display", "none", "-vga", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
                # Require the real cidata seed, not an empty DMI datasource.
                "-drive", f"if=pflash,format=raw,readonly=on,file={self.code}",
                "-drive", f"if=pflash,format=raw,file={self.directory / 'vars.fd'}",
                "-drive", f"if=virtio,format=qcow2,cache=writeback,file={self.overlay}",
                # The cloud kernel boots virtio disks; expose the readonly ISO
                # through that same verified transport instead of SATA CD-ROM.
                "-drive", f"if=virtio,format=raw,readonly=on,file={self.directory / 'seed.iso'}",
                "-netdev", f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{self.port}-:22",
                "-device", "virtio-net-pci,netdev=net0"]
        print("QEMU_START", subprocess.list2cmdline([str(a) for a in args]), flush=True)
        self.process = subprocess.Popen([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        text=True, errors="replace", creationflags=subprocess.CREATE_NO_WINDOW)
        process = self.process
        def console():
            for line in process.stdout:
                print("QEMU", line.rstrip(), flush=True)
        self.console = threading.Thread(target=console, daemon=True)
        self.console.start()
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            require(process.poll() is None, "QEMU exited before SSH readiness")
            try:
                attempt = subprocess.run(self.ssh_args("true"), timeout=min(60, max(1, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                print("LINUX_VM_WAIT ssh_session_timeout", flush=True)
                continue
            if attempt.returncode == 0:
                self.boots += 1
                print("LINUX_VM_READY", "boot", self.boots, flush=True)
                self.ssh("sudo -n cloud-init status --wait")
                self.ssh("test \"$(hostname)\" = elara-acceptance")
                self.ssh("uname -a")
                boot = subprocess.run(self.ssh_args("cat /proc/sys/kernel/random/boot_id"),
                                      stdout=subprocess.PIPE, text=True, timeout=20, check=True).stdout.strip()
                uuid.UUID(boot)
                require(boot not in self.boot_ids, "boot_id did not change across VM restart")
                self.boot_ids.append(boot)
                print("LINUX_BOOT_ID", boot, flush=True)
                return
            print("LINUX_VM_WAIT", "ssh_exit", attempt.returncode, flush=True)
            time.sleep(3)
        raise TimeoutError("Linux VM did not become ready")

    def power_cut(self):
        require(self.process is not None and self.process.poll() is None, "VM not running at cut")
        pid = self.process.pid
        self.process.kill()
        code = self.process.wait(timeout=30)
        self.console.join(timeout=10)
        print("VM_POWER_CUT", "pid", pid, "exit", code, flush=True)
        return {"pid": pid, "exit": code}

    def shutdown(self):
        if self.process is not None and self.process.poll() is None:
            if not self.boots:
                print("VM_CLEANUP_BEFORE_READINESS", flush=True)
                self.power_cut()
                return
            try:
                self.ssh("sudo -n poweroff", check=False, timeout=20)
            except subprocess.TimeoutExpired:
                print("VM_CLEANUP_SSH_TIMEOUT", flush=True)
            try:
                self.process.wait(timeout=90)
                self.console.join(timeout=10)
            except subprocess.TimeoutExpired:
                print("VM_CLEANUP_FORCED", flush=True)
                self.power_cut()


def helper_command(action, directory, boundary=0, expect_new=False):
    values = {"ELARA_VM_ACTION": action, "ELARA_VM_DIRECTORY": directory,
              "ELARA_VM_BOUNDARY": str(boundary), "ELARA_VM_EXPECT_NEW": str(int(expect_new))}
    assignments = " ".join(k + "=" + shlex.quote(v) for k, v in values.items())
    return f"cd {GUEST} && env {assignments} ./target/debug/elara_os --ignored --exact {HELPER} --nocapture"


def powercuts(vm, count):
    cuts = []
    for boundary in range(1, count + 1):
        directory = f"{GUEST}/target/test-data/vm-cut-{boundary}"
        vm.ssh(helper_command("prepare", directory))
        args = vm.ssh_args(helper_command("write", directory, boundary))
        child = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        output = queue.Queue()
        def reader(child=child, output=output):
            for line in child.stdout:
                print("VM_WRITER", line.rstrip(), flush=True)
                output.put(line)
            output.put(None)
        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        deadline = time.monotonic() + 120
        marker = None
        try:
            while time.monotonic() < deadline:
                line = output.get(timeout=max(0.1, deadline - time.monotonic()))
                require(line is not None, "writer exited without cut barrier")
                if line.startswith(f"VM_CUT_READY boundary={boundary} "):
                    marker = line.strip()
                    break
            require(marker is not None and child.poll() is None, "no live writer at cut")
            boot_before = vm.boot_ids[-1]
            cut = vm.power_cut()
            child.wait(timeout=30)
            thread.join(timeout=10)
            require(not thread.is_alive(), "writer output did not close after VM power cut")
            cut.update(boundary=boundary, marker=marker, ssh_exit=child.returncode)
            require(child.returncode != 0, "SSH incorrectly acknowledged an unreturned commit")
            vm.start()
            cut.update(boot_before=boot_before, boot_after=vm.boot_ids[-1])
            vm.ssh(helper_command("verify", directory, expect_new=boundary == count))
            cuts.append(cut)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    return cuts


def execute_vm(with_cuts, resume=None):
    manifest = json.loads(BUILD.read_text(encoding="utf-8"))
    require(manifest["source"] == source_hash(), "build is stale; run build")
    for item in manifest["artifacts"].values():
        require(digest(item["path"]) == item["sha256"], "ELF artifact changed")
    require(digest(BASE) == DOWNLOADS[-1][2], "Ubuntu base changed")
    if resume is None:
        directory = ROOT / "target/test-data" / ("linux-vm-" + uuid.uuid4().hex)
        directory.mkdir(parents=True, exist_ok=False)
    else:
        directory = Path(resume).resolve()
        require(directory.parent == (ROOT / "target/test-data").resolve(), "resume outside VM fixtures")
        previous = json.loads((directory / "receipt.json").read_text(encoding="utf-8"))
        require(previous["status"] == "failed" and previous["boots"] == 0,
                "resume is only allowed before any tests or confirmed boot")
        require(previous["source"] == manifest["source"] and previous["artifacts"] == manifest["artifacts"],
                "resume build mismatch")
        save_json(directory / ("failed-boot-" + uuid.uuid4().hex + ".json"), previous)
    bundle = directory / "binaries.tar"
    with tarfile.open(bundle, "w") as archive:
        for key, item in manifest["artifacts"].items():
            info = archive.gettarinfo(item["path"], arcname="target/debug/" + key)
            info.mode = 0o755
            with open(item["path"], "rb") as file:
                archive.addfile(info, file)
    vm = VM(directory, resume=resume is not None)
    report = {"source": manifest["source"], "artifacts": manifest["artifacts"], "scope": "Linux VM; not host physical power loss",
              "runner_sha256": digest(__file__), "status": "running", "powercuts": []}
    try:
        vm.start()
        vm.ssh(f"mkdir -p {GUEST}")
        run(["scp", *vm.ssh_options, "-P", str(vm.port), str(bundle), "ubuntu@127.0.0.1:" + GUEST + "/binaries.tar"])
        vm.ssh(f"tar -xf {GUEST}/binaries.tar -C {GUEST}")
        vm.ssh("python3 -c " + shlex.quote("import os,platform; print('LINUX_NATIVE',platform.uname()); print('BOOT_ID',open('/proc/sys/kernel/random/boot_id').read().strip())"))
        for group in ("secure_domain", "network_fs", "domain_faults", "sealed_shared", "ownership"):
            vm.ssh(f"cd {GUEST} && ./target/debug/elara_os filesystem::tests::{group}:: --test-threads=1 --nocapture")
        for name in ("domain_network_cli", "sealed_shared_cli"):
            vm.ssh(f"cd {GUEST} && ./target/debug/{name} --test-threads=1 --nocapture")
        if with_cuts:
            control = GUEST + "/target/test-data/vm-cut-control"
            vm.ssh(helper_command("prepare", control))
            vm.ssh(helper_command("write", control))
            vm.ssh(helper_command("verify", control, expect_new=True))
            report["powercuts"] = powercuts(vm, 6)
        require(manifest["source"] == source_hash(), "source changed during VM tests")
        report["status"] = "passed"
    except BaseException as error:
        report["status"] = "failed"
        report["error"] = repr(error)
        raise
    finally:
        try:
            vm.shutdown()
        finally:
            report["boots"] = vm.boots
            report["boot_ids"] = vm.boot_ids
            report["base_unchanged"] = digest(BASE) == DOWNLOADS[-1][2]
            save_json(directory / "receipt.json", report)
            print("LINUX_VM_RECEIPT", str(directory / "receipt.json"), report["status"], flush=True)
    require(report["base_unchanged"], "base image modified")
    print("LINUX_VM_ACCEPTANCE_OK", flush=True)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "rustc-wrapper":
        return rustc_wrapper(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check", "build", "run", "verify"))
    parser.add_argument("--powercuts", action="store_true", help="kill/reboot only the runner's isolated QEMU")
    parser.add_argument("--resume", type=Path, help="reuse a failed fixture only if no boot/tests were confirmed")
    args = parser.parse_args()
    require(args.resume is None or args.action == "run", "--resume requires run")
    os.chdir(ROOT)
    if args.action in ("prepare", "verify"):
        prepare()
    if args.action in ("check", "verify"):
        cross_check()
    if args.action in ("build", "verify"):
        build()
    if args.action in ("run", "verify"):
        execute_vm(args.powercuts, args.resume)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
