"""Native Linux runtime regression on an isolated VM using the existing platform kit."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import time

from acceptance import ROOT, OUTPUT, snapshot, save, run, require, digest, capture, test_groups


def platform():
    spec = importlib.util.spec_from_file_location("elara_platform", ROOT / "tools/linux_acceptance.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check():
    kit = platform()
    before = snapshot()
    result = capture(["cargo", "clippy", "--offline", "--locked", "--target", kit.TARGET, "--all-targets", "--", "-D", "warnings"],
        env=kit.cross_env(guest_paths=False), timeout=1800)
    require(before == snapshot(), "source changed during Linux Clippy")
    save(OUTPUT / "linux-check.json", {"source": before, "result": result})


def build():
    kit = platform()
    before = snapshot()
    targets = ["task_runtime", "task_lifecycle_cli", "script_language", "execution_cli"]
    args = ["cargo", "test", "--offline", "--locked", "--target", kit.TARGET, "--lib"]
    for target in targets:
        args += ["--test", target]
    args += ["--no-run", "--message-format=json-render-diagnostics"]
    print("LINUX_RUNTIME_BUILD", subprocess.list2cmdline(args), flush=True)
    child = subprocess.Popen(args, cwd=ROOT, env=kit.cross_env(), stdout=subprocess.PIPE, text=True, encoding="utf-8")
    artifacts = {}
    for line in child.stdout:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            print(line, end="", flush=True)
            continue
        if item.get("reason") == "compiler-message":
            print(item["message"].get("rendered", ""), end="", flush=True)
        if item.get("reason") == "compiler-artifact" and item.get("executable"):
            name = item["target"]["name"]
            if name in ["elara_os", "elara-host", *targets]:
                path = Path(item["executable"])
                if name != "elara-host" or not item["profile"]["test"]:
                    artifacts[name] = {"path": path.relative_to(ROOT).as_posix(), "bytes": path.stat().st_size, "sha256": digest(path)}
    require(child.wait() == 0, "Linux cross-build failed")
    require(set(artifacts) == {"elara_os", "elara-host", *targets}, "missing runtime ELF artifacts")
    for item in artifacts.values():
        require((ROOT / item["path"]).read_bytes()[:5] == bytes([127, 69, 76, 70, 2]), "invalid Linux ELF")
    require(snapshot() == before, "source changed while building Linux runtime")
    save(OUTPUT / "linux-build.json", {"source": before, "artifacts": artifacts})
    print("LINUX_RUNTIME_BUILD_OK", json.dumps(artifacts), flush=True)


def execute():
    kit = platform()
    manifest = json.loads((OUTPUT / "linux-build.json").read_text(encoding="utf-8"))
    before = snapshot()
    require(manifest["source"] == before, "stale Linux runtime build")
    for item in manifest["artifacts"].values():
        require(digest(ROOT / item["path"]) == item["sha256"], "changed Linux ELF")
    require(digest(kit.BASE) == kit.DOWNLOADS[-1][2], "Linux base image changed")
    directory = OUTPUT / "linux-vm"
    directory.mkdir(parents=True, exist_ok=True)
    bundle = directory / "runtime-binaries.tar.gz"
    with tarfile.open(bundle, "w:gz", compresslevel=1) as archive:
        for key, item in manifest["artifacts"].items():
            path = ROOT / item["path"]
            info = archive.gettarinfo(path, arcname="target/debug/" + key)
            info.mode = 0o755
            with path.open("rb") as file:
                archive.addfile(info, file)
    vm = kit.VM(directory, resume=(directory / "system.qcow2").is_file())
    commands = test_groups()
    report = {"source": before, "artifacts": manifest["artifacts"], "status": "running", "results": [],
              "scope": "Native x86-64 Linux guest; host prototype + shared policy; separate bare-metal receipt covers IRQ/device mechanisms"}
    try:
        vm.start()
        vm.ssh(f"mkdir -p {kit.GUEST}")
        run(["scp", *vm.ssh_options, "-P", str(vm.port), bundle, "ubuntu@127.0.0.1:" + kit.GUEST + "/runtime-binaries.tar.gz"])
        vm.ssh(f"tar -xzf {kit.GUEST}/runtime-binaries.tar.gz -C {kit.GUEST}")
        code = "import pathlib,hashlib,json; root=pathlib.Path(" + repr(kit.GUEST) + "); names=" + repr(list(manifest["artifacts"])) + "; print(json.dumps({n:hashlib.sha256((root/'target/debug'/n).read_bytes()).hexdigest() for n in names}))"
        attestation = capture(vm.ssh_args("python3 -c " + shlex.quote(code)), timeout=120)
        hashes = json.loads(attestation["stdout"])
        require(hashes == {name: item["sha256"] for name, item in manifest["artifacts"].items()}, "guest ELF hash mismatch")
        report["guest_artifact_sha256"] = hashes
        for target, args in commands:
            command = f"cd {kit.GUEST} && ./target/debug/{target} " + " ".join(shlex.quote(a) for a in [*args, "--test-threads=1", "--nocapture"])
            print("LINUX_TEST", target, args, flush=True)
            start = time.monotonic()
            execution = capture(vm.ssh_args(command), timeout=1800)
            output = execution["stdout"]
            code = execution["exit_code"]
            names = re.findall(r"^test (\S+) \.\.\.", output, re.MULTILINE)
            summary = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", output)
            require(code == 0 and len(summary) == 1, "Linux test did not finish successfully")
            passed, failed, ignored = map(int, summary[0])
            require(passed > 0 and failed == 0 and ignored == 0 and len(names) == passed, "Linux test coverage mismatch")
            report["results"].append({"target": target, "filter": args, "exit_code": code, "passed": passed, "failed": failed, "ignored": ignored,
                                      "test_names": names, "seconds": round(time.monotonic() - start, 3), "stdout": output})
            save(OUTPUT / "linux-latest.json", report)
        identities = [(r["target"], n) for r in report["results"] for n in r["test_names"]]
        require(len(identities) == len(set(identities)), "duplicate Linux test names")
        require(before == snapshot(), "source changed during Linux VM acceptance")
        report.update(status="passed", passed=len(identities), failed=0, ignored=0, boot_ids=vm.boot_ids)
    except BaseException as error:
        report.update(status="failed", error=str(error), boot_ids=vm.boot_ids)
        raise
    finally:
        vm.shutdown()
        report["vm_exit"] = vm.process.returncode if vm.process is not None else None
        report["base_unchanged"] = digest(kit.BASE) == kit.DOWNLOADS[-1][2]
        save(OUTPUT / "linux-latest.json", report)
    require(report["base_unchanged"], "base image modified")
    print("LINUX_RUNTIME_ACCEPTANCE_OK", report["passed"], flush=True)
