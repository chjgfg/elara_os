"""Native Linux checks in an isolated VM, reusing the verified platform kit."""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
from acceptance import ROOT,OUTPUT,snapshot,save,capture,test,require,digest

def platform():
    spec=importlib.util.spec_from_file_location("elara_memory_platform",ROOT/"tools/linux_acceptance.py")
    kit=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kit)
    return kit

def build():
    kit=platform()
    before=snapshot()
    report={"source":before}
    report["clippy"]=capture(["cargo","clippy","--offline","--locked","--target",kit.TARGET,"--all-targets","--","-D","warnings"],env=kit.cross_env(guest_paths=False))
    command=["cargo","test","--offline","--locked","--target",kit.TARGET,"--lib","--no-run","--message-format=json-render-diagnostics"]
    print("LINUX_BUILD",subprocess.list2cmdline(command),flush=True)
    child=subprocess.Popen(command,cwd=ROOT,env=kit.cross_env(),stdout=subprocess.PIPE,text=True,encoding="utf-8")
    artifacts={}
    for line in child.stdout:
        try:
            item=json.loads(line)
        except json.JSONDecodeError:
            print(line,end="",flush=True)
            continue
        if item.get("reason")=="compiler-message":
            print(item["message"].get("rendered",""),end="",flush=True)
        if item.get("reason")=="compiler-artifact" and item.get("executable") and item["target"]["name"]=="elara_os":
            path=Path(item["executable"])
            artifacts["elara_os"]={"path":path.relative_to(ROOT).as_posix(),"sha256":digest(path),"bytes":path.stat().st_size}
    require(child.wait()==0 and set(artifacts)=={"elara_os"},"missing Linux test ELF")
    for item in artifacts.values():
        require((ROOT/item["path"]).read_bytes()[:5]==bytes([127,69,76,70,2]),"invalid Linux ELF")
    require(before==snapshot(),"source changed while building Linux")
    report["artifacts"]=artifacts
    save(OUTPUT/"linux-build.json",report)

def execute(filters=("memory::", "task_runtime::")):
    kit=platform()
    before=snapshot()
    manifest=json.loads((OUTPUT/"linux-build.json").read_text(encoding="utf-8"))
    require(manifest["source"]==before,"stale Linux build")
    for item in manifest["artifacts"].values():
        require(digest(ROOT/item["path"])==item["sha256"],"Linux ELF changed")
    require(digest(kit.BASE)==kit.DOWNLOADS[-1][2],"base image changed")
    directory=OUTPUT/"linux-vm"
    directory.mkdir(parents=True,exist_ok=True)
    bundle=directory/"memory-binaries.tar.gz"
    with tarfile.open(bundle,"w:gz",compresslevel=1)as archive:
        for name,item in manifest["artifacts"].items():
            path=ROOT/item["path"]
            info=archive.gettarinfo(path,arcname="target/debug/"+name)
            info.mode=0o755
            with path.open("rb")as f:
                archive.addfile(info,f)
    vm=kit.VM(directory,resume=(directory/"system.qcow2").is_file())
    report={"source":before,"artifacts":manifest["artifacts"],"status":"running","results":[]}
    try:
        vm.start()
        vm.ssh(f"mkdir -p {kit.GUEST}")
        capture(["scp",*vm.ssh_options,"-P",str(vm.port),bundle,"ubuntu@127.0.0.1:"+kit.GUEST+"/memory-binaries.tar.gz"])
        vm.ssh(f"tar -xzf {kit.GUEST}/memory-binaries.tar.gz -C {kit.GUEST}")
        code="import pathlib,hashlib,json; p=pathlib.Path("+repr(kit.GUEST+"/target/debug/elara_os")+"); print(json.dumps({'elara_os':hashlib.sha256(p.read_bytes()).hexdigest()}))"
        attestation=capture(vm.ssh_args("python3 -c "+shlex.quote(code)))
        require(json.loads(attestation["stdout"])=={n:i["sha256"]for n,i in manifest["artifacts"].items()},"guest ELF differs")
        report["guest_artifact_sha256"]=json.loads(attestation["stdout"])
        for selected_filter in filters:
            result=test(vm.ssh_args(f"cd {kit.GUEST} && ./target/debug/elara_os "+shlex.quote(selected_filter)+" --test-threads=1 --nocapture"))
            report["results"].append(result)
            save(OUTPUT/"linux.json",report)
        require(before==snapshot(),"source changed during Linux execution")
        report.update(status="passed",passed=sum(r["passed"]for r in report["results"]),boot_ids=vm.boot_ids)
    except BaseException as error:
        report.update(status="failed",error=str(error),boot_ids=vm.boot_ids)
        raise
    finally:
        vm.shutdown()
        report["vm_exit"]=vm.process.returncode if vm.process is not None else None
        report["base_unchanged"]=digest(kit.BASE)==kit.DOWNLOADS[-1][2]
        save(OUTPUT/"linux.json",report)
    require(report["base_unchanged"] and report["vm_exit"]==0 and len(report["boot_ids"])==1,"Linux VM did not complete cleanly")
    print("MEMORY_LINUX_ACCEPTANCE_OK",report["passed"],flush=True)
