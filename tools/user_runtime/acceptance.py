"""Unified userspace acceptance. All transient builds and VM disks stay in target/."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/user-runtime"
OUTPUT.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location("memory_acceptance",ROOT/"tools/memory/acceptance.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
capture,save,require,digest,test = base.capture,base.save,base.require,base.digest,base.test
QEMU,ZIG = base.QEMU,base.ZIG
KERNEL = ROOT/"src/user_runtime/baremetal"
SCENARIOS = ["unified_boot_pool","static_elf_stack","ring3_syscalls","parent_wait_exit","wx_nx_supervisor_guard_iopl_ud","irq_gpr_fx_isolation","usercopy_capability_gate","offcpu_full_reclaim","noncanonical_stack_isolation"]
FILTERS = ["user_runtime::","memory::","task_runtime::"]

def snapshot():
    paths = [p for name in ["src","tests","tools"] for p in (ROOT/name).rglob("*") if p.is_file() and p.suffix in [".rs",".S",".ld",".toml",".lock",".py"]]
    paths += [ROOT/"Cargo.toml",ROOT/"Cargo.lock"]
    files = [{"path":p.relative_to(ROOT).as_posix(),"bytes":p.stat().st_size,"sha256":digest(p)} for p in sorted(set(paths))]
    return {"count":len(files),"sha256":hashlib.sha256("\n".join(f"{p['path']}:{p['bytes']}:{p['sha256']}" for p in files).encode()).hexdigest(),"files":files}

def policy():
    before=snapshot()
    binary=OUTPUT/"policy-tests.exe"
    build=capture(["rustc","--edition","2021","-D","warnings","--test",ROOT/"src/user_runtime/harness.rs","-o",binary])
    no_std=capture(["rustc","--edition","2021","-D","warnings","--crate-type","lib",ROOT/"src/user_runtime/harness.rs","-o",OUTPUT/"libuser.rlib"])
    result=test([binary,"--test-threads=1","--nocapture"])
    require(snapshot()==before,"source changed")
    save(OUTPUT/"policy.json",{"source":before,"build":build,"no_std":no_std,"result":result})

def windows():
    before=snapshot()
    result={"source":before,"clippy":capture(["cargo","clippy","--offline","--locked","--all-targets","--","-D","warnings"]),"results":[]}
    for filt in FILTERS:
        result["results"].append(test(["cargo","test","--offline","--locked","--lib",filt,"--","--test-threads=1","--nocapture"]))
    result["build"]=capture(["cargo","build","--offline","--locked"])
    require(snapshot()==before,"source changed")
    save(OUTPUT/"windows.json",result)

def build_kernel(candidate=None):
    before=snapshot()
    root=ROOT if candidate is None else candidate
    output=OUTPUT if candidate is None else candidate
    env=os.environ.copy()
    env["CARGO_INCREMENTAL"]="0"
    app=root/"src/user_runtime/apps"
    env["RUSTFLAGS"]="-C relocation-model=static -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T"+(app/"link.ld").as_posix()
    common=["--offline","--locked","--manifest-path",app/"Cargo.toml","--release","--target","x86_64-unknown-none","--target-dir",output/"app"]
    capture(["cargo","build",*common],env=env)
    elf=output/"app/x86_64-unknown-none/release/elara-user-fixture"
    capture(["cargo","clippy",*common,"--","-D","warnings"],env=env)
    env["ELARA_USER_ELF"]=str(elf)
    env["RUSTFLAGS"]="-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T"+(root/"src/memory/baremetal/link.ld").as_posix()
    common=["--offline","--locked","--manifest-path",root/"src/user_runtime/baremetal/Cargo.toml","--release","--target","x86_64-unknown-none","--target-dir",output/"kernel"]
    build=capture(["cargo","build",*common],env=env)
    clippy=capture(["cargo","clippy",*common,"--","-D","warnings"],env=env)
    binary=output/"kernel.bin"
    capture([ZIG,"objcopy","-O","binary",output/"kernel/x86_64-unknown-none/release/elara-user-kernel",binary])
    raw=binary.read_bytes();at=raw[:8192].find(struct.pack("<I",0x1badb002))
    require(at>=0 and sum(struct.unpack_from("<III",raw,at))&0xffffffff==0,"bad Multiboot")
    if candidate is None:
        # Cargo.lock is generated on the initial build; subsequent acceptance is locked.
        source=snapshot()
        save(OUTPUT/"kernel-build.json",{"source":source,"build":build,"clippy":clippy,"app_sha256":digest(elf),"artifact":{"path":binary.relative_to(ROOT).as_posix(),"sha256":digest(binary)}})
    else: require(snapshot()==before,"candidate changed production")
    if candidate is not None:
        save(output/"kernel-build.json",{"build":build,"clippy":clippy,"app_sha256":digest(elf),"kernel_sha256":digest(binary)})
    return binary

def baremetal(candidate=None,failure=None):
    before=snapshot()
    if candidate is None:
        manifest=json.loads((OUTPUT/"kernel-build.json").read_text(encoding="utf-8"))
        require(manifest["source"]==before,"stale kernel source")
        binary=ROOT/manifest["artifact"]["path"]
        require(digest(binary)==manifest["artifact"]["sha256"],"stale kernel artifact")
    else: binary=candidate
    disk=binary.parent/"swap.raw"
    with disk.open("wb")as f:f.truncate(16*1024*1024)
    result=capture([QEMU,"-machine","pc","-accel","tcg","-cpu","max","-smp","2","-m","64M",
        "-object","memory-backend-ram,id=mem0,size=32M","-object","memory-backend-ram,id=mem1,size=32M",
        "-numa","node,nodeid=0,cpus=0,memdev=mem0","-numa","node,nodeid=1,cpus=1,memdev=mem1","-numa","dist,src=0,dst=1,val=21",
        "-drive",f"file={disk},format=raw,if=ide,index=0,cache=writeback","-display","none","-serial","stdio","-monitor","none","-no-reboot","-net","none",
        "-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-kernel",binary],expected=35 if failure else 33,timeout=180)
    if failure:require(failure in result["stdout"],"hardware negative missed assertion")
    else:
        require(re.findall(r"^PASS (\S+)",result["stdout"],re.M)==SCENARIOS,"hardware scenarios mismatch")
        require("USER_ACCEPTANCE_OK"in result["stdout"] and "FAIL"not in result["stdout"],"hardware incomplete")
        require(snapshot()==before,"source changed")
        save(OUTPUT/"baremetal.json",{"source":before,"result":result,"scenarios":SCENARIOS,"image_sha256":digest(binary)})
    return result

def linux(phase):
    spec=importlib.util.spec_from_file_location("user_linux",ROOT/"tools/memory/linux.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    m.OUTPUT=OUTPUT;m.snapshot=snapshot
    m.build() if phase=="linux-build" else m.execute(filters=FILTERS)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("phase",choices=["policy","windows","build-kernel","baremetal","linux-build","linux","negative","report"]);a=p.parse_args()
    if a.phase in ["policy","windows","build-kernel","baremetal"]:globals()[a.phase.replace("-","_")]()
    elif a.phase.startswith("linux"):linux(a.phase)
    elif a.phase=="negative":
        import negative
        negative.execute()
    else:
        import report
        report.execute()
