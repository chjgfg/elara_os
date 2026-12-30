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
import io
import tarfile
import subprocess
import threading
import time
import socket
sys.dont_write_bytecode = True
os.environ["CARGO_INCREMENTAL"]="0"
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/user-runtime"
OUTPUT.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location("memory_acceptance",ROOT/"tools/memory/acceptance.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
trust_spec = importlib.util.spec_from_file_location("boot_trust", ROOT/"tools/user_runtime/boot_trust.py")
boot_trust = importlib.util.module_from_spec(trust_spec)
trust_spec.loader.exec_module(boot_trust)
capture,save,require,digest,test = base.capture,base.save,base.require,base.digest,base.test
QEMU,ZIG = base.QEMU,base.ZIG
KERNEL = ROOT/"src/user_runtime/baremetal"
SCENARIOS = ["unified_boot_pool","static_elf_stack","ring3_syscalls","parent_wait_exit","wx_nx_supervisor_guard_iopl_ud","irq_gpr_fx_isolation","usercopy_capability_gate","offcpu_full_reclaim","noncanonical_stack_isolation","disk_path_spawn_wait_exec","smp_ring3_preemption_migration_reclaim","dynamic_pie_dependencies_relocations_relro_tls","interpreter_phdr_auxv_entry_exec_fork_tls_relro","sdk_allocator_user_threads_interrupt_restart","durable_data_volume","kernel_threads_shared_vm_irq_tls_group_reclaim","multithread_exec_offcpu_commit_tid_budget_cloexec","ring3_physical_exhaustion_oom_stop_offcpu_retry","interactive_user_shell_uart_cat_spawn_exec"]
FILTERS = ["user_runtime::","memory::","task_runtime::"]
UART_COMMANDS = ['echo "hello shell"','cat /home/input','cat /missing','put /data/shell "hello data"','append /data/shell again','cat /data/shell','run /bin/linked','exec /bin/linked']
UART_EVENTS = []

def kernel_failed(output):
    return re.search(r"^FAIL(?:\s|$)", output, re.M) is not None

def snapshot():
    paths = []
    for directory in ["src", "tests", "tools"]:
        for parent, directories, names in os.walk(ROOT / directory, topdown=True):
            directories[:] = [name for name in directories if name != "target"]
            paths.extend(Path(parent) / name for name in names
                         if Path(name).suffix in [".rs", ".S", ".c", ".h", ".ld", ".toml", ".lock", ".py"]
                         and (Path(parent) / name).is_file())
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
    result["host_regressions"]=[]
    for suite in ["fd_cli","execution_cli","task_runtime"]:
        result["host_regressions"].append(test(["cargo","test","--offline","--locked","--test",suite,"--","--test-threads=1","--nocapture"]))
    result["build"]=capture(["cargo","build","--offline","--locked"])
    require(snapshot()==before,"source changed")
    save(OUTPUT/"windows.json",result)

def build_kernel(candidate=None, *, output=None, features=()):
    before=snapshot()
    root=ROOT if candidate is None else candidate
    output=output if output is not None else (OUTPUT if candidate is None else candidate)
    build_users(root,output)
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
    if any(feature in ("authenticated-time", "network-authenticated-time") for feature in features):
        # The dependency documents this backend override. Kernel verification
        # uses scalar arithmetic and does not select AVX code at runtime.
        env["RUSTFLAGS"] += ' --cfg curve25519_dalek_backend="serial"'
    common=["--offline","--locked","--manifest-path",root/"src/user_runtime/baremetal/Cargo.toml","--release","--target","x86_64-unknown-none","--target-dir",output/"kernel"]
    if features:common += ["--features",",".join(features)]
    build=capture(["cargo","build",*common],env=env)
    clippy=capture(["cargo","clippy",*common,"--","-D","warnings"],env=env)
    binary=output/"kernel.bin"
    capture([ZIG,"objcopy","-O","binary",output/"kernel/x86_64-unknown-none/release/elara-user-kernel",binary])
    raw=binary.read_bytes();at=raw[:8192].find(struct.pack("<I",0x1badb002))
    require(at>=0 and sum(struct.unpack_from("<III",raw,at))&0xffffffff==0,"bad Multiboot")
    if candidate is None:
        # Cargo.lock is generated on the initial build; subsequent acceptance is locked.
        source=snapshot()
        save(output/"kernel-build.json",{"source":source,"features":list(features),"build":build,"clippy":clippy,"app_sha256":digest(elf),"artifact":{"path":binary.relative_to(ROOT).as_posix(),"sha256":digest(binary)}})
    else: require(snapshot()==before,"candidate changed production")
    if candidate is not None:
        save(output/"kernel-build.json",{"build":build,"clippy":clippy,"app_sha256":digest(elf),"kernel_sha256":digest(binary)})
    return binary

def build_users(root,output):
    # The host and C Ring3 shell consume the same no_std grammar implementation.
    contract = root / "src/script/contract/baremetal/Cargo.toml"
    contract_target = output / "shell-contract"
    contract_env = os.environ.copy()
    contract_env["RUSTFLAGS"] = "-C relocation-model=pic -C no-redzone=yes"
    capture(["cargo", "build", "--offline", "--locked", "--release", "--manifest-path", contract,
        "--target", "x86_64-unknown-none", "--target-dir", contract_target], env=contract_env)
    contract_library = contract_target / "x86_64-unknown-none/release/libelara_shell_contract_ffi.a"
    destination=output/"users"
    destination.mkdir(parents=True,exist_ok=True)
    sdk=root/"src/user_runtime/sdk"
    apps=root/"src/user_runtime/apps"
    flags=[ZIG,"cc","-target","x86_64-linux-musl","-nostdlib","-ffreestanding","-fno-stack-protector","-fno-unwind-tables","-fno-asynchronous-unwind-tables","-mno-red-zone","-Oz","-g0","-Werror","-Wall","-Wextra","-fPIC","-Wl,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096"]
    capture([*flags,"-shared",apps/"second.c","-Wl,--version-script="+str(apps/"second-versions.ld"),"-Wl,-soname,libsecond.so","-o",destination/"libsecond.so"])
    capture([*flags,"-shared",apps/"library.c","-L"+str(destination),"-lsecond","-Wl,--version-script="+str(apps/"library-versions.ld"),"-Wl,-soname,libsample.so","-o",destination/"libsample.so"])
    capture([*flags,"-shared",apps/"life_library.c","-Wl,-soname,life.so","-o",destination/"life.so"])
    capture([*flags,"-shared",apps/"plugin.c","-Wl,-soname,plugin.so","-o",destination/"plugin.so"])
    capture([*flags,"-ffunction-sections","-fdata-sections","-fvisibility=hidden","-shared","-Wl,-e,_start,--gc-sections",sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"completion.c",destination/"life.so","-o",destination/"completion"])
    capture([*flags,"-shared","-Wl,-e,_start,--export-dynamic",sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"linked.c","-L"+str(destination),"-lsample","-lsecond","-o",destination/"linked"])
    capture([*flags,"-shared","-Wl,-e,_start",apps/"interpreter.S",apps/"interpreter.c","-o",destination/"ld-elara.so"])
    for name,value in [("third",31),("fourth",41)]:
        capture([*flags,"-shared","-DEXTRA_STEP="+name+"_step","-DEXTRA_VALUE="+str(value),apps/"extra.c","-Wl,-soname,lib"+name+".so","-o",destination/("lib"+name+".so")])
    # Zig's freestanding driver drops --dynamic-linker. Compile with Zig, then
    # call the installed LLD directly so PT_INTERP is genuinely linker-produced.
    sysroot=Path(capture(["rustc","--print","sysroot"])["stdout"].strip())
    linkers=list((sysroot/"lib/rustlib").glob("*/bin/rust-lld.exe"))
    require(len(linkers)==1,"ambiguous native Rust LLD")
    objects=[]
    for source in [sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"linked.c"]:
        obj=destination/("interpreted-"+source.stem+".o");objects.append(obj)
        capture([*[f for f in flags if not str(f).startswith("-Wl,")],"-DELARA_INTERPRETED","-c",source,"-o",obj])
    capture([linkers[0],"-flavor","gnu","--threads=1","-s","-m","elf_x86_64","-pie","--entry=_start","--export-dynamic","--hash-style=sysv","--build-id=none","-z","now","-z","relro","-z","max-page-size=4096","--dynamic-linker=/lib/ld-elara.so","-o",destination/"interpreted",*objects,*[destination/n for n in ["libsample.so","libsecond.so","libthird.so","libfourth.so"]]])
    for name in ["ld-elara.so","interpreted"]:
        require((destination/name).stat().st_size <= 16*1024,"interpreter fixture exceeds the production image limit")
    capture([*flags,"-fno-vectorize","-fno-slp-vectorize","-ffunction-sections","-fdata-sections","-fvisibility=hidden","-shared","-Wl,-e,_start,--gc-sections",sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"shell.c",root/"src/script/contract/abi.c",contract_library,"-Wl,--version-script="+str(root/"src/script/contract/shell-exports.ld"),"-o",destination/"shell"])
    # This loader consumes ELF program headers and PT_DYNAMIC, never section tables.
    # Retain every segment byte and only strip non-loaded linker metadata.
    shell = destination / "shell"
    image = bytearray(shell.read_bytes())
    offset, count = struct.unpack_from("<Q", image, 32)[0], struct.unpack_from("<H", image, 56)[0]
    end = max([64, offset + 56 * count] + [start + size for kind, flags, start, va, pa, size, memory, align in
        [struct.unpack_from("<IIQQQQQQ", image, offset + 56 * i) for i in range(count)] if kind != 0])
    require(end <= len(image), "invalid ELF program range")
    struct.pack_into("<Q", image, 40, 0)
    struct.pack_into("<HHH", image, 58, 0, 0, 0)
    shell.write_bytes(image[:end])
    capture([*flags,"-shared","-Wl,-e,_start,--export-dynamic",sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"sdk.c","-o",destination/"sdk"])
    capture([*flags,"-shared","-Wl,-e,_start,--export-dynamic",sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"kthreads.c","-o",destination/"kthreads"])
    capture([*flags,"-Oz","-Wl,-s","-shared","-Wl,-e,_start,--export-dynamic",sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",apps/"exec_threads.c","-o",destination/"exec_threads"])
    require((destination/"exec_threads").stat().st_size <= 16*1024,"exec fixture exceeds the production image limit")
    for name in ["shell","completion","plugin.so","life.so"]:
        require((destination/name).stat().st_size <= 16*1024,"completion image exceeds the production image limit: "+name)

def uart_control_ready(event, observed, line):
    """A control key needs every marker from this command's observation window."""
    markers = (event[1],) if isinstance(event[1], str) else event[1]
    observed.update(marker for marker in markers if marker in line)
    return bool(markers) and all(marker in observed for marker in markers)

def uart_shell_prompt(line):
    # The Shell emits its complete prompt in one write. A concurrent init may
    # already have emitted a partial line; that prefix does not consume prompt.
    # Do not act on incomplete, repeated or nonterminal prompt-like substrings.
    return line.endswith("shell>\n") and line.count("shell>")==1


def capture_vm(args,expected,on_line=None,timeout=180,*,shell_responses=None):
    args=list(map(str,args))
    listener=socket.socket();listener.bind(("127.0.0.1",0));listener.listen(1);listener.settimeout(30)
    args[args.index("-serial")+1]="chardev:uart"
    args += ["-chardev",f"socket,id=uart,host=127.0.0.1,port={listener.getsockname()[1]}"]
    print("COMMAND",subprocess.list2cmdline(args),flush=True)
    start=time.monotonic();lines=[];sent=[]
    commands=list(UART_COMMANDS)
    controls=[];control_observed={}
    child=subprocess.Popen(args,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding="utf-8",errors="replace")
    expired=threading.Event()
    def stop():
        expired.set();child.kill()
    watchdog=threading.Timer(timeout,stop);watchdog.start()
    try:
        connection,_=listener.accept();connection.settimeout(timeout)
        stream=connection.makefile("r",encoding="utf-8",errors="replace")
        while True:
            try:line=stream.readline()
            except ConnectionResetError:break
            if not line:break
            print(line,end="",flush=True);lines.append(line)
            if on_line is not None:on_line(line)
            for index,event in enumerate(UART_EVENTS):
                if index not in controls and sent and sent[-1]==event[0]:
                    observed=control_observed.setdefault(index,set())
                    if uart_control_ready(event,observed,line):
                        connection.sendall(event[2]);controls.append(index)
            if uart_shell_prompt(line) and len(sent)<len(commands):
                command=commands[len(sent)];control_observed.clear()
                connection.sendall((command+"\n").encode());sent.append(command)
        code=child.wait()
        diagnostics=child.stdout.read()
        if diagnostics:print(diagnostics,end="",flush=True);lines.append(diagnostics)
        stream.close();connection.close()
    finally:
        watchdog.cancel()
        listener.close()
        if child.poll() is None:child.kill();child.wait()
    result={"command":args,"exit_code":code,"seconds":round(time.monotonic()-start,3),"stdout":"".join(lines),"uart_commands":sent,"uart_controls":controls}
    print("COMMAND_EXIT",code,"seconds",result["seconds"],flush=True)
    require(not expired.is_set(),"VM timeout");require(code==expected,"unexpected VM exit")
    if expected==33:
        require(sent==commands,"interactive commands not consumed")
        responses = ["hello shell","disk-input!","error=2","hello data\nagain","status=47"] if shell_responses is None else shell_responses
        for value in responses:require(value in result["stdout"],"missing shell response: "+value)
    return result

def baremetal(candidate=None,failure=None,cpu="max"):
    before=snapshot()
    if candidate is None:
        manifest=json.loads((OUTPUT/"kernel-build.json").read_text(encoding="utf-8"))
        require(manifest["source"]==before,"stale kernel source")
        binary=ROOT/manifest["artifact"]["path"]
        require(digest(binary)==manifest["artifact"]["sha256"],"stale kernel artifact")
    else: binary=candidate
    disk=binary.parent/"swap.raw"
    elf=binary.parent/"app/x86_64-unknown-none/release/elara-user-fixture"
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        files=[("bin/prog",elf.read_bytes(),0o111),("home/input",b"disk-input!\n",0o444)]
        files += [("bin/linked",(binary.parent/"users/linked").read_bytes(),0o111)]
        files += [("bin/interpreted",(binary.parent/"users/interpreted").read_bytes(),0o111)]
        files += [("lib/ld-elara.so",(binary.parent/"users/ld-elara.so").read_bytes(),0o111)]
        files += [("bin/sdk",(binary.parent/"users/sdk").read_bytes(),0o111)]
        files += [("bin/kthreads",(binary.parent/"users/kthreads").read_bytes(),0o111)]
        files += [("bin/exec_threads",(binary.parent/"users/exec_threads").read_bytes(),0o111)]
        files += [("bin/shell",(binary.parent/"users/shell").read_bytes(),0o111)]
        files += [("bin/completion",(binary.parent/"users/completion").read_bytes(),0o111)]
        files += [("lib/"+name,(binary.parent/"users"/name).read_bytes(),0o111) for name in ["life.so","plugin.so"]]
        files += [("lib/"+name,(binary.parent/"users"/name).read_bytes(),0o111) for name in ["libsample.so","libsecond.so","libthird.so","libfourth.so"]]
        for name,payload,mode in files:
            info=tarfile.TarInfo(name);info.size=len(payload);info.mode=mode;info.mtime=0
            archive.addfile(info,io.BytesIO(payload))
        boot_trust.add(archive, ROOT)
    volume=stream.getvalue()
    boot_trust.audit(volume)
    require(len(volume)<=1024*1024,"boot archive too large")
    with disk.open("wb")as f:
        f.truncate(16*1024*1024);f.seek(1024*1024);f.write(volume)
    vm_args=[QEMU,"-machine","pc","-accel","tcg","-cpu",cpu,"-smp","2","-m","20M",
        "-object","memory-backend-ram,id=mem0,size=10M","-object","memory-backend-ram,id=mem1,size=10M",
        "-numa","node,nodeid=0,cpus=0,memdev=mem0","-numa","node,nodeid=1,cpus=1,memdev=mem1","-numa","dist,src=0,dst=1,val=21",
        "-drive",f"file={disk},format=raw,if=ide,index=0,cache=writeback","-display","none","-serial","stdio","-monitor","none","-no-reboot","-net","none",
        "-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-kernel",binary]
    result=capture_vm(vm_args,expected=35 if failure else 33)
    require("ATA_ERROR" not in result["stdout"],"ATA error cannot count as hardware acceptance")
    if failure:require(failure in result["stdout"],"hardware negative missed assertion")
    else:
        with disk.open("rb") as f:
            f.seek(1024*1024);require(f.read(len(volume))==volume,"read-only boot volume modified")
        require(re.findall(r"^PASS (\S+)",result["stdout"],re.M)==SCENARIOS,"hardware scenarios mismatch")
        require("USER_ACCEPTANCE_OK"in result["stdout"] and not kernel_failed(result["stdout"]),"hardware incomplete")
        require(snapshot()==before,"source changed")
        require("DATA_CREATED" in result["stdout"],"fresh volume not initialized by Ring3")
        reboot=capture_vm(vm_args,expected=33)
        require("ATA_ERROR" not in reboot["stdout"],"ATA error cannot count as reboot acceptance")
        require("DATA_RETAINED" in reboot["stdout"] and "DATA_CREATED" not in reboot["stdout"],"Ring3 reboot persistence failed")
        require(re.findall(r"^PASS (\S+)",reboot["stdout"],re.M)==SCENARIOS,"reboot hardware scenarios mismatch")
        with disk.open("rb") as f:
            f.seek(1024*1024);require(f.read(len(volume))==volume,"boot volume modified on reboot")
        require("USER_ACCEPTANCE_OK" in reboot["stdout"] and not kernel_failed(reboot["stdout"]),"reboot incomplete")
        require(snapshot()==before,"source changed during reboot")
        mode="xsave-avx" if cpu=="max" else "fxsave-sse"
        require("CONTEXT_MODE "+mode in result["stdout"],"wrong context capability path")
        save(OUTPUT/("baremetal.json" if cpu=="max" else "baremetal-sse.json"),{"source":before,"cpu":cpu,"context":mode,"result":result,"reboot":reboot,"scenarios":SCENARIOS,"image_sha256":digest(binary),"disk_elf_sha256":digest(elf),"boot_volume_sha256":hashlib.sha256(volume).hexdigest(),"boot_volume_unchanged":True})
    return result

def linux(phase):
    spec=importlib.util.spec_from_file_location("user_linux",ROOT/"tools/memory/linux.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    m.OUTPUT=OUTPUT;m.snapshot=snapshot
    m.build() if phase=="linux-build" else m.execute(filters=FILTERS)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("phase",choices=["policy","windows","build-kernel","baremetal","baremetal-sse","ata-delay","linux-build","linux","negative","report"]);a=p.parse_args()
    if a.phase in ["policy","windows","build-kernel","baremetal"]:globals()[a.phase.replace("-","_")]()
    elif a.phase=="baremetal-sse":baremetal(cpu="qemu64")
    elif a.phase=="ata-delay":
        import ata_delay;ata_delay.execute()
    elif a.phase.startswith("linux"):linux(a.phase)
    elif a.phase=="negative":
        import negative
        negative.execute()
    else:
        import report
        report.execute()
