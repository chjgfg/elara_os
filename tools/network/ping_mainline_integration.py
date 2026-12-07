"""Fresh mainline ping integration and independent saved-evidence replay.

The entrypoint preserves exact prior shared identities and original guest gates.
No code is imported until CLI parsing completes; --help starts no builds/VMs.
The four guests address QEMU's internal gateway only, never a public origin.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve()
ROOT = HERE.parents[1] if HERE.parent.name == "target" else HERE.parents[2]
SCHEMA = "elara.network-ping-mainline.v1"
PRIOR = "docs/network-backpressure-acceptance-2026-12-03.json"
SCOPE = "bounded IPv4 Echo capability, applied-DHCP native lifetime guards and static Ring3 ping"
LIMITS = ["public ICMP reachability", "Ring3 DHCP-to-ping", "per-socket ICMP RX accounting",
          "IPv6 ping", "TLS/HTTPS", "complete network subsystem"]
MEMORY = ["echo NET_SHELL_MEMORY_BEGIN", "/bin/compiler_memory", "status", "echo NET_SHELL_MEMORY_END",
          "echo NET_SHELL_MEMORY_OVERRIDE_BEGIN", "/bin/compiler_memory_override", "status",
          "echo NET_SHELL_MEMORY_OVERRIDE_END"]
NATIVE_CONTROL_NAMES = ["short-buffer", "kernel-identifier", "payload-match", "timeout-close"]
NATIVE_CONTROL_ASSERTIONS = {
    "short-buffer": "el_icmp4_receive(11,&id,&seq,out,3,0)==-7 && size==7",
    "kernel-identifier": 'operation==1 && size==8 && !memcmp(sent,"\\x00\\x00\\x01\\x00ping",8)',
    "payload-match": "run(valid,4,behavior)==expected",
    "timeout-close": "closes==1",
}


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def target(name):
    path = (ROOT / name).resolve()
    require(path.is_relative_to((ROOT / "target").resolve()) and path.is_file(), "existing owned artifact")
    return path


def ref(path):
    return {"path": path.relative_to(ROOT).as_posix(), "sha256": sha(path)}


def refread(value):
    path = target(value["path"])
    require(sha(path) == value["sha256"], "actual referenced evidence bytes")
    return read(path)


def load():
    global native, echo, lifecycle, original, evidence, n, u
    sys.path.insert(0, str(ROOT / "tools/network"))
    import echo_acceptance as native
    import echo_ring3_acceptance as echo
    import echo_lifecycle_acceptance as lifecycle
    import config_ring3_acceptance as original
    import nss_selected_integration as evidence
    n, u = echo.base.sh.n, echo.base.sh.u


def archive_guard(boot, image):
    disk = target(boot["disk"])
    with disk.open("rb") as handle:
        handle.seek(1024 * 1024)
        volume = handle.read(boot["volume"]["bytes"])
        handle.seek(-512, 2)
        block = bytearray(512)
        block[:4], block[252] = b"ELAR", 73
        require(handle.read() == block, "original async block fixture survives")
    require(len(volume) <= 1024 * 1024 and hashlib.sha256(volume).hexdigest() == boot["volume"]["sha256"],
            "exact bounded executed boot archive")
    with tarfile.open(fileobj=io.BytesIO(volume), mode="r:") as archive:
        members = archive.getmembers()
        names = [m.name for m in members]
        require(len(names) == len(set(names)), "unique USTAR executable/config entries")
        group = target(boot["build_record"]["path"]).parent
        fixed = {"bin/ping": (image, 0o111),
                 **{name: (raw, 0o444) for name, raw in echo.CONFIG},
                 **{"bin/" + name: ((group / "users" / name).read_bytes(), 0o111)
                    for name in ["shell", "linked", "interpreted", "sdk", "kthreads", "exec_threads",
                                 "completion", "compiler_memory", "compiler_memory_override"]},
                 "bin/prog": ((group / "app/x86_64-unknown-none/release/elara-user-fixture").read_bytes(), 0o111),
                 "home/input": (b"disk-input!\n", 0o444)}
        fixed.update({"lib/" + name: ((group / "users" / name).read_bytes(), 0o111)
                      for name in ["ld-elara.so", "life.so", "plugin.so", "libsample.so", "libsecond.so",
                                   "libthird.so", "libfourth.so"]})
        require(set(names) == set(fixed), "complete original archive plus exact ping and memory inputs")
        for name, (raw, mode) in fixed.items():
            member = archive.getmember(name)
            require(member.isfile() and member.mode == mode and archive.extractfile(member).read() == raw,
                    "actual executable/VFS bytes: " + name)
        require(boot["volume"]["image_sha256"] == hashlib.sha256(image).hexdigest(), "native ELF is the executed ping")


def native_guard(value):
    require(value["schema"] == "elara.network-echo-native.v1" and value["status"] == "native_development_passed"
            and value["fresh_boots"] == 0 and not value["ring3_proven"] and not value["public_echo_proven"]
            and not value["windows_network_configuration_changed"], "native model boundary")
    require(value["sdk"]["build"]["exit"] == value["sdk"]["test"]["exit"] == 0
            and "cases=12" in value["sdk"]["test"]["output"], "12 actual SDK cases")
    require(value["command"]["build"]["exit"] == value["command"]["test"]["exit"] == 0
            and "cases=26" in value["command"]["test"]["output"], "26 actual CLI cases")
    require(list(value["controls"]) == NATIVE_CONTROL_NAMES, "four exact production mutations")
    for name, item in {"sdk": value["sdk"], "ping": value["command"], **value["controls"]}.items():
        binary = Path(item["build"]["command"][-1]).resolve()
        require(binary.is_relative_to((ROOT / "target").resolve()) and sha(binary) == item["artifact_sha256"],
                "actual native executable retained: " + name)
        if name in NATIVE_CONTROL_NAMES:
            require(item["build"]["exit"] == 0 and item["test"]["exit"] == 1
                    and item["test"]["output"].strip() == "ECHO_ASSERT " + NATIVE_CONTROL_ASSERTIONS[name],
                    "compiled designated business failure: " + name)
    for name, digest in value["sources"].items():
        require(sha(ROOT / name) == digest, "exact native source: " + name)
    elf = value["elf"]
    raw = target(elf["artifact"]).read_bytes()
    require(elf["build"]["exit"] == 0 and native.cli.fixture.elf_audit(raw) == elf["elf"]
            and len(raw) <= 16384 and "--no-undefined" in " ".join(elf["build"]["command"]),
            "strict freestanding unchanged 16 KiB ELF gate")
    return raw


def complete_wire_guard(out):
    rows = re.findall(r"^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$", out, re.M)
    require(len(rows) == out.count("EXTERNAL_NIC_TX hex=") + out.count("EXTERNAL_NIC_RX hex="),
            "every NIC trace line has complete raw hexadecimal bytes")
    require([d for d, _ in rows] == ["TX", "RX"] * 5, "one ARP and four Echo request/reply exchanges")
    own, local, gateway = bytes.fromhex("020000000001"), bytes((10,0,2,15)), bytes((10,0,2,2))
    for index, (direction, encoded) in enumerate(rows):
        raw = bytes.fromhex(encoded)
        if index < 2:
            require(raw[12:20] == bytes.fromhex("0806000108000604"), "actual ARP Ethernet/header")
            if direction == "TX":
                require(len(raw) == 60 and raw[:6] == bytes((255,))*6 and raw[6:12] == own
                        and raw[20:22] == bytes((0,1)) and raw[22:28] == own
                        and raw[28:32] == local and raw[32:38] == bytes(6) and raw[38:42] == gateway,
                        "exact original guest ARP request")
            else:
                require(len(raw) == 64 and raw[:6] == own and raw[6:12] == raw[22:28]
                        and raw[20:22] == bytes((0,2)) and raw[28:32] == gateway
                        and raw[32:38] == own and raw[38:42] == local, "exact matching QEMU gateway ARP reply")
            continue
        require(len(raw) == 60 and raw[12:14] == bytes.fromhex("0800") and raw[14] == 0x45
                and raw[23] == 1 and raw[34] == (8 if direction == "TX" else 0) and raw[35] == 0,
                "only the expected complete 60-byte ICMP frame")
        require(int.from_bytes(raw[20:22],"big") & 0x3fff == 0, "no hidden IPv4 fragment")


def boot_guard(boot, source, image, args):
    build = refread(boot["build_record"])
    denied = boot["denied"]
    features = ["network-ping-probe"] + (["network-shell-denied-control"] if denied else [])
    require(build["source"] == source and build["features"] == features
            and build["build"]["exit_code"] == build["clippy"]["exit_code"] == 0, "same-source strict actual guest")
    for stage in [build["build"], build["clippy"]]:
        command = stage["command"]
        require(command.count("--features") == 1
                and command[command.index("--features") + 1] == ",".join(features),
                "actual strict build selects exact original feature set")
    kernel = target(build["artifact"]["path"])
    require(sha(kernel) == build["artifact"]["sha256"], "executed immutable kernel bytes")
    app = echo.base.sh.users(args.qemu, args.zig)
    command = list(map(str, echo.base.qemu_args(app, kernel, target(boot["disk"]))))
    require(command == boot["requested_command"], "exact original 2CPU/20MiB/NIC/user-backend command")
    original.command_guard(command, kernel, args.qemu)
    run = boot["run"]
    require(run["exit_code"] == 33 and run["uart_controls"] == [0, 1], "normal complete original kernel")
    require(boot["identity"] == {"denied": denied, "ordinal": boot["ordinal"],
            "source_sha256": source["sha256"], "kernel_sha256": sha(kernel),
            "ping_sha256": hashlib.sha256(image).hexdigest()}, "raw capture binds exact source/kernel/user ELF")
    observation = refread(boot["raw"])
    original.observation_guard(observation, run, boot["identity"])
    require(boot["original_uart_commands"] == app.UART_COMMANDS
            and run["uart_commands"] == MEMORY + echo.command_lines() + app.UART_COMMANDS,
            "exact memory/ping and all original Shell commands")
    scenarios = app.SCENARIOS.copy()
    scenarios.insert(scenarios.index("smp_ring3_preemption_migration_reclaim") + 1, u.ASYNC)
    if not denied:
        scenarios.insert(scenarios.index("interactive_user_shell_uart_cat_spawn_exec"),
                         "ring3_shell_getent_curl_inherited_network")
    out = run["stdout"]
    require(re.findall(r"^PASS (\S+)", out, re.M) == scenarios and not app.kernel_failed(out),
            "every exact original scenario in order")
    for marker in ["USER_ACCEPTANCE_OK", "DEVICE_ASYNC_SUBMITTED 2", "DEVICE_ASYNC_COMPLETED 2 irq=",
                   "CONTEXT_MODE xsave-avx", "DATA_CREATED", "EXTERNAL_DMA_RECLAIM pages=3"]:
        require(marker in out, "original full guest marker: " + marker)
    echo.base.sh.memory_guard(out)
    require(echo.validate(out, denied) == boot["wire"], "independent actual ICMP bytes/checksums/identifiers")
    if not denied:
        complete_wire_guard(out)
        charges = re.findall(r"^ECHO_WIRE socket=1 bytes=([0-9]+)$", out, re.M)
        require(charges == ["60"] * 4, "all four original socket wire fees equal actual 60-byte frames")
        metrics = re.findall(r"^EXTERNAL_NETWORK_LIFECYCLE actors=(\d+) sockets=(\d+) references=(\d+) tx=(\d+) rx=(\d+) dropped=(\d+) irq=(\d+)$",out,re.M)
        require(len(metrics) == 1 and metrics[0][:6] == ("0","0","0","300","304","0")
                and int(metrics[0][6]) > 0, "actual wire totals, original IRQ and complete socket reference reclamation")
    archive_guard(boot, image)


def audit(value, path, args):
    require(value["schema"] == SCHEMA and value["status"] == "milestone_passed", "completed bounded ping milestone")
    require(value["source"] == u.snapshot() and value["history"] == evidence.history(path), "same source and immutable formal history")
    require(value["scope"] == SCOPE and value["not_verified"] == LIMITS
            and value["fresh_guest_boots"] == 4 and value["host_network_configuration_changes"] == 0
            and value["public_echo_proven"] is False, "exact tested scope")
    require(sha(ROOT / value["entrypoint"]["path"]) == value["entrypoint"]["sha256"], "exact aggregation entrypoint")
    prior = read(ROOT / PRIOR)
    old = prior["shared"]["identities"]
    require(len(old) == len(set(old)) == 993, "993 preceding exact shared identities")
    shared = value["shared"]
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", shared["listing"]["output"], re.M)
    added = sorted(lifecycle.NEW_TESTS)
    require(len(added) == 9 and value["new_test_identities"] == added and set(old).isdisjoint(added)
            and names == shared["identities"] and len(names) == len(set(names)) == 1002
            and set(names) == set(old) | set(added), "exact 993 + 9 shared union with no loss or unrelated addition")
    require(shared["listing"]["exit"] == shared["run"]["exit"] == 0
            and re.search(r"test result: ok\. 1002 passed; 0 failed; 0 ignored;", shared["run"]["output"]),
            "all 1002 exact tests execute successfully")
    for name in ["formatting", "test_build", "no_std", "clippy", "native_command"]:
        require(value[name]["exit"] == 0, "strict complete stage: " + name)
    require(sha(target(shared["binary"]["path"])) == shared["binary"]["sha256"], "retained executed shared test binary")
    image = native_guard(refread(value["native"]))
    require(len(value["boots"]) == 4 and [b["denied"] for b in value["boots"]] == [False,False,True,True],
            "two allowed and two denied complete fresh boots")
    require([b["ordinal"] for b in value["boots"]] == [0,1,0,1], "all distinct boot identities")
    for boot in value["boots"]:
        boot_guard(boot, value["source"], image, args)
    require(sum(len(b["wire"]["requests"]) for b in value["boots"]) == 8, "eight real private Echo exchanges")
    require(value["artifacts"] == artifacts(value), "all immutable executed artifacts")


def artifacts(value):
    paths = {value["native"]["path"], value["shared"]["binary"]["path"]}
    native_value = refread(value["native"])
    paths.add(native_value["elf"]["artifact"])
    for item in [native_value["sdk"], native_value["command"], *native_value["controls"].values()]:
        paths.add(Path(item["build"]["command"][-1]).resolve().relative_to(ROOT).as_posix())
    for boot in value["boots"]:
        paths.update([boot["raw"]["path"],boot["disk"],boot["build_record"]["path"]])
        build = refread(boot["build_record"])
        paths.add(build["artifact"]["path"])
        group = target(boot["build_record"]["path"]).parent
        for p in (group / "users").iterdir():
            if p.is_file():
                paths.add(p.relative_to(ROOT).as_posix())
        for name in ["app/x86_64-unknown-none/release/elara-user-fixture", "kernel/x86_64-unknown-none/release/elara-user-kernel"]:
            paths.add((group / name).relative_to(ROOT).as_posix())
    return {name: sha(target(name)) for name in sorted(paths)}


def controls(value, path, args):
    changes = [
        ("status",lambda d:d.update(status="development_passed")),
        ("source",lambda d:d["source"].update(sha256="0"*64)),
        ("scope",lambda d:d.update(scope="complete network subsystem")),
        ("public",lambda d:d.update(public_echo_proven=True)),
        ("host",lambda d:d.update(host_network_configuration_changes=1)),
        ("boots",lambda d:d.update(fresh_guest_boots=3)),
        ("history",lambda d:d["history"].pop(PRIOR)),
        ("old-test",lambda d:d["shared"]["identities"].pop()),
        ("new-test",lambda d:d["new_test_identities"].pop()),
        ("no-std",lambda d:d["no_std"].update(exit=101)),
        ("missing-denied",lambda d:d["boots"].pop()),
        ("command",lambda d:d["boots"][0]["requested_command"].append("-netdev=bridge,id=bad")),
        ("native-hash",lambda d:d["native"].update(sha256="0"*64)),
        ("raw-hash",lambda d:d["boots"][0]["raw"].update(sha256="0"*64)),
        ("volume-hash",lambda d:d["boots"][0]["volume"].update(sha256="0"*64)),
        ("artifact",lambda d:d["artifacts"].pop(next(iter(d["artifacts"])))),
    ]
    rejected=[]
    for name,change in changes:
        altered=copy.deepcopy(value);change(altered)
        require(altered != value,"actual receipt mutation")
        try:
            audit(altered,path,args)
        except (AssertionError,KeyError,ValueError) as error:
            rejected.append({"name":name,"rejected":str(error)})
        else:
            raise AssertionError("accepted falsified ping receipt: "+name)
    return rejected


def verify(path, args):
    value=read(path);audit(value,path,args)
    require(value["receipt_controls"] == controls(value,path,args), "independently replayed rejection controls")
    print("PING_MAINLINE_VERIFIED shared=1002 new=9 boots=4 exchanges=8 public_echo=false",flush=True)


def cached_users(args, group):
    """Reuse one explicit Cargo cache while retaining executed final artifacts.

    Cache content may change; receipts refer only to copied final ELF/bin files
    under their fresh immutable group. Never copy entire Cargo target trees.
    """
    app=echo.base.sh.users(args.qemu,args.zig)
    original_capture=app.capture
    def capture(command, **kwargs):
        command=list(command);mirror=None
        if str(command[0])=="cargo" and "--target-dir" in command:
            at=command.index("--target-dir")+1
            destination=Path(command[at]);component=destination.name
            if component in {"kernel","app","shell-contract"}:
                cache=args.build_cache/component
                command[at]=cache
                names={"kernel":"elara-user-kernel","app":"elara-user-fixture",
                       "shell-contract":"libelara_shell_contract_ffi.a"}
                mirror=(cache/"x86_64-unknown-none/release"/names[component],
                        destination/"x86_64-unknown-none/release"/names[component])
        result=original_capture(command,**kwargs)
        if mirror and result["exit_code"]==0:
            source,destination=mirror
            require(source.is_file(),"actual final reusable-cache artifact")
            destination.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(source,destination)
        return result
    app.capture=capture
    return app


def disk(app, group, folder, image):
    path,volume=echo.disk(app,group,folder,image)
    with path.open("rb") as handle:
        handle.seek(1024*1024);raw=handle.read(volume["bytes"])
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as old:
            for member in old.getmembers():
                archive.addfile(member,old.extractfile(member) if member.isfile() else None)
        for name in ["compiler_memory","compiler_memory_override"]:
            raw=(group/"users"/name).read_bytes()
            info=tarfile.TarInfo("bin/"+name);info.mode,info.mtime,info.size=0o111,0,len(raw)
            archive.addfile(info,io.BytesIO(raw))
    raw=stream.getvalue();require(len(raw)<=1024*1024,"unchanged one MiB boot archive")
    with path.open("r+b") as handle:
        handle.seek(1024*1024);handle.write(raw);handle.write(bytes(1024*1024-len(raw)))
    volume.update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    return path,volume


def main():
    platform=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir",type=Path,default=ROOT/"target/network-ping-mainline-root-r1")
    parser.add_argument("--receipt",type=Path,default=ROOT/"docs/network-ping-mainline-acceptance-2026-12-03.json")
    parser.add_argument("--verify-receipt",type=Path)
    parser.add_argument("--cargo-cache",type=Path,default=ROOT/"target/network-cargo")
    parser.add_argument("--build-cache",type=Path,required=False,
                        help="explicit mutable Cargo guest cache; never an old receipt's immutable ELF directory")
    parser.add_argument("--cc",type=Path,default=Path(shutil.which("gcc") or "gcc"))
    parser.add_argument("--zig",type=Path,default=platform/"zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu",type=Path,default=platform/"qemu-20260811/qemu-system-x86_64.exe")
    args=parser.parse_args();load()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve(),args);return
    out,path=args.output_dir.resolve(),args.receipt.resolve()
    require(args.build_cache is not None,"select one explicit mutable guest Cargo cache")
    args.build_cache=args.build_cache.resolve();args.cargo_cache=args.cargo_cache.resolve()
    for p in [out,args.cargo_cache]:
        require(p.is_relative_to((ROOT/"target").resolve()),"only owned target artifacts/caches")
    cache_roots=[(ROOT/"target").resolve(),Path("D:/develop/workspace/rust_workspace/elara_os/target").resolve()]
    require(any(args.build_cache.is_relative_to(p) and args.build_cache != p for p in cache_roots),"explicit guest build cache under an existing project target")
    require(not out.exists() and not path.exists(),"new immutable output and receipt")
    require(args.qemu.is_file() and args.zig.is_file() and args.cc.is_file(),"existing exact tools")
    require(not args.build_cache.is_relative_to(out) and not out.is_relative_to(args.build_cache),
            "mutable cache separated from immutable output")
    out.mkdir(parents=True)
    n.OUT=out
    value={"schema":SCHEMA,"status":"milestone_passed","source":u.snapshot(),
           "history":evidence.history(path),"entrypoint":ref(HERE),"scope":SCOPE,"not_verified":LIMITS,
           "fresh_guest_boots":4,"public_echo_proven":False,"host_network_configuration_changes":0,
           "new_test_identities":sorted(lifecycle.NEW_TESTS),"boots":[]}
    original.save(out/"source-freeze.json",value["source"])
    rust_sources=[p for p in (ROOT/"src").rglob("*.rs") if "/echo/" in p.as_posix()]
    rust_sources += [ROOT/name for name in ["src/network/engine.rs","src/network/egress/mod.rs","src/network/engine/egress/mod.rs","src/network/engine/egress/tests.rs","src/network/engine/selection/mod.rs","src/network_runtime/sockets/mod.rs","src/network_runtime/sockets/dns_publication/mod.rs","src/network_runtime/sockets/dns_publication/tests.rs","src/network_runtime/sockets/dns_binding/mod.rs","src/network_runtime/sockets/wire/mod.rs","src/user_runtime/baremetal/external/mod.rs"]]
    value["formatting"]=n.run(["rustfmt","--edition","2021","--check","--config","reorder_modules=false,skip_children=true",*rust_sources],env=n.environment())
    env=dict(n.environment(),CARGO_TARGET_DIR=str(args.cargo_cache))
    value["native_command"]=n.run([sys.executable,"-X","utf8","-B","-u",ROOT/"tools/network/echo_acceptance.py",
        "--output-dir",out/"native","--zig",args.zig,"--cc",args.cc],env=env,timeout=1800)
    value["native"]=ref(out/"native/acceptance.json");image=native_guard(refread(value["native"]))
    # This is the fresh lifecycle acceptance: the complete current shared
    # harness, the exact prior-plus-nine identity union, no_std and all targets.
    original.query.OUT=out/"dependency"
    dependency,flags=original.query.protocol_dependency(args.cargo_cache,None)
    value["dependency"]=dependency
    binary=out/"shared-tests.exe"
    value["test_build"]=n.run(["rustc","--edition=2021","--test","-D","warnings",*flags,
        ROOT/"src/network_runtime/harness.rs","-o",binary],env=n.environment())
    listing=n.run([binary,"--list","--format","terse"],env=n.environment())
    names=re.findall(r"^([A-Za-z0-9_:]+): test$",listing["output"],re.M)
    value["shared"]={"identities":names,"listing":listing,"binary":ref(binary),
                     "run":n.run([binary,"--test-threads=1","--quiet"],env=n.environment())}
    old=read(ROOT/PRIOR)["shared"]["identities"]
    require(len(old)==993 and len(names)==1002 and set(names)==set(old)|lifecycle.NEW_TESTS,
            "before guests: exact 993 preceding plus nine new names")
    value["no_std"]=n.run(["rustc","--edition=2021","--crate-type","lib","-D","warnings",*flags,
        ROOT/"src/network_runtime/harness.rs","-o",out/"network-runtime.rlib"],env=n.environment())
    value["clippy"]=n.run(["cargo","clippy","--offline","--locked","--all-targets","--","-D","warnings"],
        env=env,timeout=1800)
    for denied in [False,True]:
        group=out/("denied" if denied else "allowed");group.mkdir()
        app=cached_users(args,group)
        old_users=app.build_users
        def users(root,destination):
            old_users(root,destination);(destination/"users/ping").write_bytes(image)
        app.build_users=users
        original_uart=list(app.UART_COMMANDS)
        app.UART_COMMANDS=MEMORY+echo.command_lines()+original_uart
        features=["network-ping-probe"]+(["network-shell-denied-control"] if denied else [])
        kernel=app.build_kernel(output=group,features=features)
        buildref=ref(group/"kernel-build.json")
        for ordinal in [0,1]:
            folder=group/str(ordinal);folder.mkdir()
            path_disk,volume=disk(app,group,folder,target(refread(value["native"])["elf"]["artifact"]))
            command=list(map(str,echo.base.qemu_args(app,kernel,path_disk)))
            identity={"denied":denied,"ordinal":ordinal,"source_sha256":value["source"]["sha256"],
                      "kernel_sha256":sha(kernel),"ping_sha256":hashlib.sha256(image).hexdigest()}
            raw=folder/"raw-observation.json"
            run=original.capture(app,command,raw,identity)
            boot={"denied":denied,"ordinal":ordinal,"run":run,"build_record":buildref,
                  "disk":path_disk.relative_to(ROOT).as_posix(),"volume":volume,"raw":ref(raw),
                  "identity":identity,"requested_command":command,"original_uart_commands":original_uart,
                  "wire":echo.validate(run["stdout"],denied)}
            original.save(folder/"boot.json",boot)
            boot_guard(boot,value["source"],image,args);value["boots"].append(boot)
            require(u.snapshot()==value["source"],"same source throughout fresh boot")
    value["artifacts"]=artifacts(value)
    audit(value,path,args);value["receipt_controls"]=controls(value,path,args)
    original.save(path,value);verify(path,args)
    print("PING_MAINLINE_OK shared=1002 new=9 fresh_boots=4 exchanges=8 windows_network_changes=0",flush=True)


if __name__=="__main__":
    main()
