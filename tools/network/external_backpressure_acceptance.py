"""Original external pump backpressure, exact-cost retry and real Ring3 control.

Only a private www.baidu.com hosts fixture and QEMU restricted guestfwd are used.
No Windows network configuration changes or public connections are performed.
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
import socket
import struct
import sys
import tarfile
import threading

sys.dont_write_bytecode = True
import shell_nss_ring3_acceptance as nss
from external_wire import checksum, join_stream

sh, n, ROOT = nss.sh, nss.sh.n, nss.ROOT
SCHEMA = "elara.network-external-backpressure.v1"
PUMP = "src/user_runtime/baremetal/external/mod.rs"
GATE = "error @ (Error::SentHistoryFull | Error::BudgetExhausted)"
CONTROL_GATE = "error @ Error::BudgetExhausted"
INITIAL = b"HTTP/1.0 200 OK\r\nContent-Length: 4096\r\n\r\nBAD"
COMMANDS = ["echo NET_BACKPRESSURE_BEGIN", "/bin/curl http://www.baidu.com/slow", "status", "echo NET_BACKPRESSURE_END"]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n");handle.flush();os.fsync(handle.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8")) == value, "durable JSON roundtrip")


class Server:
    def __enter__(self):
        self.done=threading.Event();self.stop=threading.Event();self.rows=[];self.errors=[]
        self.listener=socket.socket();self.listener.bind(("127.0.0.1",0));self.listener.listen(2);self.listener.settimeout(.2)
        self.port=self.listener.getsockname()[1]
        self.thread=threading.Thread(target=self.serve,daemon=True);self.thread.start();return self

    def serve(self):
        while not self.done.is_set():
            try:connection,_=self.listener.accept()
            except socket.timeout:continue
            except OSError:return
            try:
                connection.settimeout(.2);request=b""
                while not self.done.is_set() and b"\r\n\r\n" not in request:
                    try:part=connection.recv(256)
                    except socket.timeout:continue
                    if not part:break
                    request+=part;n.require(len(request)<=1536,"bounded private request")
                if b"\r\n\r\n" not in request:continue
                row=dict(request_hex=request.hex(),response_hex=INITIAL.hex());self.rows.append(row)
                connection.sendall(INITIAL)
                # Preserve the originally failing one-byte/second pressure.
                # This does not relax 32 slots, 30s retention or TCP timeout.
                while not self.done.is_set() and not self.stop.wait(1):
                    connection.sendall(b"x");row["response_hex"]+="78"
            except (OSError,AssertionError) as error:
                if not self.done.is_set():self.errors.append(str(error))
            finally:connection.close()

    def __exit__(self,*_):
        self.done.set();self.stop.set();self.listener.close();self.thread.join(2)
        n.require(not self.thread.is_alive(),"private slow server stopped")


def prepare_disk(a, output):
    previous=nss.CONFIG
    nss.CONFIG=[("etc/nsswitch.conf",b"hosts: files dns\n",0o444),
                ("etc/hosts",b"10.0.2.100 www.baidu.com\n",0o444),
                ("etc/resolv.conf",b"nameserver 10.0.2.3\n",0o444)]
    try:return nss.disk(a,output)
    finally:nss.CONFIG=previous


def qemu_args(a, kernel, disk, port):
    args=nss.qemu_args(a,kernel,disk);at=args.index("-netdev")+1
    args[at]="user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off,restrict=on,guestfwd=tcp:10.0.2.100:80-tcp:127.0.0.1:"+str(port)
    return args


def frames(raw):
    result=[]
    for direction,hexed in re.findall(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n",raw):
        data=bytes.fromhex(hexed);n.require(len(data)>=42,"Ethernet bounds")
        kind=struct.unpack_from("!H",data,12)[0]
        if kind==0x806:result.append((direction,len(data),None));continue
        ip=data[14:];n.require(kind==0x800 and ip[0]==0x45,"private IPv4 only")
        size=struct.unpack_from("!H",ip,2)[0];n.require(40<=size<=len(ip) and checksum(ip[:20])==0,"IPv4 bounds/checksum")
        tcp=ip[20:size];source,target=ip[12:16],ip[16:20]
        n.require(ip[9]==6 and struct.unpack_from("!H",ip,6)[0]&0x3fff==0 and checksum(source+target+b"\0\6"+struct.pack("!H",len(tcp))+tcp)==0,"TCP checksum and no fragments")
        ports=struct.unpack_from("!HH",tcp)
        local,peer=(source,target) if direction=="TX" else (target,source)
        if direction=="RX":ports=ports[::-1]
        n.require(local==bytes([10,0,2,15]) and peer==bytes([10,0,2,100]) and ports==(54000,80),"original exact granted private tuple")
        width=(tcp[12]>>4)*4;n.require(20<=width<=len(tcp),"TCP bounds")
        seq,ack=struct.unpack_from("!II",tcp,4)
        result.append((direction,len(data),dict(seq=seq,ack=ack,flags=tcp[13],data=tcp[width:])))
    return result


def wire(raw, rows, control):
    records=frames(raw);packets=[(d,p) for d,_,p in records if p]
    n.require(len(rows)==1,"one real private exchange")
    bases={d:(p["seq"]+1)&0xffffffff for d,p in packets if p["flags"]&2}
    n.require(set(bases)=={"TX","RX"},"real two-sided TCP handshake")
    streams={d:join_stream([(p["seq"],p["data"]) for direction,p in packets if direction==d and p["data"]],bases[d]) for d in bases}
    request=b"GET /slow HTTP/1.0\r\nHost: www.baidu.com\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    n.require(streams["TX"]==bytes.fromhex(rows[0]["request_hex"])==request,"actual default HTTP1.0 request unchanged")
    sent=bytes.fromhex(rows[0]["response_hex"]);received=streams["RX"]
    n.require(received.startswith(INITIAL) and len(received)>len(INITIAL)+2 and sent.startswith(received) and len(sent)-len(received)<=2,"actual slow partial response matches independent server")
    n.require(not any(d=="RX" and p["flags"]&5 for d,p in packets),"no remote EOF or reset")
    totals={d:sum(size for direction,size,_ in records if direction==d) for d in ["TX","RX"]}
    if control:
        n.require("EXTERNAL_NETWORK_TX Err(Network(SentHistoryFull))" in raw and "USER_ACCEPTANCE_OK" not in raw,"compiled removed wait branch reaches exact real panic")
        return dict(frames=len(records),totals=totals,control="removed-wait-panics")
    n.require("USER_ACCEPTANCE_OK" in raw and "EXTERNAL_DMA_RECLAIM pages=3" in raw and "FAIL " not in raw,"full original Ring3 completion and DMA reclamation")
    part=raw.split("NET_BACKPRESSURE_BEGIN\n",1)[1].split("NET_BACKPRESSURE_END\n",1)[0]
    clean=re.sub(r"EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n","",part)
    n.require("net: http error=7\n" in clean and re.search(r"(?m)^28$",clean) and "BAD" not in clean and "HTTP/1.0" not in clean,"original absolute deadline and zero partial stdout")
    waits=re.findall(r"EXTERNAL_NETWORK_TX_WAIT ticks=([0-9]+) reason=SentHistoryFull tx=([0-9]+)",raw)
    resumes=re.findall(r"EXTERNAL_NETWORK_TX_RESUMED ticks=([0-9]+) reason=SentHistoryFull charged=([0-9]+) tx=([0-9]+)",raw)
    n.require(waits and resumes and len(resumes)<=len(waits),"real history exhaustion waits and later resumes")
    n.require(int(resumes[0][0])>int(waits[0][0]) and int(resumes[0][1])>=54 and int(resumes[0][2])>int(waits[0][1]),"later ordinary poll actually commits retained frame with nonzero charge")
    actual=re.findall(r"EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)",raw)
    n.require(len(actual)==1 and list(map(int,actual[0][:2]))==[totals["TX"],totals["RX"]] and int(actual[0][3])>0,"exact original wire totals and zero actor/socket/reference")
    return dict(frames=len(records),totals=totals,waits=len(waits),resumes=len(resumes),status=28)


def candidate(output):
    root=output/"candidate";root.mkdir();shutil.copytree(ROOT/"src",root/"src")
    for name in ["Cargo.toml","Cargo.lock"]:shutil.copyfile(ROOT/name,root/name)
    path=root/PUMP;raw=path.read_text(encoding="utf-8")
    n.require(raw.count(GATE)==1,"one actual preflight wait gate")
    path.write_text(raw.replace(GATE,CONTROL_GATE),encoding="utf-8",newline="\n")
    return root


def verify_candidate(root):
    n.require(root.is_relative_to((ROOT/"target").resolve()),"owned negative source directory")
    paths=[p for p in (ROOT/"src").rglob("*") if p.is_file()]
    for original in paths:
        relative=original.relative_to(ROOT);raw=original.read_bytes()
        if relative.as_posix()==PUMP:
            raw=original.read_text(encoding="utf-8").replace(GATE,CONTROL_GATE).encode()
        n.require((root/relative).read_bytes()==raw,"negative changes only the actual history wait gate: "+relative.as_posix())
    n.require(len([p for p in (root/"src").rglob("*") if p.is_file()])==len(paths),"no added candidate source")


def validate(value):
    n.require(value["schema"]==SCHEMA and value["status"]=="ring3_development_passed" and value["source"]==sh.u.snapshot(),"same exact production source closure")
    n.require(value["fresh_boots"]==2 and value["host_network_modified"] is False and value["public_connections"]==0,"precise bounded boot and host scope")
    n.require([v["control"] for v in value["boots"]]==[True,False],"counterexample precedes positive boot")
    for entry in value["boots"]:
        result=entry["result"];binary=(ROOT/entry["kernel"]).resolve();disk=(ROOT/entry["disk"]).resolve()
        n.require(binary.is_relative_to((ROOT/"target").resolve()) and digest(binary.read_bytes())==entry["kernel_sha256"],"actual immutable compiled kernel")
        n.require(entry["build"]["build"]["exit_code"]==entry["build"]["clippy"]["exit_code"]==0 and result["exit_code"]==(35 if entry["control"] else 33),"both variants compile and reach intended business result")
        if entry["control"]:verify_candidate((ROOT/entry["candidate_root"]).resolve())
        else:n.require(entry["build"]["source"]==value["source"],"positive kernel binds exact production sources")
        args=result["command"];netdev=args[args.index("-netdev")+1]
        n.require("restrict=on" in netdev and re.search(r"guestfwd=tcp:10[.]0[.]2[.]100:80-tcp:127[.]0[.]0[.]1:[0-9]+$",netdev) and args[args.index("-kernel")+1]==str(binary),"actual isolated backend and exact kernel")
        n.require(args[args.index("-drive")+1]=="file="+str(disk)+",format=raw,if=none,id=asyncblock,cache=writeback" and result["uart_commands"][:len(COMMANDS) if not entry["control"] else 2]==COMMANDS[:len(COMMANDS) if not entry["control"] else 2],"actual private disk and slow command")
        with disk.open("rb") as handle:handle.seek(1024*1024);archive=handle.read(entry["volume"]["bytes"])
        n.require(digest(archive)==entry["volume"]["sha256"],"immutable boot archive")
        with tarfile.open(fileobj=io.BytesIO(archive),mode="r") as volume:
            for name,expected in entry["volume"]["entries"].items():
                member=volume.getmember(name);raw=volume.extractfile(member).read()
                n.require(dict(bytes=len(raw),mode=member.mode,sha256=digest(raw))==expected,"exact archive member: "+name)
        n.require(entry["wire"]==wire(result["stdout"],entry["server"],entry["control"]),"independent real wire replay")
    n.require(value["native"]["exit"]==0 and "1 passed; 0 failed" in value["native"]["output"],"exact native expiry and cost assertions executed")
    n.require(value["native_build"]["exit"]==0,"strict native test compilation completed separately")
    executable=(ROOT/value["native_artifact"]["path"]).resolve()
    n.require(executable.is_relative_to((ROOT/"target").resolve()) and digest(executable.read_bytes())==value["native_artifact"]["sha256"]
              and value["native"]["command"][0]==str(executable),"exact compiled native test executable")


def main():
    parser=argparse.ArgumentParser(description=__doc__);platform=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser.add_argument("--zig",type=Path,default=platform/"zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu",type=Path,default=platform/"qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--output-dir",type=Path,default=ROOT/"target/network-external-backpressure")
    parser.add_argument("--verify-receipt",type=Path);args=parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding="utf-8")));print("EXTERNAL_BACKPRESSURE_RECEIPT_OK fresh_boots=0 sha256="+digest(args.verify_receipt.read_bytes()),flush=True);return
    output=args.output_dir.resolve();n.require(not output.exists() and output.is_relative_to((ROOT/"target").resolve()),"fresh owned target output");output.mkdir(parents=True)
    before=sh.u.snapshot();image=nss.nss_cli_image(args.zig,output/"strict-app")
    # Compilation uses the original kernel builder's 1800s tool deadline.
    # The resulting test process retains the original hard 180s deadline.
    compiled=n.run(["cargo","test","--offline","--locked","--lib","--no-run"],env=n.environment(),timeout=1800)
    executables=re.findall(r"Executable unittests [^\n]*\(([^)]+[.]exe)\)",compiled["output"])
    n.require(len(executables)==1,"one actual native unittest executable")
    executable=(ROOT/executables[0]).resolve()
    test=n.run([executable,"network_runtime::tests::short_core_budget_history_full_and_empty_queue_have_no_shared_charge","--exact","--nocapture"],env=n.environment())
    native_artifact=dict(path=executable.relative_to(ROOT).as_posix(),sha256=digest(executable.read_bytes()))
    boots=[]
    for control in [True,False]:
        group=output/("removed-wait" if control else "ordinary-wait");group.mkdir()
        root=candidate(group) if control else ROOT
        a=sh.users(args.qemu,args.zig);nss.install_users(a,args.zig,ROOT/image["artifact"],image)
        kernel=a.build_kernel(candidate=root if control else None,output=group,features=["network-shell-probe"])
        build=json.loads((group/"kernel-build.json").read_text(encoding="utf-8"));disk,volume=prepare_disk(a,group)
        a.UART_COMMANDS=COMMANDS+a.UART_COMMANDS;server=Server();lines=[]
        def observed(line):
            lines.append(line)
            if "net: http error=" in line or "FAIL " in line:server.stop.set()
        try:
            with server:result=a.capture_vm(qemu_args(a,kernel,disk,server.port),35 if control else 33,on_line=observed)
        except BaseException as error:
            save(group/"observed.json",dict(partial="".join(lines),server=server.rows,errors=server.errors,error=repr(error)));raise
        save(group/"observed.json",dict(result=result,server=server.rows,errors=server.errors,volume=volume))
        n.require(not server.errors,"temporary server errors: "+repr(server.errors))
        boots.append(dict(control=control,candidate_root=root.relative_to(ROOT).as_posix() if control else None,build=build,kernel=kernel.relative_to(ROOT).as_posix(),kernel_sha256=digest(kernel.read_bytes()),disk=disk.relative_to(ROOT).as_posix(),volume=volume,result=result,server=server.rows,wire=wire(result["stdout"],server.rows,control)))
    value=dict(schema=SCHEMA,status="ring3_development_passed",source=before,image=image,native=test,native_build=compiled,native_artifact=native_artifact,boots=boots,fresh_boots=2,host_network_modified=False,public_connections=0)
    validate(value);save(output/"receipt.json",value)
    print("EXTERNAL_BACKPRESSURE_ACCEPTANCE_OK fresh_boots=2 controls=1 host_network_modified=false sha256="+digest((output/"receipt.json").read_bytes()),flush=True)


if __name__=="__main__":main()
