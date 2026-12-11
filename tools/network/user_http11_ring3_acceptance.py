"""Real Shell exec HTTP1.0/1.1 on an isolated QEMU socket Ethernet fixture.

www.baidu.com is mapped by this private guest's hosts file to 10.0.2.100. The
response comes from a temporary loopback test process, never public Baidu.
Windows adapters, DNS, routes, firewall, proxy, services and drivers stay intact.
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
import struct
import sys
import tarfile

sys.dont_write_bytecode = True
import user_http11_acceptance as native
import shell_nss_ring3_acceptance as nss
import build_cache
import http_ethernet_fixture
from external_wire import checksum, join_stream

sh, n, ROOT = nss.sh, nss.sh.n, nss.ROOT
OUT = ROOT / "target/network-http11-ring3"
SCHEMA = "elara.network-http11-ring3.v1"
HOST = "www.baidu.com"
PEER = "10.0.2.100"
BODY = b"ELARA_CHUNKED_BODY\n"
PLAIN = b"ELARA_HTTP10_BODY\n"
REPLIES = {
    "/robots.txt": b"HTTP/1.0 200 OK\r\nContent-Length: 18\r\n\r\n" + PLAIN,
    "/chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nELARA_\r\nB\r\nCHUNKED_BOD\r\n2\r\nY\n\r\n0\r\n\r\n",
    "/truncated": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\nBAD",
    "/ambiguous": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
    "/large": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1001\r\n",
}
CASES = [
    ("DEFAULT", "/bin/curl -i http://www.baidu.com/robots.txt", 0, "/robots.txt", b"HTTP/1.0"),
    ("CHUNKED", "/bin/curl --http1.1 http://www.baidu.com/chunked", 0, "/chunked", b"HTTP/1.1"),
    ("HEADERS", "/bin/curl -i --http1.1 http://www.baidu.com/chunked", 0, "/chunked", b"HTTP/1.1"),
    ("INCOMPLETE", "/bin/curl --http1.1 http://www.baidu.com/truncated", 28, "/truncated", b"HTTP/1.1"),
    ("AMBIGUOUS", "/bin/curl --http1.1 http://www.baidu.com/ambiguous", 1, "/ambiguous", b"HTTP/1.1"),
    ("LARGE", "/bin/curl --http1.1 http://www.baidu.com/large", 63, "/large", b"HTTP/1.1"),
    ("HELPER_BAD_ARGS", "/lib/net-http", 2, None, None),
    ("HTTPS", "/bin/curl --http1.1 https://www.baidu.com/", 2, None, None),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def segment(raw, name):
    start, end = "HTTP11_"+name+"_BEGIN\n", "HTTP11_"+name+"_END\n"
    n.require(raw.count(start)==raw.count(end)==1, "unique real command pair: "+name)
    return raw.split(start,1)[1].split(end,1)[0]


def command_list(mode):
    result=[]
    for name, command, _, _, _ in selected(mode):
        result += ["echo HTTP11_"+name+"_BEGIN",command,"status","echo HTTP11_"+name+"_END"]
    return result


def allowed_modes():
    return ["allowed-"+item[0].lower() for item in CASES[:6]]


def selected(mode):
    if mode=="allowed":return CASES
    if mode in allowed_modes():
        # Separate boots preserve exact error attribution; the ports runner
        # independently verifies continuous commands in the same boot.
        return [item for item in CASES[:6] if mode=="allowed-"+item[0].lower()]+CASES[6:]
    n.require(mode in ["missing-helper","denied"],"known HTTP boot mode");return CASES[:2]


def expected_passes(denied):
    old=json.loads((ROOT/"docs/network-shell-acceptance-2026-12-02.json").read_text(encoding="utf-8"))
    text=old["evidence"]["denied"]["boot"]["stdout"] if denied else old["evidence"]["shell"][0]["boots"][0]["boot"]["stdout"]
    names=re.findall(r"^PASS (\S+)",text,re.M)
    n.require(len(names)==len(set(names))==(20 if denied else 21),"original complete Shell scenario identities")
    return names


def kernel_guard(result,denied=False):
    raw=result["stdout"]
    n.require(result["exit_code"]==33 and result["uart_controls"]==[0,1],"full original kernel and UART controls complete")
    n.require(re.findall(r"^PASS (\S+)",raw,re.M)==expected_passes(denied),"all exact original full Shell scenario identities")
    for marker in ("USER_ACCEPTANCE_OK","EXTERNAL_DMA_RECLAIM pages=3","DEVICE_ASYNC_SUBMITTED 2",
                   "DEVICE_ASYNC_COMPLETED 2 irq=","CONTEXT_MODE xsave-avx"):
        n.require(marker in raw,"complete original DMA/IRQ/CPU lifecycle: "+marker)
    n.require("FAIL " not in raw,"no hidden kernel failure")
    if "/bin/compiler_memory" in result.get("uart_commands",[]):sh.memory_guard(raw)


def kernel_controls(result,denied):
    kernel_guard(result,denied);cases=[];names=expected_passes(denied)
    for name in names:
        changed=copy.deepcopy(result);changed["stdout"]=changed["stdout"].replace("PASS "+name,"HIDDEN "+name,1)
        cases.append(("missing:"+name,changed))
    for name,key,value in (("exit-code","exit_code",0),("uart-controls","uart_controls",[0])):
        changed=copy.deepcopy(result);changed[key]=value;cases.append((name,changed))
    for name,text in (("duplicate-identity","PASS "+names[0]+"\n"+result["stdout"]),
                      ("identity-order",result["stdout"].replace("PASS "+names[0],"PASS HTTP11_TEMP",1).replace("PASS "+names[1],"PASS "+names[0],1).replace("PASS HTTP11_TEMP","PASS "+names[1],1))):
        changed=copy.deepcopy(result);changed["stdout"]=text;cases.append((name,changed))
    rejected=[]
    for name,changed in cases:
        try:kernel_guard(changed,denied)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError("accepted altered full kernel evidence: "+name)
    if "/bin/compiler_memory" in result.get("uart_commands",[]):
        rejected.extend("original-memory:"+name for name in sh.memory_controls(result["stdout"]))
    return rejected


class Server(http_ethernet_fixture.Server):
    def __init__(self):
        super().__init__(REPLIES)


def prepare_disk(a, directory, mode):
    previous=nss.CONFIG
    nss.CONFIG=[("etc/nsswitch.conf",b"hosts: files dns\n",0o444),
                ("etc/hosts",b"10.0.2.100 www.baidu.com\n",0o444),
                ("etc/resolv.conf",b"nameserver 10.0.2.3\n",0o444)]
    try: path,info=nss.disk(a,directory)
    finally: nss.CONFIG=previous
    if mode=="missing-helper":
        with path.open("rb") as handle: handle.seek(1024*1024);data=handle.read(info["bytes"])
        stream=io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(data),mode="r") as old,tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as new:
            for member in old.getmembers():
                if member.name!="lib/net-http": new.addfile(member,old.extractfile(member) if member.isfile() else None)
        data=stream.getvalue();info=copy.deepcopy(info);info["entries"].pop("lib/net-http");info.update(bytes=len(data),sha256=digest(data))
        with path.open("r+b") as handle: handle.seek(1024*1024);handle.write(data);handle.write(bytes(1024*1024-len(data)))
    return path,info


def qemu_args(a,binary,path,port):
    n.require(type(port) is int and 0<port<65536,"bounded private Ethernet port")
    args=nss.qemu_args(a,binary,path);at=args.index("-netdev")+1
    args[at]="socket,id=net0,connect=127.0.0.1:"+str(port)
    args[-1]="virtio-net-pci,disable-legacy=on,netdev=net0,mac=02:00:00:00:00:01,addr=5"
    return args


def vm_guard(result,binary,path,port):
    actual=result["command"]
    n.require(actual and Path(actual[0]).is_file() and Path(actual[0]).name.lower()=="qemu-system-x86_64.exe",
              "existing actual QEMU executable")
    n.require(len(actual)>=2 and actual[-2]=="-chardev","one actual UART capture suffix")
    uart=re.fullmatch(r"socket,id=uart,host=127[.]0[.]0[.]1,port=([1-9][0-9]{0,4})",actual[-1])
    n.require(uart is not None and int(uart[1])<65536,"bounded private actual UART")
    expected=list(map(str,qemu_args(argparse.Namespace(QEMU=actual[0]),binary,path,port)))
    expected[expected.index("-serial")+1]="chardev:uart"
    expected += ["-chardev",actual[-1]]
    n.require(actual==expected,"exact full dual-core VM command with only private Ethernet and UART")


def ethernet_guard(raw,events):
    n.require(isinstance(events,list),"recorded independent Ethernet transcript")
    n.require([event["ordinal"] for event in events]==list(range(len(events))),"complete ordered fixture transcript")
    nic=re.findall(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n",raw)
    n.require(all(event["direction"] in ["TX","RX"] for event in events),"only observed Ethernet directions")
    for direction in ["TX","RX"]:
        n.require([encoded for d,encoded in nic if d==direction]==[event["hex"] for event in events if event["direction"]==direction],
                  "actual NIC and independent Ethernet peer agree byte for byte: "+direction)


def frame_records(raw):
    records=[]
    for direction,encoded in re.findall(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n",raw):
        data=bytes.fromhex(encoded);n.require(len(data)>=14,"real Ethernet bounds")
        kind=struct.unpack_from("!H",data,12)[0]
        if kind==0x806:
            n.require(len(data)>=42,"real ARP bounds");records.append((direction,len(data),None));continue
        n.require(kind==0x800,"only private IPv4 traffic");ip=data[14:]
        n.require(len(ip)>=20 and ip[0]==0x45,"IPv4 bounds");length=struct.unpack_from("!H",ip,2)[0]
        n.require(20<=length<=len(ip) and checksum(ip[:20])==0 and struct.unpack_from("!H",ip,6)[0]&0x3fff==0,"real IPv4 checksum/fragment bounds")
        tcp=ip[20:length];n.require(ip[9]==6 and len(tcp)>=20,"fixed hosts sends no DNS or unrelated protocols")
        source,target=ip[12:16],ip[16:20];pseudo=source+target+b"\0\6"+struct.pack("!H",len(tcp))
        n.require(checksum(pseudo+tcp)==0,"real TCP checksum")
        local,peer=(source,target) if direction=="TX" else (target,source)
        first,second=struct.unpack_from("!HH",tcp);ports=(first,second) if direction=="TX" else (second,first)
        n.require(local==bytes([10,0,2,15]) and peer==bytes([10,0,2,100]) and ports==(54000,80),"original granted peer and ports")
        width=(tcp[12]>>4)*4;n.require(20<=width<=len(tcp),"real TCP header bounds")
        seq,ack=struct.unpack_from("!II",tcp,4);records.append((direction,len(data),dict(seq=seq,ack=ack,flags=tcp[13],data=tcp[width:])))
    return records


def graceful_close(packets,bases,streams):
    n.require(all(not p["flags"]&4 for _,p in packets),"successful HTTP flow never resets")
    ends={d:(bases[d]+len(streams[d]))&0xffffffff for d in ["TX","RX"]};fins={}
    for direction in ["TX","RX"]:
        found=[(i,p) for i,(d,p) in enumerate(packets) if d==direction and p["flags"]&1]
        n.require(found,"successful HTTP has real FIN: "+direction)
        n.require(all((p["seq"]+len(p["data"]))&0xffffffff==ends[direction] and p["flags"]&16 for _,p in found),
                  "FIN follows all actual HTTP bytes: "+direction)
        fins[direction]=found[-1]
        other="RX" if direction=="TX" else "TX"
        n.require(any(i>found[-1][0] and d==other and p["flags"]&16 and p["ack"]==(ends[direction]+1)&0xffffffff
                      for i,(d,p) in enumerate(packets)),"peer acknowledges actual FIN: "+direction)
    last=max(fins,key=lambda d:fins[d][0]);other="RX" if last=="TX" else "TX"
    final=[(i,p) for i,(d,p) in enumerate(packets) if i>fins[last][0] and d==other and p["flags"]==16
           and not p["data"] and p["ack"]==(ends[last]+1)&0xffffffff and p["seq"]==(ends[other]+1)&0xffffffff]
    n.require(final,"final pure ACK completes actual bidirectional FIN sequence")
    return dict(fin_seq=ends,final_ack_direction=other,final_ack_seq=final[0][1]["seq"],
                final_ack_ack=final[0][1]["ack"],reset=False)


def close_controls(packets,bases,streams):
    close=graceful_close(packets,bases,streams);cases=[]
    for direction in ["TX","RX"]:
        changed=[(d,p) for d,p in packets if not (d==direction and p["flags"]&1)]
        cases.append(("missing-"+direction+"-fin",changed))
        changed=copy.deepcopy(packets)
        for d,p in changed:
            if d==direction and p["flags"]&1:p["seq"]=(p["seq"]+1)&0xffffffff
        cases.append(("wrong-"+direction+"-fin-sequence",changed))
    final_direction=close["final_ack_direction"];last_fin=max(i for i,(_,p) in enumerate(packets) if p["flags"]&1)
    def final(i,d,p):
        return i>last_fin and d==final_direction and p["flags"]==16 and not p["data"] and p["ack"]==close["final_ack_ack"]
    cases.append(("missing-final-ack",[(d,p) for i,(d,p) in enumerate(packets) if not final(i,d,p)]))
    changed=copy.deepcopy(packets)
    for i,(d,p) in enumerate(changed):
        if final(i,d,p):p["ack"]=(p["ack"]+1)&0xffffffff
    cases.append(("wrong-final-ack",changed))
    changed=copy.deepcopy(packets);d,p=copy.deepcopy(changed[-1]);p["flags"]|=4;changed.append((d,p));cases.append(("reset-after-success",changed))
    rejected=[]
    for name,changed in cases:
        try:graceful_close(changed,bases,streams)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError("accepted altered graceful HTTP close: "+name)
    return rejected


def closing_wire_controls(raw,validate,local_port=54000):
    """Alter only real closing fields; preserve lengths/accounting and checksums."""
    validate(raw);pattern=re.compile(r"EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n");flow=[]
    for ordinal,match in enumerate(pattern.finditer(raw)):
        data=bytes.fromhex(match[2])
        if len(data)<54 or data[12:14]!=b"\x08\x00" or data[14]!=0x45 or data[23]!=6:continue
        first,second=struct.unpack_from("!HH",data,34);direction=match[1]
        if (first if direction=="TX" else second)!=local_port:continue
        length=struct.unpack_from("!H",data,16)[0];width=(data[46]>>4)*4
        seq,ack=struct.unpack_from("!II",data,38)
        flow.append(dict(ordinal=ordinal,start=match.start(),direction=direction,raw=data,seq=seq,ack=ack,
                         flags=data[47],payload_bytes=length-20-width))
    fins={d:[p for p in flow if p["direction"]==d and p["flags"]&1] for d in ["TX","RX"]}
    n.require(all(fins.values()),"wire controls require actual bidirectional FIN baseline")
    last=max((p for values in fins.values() for p in values),key=lambda p:p["ordinal"])
    other="RX" if last["direction"]=="TX" else "TX"
    final=[p for p in flow if p["ordinal"]>last["ordinal"] and p["direction"]==other and p["flags"]==16
           and not p["payload_bytes"] and p["ack"]==(last["seq"]+last["payload_bytes"]+1)&0xffffffff]
    n.require(final,"wire controls require actual final ACK baseline");cases=[]
    for direction in ["TX","RX"]:
        cases.append(("missing-"+direction+"-fin",[(p,"flags",p["flags"]&~1) for p in fins[direction]]))
        cases.append(("wrong-"+direction+"-fin-sequence",[(p,"seq",(p["seq"]+1)&0xffffffff) for p in fins[direction]]))
    cases.extend([("missing-final-ack",[(p,"flags",p["flags"]&~16) for p in final]),
                  ("wrong-final-ack",[(p,"ack",(p["ack"]+1)&0xffffffff) for p in final]),
                  ("reset-after-success",[(final[-1],"flags",final[-1]["flags"]|4)])]);rejected=[]
    for name,changes in cases:
        edits={}
        for packet,field,value in changes:
            data=bytearray(packet["raw"])
            if field=="flags":data[47]=value
            else:struct.pack_into("!I",data,38 if field=="seq" else 42,value)
            length=struct.unpack_from("!H",data,16)[0];data[50:52]=b"\0\0"
            pseudo=bytes(data[26:34])+b"\0\6"+struct.pack("!H",length-20)
            struct.pack_into("!H",data,50,checksum(pseudo+bytes(data[34:14+length])))
            n.require(len(data)==len(packet["raw"]) and checksum(pseudo+bytes(data[34:14+length]))==0,"closing mutation preserves actual TCP checksum and frame size")
            edits[packet["start"]]=bytes(data).hex()
        changed=pattern.sub(lambda m:m[0].replace(m[2],edits[m.start()],1) if m.start() in edits else m[0],raw)
        n.require(changed!=raw,"actual closing wire field changed: "+name)
        try:validate(changed)
        except (AssertionError,KeyError,ValueError) as error:
            n.require(any(word in str(error) for word in ["FIN","final pure ACK","never resets"]),"closing mutation fails the closing predicate, not another guard: "+str(error))
            rejected.append(name)
        else:raise AssertionError("accepted altered graceful closing wire: "+name)
    return rejected


def wire(raw,rows,mode):
    n.require("USER_ACCEPTANCE_OK" in raw and "EXTERNAL_DMA_RECLAIM pages=3" in raw and "FAIL " not in raw,"full original Ring3 and DMA lifecycle")
    records=frame_records(raw);totals={direction:sum(size for d,size,_ in records if d==direction) for direction in ["TX","RX"]}
    lifecycle=re.findall(r"^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$",raw,re.M)
    chosen=selected(mode)
    if not mode.startswith("allowed"):
        n.require(not records and not rows and not lifecycle and "SHELL_NETWORK_GRANT denied" in raw,"denied-kernel permission/exec failure emits zero private NIC frames")
        for name,_,_,_,_ in CASES[:2]:
            # Both versions execute the same bounded helper: Permission is 10;
            # an absent helper fails frontend exec before any TCP call (IO=8).
            error=10 if mode=="denied" else 8
            part=segment(raw,name);n.require(re.search(r"(?m)^1$",part)
                and re.findall(r"(?m)^net: http error=([0-9]+)$",part)==[str(error)],
                "actual rejected curl/exec typed error and exit")
        return dict(frames=0,totals=totals,commands=2)
    n.require(len(lifecycle)==1 and list(map(int,lifecycle[0][:2]))==[totals["TX"],totals["RX"]],"exact original wire accounting and zero actor/socket/reference")
    count=sum(item[3] is not None for item in chosen)
    n.require(int(lifecycle[0][3])>0 and len(rows)==count and all(row["sent"] for row in rows),"complete real private HTTP exchange and IRQ")
    exchanges=[]
    for name,_,status,path,version in chosen:
        part=segment(raw,name);n.require(re.search(r"(?m)^"+str(status)+r"$",part),"actual command status: "+name)
        clean=re.sub(r"EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n","",part)
        packets=[(d,p) for d,_,p in frame_records(part) if p]
        if path is None:
            n.require(not packets,"argument/HTTPS rejects before TCP");continue
        bases={}
        for direction,p in packets:
            if p["flags"]&2: bases[direction]=(p["seq"]+1)&0xffffffff
        n.require(set(bases)=={"TX","RX"},"real TCP handshake in command window")
        n.require(any(d=="RX" and p["flags"]&18==18 and p["ack"]==bases["TX"] for d,p in packets),"SYNACK acknowledges actual request flow")
        streams={direction:join_stream([(p["seq"],p["data"]) for d,p in packets if d==direction and p["data"]],bases[direction]) for direction in ["TX","RX"]}
        expected=b"GET "+path.encode()+b" "+version+b"\r\nHost: www.baidu.com\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n"
        n.require(streams["TX"]==expected,"actual request version and complete request bytes")
        row=rows[len(exchanges)];sent=bytes.fromhex(row["response_hex"])
        n.require(row["path"]==path and row["request_hex"]==expected.hex(),"independent server and NIC request agreement")
        if name=="INCOMPLETE":
            initial=REPLIES[path];progress=streams["RX"][len(initial):]
            n.require(streams["RX"].startswith(initial) and len(progress)>=2 and set(progress)=={ord("x")}
                      and sent.startswith(streams["RX"]) and len(sent)-len(streams["RX"])<=1,
                      "slow incomplete chunk makes real progress until guest absolute deadline")
            n.require(not any(d=="RX" and p["flags"]&5 for d,p in packets)
                      and "net: http error=7\n" in clean,"HTTP deadline wins without peer EOF/reset or TCP idle error")
        else:n.require(streams["RX"]==REPLIES[path]==sent,"independent server and NIC complete response bytes")
        if name=="DEFAULT":n.require(REPLIES[path].decode().replace("\r\n","\n") in clean,"original default HTTP1.0 stdout")
        elif name in ["CHUNKED","HEADERS"]:
            n.require(BODY.decode() in clean and "6\nELARA_" not in clean,"real helper removes chunk framing")
            n.require(("Transfer-Encoding: chunked" in clean)==(name=="HEADERS"),"body-only versus include-header stdout")
        else:n.require("net: http error=" in clean and "HTTP/1.1" not in clean and "BAD" not in clean,"failed transfer does not publish partial response")
        exchange=dict(name=name,request_sha256=digest(streams["TX"]),response_sha256=digest(streams["RX"]),status=status)
        if name in ["DEFAULT","CHUNKED","HEADERS"]:
            exchange["close"]=graceful_close(packets,bases,streams)
            exchange["close_controls"]=close_controls(packets,bases,streams)
        exchanges.append(exchange)
    return dict(frames=len(records),totals=totals,commands=len(chosen),exchanges=exchanges)


def oracle_controls(raw,rows,mode):
    candidates={
        "no-wire":re.sub(r"EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n","",raw),
        "bad-body":raw.replace(BODY.decode(),"WRONG_CHUNKED_BODY"),
        "bad-status":re.sub(r"(?m)^63$","0",raw),
        "no-default-stdout":raw.replace(PLAIN.decode(),"WRONG_HTTP10_BODY"),
        "not-absolute-timeout":raw.replace("net: http error=7\n","net: http error=8\n"),
    }
    if mode in ["missing-helper","denied"]:
        candidates["wrong-rejection-error"]=re.sub(r"(?m)^net: http error=(?:8|10)$","net: http error=7",raw)
        candidates["wrong-rejection-status"]=re.sub(r"(?m)^1$","0",raw)
    rejected=[]
    for name,changed in candidates.items():
        if changed==raw:continue
        try:wire(changed,rows,mode)
        except (AssertionError,ValueError,KeyError):rejected.append(name)
        else:raise AssertionError("accepted altered HTTP Ring3 evidence: "+name)
    if mode in ["allowed-default","allowed-chunked","allowed-headers"]:
        rejected.extend("closing-wire:"+name for name in closing_wire_controls(raw,lambda value:wire(value,rows,mode)))
    return rejected


def validate(value):
    n.require(value["schema"]==SCHEMA and value["status"]=="ring3_development_passed" and value["source"]==native.sources(),"same frozen HTTP sources and Ring3 grade")
    n.require(value["host_network_modified"] is False and value["public_connections"]==0 and value["tls_verified"] is False and value["dhcp_dns_integrated"] is False
              and value["backend"]=="qemu-socket-loopback-ethernet" and value["fixture_host_mapping"]=={HOST:PEER},"precise private fixture scope")
    path=(ROOT/value["native_receipt"]).resolve();n.require(path.is_relative_to((ROOT/"target").resolve()) and digest(path.read_bytes())==value["native_receipt_sha256"],"exact same-source native receipt")
    native.verify_value(json.loads(path.read_text(encoding="utf-8")))
    n.require(value["fresh_boots"]==8 and [item["mode"] for item in value["boots"]]==allowed_modes()+["missing-helper","denied"],"eight full actual boot modes preserve original port history")
    n.require(value["build_cache"]==str(build_cache.checked_cache(build_cache.CACHE_ROOT)),"only existing shared D-drive Cargo cache")
    controls=set()
    for image in [value["image"],value["image"]["http_worker"]]:
        binary=(ROOT/image["artifact"]).resolve();n.require(binary.is_relative_to((ROOT/"target").resolve()) and cli_audit(binary.read_bytes())==image["elf"],"exact strict frontend/worker ELF")
    for item in value["boots"]:
        build=item["build"];binary=(ROOT/build["artifact"]["path"]);result=item["result"]
        n.require(build["source"]==value["source"]["code"]["code"] and build["build"]["exit_code"]==build["clippy"]["exit_code"]==0
                  and digest(binary.read_bytes())==build["artifact"]["sha256"] and result["exit_code"]==33,"exact successful kernel build and actual boot")
        denied=not item["mode"].startswith("allowed")
        n.require(build["features"]==["network-shell-denied-control" if denied else "network-shell-probe"],"intended actual kernel grant feature")
        kernel_guard(result,denied)
        ethernet_guard(result["stdout"],item["server_events"])
        n.require(item["kernel_controls"]==kernel_controls(result,denied),"each exact original kernel identity and UART/exit control rejects")
        common=["--offline","--locked","--manifest-path",str(ROOT/"src/user_runtime/baremetal/Cargo.toml"),
                "--release","--target","x86_64-unknown-none","--target-dir",str(build_cache.CACHE_ROOT.resolve()/"kernel"),
                "--features",build["features"][0]]
        for action in ["build","clippy"]:
            n.require(build[action]["command"]==["cargo",action,*common,*(["--","-D","warnings"] if action=="clippy" else [])],
                      "exact strict mainline command and shared kernel cache: "+action)
        n.require(("SHELL_NETWORK_GRANT denied" if denied else "SHELL_NETWORK_GRANT explicit_udp53_tcp80 inherited=true") in result["stdout"],"actual original Shell grant choice")
        actual=result["command"]
        expected=dict(value["image"]["http_worker"]["elf"]);entries=item["volume"]["entries"]
        n.require(entries["bin/curl"]["sha256"]==value["image"]["sha256"]
                  and entries["bin/getent"]["sha256"]==value["image"]["sha256"],"same strict frontend installed twice")
        if item["mode"]=="missing-helper":n.require("lib/net-http" not in entries,"actual missing-helper image")
        else:n.require(entries["lib/net-http"]==dict(bytes=expected["bytes"],sha256=expected["sha256"],mode=0o111),"same strict exec worker installed")
        disk_path=(ROOT/item["disk"]).resolve();n.require(disk_path.is_relative_to((ROOT/"target").resolve()),"owned actual boot disk")
        vm_guard(result,binary,disk_path,item["fixture_port"])
        n.require(result["uart_commands"][:len(command_list(item["mode"]))]==command_list(item["mode"]),"actual command sequence binds recorded boot")
        with disk_path.open("rb") as handle:
            handle.seek(1024*1024);archive=handle.read(item["volume"]["bytes"]);handle.seek(-512,os.SEEK_END)
            n.require(digest(archive)==item["volume"]["sha256"] and digest(handle.read(512))==item["volume"]["fixture_sha256"],"immutable actual archive and original block fixture")
        with tarfile.open(fileobj=io.BytesIO(archive),mode="r") as volume:
            names=[member.name for member in volume.getmembers()]
            n.require(len(names)==len(set(names)),"actual archive has no duplicate members")
            for name,entry in entries.items():
                member=volume.getmember(name);raw=volume.extractfile(member).read()
                n.require(dict(bytes=len(raw),mode=member.mode,sha256=digest(raw))==entry,"actual frozen archive member: "+name)
        n.require(item["wire"]==wire(result["stdout"],item["server"],item["mode"]),"independent HTTP wire replay")
        n.require(item["oracle_controls"]==oracle_controls(result["stdout"],item["server"],item["mode"]),"independent HTTP wire counterexamples")
        controls.update(item["oracle_controls"])
    closing={"closing-wire:"+name for name in ["missing-TX-fin","wrong-TX-fin-sequence","missing-RX-fin",
             "wrong-RX-fin-sequence","missing-final-ack","wrong-final-ack","reset-after-success"]}
    n.require(controls=={"no-wire","bad-body","bad-status","no-default-stdout","not-absolute-timeout",
                         "wrong-rejection-error","wrong-rejection-status"}|closing,
               "all original five, two exact rejection and seven checksum-correct closing wire counterexamples executed")


def cli_audit(raw):
    return native.cli.fixture.elf_audit(raw)


def save(path,value):
    with path.open("x",encoding="utf-8",newline="\n") as handle:
        json.dump(value,handle,ensure_ascii=False,indent=2);handle.write("\n");handle.flush();os.fsync(handle.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8"))==value,"durable observed JSON roundtrip")


def tamper(value):
    changes=[("grade",["status"],"milestone_passed"),("boot-count",["fresh_boots"],7),
             ("private-scope",["public_connections"],1),("host-network",["host_network_modified"],True),
             ("tls",["tls_verified"],True),("native-identity",["native_receipt_sha256"],"0"*64),
             ("worker-elf",["image","http_worker","elf","sha256"],"0"*64),
             ("build-cache",["build_cache"],str(ROOT/"target/private-copy-cache")),
             ("kernel-identities",["boots",0,"kernel_controls"],[]),
             ("mode",["boots",1,"mode"],"allowed"),
             ("actual-exit",["boots",0,"result","exit_code"],0),
             ("ethernet-transcript",["boots",0,"server_events"],[]),
             ("fixture-port",["boots",0,"fixture_port"],0)]
    verify=[]
    for name,keys,replacement in changes:
        candidate=copy.deepcopy(value);parent=candidate
        for key in keys[:-1]:parent=parent[key]
        parent[keys[-1]]=replacement
        try:validate(candidate)
        except (AssertionError,ValueError,KeyError,OSError):verify.append(name)
        else:raise AssertionError("accepted forged Ring3 receipt: "+name)
    return verify


def main():
    global OUT
    parser=argparse.ArgumentParser(description=__doc__);platform=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools")
    parser.add_argument("--zig",type=Path,default=platform/"zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--qemu",type=Path,default=platform/"qemu-20260811/qemu-system-x86_64.exe")
    parser.add_argument("--output-dir",type=Path,default=OUT);parser.add_argument("--native-receipt",type=Path)
    parser.add_argument("--cache-root",type=Path,default=build_cache.CACHE_ROOT)
    parser.add_argument("--verify-receipt",type=Path);args=parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding="utf-8")));print("HTTP11_RING3_RECEIPT_OK boots=8 fresh_boots=0 sha256="+digest(args.verify_receipt.read_bytes()),flush=True);return
    n.require(args.native_receipt is not None and args.native_receipt.is_file(),"existing same-source native acceptance")
    native.verify_value(json.loads(args.native_receipt.read_text(encoding="utf-8")))
    cache_root=build_cache.checked_cache(args.cache_root)
    OUT=args.output_dir.resolve();n.require(not OUT.exists() and OUT.is_relative_to((ROOT/"target").resolve()),"fresh owned Ring3 target output");OUT.mkdir(parents=True)
    before=native.sources();image=nss.nss_cli_image(args.zig,OUT/"strict-apps");boots=[]
    for denied in [False,True]:
        directory=OUT/("denied" if denied else "allowed");directory.mkdir()
        a=build_cache.wrap_guest_capture(sh.users(args.qemu,args.zig),cache_root);nss.install_users(a,args.zig,ROOT/image["artifact"],image)
        features=["network-shell-denied-control" if denied else "network-shell-probe"]
        binary=a.build_kernel(output=directory,features=features);build=json.loads((directory/"kernel-build.json").read_text(encoding="utf-8"))
        for mode in (["missing-helper","denied"] if denied else allowed_modes()):
            group=directory/mode;group.mkdir();path,volume=prepare_disk(a,group,mode);previous=a.UART_COMMANDS
            a.UART_COMMANDS=command_list(mode)+previous
            lines=[];server=Server()
            def observed(line):
                lines.append(line)
                if mode=="allowed-incomplete" and "net: http error=" in line:server.stop_response.set()
            try:
                with server:result=a.capture_vm(qemu_args(a,binary,path,server.port),33,on_line=observed)
            except BaseException as error:
                save(group/"observed.json",dict(mode=mode,build=build,partial="".join(lines),volume=volume,
                     server=server.rows,server_events=server.events,errors=server.errors,error=repr(error)))
                raise
            finally:a.UART_COMMANDS=previous
            save(group/"observed.json",dict(mode=mode,build=build,result=result,volume=volume,server=server.rows,server_events=server.events,errors=server.errors))
            n.require(not server.errors,"private HTTP server errors: "+repr(server.errors))
            item=dict(mode=mode,build=build,result=result,volume=volume,server=server.rows,server_events=server.events,fixture_port=server.port,disk=path.relative_to(ROOT).as_posix())
            item["kernel_controls"]=kernel_controls(result,denied)
            item["wire"]=wire(result["stdout"],server.rows,mode)
            item["oracle_controls"]=oracle_controls(result["stdout"],server.rows,mode)
            boots.append(item)
    value=dict(schema=SCHEMA,status="ring3_development_passed",source=before,image=image,boots=boots,fresh_boots=8,
               native_receipt=args.native_receipt.resolve().relative_to(ROOT).as_posix(),native_receipt_sha256=digest(args.native_receipt.read_bytes()),
               backend="qemu-socket-loopback-ethernet",fixture_host_mapping={HOST:PEER},
               host_network_modified=False,public_connections=0,tls_verified=False,dhcp_dns_integrated=False,build_cache=str(cache_root))
    n.require(before==native.sources(),"frozen source throughout all actual boots");validate(value)
    print("HTTP11_RING3_TAMPER_OK rejected="+str(len(tamper(value))),flush=True)
    path=OUT/"ring3.json"
    with path.open("x",encoding="utf-8",newline="\n") as handle:json.dump(value,handle,ensure_ascii=False,indent=2);handle.write("\n");handle.flush();os.fsync(handle.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8"))==value,"durable Ring3 JSON roundtrip")
    print("HTTP11_RING3_ACCEPTANCE_OK boots=8 public_connections=0 host_network_modified=false sha256="+digest(path.read_bytes()),flush=True)


if __name__=="__main__":main()
