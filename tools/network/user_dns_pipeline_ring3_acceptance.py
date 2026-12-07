"""Prepare/run an independent bounded pipeline Ring3 fixture on a private hub.

Default only builds native tests and the strict <=16KiB application. QEMU runs
require --run-guests. No host adapters, routes, DNS, proxy or services are changed.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode=True
import user_dns_pipeline_acceptance as pipeline
import user_dns_pipeline_wire as wire
prior=pipeline.prior
n,s,u,ROOT=prior.n,prior.s,prior.u,prior.ROOT
OUT=ROOT/'target/network-user-dns-pipeline-ring3'
APP=ROOT/'src/user_runtime/apps/net_dns_pipeline'
SDK=ROOT/'src/user_runtime/sdk'


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def runtime_identity(path):
    paths=[path,path.parent/'elara.h',path.parent/'compiler_memory/mod.h']
    n.require(all(p.is_file() for p in paths),'existing shared SDK runtime and compiler-memory ABI; do not copy an adapter')
    n.require('#include "compiler_memory/mod.h"' in path.read_text(encoding='utf-8'),'actual original runtime includes its compiler-memory ABI')
    return dict(source=str(path),external=path!=SDK/'runtime.c',files={str(p):digest(p) for p in paths})


def elf_audit(data):
    n.require(len(data)<=16*1024 and len(data)>=64 and data[:7]==b'\x7fELF\x02\x01\x01','unchanged 16KiB LE ELF64 gate')
    kind,machine,version=struct.unpack_from('<HHI',data,16)
    n.require((kind,machine,version)==(3,62,1),'actual x86_64 PIE ELF')
    entry,phoff,shoff=struct.unpack_from('<QQQ',data,24)
    phsize,phcount,shsize,shcount=struct.unpack_from('<HHHH',data,54)
    n.require(phsize==56 and 0<phcount<=32 and phoff+phsize*phcount<=len(data),'bounded ELF program headers')
    segments=[struct.unpack_from('<IIQQQQQQ',data,phoff+i*phsize) for i in range(phcount)]
    loads=[p for p in segments if p[0]==1]
    n.require(loads and all(p[5]<=p[6] and p[2]+p[5]<=len(data) and p[1]&3!=3 for p in loads),'file-backed segment bounds and original W^X')
    n.require(any(p[1]&1 and p[3]<=entry<p[3]+p[5] for p in loads),'entry lies inside file-backed executable segment')
    n.require(not any(p[0]==3 for p in segments),'no external PT_INTERP')
    dynamics=[p for p in segments if p[0]==2];n.require(len(dynamics)==1,'real bounded dynamic metadata')
    needed=[]
    for at in range(dynamics[0][2],dynamics[0][2]+dynamics[0][5],16):
        tag,value=struct.unpack_from('<qQ',data,at)
        if not tag:break
        if tag==1:needed.append(value)
    n.require(not needed,'no DT_NEEDED or libc dependency')
    n.require(shsize==64 and 0<shcount<=64 and shoff+shsize*shcount<=len(data),'bounded ELF section inventory')
    sections=[struct.unpack_from('<IIQQQQIIQQ',data,shoff+i*shsize) for i in range(shcount)]
    undefined=[];symbols=0
    for section in sections:
        if section[1]!=11:continue
        n.require(section[9]==24 and section[6]<len(sections),'bounded dynsym layout')
        strings=sections[section[6]];names=data[strings[4]:strings[4]+strings[5]]
        for at in range(section[4],section[4]+section[5],24):
            name,_,_,index,_,_=struct.unpack_from('<IBBHQQ',data,at)
            n.require(name<len(names) and names.find(b'\0',name)>=0,'bounded dynamic symbol name')
            text=names[name:names.find(b'\0',name)].decode('ascii');symbols+=1
            if text and not index:undefined.append(text)
    n.require(symbols and not undefined,'no undefined dynamic symbol, including weak symbols')
    return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),load_segments=len(loads),
                dynamic_symbols=symbols,undefined=undefined,needed=needed,entry=entry,wx=False)


def elf_controls(data):
    changes={'loader-capacity':data+bytes(16*1024-len(data)+1)}
    changed=bytearray(data);struct.pack_into('<Q',changed,24,0xfffffffffffff000);changes['entry']=bytes(changed)
    changed=bytearray(data);phoff=struct.unpack_from('<Q',data,32)[0];count=struct.unpack_from('<H',data,56)[0]
    for i in range(count):
        at=phoff+56*i
        if struct.unpack_from('<I',data,at)[0]==1:
            struct.pack_into('<I',changed,at+4,7);break
    changes['wx-segment']=bytes(changed);rejected=[]
    for name,candidate in changes.items():
        n.require(candidate!=data,'nonempty ELF control')
        try:elf_audit(candidate)
        except (AssertionError,ValueError,struct.error):rejected.append(name)
        else:raise AssertionError('ELF audit accepted '+name)
    return rejected


def build_app(args,output):
    output.mkdir(parents=True,exist_ok=True)
    flags=[args.zig,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding','-fno-stack-protector',
           '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone','-Oz','-fno-vectorize',
           '-fno-slp-vectorize','-g0','-Werror','-Wall','-Wextra','-fPIC','-ffunction-sections','-fdata-sections',
           '-fvisibility=hidden','-shared',
           '-Wl,--no-undefined,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
    path=output/'network'
    build=n.run([*flags,SDK/'start.S',args.runtime_source,SDK/'threads.c',SDK/'thread.S',SDK/'net/dns/mod.c',
                 SDK/'net/pipeline/mod.c',APP/'mod.c','-o',path],env=n.environment())
    raw=path.read_bytes();audit=elf_audit(raw);controls=elf_controls(raw)
    return dict(build=build,elf=audit,elf_controls=controls,runtime=runtime_identity(args.runtime_source))


def fixture_source(app=None):
    app=(app if app is not None else (APP/'mod.c').read_text(encoding='utf-8')).replace('#include "../../sdk/net/net.h"','')
    tests=(APP/'tests.c').read_text(encoding='utf-8')
    return prior.old.native_source({'src/user_runtime/sdk/net/tests.c':'#define EL_DNS_PIPE_FIXTURE_NATIVE\n'+app+'\n'+tests})


def native_fixture(zig):
    exe=OUT/'fixture-native.exe'
    build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],source=fixture_source(),env=n.environment())
    test=n.run([exe],env=n.environment())
    n.require('DNS_PIPE_FIXTURE_NATIVE_OK cases=26 modeled_helpers_only=1' in test['output'],'actual fixture/helper and one-write diagnostic checks')
    lifecycle,control=native_server(zig)
    return dict(build=build,tests=test,cases=26,server_lifecycle=lifecycle,server_lifecycle_control=control)


def server_source(app=None):
    app=(app if app is not None else (APP/'mod.c').read_text(encoding='utf-8')).replace('#include "../../sdk/net/net.h"','')
    source=(SDK/'net/pipeline/mod.c').read_text(encoding='utf-8').replace('#include "../net.h"','')
    for symbol in ['error','release','finish','failed','system_failure','wait_tick','transfer']:
        source=re.sub(r'\b'+symbol+r'\b','pipeline_'+symbol,source)
    tests=(APP/'tests.c').read_text(encoding='utf-8')
    combined='#define EL_DNS_PIPE_SERVER_NATIVE\n'+source+'\n'+app+'\n'+tests
    return prior.old.native_source({'src/user_runtime/sdk/net/tests.c':combined})


def native_server(zig):
    def execute(name,source,expected):
        exe=OUT/(name+'.exe')
        build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],source=server_source(source),env=n.environment())
        return dict(build=build,tests=n.run([exe],expected=expected,env=n.environment()))
    app=(APP/'mod.c').read_text(encoding='utf-8')
    positive=execute('server-lifecycle',app,0)
    n.require('DNS_PIPE_SERVER_NATIVE_OK scenarios=4' in positive['tests']['output'],
              'real production deny server executes four deferred-transport lifecycle scenarios')
    positive.update(scenarios=4,production_server=True,transport='modeled_only',fresh_boots=0)
    old="el_udp_send((el_u64)udp,scratch,160,1)!=160||!gate(ready,0,'D')||el_close((el_u64)udp)"
    new="el_udp_send((el_u64)udp,scratch,160,1)!=160||el_close((el_u64)udp)"
    tail='    if(el_close(ready))return 212;return 80;'
    n.require(app.count(old)==1 and app.count(tail)==1,'one actual UDP close/confirmation lifecycle gate')
    restored=app.replace(old,new,1).replace(tail,"    if(deny&&!gate(ready,0,'D'))return 211;\n"+tail,1)
    control=execute('control-close-before-confirmation',restored,1)
    guard='PIPE_SERVER_ASSERT delivered==1&&!dropped&&done_reads==1'
    n.require(guard in control['tests']['output'],'old production close-before-confirmation drops the queued echo')
    control.update(name='udp-close-before-confirmation',guard=guard,synthetic_only=True,fresh_boots=0)
    return positive,control


def logging_control(zig):
    source=(APP/'mod.c').read_text(encoding='utf-8')
    old='return el_write_wait(fd,r->bytes,r->used)==(el_i64)r->used;'
    new='el_i64 first=el_write_wait(fd,r->bytes,1);return first==1&&el_write_wait(fd,r->bytes+1,r->used-1)==(el_i64)(r->used-1);'
    n.require(source.count(old)==1,'one production diagnostic write gate')
    exe=OUT/'control-split-diagnostic.exe'
    build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],source=fixture_source(source.replace(old,new,1)),env=n.environment())
    test=n.run([exe],expected=1,env=n.environment());guard='PIPE_FIXTURE_ASSERT log_emit(7,&record)&&output_calls==1'
    n.require(guard in test['output'],'fragmented real diagnostic emitter fails its exact single-write assertion')
    return dict(name='single-write-diagnostic',build=build,tests=test,guard=guard)


def users(args):
    a=u.users(args.qemu,args.zig);original=a.build_users
    def build_users(root,output):
        n.require(root==ROOT,'only this frozen source root')
        original(root,output);build_app(args,output/'users')
    a.build_users=build_users;return a


def guests(a,binary,output,mode,denied):
    old_disk,old_wire,extra=u.disk,u.wire,u.EXTRA
    def disk(app,out):
        u.disk=old_disk
        try:return s.socket_disk(app,out)
        finally:u.disk=disk
    def combined(out,mode):
        return dict(raw_irq=old_wire(out,mode),pipeline=wire.verify(out,denied),wire_controls=wire.controls(out,denied))
    u.disk,u.wire,u.EXTRA=disk,combined,[*extra,wire.PASS]
    try:return u.guests(a,binary,output,mode)
    finally:u.disk,u.wire,u.EXTRA=old_disk,old_wire,extra


def build(args,denied):
    a=users(args);output=OUT/args.mode/('denied' if denied else 'allowed')
    features=['network-user-dns-pipeline-deny-control' if denied else 'network-user-dns-pipeline-probe']
    if args.mode=='msix':features.append('network-msix-probe')
    binary=a.build_kernel(output=output,features=features)
    result=dict(denied=denied,mode=args.mode,build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
                app=elf_audit((output/'users/network').read_bytes()))
    if args.run_guests:result['boots']=guests(a,binary,output,args.mode,denied)
    return result


def main():
    global OUT
    p=argparse.ArgumentParser(description=__doc__)
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    p.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--runtime-source',type=Path,default=SDK/'runtime.c')
    p.add_argument('--output-dir',type=Path,default=OUT)
    p.add_argument('--mode',choices=['intx','msix'],default='intx')
    group=p.add_mutually_exclusive_group();group.add_argument('--build-only',action='store_true');group.add_argument('--run-guests',action='store_true')
    p.add_argument('--verify-receipt',type=Path)
    args=p.parse_args();OUT=args.output_dir.resolve();args.runtime_source=args.runtime_source.resolve()
    if args.verify_receipt:
        value=json.loads(args.verify_receipt.read_text(encoding='utf-8'))
        n.require(value['schema']=='elara.network-user-dns-pipeline-ring3.v1' and value['source']==u.snapshot(),'same full source and receipt schema')
        n.require(value['runtime']==runtime_identity(Path(value['runtime']['source'])),'same actual SDK compiler-memory ABI inputs')
        e=value['evidence']
        for key,marker in [('sdk_native','USER_DNS_PIPE_NATIVE_OK cases=78 transport=modeled_only'),
                           ('fixture_native','DNS_PIPE_FIXTURE_NATIVE_OK cases=26 modeled_helpers_only=1')]:
            item=e[key];n.require(item['build']['exit']==item['tests']['exit']==0 and marker in item['tests']['output'],'actual recorded native execution: '+key)
        n.require(len(e['sdk_controls'])==8,'all SDK production controls')
        for item in [*e['sdk_controls'],e['diagnostic_control']]:
            n.require(item['build']['exit']==0 and item['tests']['exit']==1 and item['guard'] in item['tests']['output'],'compiled specific production failure')
        n.require(e['synthetic_oracle']==wire.selftest(),'same explicitly synthetic oracle self-tests')
        raw=(args.verify_receipt.parent/'app/network').read_bytes()
        n.require(e['app']['build']['exit']==0 and elf_audit(raw)==e['app']['elf'] and elf_controls(raw)==e['app']['elf_controls'],'same strictly linked actual ELF')
        n.require(value['private_hub_only'] is True and value['host_network_configuration_changes'] is False and value['new_public_connections']==0,'explicit private-scope evidence')
        boots=0
        for item in value['evidence'].get('guests',[]):
            n.require(item['build']['build']['exit_code']==item['build']['clippy']['exit_code']==0,'actual kernel build and strict Clippy')
            for run in item.get('boots',{}).get('runs',[]):
                n.require(run['exit_code']==33 and wire.verify(run['stdout'],item['denied'])==run['independent_wire']['pipeline'] and
                          wire.controls(run['stdout'],item['denied'])==run['independent_wire']['wire_controls'],'original captured wire and mutations')
                boots+=1
        n.require(boots==value['fresh_boots'] and boots in [0,4] and value['status']==('ring3_development_passed' if boots else 'prepared_not_booted'),'exact recorded boot count and evidence grade')
        print('DNS_PIPE_RING3_RECEIPT_OK recorded_boots='+str(boots)+' fresh_boots=0 sha256='+digest(args.verify_receipt),flush=True);return
    n.require(args.zig.is_file(),'existing verified Zig')
    if args.run_guests:n.require(args.qemu.is_file(),'existing verified QEMU')
    OUT.mkdir(parents=True,exist_ok=True);before=u.snapshot();runtime=runtime_identity(args.runtime_source)
    previous=pipeline.OUT;pipeline.OUT=OUT/'sdk-native';pipeline.OUT.mkdir(parents=True,exist_ok=True)
    try:evidence=dict(sdk_native=pipeline.native(args.zig),sdk_controls=pipeline.controls(args.zig),sdk_legacy=pipeline.legacy(args.zig))
    finally:pipeline.OUT=previous
    evidence['fixture_native']=native_fixture(args.zig);evidence['diagnostic_control']=logging_control(args.zig);evidence['synthetic_oracle']=wire.selftest()
    evidence['app']=build_app(args,OUT/'app')
    if args.build_only or args.run_guests:evidence['guests']=[build(args,denied) for denied in [False,True]]
    n.require(before==u.snapshot() and runtime==runtime_identity(args.runtime_source),'all source and external runtime inputs unchanged')
    count=4 if args.run_guests else 0
    value=dict(schema='elara.network-user-dns-pipeline-ring3.v1',status='ring3_development_passed' if count else 'prepared_not_booted',
               source=before,runtime=runtime,evidence=evidence,fresh_boots=count,private_hub_only=True,
               host_network_configuration_changes=False,new_public_connections=0)
    name=args.mode+'.json' if count else args.mode+'-build.json' if args.build_only else 'prepared.json'
    path=OUT/name;path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete JSON roundtrip')
    print('DNS_PIPE_RING3_'+('ACCEPTANCE' if count else 'PREPARED')+'_OK native=78 fixture=26 controls=8 diagnostic_controls=1 app_bytes='+str(evidence['app']['elf']['bytes'])+' boots='+str(count),flush=True)


if __name__=='__main__':main()
