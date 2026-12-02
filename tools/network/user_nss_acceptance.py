"""Explicit bounded Elara NSS config through original VFS and network grants."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import user_dns_acceptance as prior
import user_dns_records as records
n,s,u,ROOT=prior.n,prior.s,prior.u,prior.ROOT
OUT=ROOT/'target/network-user-nss'
NET=ROOT/'src/user_runtime/sdk/net'


def native_source(overrides=None):
    overrides=dict(overrides or {})
    def read(path):return overrides.get(path.relative_to(ROOT).as_posix(),path.read_text(encoding='utf-8'))
    resolver=read(NET/'resolver/mod.c').replace('#include "../net.h"','')
    nss=read(NET/'nss/mod.c').replace('#include "../net.h"','')
    tests=read(NET/'nss/tests.c').replace('#include "../net.h"','')
    # Preserve the actual SDK path-normalizing open wrapper, not a fake direct VFS open.
    runtime=read(ROOT/'src/user_runtime/sdk/runtime.c')
    open_wrapper=next(line for line in runtime.splitlines() if line.startswith('el_i64 el_open('))
    zero_wrapper=re.search(r'void \*el_memset\([\s\S]*?\n}',runtime).group()
    overrides['src/user_runtime/sdk/net/tests.c']='\n'.join([open_wrapper,zero_wrapper,resolver,nss,tests])
    return prior.old.native_source(overrides)


def native(zig):
    exe=OUT/'native-tests.exe'
    build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                source=native_source(),env=n.environment())
    tests=n.run([exe],env=n.environment())
    count=re.findall(r'USER_NSS_NATIVE_OK cases=(\d+) transport=modeled_only',tests['output'])
    n.require(count==['42'],'exact new NSS boundary cases')
    return dict(build=build,tests=tests,cases=int(count[0]))


def controls(zig):
    nss=(NET/'nss/mod.c').read_text(encoding='utf-8')
    resolver=(NET/'resolver/mod.c').read_text(encoding='utf-8')
    cases=[
        ('validate-before-root-dot','nss','el_net_result result=el_net_dns_query(out,0,query,sizeof(query),&used);',
         "if(out[s.n-1]=='.')out[s.n-1]=0;el_net_result result=el_net_dns_query(out,0,query,sizeof(query),&used);",
         'NSS_ASSERT lookup("LOCAL.ELARA..",&ip)==EL_NET_INVALID&&!dns_calls'),
        ('unusable-partial-config','nss', '!c->ready||','', 'NSS_ASSERT lookup("local.elara",&ip)==EL_NET_INVALID&&!dns_calls'),
        ('permission-must-stop-nss','nss','if(result!=EL_NET_NO_ADDRESS)return result;',
         'if(result==EL_NET_OK)return result;', 'NSS_ASSERT lookup("local.elara",&ip)==EL_NET_PERMISSION'),
        ('hosts-bound-must-not-silently-truncate','nss','if(c->names==EL_NET_NSS_NAMES)return EL_NET_TOO_BIG;',
         'if(c->names==EL_NET_NSS_NAMES)return EL_NET_OK;', 'NSS_ASSERT load(1000)==EL_NET_TOO_BIG'),
        ('original-vfs-read-bound','nss','if(count>256)count=256;',
         '', 'NSS_ASSERT c<=256'),
        ('tc-question-identity','resolver','el_net_result identity=truncated_for(host,c->nonce,wire,p,(el_u64)count);',
         'el_net_result identity=((void)truncated_for,EL_NET_OK);', 'DNS_RESOLVER_ASSERT resolve(WRONG_QUESTION'),
        ('tcp-body-capacity','resolver','if(size>cap)return closed(fd,EL_NET_TOO_BIG,r);',
         'if(size>65535)return closed(fd,EL_NET_TOO_BIG,r);','DNS_RESOLVER_ASSERT resolve(LARGE_LENGTH'),
        ('typed-tcp-permission','resolver','return error==-13?EL_NET_PERMISSION:EL_NET_IO;',
         'return EL_NET_IO;','DNS_RESOLVER_ASSERT resolve(DENY_TCP'),
    ]
    results=[]
    for name,kind,old,new,guard in cases:
        source=nss if kind=='nss' else resolver;n.require(source.count(old)==1,'unique original code guard: '+name)
        path='src/user_runtime/sdk/net/'+kind+'/mod.c';overrides={path:source.replace(old,new,1)}
        program=native_source(overrides) if kind=='nss' else prior.native_source(overrides)
        exe=OUT/('control-'+name+'.exe')
        build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                    source=program,env=n.environment())
        tests=n.run([exe],expected=1,env=n.environment())
        n.require(guard in tests['output'],'compiled required failing assertion: '+name)
        results.append(dict(name=name,guard=guard,build=build,tests=tests))
    return results


def users(qemu,zig,denied):
    a=prior.users(qemu,zig);original=a.build_users
    def build_users(root,output):
        original(root,output);sdk=root/'src/user_runtime/sdk'
        flags=[zig,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding',
               '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone',
               # Keep the original 16 KiB loader gate: vectorized byte-memory
               # loops cost more code than scalar loops in this bounded probe.
               '-Oz','-fno-vectorize','-fno-slp-vectorize','-g0','-Werror','-Wall','-Wextra','-fPIC','-ffunction-sections','-fdata-sections',
               '-fvisibility=hidden','-shared','-DEL_NET_NSS_PROBE',
               '-Wl,-e,_start,--no-undefined,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        if denied:flags.append('-DEL_NET_NSS_DENIED')
        a.capture([*flags,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                   sdk/'net/dns/mod.c',sdk/'net/resolver/mod.c',sdk/'net/nss/mod.c',
                   root/'src/user_runtime/apps/net_dns/mod.c','-o',output/'users/network'])
        n.require((output/'users/network').stat().st_size<=16*1024,'unchanged original Ring3 ELF capacity')
    a.build_users=build_users;return a


def config_disk(a,output,denied):
    path,volume,fixture=s.socket_disk(a,output);stream=io.BytesIO()
    files=[('etc/nsswitch.conf',b'hosts: files dns\n',0o444),
           ('etc/hosts',b'203.0.113.9 local.elara local-alias\n',0o444),
           ('etc/resolv.conf',b'nameserver 10.0.0.2\n',0 if denied else 0o444)]
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(volume),mode='r') as old:
            for member in old.getmembers():archive.addfile(member,old.extractfile(member))
        for name,body,mode in files:
            info=tarfile.TarInfo(name);info.size,info.mode,info.mtime=len(body),mode,0
            archive.addfile(info,io.BytesIO(body))
    volume=stream.getvalue();n.require(len(volume)<=1024*1024,'original boot archive capacity')
    with path.open('r+b') as f:f.seek(1024*1024);f.write(volume)
    return path,volume,fixture


def nss_wire(out,denied):
    direct='RING3_NSS_INDEPENDENT_DIRECT_PROBE_BEGIN'
    begin=direct if denied else 'RING3_NSS_DNS_BEGIN source=resolv.conf'
    n.require(out.count(begin)==1,'one actual declared operation boundary')
    before,after=out.split(begin,1)
    n.require('SOCKET_NIC_TX' not in before,'no network frame before explicit DNS phase')
    if denied:
        n.require('RING3_NSS_CONFIG_DENIED_OK file=resolv.conf errno=-13 no_dns=1' in before,
                  'actual original VFS denied config and unusable partial NSS state')
    else:
        for marker in ['RING3_NSS_FILES_OK host=LOCAL.ELARA. ipv4=203.0.113.9 no_dns=1',
                       'RING3_NSS_LITERAL_OK ipv4=203.0.113.10 no_dns=1']:
            n.require(before.count(marker)==1,'actual NSS source result before network')
    return dict(config_read_denied=denied,pre_dns_wire_frames=0,dns=prior.wire.verify(out,False),
                wire_controls=prior.wire.controls(out,False),
                limitation='denied NSS never resolves; separate direct API then runs original wire regression' if denied else None)


def guests(a,binary,output,mode,denied):
    old_disk,old_wire,extra=u.disk,u.wire,u.EXTRA
    def disk(app,out):
        u.disk=old_disk
        try:return config_disk(app,out,denied)
        finally:u.disk=disk
    def combined(out,mode):return dict(raw_irq=old_wire(out,mode),nss=nss_wire(out,denied))
    u.disk,u.wire,u.EXTRA=disk,combined,[*extra,'ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim']
    try:return u.guests(a,binary,output,mode)
    finally:u.disk,u.wire,u.EXTRA=old_disk,old_wire,extra


def build(args,denied):
    a=users(args.qemu,args.zig,denied);output=OUT/args.mode/('permission-denied' if denied else 'configured')
    features=['network-user-dns-probe']+(['network-msix-probe'] if args.mode=='msix' else [])
    binary=a.build_kernel(output=output,features=features)
    return dict(denied=denied,mode=args.mode,build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
                boots=guests(a,binary,output,args.mode,denied))


def verify(path):
    value=json.loads(path.read_text(encoding='utf-8'));n.require(value['source']==u.snapshot(),'same full source freeze')
    n.require(value['evidence']['native']['cases']==42,'exact recorded native cases')
    checks=value['evidence']['controls'];n.require(len(checks)==8,'eight necessary code-guard counterexamples')
    for c in checks:
        n.require(c['build']['exit']==0 and c['tests']['exit']==1 and c['guard'] in c['tests']['output'],
                  'compiled required assertion: '+c['name'])
    record=value['evidence']['records']
    n.require(record['cases']==9 and record['controls']==1,'nine bounded-record cases and original negative control')
    for index,item in enumerate(record['runs']):
        n.require(item['build']['exit']==0 and item['tests']['exit']==index
                  and item['expected_marker'] in item['tests']['output'],'actual compiled diagnostic record guard')
    boots=0
    for item in value['evidence'].get('guests',[]):
        for run in item['boots']['runs']:
            n.require(run['exit_code']==33 and nss_wire(run['stdout'],item['denied'])==run['independent_wire']['nss'],
                      'independent recorded original guest wire')
            boots+=1
    n.require(boots in [0,4],'bounded exact boot count')
    print('USER_NSS_RECEIPT_OK recorded_boots='+str(boots)+' fresh_boots=0 sha256='+hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)


def main():
    global OUT
    p=argparse.ArgumentParser(description=__doc__)
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    p.add_argument('--native-only',action='store_true')
    p.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--mode',choices=['intx','msix'],default='intx')
    p.add_argument('--verify-receipt',type=Path)
    p.add_argument('--output-dir',type=Path,default=OUT)
    args=p.parse_args()
    OUT=args.output_dir.resolve()
    if args.verify_receipt:verify(args.verify_receipt);return
    n.require(args.zig.is_file(),'existing verified Zig')
    OUT.mkdir(parents=True,exist_ok=True);before=u.snapshot()
    evidence=dict(native=native(args.zig),controls=controls(args.zig),records=records.native(args.zig,OUT/'records'))
    if not args.native_only:
        n.require(args.qemu.is_file(),'existing verified QEMU')
        evidence['guests']=[build(args,denied) for denied in [False,True]]
    n.require(before==u.snapshot(),'unchanged complete source')
    value=dict(schema='elara.network-user-nss.v1',status='development_passed',source=before,evidence=evidence,
               host_network_configuration_changes=False,new_public_connections=0)
    path=OUT/('native.json' if args.native_only else args.mode+'.json');path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete JSON roundtrip')
    print('USER_NSS_ACCEPTANCE_OK native='+str(evidence['native']['cases'])+' controls='+str(len(evidence['controls']))+' boots='+str(0 if args.native_only else 4),flush=True)


if __name__=='__main__':main()
