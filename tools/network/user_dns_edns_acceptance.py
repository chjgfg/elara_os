"""Bounded EDNS(0) parser evidence; no host sockets, guest boots or DNSSEC validation."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
import user_dns_pipeline_acceptance as prior
n,u,ROOT=prior.n,prior.u,prior.ROOT
NET=ROOT/'src/user_runtime/sdk/net'
OUT=ROOT/'target/network-user-dns-edns'
MARK='USER_DNS_EDNS_NATIVE_OK cases=103 hostile_cases=8192 transport=parser_only'


def native_source(overrides=None):
    overrides=dict(overrides or {})
    tests=(NET/'dns/edns_tests.c').read_text(encoding='utf-8').replace('#include "../net.h"','')
    overrides['src/user_runtime/sdk/net/tests.c']=tests
    return prior.prior.old.native_source(overrides)


def compile_native(zig,exe,source):
    return n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                 source=source,env=n.environment())


def native(zig):
    exe=OUT/'native-tests.exe'
    build=compile_native(zig,exe,native_source());tests=n.run([exe],env=n.environment())
    n.require(MARK in tests['output'],'103 executed EDNS guards and hostile sweep')
    return dict(build=build,tests=tests,cases=103,hostile_cases=8192)


def controls(zig):
    path='src/user_runtime/sdk/net/dns/mod.c';source=(ROOT/path).read_text(encoding='utf-8')
    cases=[
        ('local-udp-cap','config->udp_payload<=EL_NET_DNS_EDNS_MAX_UDP','config->udp_payload<=65535',
         'DNS_EDNS_ASSERT el_net_dns_query_edns(host,0x1234,&config,query,sizeof(query),&b)==EL_NET_INVALID&&b==777'),
        ('unique-opt','index<an+ns||found->opt_present||','index<an+ns||(found->opt_present&&0)||',
         'DNS_EDNS_ASSERT parse()==EL_NET_INVALID'),
        ('additional-only-opt','if(index<an+ns||','if((index<an+ns&&0)||',
         'DNS_EDNS_ASSERT parse()==EL_NET_INVALID'),
        ('wire-root-opt','p[start]!=0||at!=start+1','((p[start]!=0||at!=start+1)&&0)',
         'DNS_EDNS_ASSERT parse()==EL_NET_INVALID'),
        ('extended-rcode','found->rcode|=(unsigned)p[at+4]<<4;','found->rcode|=0;',
         'DNS_EDNS_ASSERT parse()==EL_NET_UNSUPPORTED&&metadata.rcode==16'),
        ('tc-keeps-edns-gates','int tc=(p[2]&2)!=0;found->rcode=p[3]&15;',
         'int tc=(p[2]&2)!=0;found->rcode=p[3]&15;if(tc)return EL_NET_TRUNCATED;',
         'DNS_EDNS_ASSERT parse()==EL_NET_UNSUPPORTED&&truncated()==EL_NET_UNSUPPORTED'),
        ('option-length','if(length>end-payload)return EL_NET_INVALID;',
         'if(length>end-payload&&0)return EL_NET_INVALID;', 'DNS_EDNS_ASSERT parse()==EL_NET_INVALID'),
        ('option-count','if(++options>EL_NET_DNS_EDNS_OPTIONS)return EL_NET_TOO_BIG;',
         'if(++options>65535)return EL_NET_TOO_BIG;', 'DNS_EDNS_ASSERT parse()==EL_NET_TOO_BIG'),
        ('complete-consumption','if(at!=n)return EL_NET_INVALID;\n    el_net_result code=edns_rcode(found);',
         'if(at>n)return EL_NET_INVALID;\n    el_net_result code=edns_rcode(found);',
         'DNS_EDNS_ASSERT parse()==EL_NET_INVALID&&truncated()==EL_NET_INVALID'),
        ('tc-complete-question',
         'if(!equal(&owner,&wanted)||word(p+at)!=1||word(p+at+2)!=1)return EL_NET_MISMATCH;\n    *after=at+4;',
         'if((!equal(&owner,&wanted)&&0)||word(p+at)!=1||word(p+at+2)!=1)return EL_NET_MISMATCH;\n    *after=at+4;',
         'DNS_EDNS_ASSERT parse()==EL_NET_MISMATCH&&truncated()==EL_NET_MISMATCH'),
    ]
    result=[]
    for name,old,new,guard in cases:
        n.require(source.count(old)==1,'unique production EDNS mutation: '+name)
        changed=source.replace(old,new,1);exe=OUT/('control-'+name+'.exe')
        combined=native_source({path:changed});build=compile_native(zig,exe,combined)
        tests=n.run([exe],expected=1,env=n.environment())
        n.require(guard in tests['output'],'designated necessary EDNS assertion: '+name)
        result.append(dict(name=name,file=path,guard=guard,build=build,tests=tests,
            mutated_source_sha256=hashlib.sha256(combined.encode()).hexdigest()))
    return result


def legacy(zig):
    previous=prior.OUT;prior.OUT=OUT/'legacy-pipeline';prior.OUT.mkdir(parents=True,exist_ok=True)
    try:return dict(native=prior.native(zig),controls=prior.controls(zig),oneshot=prior.legacy(zig))
    finally:prior.OUT=previous


def freestanding(zig):
    sdk=ROOT/'src/user_runtime/sdk';obj=OUT/'dns-edns.o'
    flags=[zig,'cc','-target','x86_64-linux-musl','-std=c11','-ffreestanding',
        '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone',
        '-Oz','-Wall','-Wextra','-Werror']
    result=dict(object=n.run([*flags,'-c',NET/'dns/mod.c','-o',obj],env=n.environment()))
    # Link the actual module and SDK, retaining every new EDNS entry. This is a
    # build probe only, never reported as a running Ring3 application.
    probe='''#include "net.h"
static unsigned char bytes[1232];
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;(void)env;el_u64 size=0,ip=0;
    el_net_dns_edns config={1232,1};el_net_dns_edns_reply reply;
    int result=(int)el_net_dns_query_edns("www.baidu.com",7,&config,bytes,sizeof(bytes),&size);
    result+=(int)el_net_dns_answer_edns("www.baidu.com",7,&config,bytes,size,&ip,&reply);
    result+=(int)el_net_dns_answer_tcp_edns("www.baidu.com",7,&config,bytes,size,&ip,&reply);
    return result+(int)el_net_dns_truncated_edns("www.baidu.com",7,&config,bytes,size);
}
'''
    elf=OUT/'edns-link-probe'
    result['link']=n.run([*flags,'-nostdlib','-fPIC','-ffunction-sections','-fdata-sections',
        '-fvisibility=hidden','-shared',
        '-Wl,-e,_start,--gc-sections,--no-undefined,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096',
        '-I',NET,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',NET/'dns/mod.c',
        '-x','c','-','-o',elf],source=probe,env=n.environment())
    n.require(elf.stat().st_size<=16*1024,'original bounded user ELF ceiling')
    result['probe_source_sha256']=hashlib.sha256(probe.encode()).hexdigest()
    result['artifacts']=[dict(name=p.name,bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                         for p in [obj,elf]]
    return result


def verify(path):
    value=json.loads(path.read_text(encoding='utf-8'));e=value['evidence'];old=e['legacy']
    n.require(value['schema']=='elara.network-user-dns-edns.v1' and value['status']=='native_development_passed','parser-only scope')
    n.require(value['source']==u.snapshot(),'complete current source freeze')
    for entry,marker in [(e['native'],MARK),(old['native'],'USER_DNS_PIPE_NATIVE_OK cases=78 transport=modeled_only'),
        (old['oneshot'],'USER_DNS_NATIVE_OK cases=20 transport=modeled_only'),
        (old['oneshot']['legacy'],'NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only')]:
        n.require(entry['build']['exit']==entry['tests']['exit']==0 and marker in entry['tests']['output'],'recorded actual native execution')
    n.require(e['native']['cases']==103 and e['native']['hostile_cases']==8192 and len(e['controls'])==10 and len(old['controls'])==8,'exact bounded evidence counts')
    for c in [*e['controls'],*old['controls']]:
        n.require(c['build']['exit']==0 and c['tests']['exit']==1 and c['guard'] in c['tests']['output'],'compiled designated necessary control')
    free=e['freestanding'];n.require(free['object']['exit']==free['link']['exit']==0,'actual freestanding no-libc build')
    for artifact in free['artifacts']:
        target=path.parent/artifact['name']
        n.require(target.is_file() and target.stat().st_size==artifact['bytes'] and hashlib.sha256(target.read_bytes()).hexdigest()==artifact['sha256'],'freestanding artifact identity')
    n.require(value['fresh_boots']==value['new_public_connections']==0 and value['host_network_modified'] is False
              and value['dnssec_validated'] is False and value['edns_transport_integrated'] is False,'explicit limits')
    print('USER_DNS_EDNS_RECEIPT_OK fresh_boots=0 sha256='+hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)


def main():
    global OUT
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,default=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'))
    p.add_argument('--output-dir',type=Path,default=OUT);p.add_argument('--verify-receipt',type=Path)
    args=p.parse_args();OUT=args.output_dir.resolve()
    if args.verify_receipt:verify(args.verify_receipt);return
    n.require(args.zig.is_file(),'existing Zig');OUT.mkdir(parents=True,exist_ok=True);before=u.snapshot()
    evidence=dict(native=native(args.zig),controls=controls(args.zig),legacy=legacy(args.zig),freestanding=freestanding(args.zig))
    n.require(before==u.snapshot(),'unchanged current source during evidence collection')
    value=dict(schema='elara.network-user-dns-edns.v1',status='native_development_passed',source=before,evidence=evidence,
        fresh_boots=0,new_public_connections=0,host_network_modified=False,dnssec_validated=False,edns_transport_integrated=False)
    path=OUT/'native.json';path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete JSON roundtrip')
    print('USER_DNS_EDNS_ACCEPTANCE_OK cases=103 controls=10 legacy_pipeline=78 legacy_oneshot=20 boots=0',flush=True)


if __name__=='__main__':main()
