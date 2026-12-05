"""Explicit EDNS resolver: modeled syscalls and strict ELF, no guest/public networking."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode=True
import user_dns_acceptance as old
import user_dns_edns_acceptance as parser
import user_dns_pipeline_ring3_acceptance as fixture
import user_dns_records as candidate_records

n,u,ROOT=old.n,old.u,old.ROOT
NET=ROOT/'src/user_runtime/sdk/net'
SDK=NET.parent
OUT=ROOT/'target/network-user-dns-edns-resolver'
SCHEMA='elara.network-user-dns-edns-resolver.v1'
MARK='USER_DNS_EDNS_RESOLVER_NATIVE_OK cases=57 checks=15787 transport=modeled_only dnssec_validated=0'


CANDIDATE_OVERRIDES={}

def native_source(overrides=None):
    selected=dict(CANDIDATE_OVERRIDES);selected.update(overrides or {});overrides=selected
    def read(name):return overrides.get(name,(ROOT/name).read_text(encoding='utf-8')).replace('#include "../net.h"','')
    source=read('src/user_runtime/sdk/net/resolver/mod.c')
    tests=read('src/user_runtime/sdk/net/resolver/edns_tests.c')
    overrides['src/user_runtime/sdk/net/tests.c']=source+'\n'+tests
    return old.old.native_source(overrides)


def execute(zig,name,source,expected=0):
    exe=OUT/(name+'.exe')
    build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                source=source,env=candidate_records.environment())
    return dict(build=build,tests=n.run([exe],expected=expected,env=candidate_records.environment()))


def native(zig):
    result=execute(zig,'native-tests',native_source())
    count=re.findall(r'USER_DNS_EDNS_RESOLVER_NATIVE_OK cases=(\d+) checks=(\d+) transport=modeled_only dnssec_validated=0',result['tests']['output'])
    n.require(count==[('57','15787')] and MARK in result['tests']['output'],'actual production EDNS resolver cases')
    result.update(cases=57,checks=int(count[0][1]),transport='modeled_only',fresh_boots=0)
    return result


def controls(zig):
    path='src/user_runtime/sdk/net/resolver/mod.c';source=(ROOT/path).read_text(encoding='utf-8')
    cases=[
        ('scratch-before-open','if(cap<udp_cap)return EL_NET_TOO_BIG;',
         'if(cap<udp_cap&&0)return EL_NET_TOO_BIG;',
         'DNS_EDNS_RESOLVER_ASSERT el_net_resolve_edns_config("www.baidu.com",&config,scratch,1231,&ip,&report)==EL_NET_TOO_BIG&&!udp_opens'),
        ('edns-query-opt','c->edns,query_edns_for,answer_edns_for,truncated_edns_for',
         'c->edns,((void)query_edns_for,query_legacy_for),answer_edns_for,truncated_edns_for',
         'DNS_EDNS_RESOLVER_ASSERT size==12+sizeof(expected)+(plain_query?0:11)&&size<=sizeof(query)'),
        ('advertised-udp-receive','el_udp_receive((el_u64)fd,p,udp_cap,0)',
         'el_udp_receive((el_u64)fd,p,512,0)',
         'DNS_EDNS_RESOLVER_ASSERT size==(plain_query?512:config.edns.udp_payload)'),
        ('edns-udp-parser',':el_net_dns_answer_edns(host,id,&wire->edns,p,size,ip,reply);',
          ':el_net_dns_answer(host,id,p,size,ip);',
         'DNS_EDNS_RESOLVER_ASSERT scenario(UDP_GOOD)==EL_NET_OK'),
        ('tcp-retains-opt','result=query_for(host,c->nonce,wire,p+2,cap-2,&size);',
         'result=el_net_dns_query(host,c->nonce,p+2,cap-2,&size);',
         'DNS_EDNS_RESOLVER_ASSERT query_at==query_size+2&&be16(tcp_query)==query_size'),
        ('edns-tcp-parser','el_net_dns_answer_tcp_edns(host,id,&wire->edns,p,size,ip,reply)',
         'el_net_dns_answer_tcp(host,id,p,size,ip)',
         'DNS_EDNS_RESOLVER_ASSERT scenario(TCP_NO_OPT)==EL_NET_OK&&!report.edns.opt_present&&tcp_opens==1'),
        ('udp-final-deadline','if(count>=0){\n                if(el_ticks()>=c->deadline)return closed(fd,EL_NET_TIMEOUT,r);',
         'if(count>=0){',
         'DNS_EDNS_RESOLVER_ASSERT scenario(UDP_LATE)==EL_NET_TIMEOUT'),
        ('legacy-udp-final-deadline','if(count>=0){\n                if(el_ticks()>=c->deadline)return closed(fd,EL_NET_TIMEOUT,r);',
         'if(count>=0){',
         'DNS_EDNS_RESOLVER_ASSERT el_net_resolve_config("www.baidu.com",&config.transport,scratch,sizeof(scratch),&ip,&report.transport)==EL_NET_TIMEOUT&&tick==deadline&&!tcp_opens&&closes==1'),
        ('tcp-final-deadline','return el_ticks()<deadline?EL_NET_OK:EL_NET_TIMEOUT;',
         'return EL_NET_OK;',
         'DNS_EDNS_RESOLVER_ASSERT scenario(TCP_FINAL_LATE)==EL_NET_TIMEOUT'),
        ('one-absolute-deadline','return wire->fallback(host,c,p,cap,ip,r,wire,reply);',
         'el_net_dns_config renewed=*c;renewed.deadline=el_ticks()+1000;return wire->fallback(host,&renewed,p,cap,ip,r,wire,reply);',
         'DNS_EDNS_RESOLVER_ASSERT run()==EL_NET_TIMEOUT&&tick<=deadline&&tcp_opens==1&&closes==2'),
        ('udp-close-before-tcp','if(result!=EL_NET_OK)return result;\n                        return wire->fallback(',
         'if(result!=EL_NET_OK&&0)return result;\n                        return wire->fallback(',
         'DNS_EDNS_RESOLVER_ASSERT scenario(UDP_CLOSE_FAIL)==EL_NET_IO&&!tcp_opens'),
        ('original-transfer-bound','if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;',
         '', 'DNS_EDNS_RESOLVER_ASSERT size>0&&size<=EL_NET_TRANSFER_BYTES'),
        ('bounded-udp-attempts','if(r->udp_attempts==3)return closed(fd,EL_NET_TIMEOUT,r);',
         'if(r->udp_attempts==4)return closed(fd,EL_NET_TIMEOUT,r);',
         'DNS_EDNS_RESOLVER_ASSERT scenario(WRONG_ID)==EL_NET_TIMEOUT&&!tcp_opens&&report.transport.udp_attempts==3'),
        ('tcp-frame-capacity','if(size>cap)return closed(fd,EL_NET_TOO_BIG,r);',
         'if(size>65535)return closed(fd,EL_NET_TOO_BIG,r);',
         'DNS_EDNS_RESOLVER_ASSERT scenario(LARGE_PREFIX)==EL_NET_TOO_BIG'),
        ('service-permission-result','return error==-13?EL_NET_PERMISSION:EL_NET_IO;',
         'return error==-14?EL_NET_PERMISSION:EL_NET_IO;',
         'DNS_EDNS_RESOLVER_ASSERT scenario(UDP_DENIED)==EL_NET_PERMISSION'),
    ]
    result=[]
    for name,before,after,guard in cases:
        n.require(source.count(before)==1,'one exact production resolver mutation: '+name)
        overrides={path:source.replace(before,after,1)}
        if name in ['one-absolute-deadline','legacy-udp-final-deadline']:
            # Run this case first; deliberately renewing the deadline must
            # terminate before reaching the separate late-syscall model.
            tests=(NET/'resolver/edns_tests.c').read_text(encoding='utf-8')
            start='int main(void){';n.require(tests.count(start)==1,'one native test entry')
            targeted='reset(TCP_GOOD);config.transport.deadline=deadline=25;\nCHECK(run()==EL_NET_TIMEOUT&&tick<=deadline&&tcp_opens==1&&closes==2);return 0;\n'
            if name=='legacy-udp-final-deadline':targeted='reset(UDP_LATE);plain_query=1;\nCHECK(el_net_resolve_config("www.baidu.com",&config.transport,scratch,sizeof(scratch),&ip,&report.transport)==EL_NET_TIMEOUT&&tick==deadline&&!tcp_opens&&closes==1);return 0;\n'
            tests=tests.replace(start,start+targeted,1)
            overrides['src/user_runtime/sdk/net/resolver/edns_tests.c']=tests
        combined=native_source(overrides);value=execute(zig,'control-'+name,combined,1)
        n.require(guard in value['tests']['output'],'compiled designated resolver assertion: '+name)
        value.update(name=name,guard=guard,synthetic_only=True,fresh_boots=0,
            mutated_source_sha256=hashlib.sha256(combined.encode()).hexdigest())
        result.append(value)
    return result


def regressions(zig):
    previous=parser.OUT;parser.OUT=OUT/'parser';parser.OUT.mkdir(parents=True)
    try:value=dict(parser=parser.native(zig),parser_controls=parser.controls(zig),legacy=parser.legacy(zig))
    finally:parser.OUT=previous
    previous=fixture.OUT;fixture.OUT=OUT/'fixture';fixture.OUT.mkdir(parents=True)
    try:value.update(fixture=fixture.native_fixture(zig),diagnostic_control=fixture.logging_control(zig))
    finally:fixture.OUT=previous
    return value


def freestanding(zig,runtime):
    probe='''#include "net.h"
static unsigned char bytes[4096];
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;(void)env;el_u64 ip=0;
    el_net_dns_edns_config config={{0x0a000002,53000,54000,1000,7,EL_NET_DNS_TCP_ON_TC},{1232,1}};
    el_net_dns_edns_report report;
    return (int)el_net_resolve_edns_config("www.baidu.com",&config,bytes,sizeof(bytes),&ip,&report);
}
'''
    elf=OUT/'edns-resolver-link-probe'
    flags=[zig,'cc','-target','x86_64-linux-musl','-std=c11','-nostdlib','-ffreestanding',
        '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone',
        '-Oz','-fno-vectorize','-fno-slp-vectorize','-g0','-Wall','-Wextra','-Werror',
        '-fPIC','-ffunction-sections','-fdata-sections','-fvisibility=hidden','-shared',
        '-Wl,-e,_start,--gc-sections,--no-undefined,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
    build=n.run([*flags,'-I',NET,SDK/'start.S',runtime,SDK/'threads.c',SDK/'thread.S',
        NET/'dns/mod.c',NET/'resolver/mod.c','-x','c','-','-o',elf],source=probe,env=candidate_records.environment())
    raw=elf.read_bytes()
    return dict(build=build,artifact=elf.relative_to(ROOT).as_posix(),elf=fixture.elf_audit(raw),
        elf_controls=fixture.elf_controls(raw),probe_source_sha256=hashlib.sha256(probe.encode()).hexdigest(),
        runtime=fixture.runtime_identity(runtime),executed=False,fresh_boots=0)


def require_run(value,marker):
    n.require(value['build']['exit']==value['tests']['exit']==0 and marker in value['tests']['output'],
              'actual successful native execution: '+marker)


def verify(path):
    value=json.loads(path.read_text(encoding='utf-8'));e=value['evidence'];r=e['regressions'];legacy=r['legacy']
    n.require(value['schema']==SCHEMA and value['status']=='native_development_passed' and value['source']==u.snapshot(),'exact current native development source')
    require_run(e['native'],MARK)
    n.require(e['native']['cases']==57 and e['native']['checks']==15787 and e['native']['fresh_boots']==0,'exact resolver census')
    for entry,marker in [(r['parser'],parser.MARK),
        (legacy['native'],'USER_DNS_PIPE_NATIVE_OK cases=78 transport=modeled_only'),
        (legacy['oneshot'],'USER_DNS_NATIVE_OK cases=20 transport=modeled_only'),
        (legacy['oneshot']['legacy'],'NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only'),
        (r['fixture'],'DNS_PIPE_FIXTURE_NATIVE_OK cases=26 modeled_helpers_only=1'),
        (r['fixture']['server_lifecycle'],'DNS_PIPE_SERVER_NATIVE_OK scenarios=4 checks=502 production_server=1 transport=modeled_only')]:
        require_run(entry,marker)
    n.require(len(e['controls'])==15 and len(r['parser_controls'])==10 and len(legacy['controls'])==8,'all necessary mutation controls retained')
    controls=[*e['controls'],*r['parser_controls'],*legacy['controls'],r['fixture']['server_lifecycle_control'],r['diagnostic_control']]
    n.require(len(controls)==35,'35 executed mutation controls')
    for control in controls:
        n.require(control['build']['exit']==0 and control['tests']['exit']==1 and control['guard'] in control['tests']['output'],'compiled designated production guard')
    free=e['freestanding'];artifact=(ROOT/free['artifact']).resolve()
    n.require(artifact.is_relative_to((ROOT/'target').resolve()) and free['build']['exit']==0
        and fixture.elf_audit(artifact.read_bytes())==free['elf']
        and fixture.elf_controls(artifact.read_bytes())==free['elf_controls'],'same strict no-undefined W^X ELF')
    n.require(free['runtime']==fixture.runtime_identity(Path(free['runtime']['source']))
        and free['executed'] is False and free['fresh_boots']==0,'original runtime inputs and build-only ELF evidence')
    n.require(value['fresh_boots']==value['new_public_connections']==0
        and value['host_network_modified'] is False and value['dnssec_validated'] is False
        and value['pipeline_edns_integrated'] is False and value['nss_edns_integrated'] is False,'precise modeled-only scope')
    print('USER_DNS_EDNS_RESOLVER_RECEIPT_OK cases=57 controls=15 regression_controls=20 fresh_boots=0 sha256='+hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)


def main():
    global OUT
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,default=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'))
    p.add_argument('--runtime-source',type=Path,default=SDK/'runtime.c')
    p.add_argument('--output-dir',type=Path,default=OUT);p.add_argument('--verify-receipt',type=Path)
    args=p.parse_args();OUT=args.output_dir.resolve()
    if args.verify_receipt:verify(args.verify_receipt);return
    runtime=args.runtime_source.resolve();identity=fixture.runtime_identity(runtime)
    n.require(args.zig.is_file() and OUT.is_relative_to((ROOT/'target').resolve()) and not OUT.exists(),'existing Zig and fresh output inside target')
    OUT.mkdir(parents=True);before=u.snapshot()
    evidence=dict(native=native(args.zig),controls=controls(args.zig),regressions=regressions(args.zig),freestanding=freestanding(args.zig,runtime))
    n.require(before==u.snapshot() and identity==fixture.runtime_identity(runtime),'source and original runtime remain frozen')
    value=dict(schema=SCHEMA,status='native_development_passed',source=before,evidence=evidence,
        fresh_boots=0,new_public_connections=0,host_network_modified=False,dnssec_validated=False,
        pipeline_edns_integrated=False,nss_edns_integrated=False,
        scope='explicit opt-in C EDNS resolver, actual production syscall-boundary models and strict link probe; no Ring3/wire/public-DNS acceptance')
    path=OUT/'native.json'
    with path.open('x',encoding='utf-8',newline='\n') as output:json.dump(value,output,ensure_ascii=False,indent=2);output.write('\n')
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete receipt roundtrip')
    verify(path)
    print('USER_DNS_EDNS_RESOLVER_ACCEPTANCE_OK cases=57 controls=15 regression_controls=20 boots=0',flush=True)


if __name__=='__main__':main()
