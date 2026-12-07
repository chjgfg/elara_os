"""Native-only bounded user DNS TCP pipeline; never opens host networking."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode=True
import user_dns_acceptance as prior
n,u,ROOT=prior.n,prior.u,prior.ROOT
NET=ROOT/'src/user_runtime/sdk/net'
OUT=ROOT/'target/network-user-dns-pipeline'


def native_source(overrides=None):
    overrides=dict(overrides or {})
    source=overrides.get('src/user_runtime/sdk/net/pipeline/mod.c',(NET/'pipeline/mod.c').read_text(encoding='utf-8'))
    source=source.replace('#include "../net.h"','')
    # Translation units have private symbols; only their names change in the
    # in-memory combined harness, as in the original SDK native acceptance.
    for symbol in ['error','release','finish','failed','system_failure','wait_tick','transfer']:
        source=re.sub(r'\b'+symbol+r'\b','pipeline_'+symbol,source)
    tests=(NET/'pipeline/tests.c').read_text(encoding='utf-8').replace('#include "../net.h"','')
    overrides['src/user_runtime/sdk/net/tests.c']=source+'\n'+tests
    return prior.old.native_source(overrides)


def native(zig):
    exe=OUT/'native-tests.exe'
    build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                source=native_source(),env=n.environment())
    tests=n.run([exe],env=n.environment())
    count=re.findall(r'USER_DNS_PIPE_NATIVE_OK cases=(\d+) transport=modeled_only',tests['output'])
    n.require(count==['78'],'all actual bounded pipeline cases')
    return dict(build=build,tests=tests,cases=int(count[0]))


def controls(zig):
    source=(NET/'pipeline/mod.c').read_text(encoding='utf-8')
    cases=[
        ('retired-id-reuse','if(p->ids_used&&id<=p->last_id)return EL_NET_MISMATCH;',
         '', 'DNS_PIPE_ASSERT el_net_dns_pipeline_submit(&pipe,"www.baidu.com",1)==EL_NET_MISMATCH'),
        ('response-id-routing','p->slots[slot].id!=id','(p->slots[slot].id!=id&&id>65535)',
         'DNS_PIPE_ASSERT run_pipe()==EL_NET_OK&&pipe.state==EL_NET_DNS_PIPE_OPEN&&opens==1&&!closes&&pipe.responses==2'),
        ('response-question','result=el_net_dns_answer_tcp(s->host,s->id,bytes,size,&ip);',
         'result=EL_NET_OK;ip=0xcb007100+(bytes[1]);', 'DNS_PIPE_ASSERT scenario(WRONG_QUESTION)==EL_NET_MISMATCH'),
        ('frame-capacity','if(size>cap)return failed(p,EL_NET_TOO_BIG);',
         'if(size>65535)return failed(p,EL_NET_TOO_BIG);','DNS_PIPE_ASSERT scenario(LARGE_LENGTH)==EL_NET_TOO_BIG'),
        ('absolute-deadline','return el_ticks()<deadline?EL_NET_OK:EL_NET_TIMEOUT;',
         'return EL_NET_OK;','DNS_PIPE_ASSERT scenario(LATE_FINAL)==EL_NET_TIMEOUT'),
        ('cancel-terminal','s->state=EL_NET_DNS_SLOT_READY;s->result=result;s->ipv4=0;',
         's->state=EL_NET_DNS_SLOT_READY;s->result=result==EL_NET_CANCELLED?EL_NET_OK:result;s->ipv4=0;',
         'DNS_PIPE_ASSERT a.result==EL_NET_CANCELLED&&!a.ipv4&&pipe.state==EL_NET_DNS_PIPE_CANCELLED'),
        ('close-failure-retains-capability','p->close_error=value;p->state=EL_NET_DNS_PIPE_CLOSE_PENDING;',
         'p->close_error=value;p->fd=-1;p->state=EL_NET_DNS_PIPE_CLOSED;',
         'DNS_PIPE_ASSERT el_net_dns_pipeline_close(&pipe)==EL_NET_IO&&pipe.state==EL_NET_DNS_PIPE_CLOSE_PENDING'),
        ('original-transfer-bound','if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;',
         '', 'DNS_PIPE_ASSERT n>0&&n<=EL_NET_TRANSFER_BYTES'),
    ]
    result=[]
    for name,old,new,guard in cases:
        n.require(source.count(old)==1,'one production mutation anchor: '+name)
        exe=OUT/('control-'+name+'.exe')
        build=n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                    source=native_source({'src/user_runtime/sdk/net/pipeline/mod.c':source.replace(old,new,1)}),env=n.environment())
        tests=n.run([exe],expected=1,env=n.environment())
        n.require(guard in tests['output'],'necessary specific production assertion: '+name)
        result.append(dict(name=name,guard=guard,build=build,tests=tests))
    return result


def legacy(zig):
    previous,external=prior.OUT,prior.old.OUT
    prior.OUT,prior.old.OUT=OUT/'legacy-dns',OUT/'legacy-net'
    prior.OUT.mkdir(parents=True,exist_ok=True);prior.old.OUT.mkdir(parents=True,exist_ok=True)
    try:return prior.native(zig)
    finally:prior.OUT,prior.old.OUT=previous,external


def main():
    global OUT
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,default=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'))
    p.add_argument('--output-dir',type=Path,default=OUT)
    p.add_argument('--verify-receipt',type=Path)
    args=p.parse_args();OUT=args.output_dir.resolve()
    if args.verify_receipt:
        v=json.loads(args.verify_receipt.read_text(encoding='utf-8'));n.require(v['source']==u.snapshot(),'same complete source freeze')
        n.require(v['schema']=='elara.network-user-dns-pipeline.v1' and v['status']=='native_development_passed','bounded development evidence')
        e=v['evidence'];n.require(e['native']['cases']==78 and len(e['controls'])==8,'recorded bounded cases')
        n.require(e['native']['build']['exit']==e['native']['tests']['exit']==0 and
                  'USER_DNS_PIPE_NATIVE_OK cases=78 transport=modeled_only' in e['native']['tests']['output'],'executed native cases')
        n.require(e['legacy']['build']['exit']==e['legacy']['tests']['exit']==0 and
                  'USER_DNS_NATIVE_OK cases=20 transport=modeled_only' in e['legacy']['tests']['output'],'original one-shot resolver')
        n.require(e['legacy']['legacy']['build']['exit']==e['legacy']['legacy']['tests']['exit']==0 and
                  'NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only' in e['legacy']['legacy']['tests']['output'],'original UDP-only and parser regressions')
        obj=args.verify_receipt.parent/'pipeline.o'
        n.require(e['freestanding']['exit']==0 and obj.is_file() and obj.stat().st_size==e['freestanding']['bytes'] and
                  hashlib.sha256(obj.read_bytes()).hexdigest()==e['freestanding']['sha256'],'freestanding object identity')
        n.require(v['fresh_boots']==v['new_public_connections']==0 and v['host_network_modified'] is False,'explicit native-only scope')
        for c in v['evidence']['controls']:
            n.require(c['build']['exit']==0 and c['tests']['exit']==1 and c['guard'] in c['tests']['output'],'recorded necessary assertion')
        print('USER_DNS_PIPE_RECEIPT_OK fresh_boots=0 sha256='+hashlib.sha256(args.verify_receipt.read_bytes()).hexdigest(),flush=True);return
    n.require(args.zig.is_file(),'existing verified Zig');OUT.mkdir(parents=True,exist_ok=True)
    before=u.snapshot();evidence=dict(native=native(args.zig),controls=controls(args.zig),legacy=legacy(args.zig))
    obj=OUT/'pipeline.o'
    evidence['freestanding']=n.run([args.zig,'cc','-target','x86_64-linux-musl','-std=c11','-ffreestanding',
        '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone',
        '-Oz','-Wall','-Wextra','-Werror','-c',NET/'pipeline/mod.c','-o',obj],env=n.environment())
    evidence['freestanding']['bytes']=obj.stat().st_size;evidence['freestanding']['sha256']=hashlib.sha256(obj.read_bytes()).hexdigest()
    n.require(before==u.snapshot(),'unchanged complete source')
    value=dict(schema='elara.network-user-dns-pipeline.v1',status='native_development_passed',source=before,evidence=evidence,
               fresh_boots=0,host_network_modified=False,new_public_connections=0)
    path=OUT/'native.json';path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete JSON roundtrip')
    print('USER_DNS_PIPE_ACCEPTANCE_OK cases='+str(evidence['native']['cases'])+' controls=8 boots=0',flush=True)


if __name__=='__main__':main()
