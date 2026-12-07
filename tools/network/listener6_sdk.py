"""Actual C SDK encoding checks; interception models no transport or Ring3."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
import dns_pipeline_acceptance as p

n, ROOT = p.n, p.ROOT
OUT = ROOT/'target/network-listener6-runtime/sdk'
HEADER = ROOT/'src/user_runtime/sdk/elara.h'
HOOK = '''static el_u64 captured[8], operation, number, bytes;
static inline el_i64 el_call(el_u64 n, el_u64 a, el_u64 b, el_u64 c) {
    number=n; operation=a; bytes=c;
    const el_u64 *r=(const el_u64 *)b;
    for(unsigned i=0;i<8;i++)captured[i]=r[i];
    return -38;
}'''
MODEL = '''
#include <stdio.h>
#define CHECK(test,name) do { if(!(test)) {fprintf(stderr,"SDK_ASSERT_%s\\n",name);return 1;} } while(0)
static int equal(const el_u64 expected[8]) {
    if(number!=49||bytes!=64)return 0;
    for(unsigned i=0;i<8;i++)if(captured[i]!=expected[i])return 0;
    return 1;
}
int main(void) {
    unsigned cases=0;
    for(el_u64 backlog=1;backlog<=4;backlog++)
      for(el_u64 rights=1;rights<=3;rights++)
       for(int cloexec=0;cloexec<=1;cloexec++) {
        CHECK(el_tcp6_listen_backlog(65535,backlog,rights,cloexec)==-38,"listener_result");
        const el_u64 expected[8]={8,65535,0,0,rights,(el_u64)cloexec,backlog,0};
        CHECK(operation==0&&equal(expected),"listener_protocol");cases++;
       }
    el_socket_address6 peer;
    for(el_u64 rights=1;rights<=3;rights++)
     for(int cloexec=0;cloexec<=1;cloexec++)
      for(int blocking=0;blocking<=1;blocking++)
       for(int absent=0;absent<=1;absent++) {
        el_socket_address6 *out=absent?0:&peer;
        CHECK(el_tcp6_accept(0xfedcba9876543210UL,out,rights,cloexec,blocking)==-38,"accept_result");
        const el_u64 expected[8]={0xfedcba9876543210UL,(el_u64)out,rights,(el_u64)cloexec,(el_u64)blocking,0,0,0};
        CHECK(operation==6&&equal(expected),"accept_operation");cases++;
       }
    CHECK(el_tcp_listen_backlog(80,2,3,1)==-38,"legacy_listener_result");
    const el_u64 oldlisten[8]={4,80,0,0,3,1,2,0};
    CHECK(operation==0&&equal(oldlisten),"legacy_listener");cases++;
    CHECK(el_tcp_accept(123,0,3,0,1)==-38,"legacy_accept_result");
    const el_u64 oldaccept[8]={123,0,3,0,1,0,0,0};
    CHECK(operation==4&&equal(oldaccept),"legacy_accept");cases++;
    CHECK(sizeof(peer)==20&&cases==50,"size_and_cases");
    puts("LISTENER6_SDK_MODEL_OK cases=50 transport=none syscall=intercepted");
    return 0;
}
'''


def model_source(header):
    # Windows is LLP64. Only this isolated native model substitutes equivalent
    # 64-bit typedefs; the actual Elara LP64 SDK is also compiled unchanged.
    n.require(header.count('typedef unsigned long el_u64;') == 1 and
              header.count('typedef long el_i64;') == 1, 'exact SDK integer typedefs')
    native = header.replace('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;')
    native = native.replace('typedef long el_i64;', 'typedef long long el_i64;')
    pattern = r'static inline el_i64 el_call\(el_u64 n, el_u64 a, el_u64 b, el_u64 c\) \{.*?\n\}'
    native, count = re.subn(pattern, lambda _: HOOK, native, flags=re.S)
    n.require(count == 1, 'intercept exactly the original syscall boundary')
    return native+MODEL


def build_model(zig, header, label, expected=0):
    output = OUT/label
    output.mkdir(parents=True, exist_ok=True)
    source, binary = output/'model.c', output/'model.exe'
    source.write_text(model_source(header), encoding='utf-8', newline='\n')
    env = n.environment()
    env.update(ZIG_LOCAL_CACHE_DIR=str(OUT/'zig-local'), ZIG_GLOBAL_CACHE_DIR=str(OUT/'zig-global'))
    build = n.run([zig, 'cc', '-std=c11', '-target', 'x86_64-windows-gnu',
                   '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', source, '-o', binary],
                  env=env, timeout=180)
    run = n.run([binary], expected=expected, env=env, timeout=30)
    return {'build':build, 'test':run, 'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest()}


def verify(zig, controls):
    n.require(zig.is_file(), 'existing Zig compiler')
    OUT.mkdir(parents=True, exist_ok=True)
    header = HEADER.read_text(encoding='utf-8')
    source, binary = OUT/'freestanding.c', OUT/'freestanding.o'
    source.write_text('''#include "elara.h"
el_i64 probe(el_socket_address6 *peer) {
    el_i64 h=el_tcp6_listen_backlog(80,2,EL_READ|EL_WRITE,1);
    if(h<0)return h;
    return el_tcp6_accept((el_u64)h,peer,EL_READ|EL_WRITE,0,1);
}
''', encoding='utf-8', newline='\n')
    env=n.environment()
    env.update(ZIG_LOCAL_CACHE_DIR=str(OUT/'zig-local'),ZIG_GLOBAL_CACHE_DIR=str(OUT/'zig-global'))
    compiled=n.run([zig,'cc','-std=c11','-target','x86_64-linux-musl','-ffreestanding','-nostdlib',
                    '-Wall','-Wextra','-Werror','-mno-red-zone','-fno-stack-protector',
                    '-I',ROOT/'src/user_runtime/sdk','-c',source,'-o',binary],env=env,timeout=180)
    n.require(binary.read_bytes()[:7]==b'\x7fELF\x02\x01\x01','unaltered SDK compiled as freestanding ELF64')
    native=build_model(zig,header,'original')
    n.require('LISTENER6_SDK_MODEL_OK cases=50' in native['test']['output'],'fifty actual wrapper encoding cases')
    counterexamples=[]
    if controls:
        for name,old,new,guard in [
            ('sdk-listener-protocol','el_u64 r[8]={8,port,0,0,rights,','el_u64 r[8]={4,port,0,0,rights,','SDK_ASSERT_listener_protocol'),
            ('sdk-accept-operation','return el_call(49,6,(el_u64)r,sizeof(r));','return el_call(49,4,(el_u64)r,sizeof(r));','SDK_ASSERT_accept_operation'),
        ]:
            n.require(header.count(old)==1,'unique SDK encoding gate '+name)
            result=build_model(zig,header.replace(old,new,1),name,1)
            n.require(guard in result['test']['output'],'designated compiled SDK assertion '+name)
            counterexamples.append(dict(name=name,guard=guard,**result))
    return {'freestanding':compiled,'object_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
            'header_sha256':hashlib.sha256(HEADER.read_bytes()).hexdigest(),'native':native,
            'cases':50,'controls':counterexamples,'transport':'none','syscall':'intercepted',
            'native_typedefs':'LLP64 model only; unchanged LP64 SDK separately compiled'}
