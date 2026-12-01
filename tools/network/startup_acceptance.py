"""Deterministic app startup guards, separate from actual Ring3 wire evidence.

The native C boundary models scheduling during local read_wait only. It never
models network payload delivery and cannot replace the original QEMU boots.
"""
from __future__ import annotations
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import nic_acceptance as n
import acceptance as core

ROOT = n.ROOT
OUT = ROOT/'target/network-ipv6/startup'
GUARD = 'network::tcp::channels::tests::startup_connect_before_listen_is_a_real_refusal'
REFUSAL = r'''
#[test]
fn startup_connect_before_listen_is_a_real_refusal() {
    use crate::network::wire;
    shared_pair(|a,b| {
        let client=a.pool.connect(&a.network,53000,peer()).unwrap();
        let mut reset=false;
        for now in (0..200).step_by(10) {
            a.pool.poll(&mut a.network,now,4).unwrap();relay(a,b,now);
            b.pool.poll(&mut b.network,now,4).unwrap();
            while let Ok(frame)=b.network.take_transmit(b.interface,&mut Budget::new(65536,65536,64)) {
                if let Ok(ip)=wire::ip(&frame.as_bytes()[14..]) {
                    reset |= ip.protocol==6 && ip.data[13]&4!=0;
                }
                a.network.ingest(a.interface,frame.as_bytes(),now,&mut Budget::new(65536,65536,64)).unwrap();
            }
        }
        a.pool.poll(&mut a.network,200,4).unwrap();
        assert!(reset,"unbound server must emit a real RST");
        assert_eq!(a.pool.state(&a.network,client),Ok(State::Closed));
        let server=b.pool.listen(&b.network,80).unwrap();
        assert_eq!(b.pool.state(&b.network,server),Ok(State::Listen));
        assert_eq!(a.pool.state(&a.network,client),Ok(State::Closed));
    });
}
'''

MODEL = r'''
static int side,request_seen,ready_seen,listening,opened,closed,wrong;
static void require(int condition,const char *message){
    if(!condition){fprintf(stderr,"STARTUP_ASSERTION %s\n",message);exit(1);}
}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==22||n==23){
        require(a==77&&c==1,"original_local_ipc_capability");
        unsigned char *byte=(unsigned char *)b;
        if(n==23){
            if(!side){require(*byte=='L',"request_token");request_seen=1;}
            else {require(*byte=='R'&&listening,"server_ready_requires_listen");ready_seen=1;}
        }else if(side){*byte=wrong?'X':'L';request_seen=!wrong;}
        else {
            require(request_seen,"client_request_precedes_wait");
            /* Deterministically run the peer's listen while this read blocks.
             * A missing read cannot advance that peer event. */
            *byte=wrong?'X':'R';listening=1;ready_seen=!wrong;
        }
        return 1;
    }
    if(n==49){
        if(a==0){
            el_u64 *request=(el_u64 *)b;
            require(c==64,"socket_open_abi");
            if(side){require(request_seen&&!ready_seen,"server_request_before_listen");listening=1;}
            else require(ready_seen&&listening,"client_connect_requires_ready");
            require(request[0]==(side?(request[6]?4u:3u):2u),"original_socket_kind");
            return 100+(opened++);
        }
        return -5; /* Stop at the first real network I/O; no fake transport. */
    }
    if(n==16){require(side&&a==100&&b==0&&c==0,"duplicate_original_listener");return 200;}
    if(n==8){
        require(a==77||(side&&a==100),"close_local_ipc_or_original_listener");
        if(a==77)closed++;return 0;
    }
    require(0,"unexpected_system_call");return -5;
}
el_i64 el_write_all(el_u64 h,const void *p,el_u64 size){
    (void)h;(void)p;
    require(!side||listening,"server_ready_requires_listen");return (el_i64)size;
}
int el_memcmp(const void *a,const void *b,el_u64 size){return memcmp(a,b,(size_t)size);}
'''

DRIVER = r'''
int main(void){
    _Static_assert(sizeof(el_u64)==8&&sizeof(el_i64)==8,"Elara LP64 ABI width");
    for(int backlog=0;backlog<2;backlog++)for(int actor=0;actor<2;actor++)for(int bad=0;bad<2;bad++){
        side=actor;wrong=bad;request_seen=ready_seen=listening=opened=closed=0;
        char *args[]={"network",backlog?"backlog":"tcp",side?"1":"0","77"};
        char *env[]={0};int result=el_main(4,args,env);
        if(bad){require(result==230&&opened==0&&closed==0,"wrong_token_never_opens_socket");}
        else {
            int expected=side?(backlog?213:205):(backlog?220:202);
            require(result==expected,"stop_at_real_network_boundary");
            require(opened==((backlog&&!side)?2:1)&&closed==1,"exact_open_and_local_close");
            require(request_seen&&ready_seen&&listening,"real_startup_order");
        }
    }
    puts("TCP_STARTUP_APP_ORDER_OK cases=8 network_operations=0");return 0;
}
'''


def run(zig: Path, flags):
    n.require(zig.is_file(), 'existing compiler only')
    OUT.mkdir(parents=True, exist_ok=True)
    sources = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
               for p in core.SOURCE.rglob('*.rs')}
    sources['tcp/channels/tests.rs'] += REFUSAL
    binary = OUT/'refusal.exe'
    build = n.run(['rustc', '--edition=2021', '--test', '--crate-name', 'startup_refusal',
                   '-D', 'warnings', *flags, '-', '-o', binary],
                  source=core.inline_source(sources), env=n.environment())
    test = n.run([binary, GUARD, '--exact', '--nocapture'], env=n.environment())
    n.require('1 passed; 0 failed' in test['output'], 'real original-stack pre-listen refusal')
    header = (ROOT/'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
    # Native Windows uses LLP64; preserve the actual Elara LP64 scalar widths.
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        n.require(header.count(old) == 1, 'actual SDK scalar declaration')
        header = header.replace(old, new, 1)
    begin = header.index('static inline el_i64 el_call(')
    end = header.index('\n}', begin)+2
    header = header[:begin]+'static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n'+header[begin:end].split('{', 1)[0]+'{return mock_call(n,a,b,c); }'+header[end:]
    # Concatenation moves SDK inline helpers out of their header context. Mark
    # only those declarations unused; keep all app/model diagnostics as errors.
    header = header.replace('static inline ', 'static inline __attribute__((unused)) ')
    app = (ROOT/'src/user_runtime/apps/network.c').read_text(encoding='utf-8')
    n.require(app.count('#include "../sdk/elara.h"') == 1, 'actual application SDK include')
    app = app.replace('#include "../sdk/elara.h"', '', 1)
    early = 'el_i64 fd=side?el_tcp_listen(local,3,0):el_tcp_connect(local,ip,peer,3,0);\n    if(fd<0)return 201;\n    if(!tcp_ready(side,ready))return 231;'
    cases = [('normal', None, None, 0, 'TCP_STARTUP_APP_ORDER_OK cases=8 network_operations=0'),
             ('client-wait', "if(!side&&!tcp_gate(ready,0,'R'))return 0;",
              "if(!side&&0&&!tcp_gate(ready,0,'R'))return 0;", 1, 'STARTUP_ASSERTION client_connect_requires_ready'),
             ('server-order', early, 'if(!tcp_ready(side,ready))return 231;\n    el_i64 fd=side?el_tcp_listen(local,3,0):el_tcp_connect(local,ip,peer,3,0);\n    if(fd<0)return 201;',
              1, 'STARTUP_ASSERTION server_ready_requires_listen')]
    results = []
    for name, old, new, expected, marker in cases:
        candidate = app
        if old is not None:
            n.require(candidate.count(old) == 1, 'unique actual app startup authority: '+name)
            candidate = candidate.replace(old, new, 1)
        source = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n'+header+'\n'+MODEL+'\n'+candidate+'\n'+DRIVER
        binary = OUT/(name+'.exe')
        compiled = n.run([zig, 'cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-', '-o', binary],
                         source=source, env=n.environment())
        result = n.run([binary], expected=expected, env=n.environment())
        n.require(marker in result['output'], 'designated native C startup assertion: '+name)
        results.append({'name': name, 'compile': compiled, 'test': result})
    return {'scope': 'actual C app control flow with native syscall boundary; original Rust TCP refusal; not wire or Ring3 evidence',
            'refusal_build': build, 'refusal_test': test, 'app_cases': 8, 'app_controls': 2, 'native': results}
