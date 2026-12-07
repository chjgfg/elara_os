"""Explicit fixed/DHCP NSS; exact production code with raw syscall model."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import dhcp_dns_resolver_acceptance as adapter
ROOT=adapter.ROOT
SDK=ROOT/'src/user_runtime/sdk'
SELECT=SDK/'net/nss/selected'
require,run=adapter.require,adapter.run

def source(changed=None):
    program=adapter.native_source()
    definition='static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){'
    require(program.count(definition)==1,'one actual adapter syscall model')
    program=program.replace(definition,definition.replace('mock_call','adapter_mock_call'),1)
    require(program.count('int main(int argc,char **argv){')==1,'one actual adapter regression')
    program=program.replace('int main(int argc,char **argv){','int adapter_regression_main(int argc,char **argv){',1)
    runtime=(SDK/'runtime.c').read_text(encoding='utf-8')
    program+='\n'+next(s for s in runtime.splitlines() if s.startswith('el_i64 el_open('))+'\n'
    for relative in ['net/resolver/mod.c','net/nss/mod.c']:
        program+=(SDK/relative).read_text(encoding='utf-8').replace('#include "../net.h"','')+'\n'
    program+=(SELECT/'selected.h').read_text(encoding='utf-8').replace('#include "../../dns_config/resolver/resolver.h"','')+'\n'
    program+=(changed if changed is not None else (SELECT/'mod.c').read_text(encoding='utf-8')).replace('#include "selected.h"','')+'\n'
    program+=(SELECT/'native_tests.c').read_text(encoding='utf-8')
    return program

def hashes():
    files=list(SDK.rglob('*.h'))+list(SDK.rglob('*.c'))+[Path(__file__),ROOT/'src/script/contract/shell-exports.ld',ROOT/'src/user_runtime/apps/net_nss_selected/mod.c']
    return {p.relative_to(ROOT).as_posix():adapter.digest(p) for p in sorted(files)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out-dir',type=Path,required=True)
    p.add_argument('--elf-only',action='store_true',help='development size check only, no receipt')
    p.add_argument('--application',action='store_true',help='link the actual dedicated guest application')
    p.add_argument('--separate-objects',action='store_true',help='scope noinline to bound transport only')
    p.add_argument('--zig',type=Path,default=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'))
    args=p.parse_args();out=(ROOT/args.out_dir).resolve()
    require(out.is_relative_to((ROOT/'target').resolve()) and not out.exists(),'fresh target evidence')
    require(args.zig.is_file(),'existing compiler');out.mkdir(parents=True)
    os.environ['ZIG_GLOBAL_CACHE_DIR']=str(ROOT/'target/network-nss-selected-native-r2/zig-global-cache');os.environ['ZIG_LOCAL_CACHE_DIR']=str(out/'zig-local-cache')
    before=hashes();e={'scope':'native_development_passed','fresh_boots':0,'host_network_operations':0,'sources':before}
    flags=[args.zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c']
    if not args.elf_only:
        e['build']=run([*flags,'-','-o',out/'native.exe'],source=source())
        e['native']=run([out/'native.exe'])
        require('NSS_SELECTED_NATIVE_OK' in e['native']['output'],'actual selected assertions')
    gates=[('selector-required','if(result!=EL_NET_OK)return result;\n    if(!selection(p,size,c))','if(result!=EL_NET_OK){p[0]=\'f\';p[1]=\'i\';p[2]=\'x\';p[3]=\'e\';p[4]=\'d\';size=5;}\n    if(!selection(p,size,c))','missing or denied selector never defaults'),
           ('explicit-slot','c->interface_index,c->dns_slot,dns->nonce','c->interface_index,0,dns->nonce','op10 binds selected interface, DNS slot, rights and port'),
           ('no-server-not-nxdomain','default:return EL_NET_IO;','case EL_DNS_LOOKUP_NO_SERVER:return EL_NET_NO_ADDRESS;\n    default:return EL_NET_IO;','absent slot never falls back'),
           ('preserve-close','case EL_DNS_LOOKUP_DNS_ERROR:return','case EL_DNS_LOOKUP_CLEANUP_FAILED:*ip=0xcb007107;return EL_NET_OK;\n    case EL_DNS_LOOKUP_DNS_ERROR:return','DHCP errors never hide behind files')]
    production=(SELECT/'mod.c').read_text(encoding='utf-8');e['controls']=[]
    for name,old,new,assertion in ([] if args.elf_only else gates):
        require(production.count(old)==1,'unique production gate '+name)
        exe=out/(name+'.exe');build=run([*flags,'-','-o',exe],source=source(production.replace(old,new,1)))
        failure=run([exe],expected=1);require(assertion in failure['output'],'compiled designated assertion '+name)
        e['controls'].append({'name':name,'build':build,'failure':failure,'assertion':assertion})
    elf=out/'nss-selected.elf'
    elf_flags=[args.zig,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone','-Oz','-fno-inline-functions','-fno-vectorize','-fno-slp-vectorize','-g0','-Werror','-Wall','-Wextra','-fPIC','-ffunction-sections','-fdata-sections','-fvisibility=hidden','-shared','-Wl,-e,_start,--no-undefined,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096','-Wl,--version-script='+str(ROOT/'src/script/contract/shell-exports.ld')]
    probe='#include "selected.h"\nstatic el_net_nss_selected_config c;static unsigned char p[4096];int el_main(el_u64 n,char **v,char **e){(void)n;(void)v;(void)e;el_net_nss_selected_transport t={{0,53000,0,el_ticks()+100,7,EL_NET_DNS_UDP_ONLY},3,10};el_net_nss_selected_report r;el_u64 ip=0;el_net_result a=el_net_nss_selected_load(&t,&c,p,sizeof(p),&r);return a==EL_NET_OK?el_net_nss_selected_resolve_udp_only("www.baidu.com",&c,p,sizeof(p),&ip,&r):a;}\n'
    probe=probe.replace('el_net_nss_selected_resolve_udp_only','el_net_nss_selected_resolve_dhcp')
    parts=['start.S','runtime.c','threads.c','thread.S','net/dns/mod.c','net/resolver/mod.c','net/nss/mod.c','net/dns_config/mod.c','net/dns_config/binding.c','net/dns_config/resolver/mod.c','net/nss/selected/mod.c']
    inputs=[ROOT/'src/user_runtime/apps/net_nss_selected/mod.c'] if args.application else ['-x','c','-']
    if args.separate_objects:
        e['object_builds']=[];objects=[]
        for i,f in enumerate(parts):
            obj=out/('part'+str(i)+'.o');objects.append(obj)
            compile_flags=[v for v in elf_flags if not str(v).startswith('-Wl,') and v!='-shared' and (v!='-fno-inline-functions' or f.startswith('net/dns_config/'))]
            e['object_builds'].append(run([*compile_flags,'-c',SDK/f,'-o',obj]))
        app_obj=out/'app.o';objects.append(app_obj)
        app_flags=[v for v in elf_flags if not str(v).startswith('-Wl,') and v not in ['-shared','-fno-inline-functions']]
        e['object_builds'].append(run([*app_flags,'-I',SELECT,*inputs,'-c','-o',app_obj],source=None if args.application else probe))
        e['elf_build']=run([*elf_flags,*objects,'-o',elf])
    else:
        e['elf_build']=run([*elf_flags,*[SDK/f for f in parts],'-I',SELECT,*inputs,'-o',elf],source=None if args.application else probe)
    e['elf']=adapter.elf_report(elf)
    if args.elf_only:
        print('NSS_SELECTED_ELF_DEVELOPMENT_OK bytes='+str(e['elf']['bytes'])+' no_receipt=true',flush=True);return
    require(hashes()==before,'no source drift')
    e['artifacts']={f.name:adapter.digest(f) for f in out.iterdir() if f.suffix in {'.exe','.elf'}}
    receipt=out/'native.json'
    with receipt.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(e,stream,ensure_ascii=False,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
    require(json.loads(receipt.read_text(encoding='utf-8'))==e,'complete receipt roundtrip')
    print('NSS_SELECTED_ACCEPTANCE_OK controls='+str(len(e['controls']))+' elf_bytes='+str(e['elf']['bytes']),flush=True)

if __name__=='__main__':main()
