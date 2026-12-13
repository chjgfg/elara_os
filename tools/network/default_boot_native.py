"""Compile actual init boot policy with modeled syscall and NSS boundaries."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode=True
import config_acceptance as compiler
import tls_provider as provider

ROOT=provider.ROOT
require=provider.require

def source(changed=None):
    sdk=provider.SDK
    header=(sdk/'elara.h').read_text(encoding='utf-8')
    for old,new in [('typedef unsigned long el_u64;','typedef unsigned long long el_u64;'),
                    ('typedef long el_i64;','typedef long long el_i64;')]:
        require(header.count(old)==1,'actual scalar definition');header=header.replace(old,new,1)
    begin=header.index('static inline el_i64 el_call(')
    end=header.index('\n}',begin)+2
    header=header[:begin]+('static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n'
        'static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c);}')+header[end:]
    header=header.replace('static inline ','static inline __attribute__((unused)) ')
    parts=['#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>',header]
    for name in ['src/service_manager/abi.h','src/user_runtime/sdk/net/dns_config/dns_config.h',
        'src/user_runtime/sdk/net/dns_config/dns_binding.h','src/user_runtime/sdk/net/net.h',
        'src/user_runtime/sdk/net/dns_config/resolver/resolver.h',
        'src/user_runtime/sdk/net/nss/selected/selected.h',
        'src/user_runtime/sdk/net/dns_config/mod.c']:
        parts.append(re.sub(r'^#include .*$', '', (ROOT/name).read_text(encoding='utf-8'),flags=re.M))
    tests=(ROOT/'src/service_manager/default_boot_native.c').read_text(encoding='utf-8')
    marker='#include "default_boot.h"'
    require(tests.count(marker)==1,'actual boot policy include')
    policy=changed if changed is not None else (ROOT/'src/service_manager/default_boot.h').read_text(encoding='utf-8')
    parts.append(tests.replace(marker,policy,1))
    return '\n'.join(parts)

def run(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh owned native evidence')
    out.mkdir(parents=True);compiler.OUT=out
    for key,value in provider.environment().items():
        if key.startswith('ZIG_'):os.environ[key]=value
    flags=[provider.ZIG,'cc','-x','c','-std=c11','-Wall','-Wextra','-Werror','-O1','-']
    binary=out/'native.exe'
    build=compiler.run([*flags,'-o',binary],source=source())
    result=compiler.run([binary])
    require('DEFAULT_BOOT_NATIVE_OK' in result['output'],'actual policy assertions')
    close=compiler.run([binary,'close-failure'],expected=2)
    require('DEFAULT_BOOT_POLICY_FATAL boot time socket close' in close['output'],'close failure is explicit fatal outcome')
    gates=[
        ('timeout','el_ticks()>=boot_time.deadline','el_ticks()>boot_time.deadline','absolute timeout closes without install'),
        ('refresh','boot_time.next=el_ticks()+30000','boot_time.next=el_ticks()+60000','refresh scheduled before original expiry'),
        ('backoff','if(now<boot_time.next)return;','if(0&&now<boot_time.next)return;','timeout backoff prevents busy retries'),
        ('withdrawal','if(boot_time.phase!=BOOT_TIME_IDLE)boot_time_failure("configuration-lost");',
         'if(0&&boot_time.phase!=BOOT_TIME_IDLE)boot_time_failure("configuration-lost");','configuration withdrawal retires pending socket'),
        ('publication','boot_time_close();boot_time.identity=identity;boot_time.next=now;',
         'boot_time.identity=identity;boot_time.next=now;','new publication closes old exchange before replacement'),
        ('cleanup','if(boot_time.socket&&el_close(boot_time.socket))',
         'if(0&&boot_time.socket&&el_close(boot_time.socket))','verified exchange retires socket'),
        ('shutdown','    boot_time_close();\n    if(sm_call(5,0,0)<0)',
         '    /* removed shutdown close */\n    if(sm_call(5,0,0)<0)','shutdown closes pending time exchange')]
    policy=(ROOT/'src/service_manager/default_boot.h').read_text(encoding='utf-8')
    controls=[]
    for name,old,new,assertion in gates:
        require(policy.count(old)==1,'unique production gate '+name)
        target=out/(name+'.exe')
        built=compiler.run([*flags,'-o',target],source=source(policy.replace(old,new,1)))
        failed=compiler.run([target],expected=1)
        require('DEFAULT_BOOT_NATIVE_FAIL '+assertion in failed['output'],'designated business failure '+name)
        controls.append(dict(name=name,build=built,failed=failed,assertion=assertion,binary_sha256=provider.digest(target)))
    provider.save(out/'native.json',dict(build=build,run=result,close_failure=close,controls=controls,formal_acceptance=False,
        modeled_boundary='raw syscall and selected NSS; actual boot policy and DNS identity decoder',
        binary_sha256=provider.digest(binary)))
    print('DEFAULT_BOOT_NATIVE_DEVELOPMENT_OK ring3=false',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args();run(args.out_dir.resolve())
