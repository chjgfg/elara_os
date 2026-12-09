"""Real Ring3 time gate on the delivered freestanding TLS provider.

Approval is an explicit fixture operator assertion, not network time authentication.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
sys.dont_write_bytecode = True
import tls_provider as provider

ROOT, CACHE = provider.ROOT, provider.CACHE
BASE = CACHE / 'native/tls-time'
PROFILES = {'approved': (None,0), 'denied':('network-tls-time-denied-control',9),
            'unapproved':('network-tls-time-unapproved-control',13),
            'expired':('network-tls-time-expired-control',116),
            'revoked':('network-tls-time-revoked-control',13),
            'uninitialized':('network-tls-time-uninitialized-control',11),
            'uncertain':('network-tls-time-uncertain-control',11)}

def native():
    """Strictly compiled C boundaries and real Rust gate removal controls."""
    directory=BASE/'native-sdk';(directory/'tls').mkdir(parents=True,exist_ok=True)
    abi=(provider.SDK/'elara.h').read_text(encoding='utf-8')
    for old,new in [('typedef unsigned long el_u64;','typedef unsigned long long el_u64;'),
                    ('typedef long el_i64;','typedef long long el_i64;')]:
        provider.require(abi.count(old)==1,'native ABI adaptation drift');abi=abi.replace(old,new)
    (directory/'elara.h').write_text(abi,encoding='utf-8')
    for name in ['time.h','time_tests.c']:
        (directory/'tls'/name).write_bytes((provider.PLATFORM/name).read_bytes())
    binary=BASE/'time-tests.exe'
    command=[provider.ZIG,'cc','-target','x86_64-windows-gnu','-std=c11','-O2',
             '-Wall','-Wextra','-Werror',directory/'tls/time_tests.c','-o',binary]
    built=provider.run(command);result=provider.run([binary])
    provider.require('TLS_TIME_NATIVE_OK cases=76 transport=modeled_only' in result['output'],'C roster')
    original=(provider.PLATFORM/'time.h').read_text(encoding='utf-8')
    controls=[]
    mutations=[('packet_interval','t.earliest!=earliest||t.latest!=latest','(void)earliest,(void)latest,0'),
               ('packet_expiry','t.ticks>=t.expires','t.expires==0'),
               ('packet_uncertainty','t.uncertainty_ns>max_error','(void)max_error,0'),
               ('complete_read','result!=160','result<0'),
               ('certificate_interval','return not_before<=earliest&&latest<=not_after;','(void)earliest;(void)latest;return not_before<=t->seconds&&t->seconds<=not_after;'),
               ('validity_snapshot_interval','t->earliest!=base_earliest||t->latest!=base_latest','0'),
               ('validity_day_lease','(unsigned __int128)lease_ticks*t->denominator>max_ticks','lease_ticks*t->denominator>max_ticks*100U'),
               ('validity_drift_range','t->drift_ppm>1000000U||','t->drift_ppm>0xffffffffU||'),
               ('validity_tick_rollback','if(now<t->ticks||now>=t->expires)','if(now>=t->expires)'),
               ('validity_elapsed_rounding','if(elapsed_ns_numerator%t->numerator){','if(0){'),
               ('validity_calendar_interval','earliest<(-62135596800LL)||latest>253402300799LL','0')]
    try:
        for name,old,new in mutations:
            provider.require(original.count(old)==1,'C mutation anchor '+name)
            changed=original.replace(old,new,1)
            (directory/'tls/time.h').write_text(changed,encoding='utf-8')
            target=BASE/('time-control-'+name+'.exe')
            b=provider.run([*command[:-1],target]);r=provider.run([target],expected=97)
            provider.require('TLS_TIME_BOUNDARY_RED' in r['output'],'designated C business red')
            controls.append(dict(name=name,build=b,run=r,mutation_sha256=hashlib.sha256(changed.encode()).hexdigest()))
    finally:
        (directory/'tls/time.h').write_bytes((provider.PLATFORM/'time.h').read_bytes())
    rust=BASE/'rust-controls';(rust/'src').mkdir(parents=True,exist_ok=True)
    shutil.copytree(ROOT/'src/timekeeping',rust/'src/timekeeping',dirs_exist_ok=True)
    (rust/'tests/timekeeping').mkdir(parents=True,exist_ok=True)
    shutil.copyfile(ROOT/'tests/timekeeping/core.rs',rust/'tests/timekeeping/core.rs')
    harness=rust/'harness.rs'
    harness.write_text('#![allow(dead_code,unused_imports)]'+chr(10)+'#[path="src/timekeeping/mod.rs"] mod timekeeping;'+chr(10),encoding='utf-8')
    target=BASE/'time-core.exe'
    common=['rustc','--edition=2021','-D','warnings','--test',harness,'-o',target]
    rb=provider.run(common);rr=provider.run([target,'--test-threads=1'])
    provider.require('10 passed; 0 failed;' in rr['output'],'all clock tests')
    rust_controls=[]
    rules=[('authority','service.rs','if control.instance != self.instance {','if control.instance == 0 {','no_clock_source_is_implicitly_trusted'),
           ('lease_expiry','trust/mod.rs','at.ticks() >= lease.expires','at.ticks() > lease.expires','expiry_uses_monotonic_domain'),
           ('correction_revoke','service.rs','self.trust.revoke();','let _ = &self.trust;','corrections_revoke_even_same_value'),
           ('drift_rounding','trust/mod.rs','.div_ceil(u128::from(rate.numerator()))','/ u128::from(rate.numerator())','fractional_drift_is_rounded_up'),
           ('certificate_bounds','trust/mod.rs','not_before <= self.earliest_second','not_before <= self.utc_seconds','fractional_drift_is_rounded_up')]
    for name,file,old,new,expected in rules:
        destination=rust/'src/timekeeping'/file;raw=(ROOT/'src/timekeeping'/file).read_text(encoding='utf-8')
        count=2 if name=='correction_revoke' else 1
        provider.require(raw.count(old)==count,'Rust mutation anchor '+name)
        changed=raw.replace(old,new,1);destination.write_text(changed,encoding='utf-8')
        try:
            executable=BASE/('rust-control-'+name+'.exe')
            b=provider.run([*common[:-1],executable]);r=provider.run([executable,'--test-threads=1'],expected=101)
            provider.require(expected in r['output'] and 'FAILED' in r['output'],'designated Rust business red')
            rust_controls.append(dict(name=name,build=b,run=r,mutation_sha256=hashlib.sha256(changed.encode()).hexdigest()))
        finally:destination.write_bytes((ROOT/'src/timekeeping'/file).read_bytes())
    evidence=dict(build=built,run=result,controls=controls,rust_build=rb,rust_run=rr,rust_controls=rust_controls,
        source_sha256=provider.source_identity(),binary_sha256=provider.digest(binary))
    provider.save(BASE/'native.json',evidence)
    print('TLS_TIME_NATIVE_GATES_OK c=76 rust=10 controls=16',flush=True)
    return evidence

def build():
    provider.build()
    BASE.mkdir(exist_ok=True)
    binary = BASE / 'tls_time_probe.elf'
    sdk=provider.SDK
    result=provider.run([*provider.flags(),'-DELARA_TLS_TIME_PROBE','-static',
        '-Wl,-e,_start,--gc-sections,-s,--build-id=none,-z,max-page-size=4096,--no-undefined',
        '-Wl,-T,'+str(ROOT/'src/user_runtime/apps/link.ld'),
        sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
        provider.PLATFORM/'platform.c',provider.PLATFORM/'transport.c',
        ROOT/'src/user_runtime/apps/tls_provider_probe/mod.c',
        provider.BASE/'libelara-mbedtls.a','-o',binary])
    provider.require(binary.stat().st_size<=1048576,'original ELF bound')
    provider.save(BASE/'build.json',dict(link=result,source=provider.source_identity(),
        elf_sha256=provider.digest(binary),elf_bytes=binary.stat().st_size,
        authenticated_time_source=False,authenticated_tls=False))
    print('TLS_TIME_BUILD_OK bytes='+str(binary.stat().st_size),flush=True)
    return binary

def ring3(output,profile,cpu='max',repeats=1):
    feature,error=PROFILES[profile]
    extra=['network-tls-time-probe']+([feature] if feature else [])
    provider.ring3(output,'approved',cpu,repeats,extra_features=extra,probe=BASE/'tls_time_probe.elf')
    import json,re
    for name in ['boot.json']+(['boot-2.json'] if repeats==2 else []):
        run=json.loads((output/name).read_text(encoding='utf-8'))
        rows=re.findall(r'^TLS_TIME_GATE error=([0-9]+) expected=([0-9]+) generation=([0-9]+) uncertainty_ns=([0-9]+) source=([0-9]+)$',run['stdout'],re.M)
        provider.require(len(rows)==1,'one real time gate')
        actual,expected,generation,uncertainty,source=map(int,rows[0])
        provider.require(actual==expected==error,'exact time failure classification')
        provider.require('TLS_TIME_KERNEL_GATE_OK' in run['stdout'],'kernel read and cleanup gate')
        if error:
            provider.require(generation==uncertainty==source==0 and 'TLS_PROVIDER version=' not in run['stdout'],'failed time must not run crypto')
            provider.require('reads=0 attempts=0 words=0' in run['stdout'],'failed time reads no entropy')
        else:
            provider.require(generation>0 and 0<uncertainty<=5000000000 and source==2,'explicit RTC assertion and bounded interval')
            provider.require('TLS_PROVIDER version=67174912 denied=0 error=0' in run['stdout'],'approved time reaches real provider')
    print('TLS_TIME_RING3_OK profile='+profile+' boots='+str(repeats),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--native',action='store_true')
    parser.add_argument('--profile',choices=list(PROFILES),default='approved')
    parser.add_argument('--cpu',choices=['max','max,-avx,-avx2,-xsave'],default='max')
    parser.add_argument('--repeats',type=int,choices=[1,2],default=1)
    args=parser.parse_args()
    if args.native:
        BASE.mkdir(parents=True,exist_ok=True);native()
    else:build()
    if args.output:ring3((ROOT/args.output).resolve(),args.profile,args.cpu,args.repeats)
