"""Same-source authenticated time, real public HTTPS and failure gates."""
from __future__ import annotations
import argparse
import cryptography
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode=True
import authenticated_time as guest
import lease_persistence as lease
import netd_supervision_acceptance as netd
import tls_provider as provider
import tls_provider_acceptance as shared

ROOT=provider.ROOT
require=provider.require

RUST=['src/network_runtime/sockets/mod.rs','src/network_runtime/sockets/policy_set/mod.rs',
 'src/network_runtime/sockets/policy_set/tests.rs','src/network_runtime/sockets/listeners/mod.rs',
 'src/network_runtime/sockets/tcp6/mod.rs','src/service_manager/kernel.rs',
 'src/timekeeping/mod.rs','src/timekeeping/service.rs','src/timekeeping/clock.rs',
 'src/timekeeping/trust/mod.rs','src/timekeeping/authenticated/mod.rs',
 'src/timekeeping/authenticated/tests.rs','src/timekeeping/roughtime/mod.rs',
 'src/timekeeping/roughtime/tests.rs','src/timekeeping/roughtime/probe.rs',
 'src/user_runtime/time/mod.rs','src/user_runtime/time/authenticated_tests.rs',
 'src/user_runtime/syscall.rs','src/user_runtime/baremetal/platform_time.rs',
 'src/user_runtime/baremetal/main.rs','src/user_runtime/baremetal/external/mod.rs']

def boot(out,kernel,disk,host,epoch,control=None):
    before=lease.journal(disk)
    previous=before[-1]['records'].get('/data/netd.lease') if before else None
    hint=bytes.fromhex(lease.record(previous[1])['address']) if previous else None
    (out/'journal-before.bin').write_bytes(lease.journal_bytes(disk))
    app,args=guest.public.command(host,kernel,disk)
    if control:
        import nic_acceptance as native
        row=native.run(args,env=provider.environment(),expected=33,timeout=900)
        result=dict(command=row['command'],exit_code=row['exit'],stdout=row['output'],seconds=row['seconds'])
        (out/'serial.log').write_text(result['stdout'],encoding='utf-8')
    else:
        with (out/'serial.log').open('x',encoding='utf-8',newline='') as serial:
            def observe(line):serial.write(line);serial.flush()
            result=app.capture_vm(args,33,on_line=observe,timeout=900)
    provider.save(out/'boot.json',result)
    (out/'journal-after.bin').write_bytes(lease.journal_bytes(disk))
    raw=result['stdout']
    if control:
        for marker in ['SERVICE_RESOURCES_BALANCED','USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3',
                'AUTHENTICATED_TIME_TLS_DENIED helper_status=1 before_tcp=true','net: https error=13']:
            require(raw.count(marker)==1,'unique '+control+' '+marker)
        require(guest.public.tls_clienthello_sni(raw) is None and 'HTTP/1.1 200' not in raw,'no TLS wire/body')
        if control=='entropy':
            require('AUTHENTICATED_TIME_ENTROPY_DENIED request=unchanged tls=uninitialized' in raw
                and 'AUTHENTICATED_TIME_REQUEST ' not in raw and 'AUTHENTICATED_TIME_INSTALLED' not in raw,'entropy failure atomic')
        elif control=='timeout':
            require('AUTHENTICATED_TIME_TIMEOUT_CONTROL attempts=3 sockets=closed tls=uninitialized' in raw
                and raw.count('AUTHENTICATED_TIME_TIMEOUT attempt=')==3 and 'AUTHENTICATED_TIME_INSTALLED' not in raw,'bounded real receive timeout')
        elif control=='expired':
            require('AUTHENTICATED_TIME_EXPIRED tls=denied errno=116' in raw
                and raw.count('AUTHENTICATED_TIME_INSTALLED ')==1,'expired successful authorization')
        return dict(control=control,exit_code=33,https=False)
    checked=guest.check(result,host,epoch,hint)
    for marker in ['boundary=passed','response=passed','installed_replay=denied']:
        require('AUTHENTICATED_TIME_CONTROLS '+marker in raw,'real Ring3 '+marker)
    return checked

def run(out,guest_only=False):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh authenticated-time batch')
    out.mkdir(parents=True)
    frozen=guest.lifecycle.source();provider.save(out/'source.json',frozen)
    public=out/'public';public.mkdir()
    kernel,disk=guest.build(public,controls=True)
    cases=[]
    for epoch,host in enumerate(['www.baidu.com','ping.chinaz.com','www.baidu.com','ping.chinaz.com'],1):
        folder=out/('boot-'+str(epoch));folder.mkdir()
        cases.append(boot(folder,kernel,disk,host,epoch))
        require(guest.lifecycle.source()==frozen,'public frozen inputs')
        print('AUTHENTICATED_TIME_PUBLIC_OK host='+host+' epoch='+str(epoch),flush=True)
    for control in ['entropy','timeout','expired']:
        folder=out/control;folder.mkdir()
        kernel,disk=guest.build(folder,control=control)
        cases.append(boot(folder,kernel,disk,'www.baidu.com',1,control))
        require(guest.lifecycle.source()==frozen,'control frozen inputs')
        print('AUTHENTICATED_TIME_FAILURE_OK control='+control,flush=True)
    if not guest_only:
        shared.native(out/'native',expected_tests=1398,extra_rust=RUST)
        netd.regressions(out/'regressions')
    require(guest.lifecycle.source()==frozen,'single source freeze')
    provider.save(out/'guest-results.json',dict(cases=cases,formal_acceptance=False,guest_only=guest_only))
    print('AUTHENTICATED_TIME_GUEST_RESULTS_OK boots=7 public_https=4 formal_acceptance=false',flush=True)

def formal(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh formal authenticated-time batch')
    frozen=guest.lifecycle.source();out.mkdir(parents=True)
    provider.save(out/'source.json',frozen)
    for relative,digest in frozen.items():
        target=out/'frozen'/relative;target.parent.mkdir(parents=True,exist_ok=True)
        provider.require(provider.digest(ROOT/relative)==digest,'freeze current '+relative)
        target.write_bytes((ROOT/relative).read_bytes())
        provider.require(provider.digest(target)==digest,'copy frozen '+relative)
    run(out/'guest',guest_only=True)
    import authenticated_time_controls as controls
    controls.run(out/'controls')
    shared.native(out/'native',expected_tests=1398,extra_rust=RUST)
    env=guest.build_cache.native_environment(provider.environment(),provider.CACHE)
    env['RUST_MIN_STACK']='16777216'
    checks={}
    commands={
      'protocol':['cargo','test','--offline','--locked','--manifest-path',ROOT/'src/timekeeping/roughtime/Cargo.toml','--lib','--','--test-threads=1'],
      'clock':['cargo','test','--offline','--locked','--lib','--features','authenticated-time','timekeeping::','--','--test-threads=1'],
      'nostd':['cargo','check','--offline','--locked','--no-default-features','--features','authenticated-time','--lib'],
      'clippy':['cargo','clippy','--offline','--locked','--lib','--bins','--features','authenticated-time','--','-D','warnings']}
    for name,args in commands.items():checks[name]=shared.command(args,env,show_output=False)
    provider.save(out/'native-checks.json',checks)
    netd.regressions(out/'regressions')
    provider.require(guest.lifecycle.source()==frozen,'one frozen source through formal gates')
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
        for p in sorted(out.rglob('*')) if p.is_file() and p.name!='formal.json' and
        'compiler-temp' not in p.parts and 'fixture-src' not in p.parts}
    provider.save(out/'formal.json',dict(schema='elara.authenticated-time.v1',
        status='formal_results_complete_pending_independent_verification',source=frozen,files=files,
        guest_boots=7,public_https=4,negative_profiles=3,native_tests=1398,
        protocol_tests=6,authenticated_clock_tests=16,no_std_feature_check=True,
        authenticated_feature_clippy=True,regression_boots=6,production_time=True,
        tools={name:provider.digest(ROOT/name) for name in guest.public.TOOLS},
        cryptography_version=cryptography.__version__,
        single_pinned_source=True,multi_source_consensus=False,complete_p3=False,
        windows_configuration_changes=0))
    print('AUTHENTICATED_TIME_FORMAL_RESULTS_OK boots=7 public_https=4 controls=12 native=1398 complete_p3=false',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--guest-only',action='store_true')
    parser.add_argument('--formal',action='store_true')
    args=parser.parse_args()
    if args.formal:formal(args.out_dir.resolve())
    else:run(args.out_dir.resolve(),args.guest_only)
