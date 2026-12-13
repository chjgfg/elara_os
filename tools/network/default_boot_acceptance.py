"""Frozen default network startup: console, persistent reboots and public TLS."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
import default_boot as boot
import default_boot_checks as checks
import default_boot_controls as controls
import default_boot_native as policy
import authenticated_time_acceptance as authenticated
import lease_persistence as lease
import netd_supervision_acceptance as netd
import tls_provider_acceptance as shared

ROOT=boot.ROOT
require=boot.require
RUST=authenticated.RUST+['src/service_manager/access.rs','src/service_manager/protocol.rs',
    'tests/service_manager/runtime.rs']

def run(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh formal default boot batch')
    out.mkdir(parents=True);frozen=boot.authenticated.lifecycle.source()
    boot.provider.save(out/'source.json',frozen)
    for relative,digest in frozen.items():
        target=out/'frozen'/relative;target.parent.mkdir(parents=True,exist_ok=True)
        require(boot.provider.digest(ROOT/relative)==digest,'current freeze '+relative)
        target.write_bytes((ROOT/relative).read_bytes())
    image=out/'image';image.mkdir();kernel,disk=boot.build(image)
    for epoch in [1,2]:
        folder=out/('boot-'+str(epoch));folder.mkdir()
        (folder/'journal-before.bin').write_bytes(lease.journal_bytes(disk))
        boot.exercise(folder,kernel,disk,public_https=True,refresh=epoch==1)
        (folder/'journal-after.bin').write_bytes(lease.journal_bytes(disk))
        require(boot.authenticated.lifecycle.source()==frozen,'unchanged public boot inputs')
    for name,call in [('link',checks.link),('stdio',checks.stdio),
            ('descendants',checks.descendants),('permissions',checks.permissions)]:
        folder=out/name;folder.mkdir();call(folder,image)
        require(boot.authenticated.lifecycle.source()==frozen,'unchanged boundary inputs '+name)
    policy.run(out/'policy');controls.run(out/'controls')
    shared.native(out/'native',expected_tests=1400,extra_rust=RUST)
    env=boot.authenticated.build_cache.native_environment(boot.provider.environment(),boot.provider.CACHE)
    env['RUST_MIN_STACK']='16777216';results={}
    commands={
        'protocol':['cargo','test','--offline','--locked','--manifest-path',ROOT/'src/timekeeping/roughtime/Cargo.toml','--lib','--','--test-threads=1'],
        'clock':['cargo','test','--offline','--locked','--lib','--features','authenticated-time','timekeeping::','--','--test-threads=1'],
        'nostd':['cargo','check','--offline','--locked','--no-default-features','--features','authenticated-time','--lib'],
        'clippy':['cargo','clippy','--offline','--locked','--lib','--bins','--features','authenticated-time','--','-D','warnings']}
    for name,args in commands.items():results[name]=shared.command(args,env,show_output=False)
    boot.provider.save(out/'native-checks.json',results)
    netd.regressions(out/'regressions')
    require(boot.authenticated.lifecycle.source()==frozen,'single default boot freeze')
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=boot.provider.digest(p))
        for p in sorted(out.rglob('*')) if p.is_file() and p.name!='formal.json'}
    boot.provider.save(out/'formal.json',dict(schema='elara.default-network-boot.v1',
        status='formal_results_complete_pending_independent_verification',source=frozen,files=files,
        guest_boots=6,regression_boots=6,public_https=7,native_tests=1400,
        default_network_startup=True,automatic_authenticated_time_refresh=True,
        configurable_policy_persistence=False,complete_network_plan=False,complete_p3=False,
        windows_configuration_changes=0))
    print('DEFAULT_BOOT_FORMAL_RESULTS_OK boots=12 public_https=7 native=1400 pending_independent=true',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir.resolve())
