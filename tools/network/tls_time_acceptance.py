"""Frozen interval-assertion gates; production time authentication stays pending."""
from __future__ import annotations
import argparse
from pathlib import Path
import shutil
import sys
sys.dont_write_bytecode=True
import tls_provider as provider
import tls_provider_acceptance as base
import tls_time as clock

ROOT=provider.ROOT
TIME_PROFILES=[['time-approved-avx','approved','max',2],
               ['time-approved-sse','approved','max,-avx,-avx2,-xsave',2],
               *[['time-'+p,p,'max',1] for p in ['denied','unapproved','expired','revoked','uninitialized','uncertain']]]
PROVIDER_PROFILES=[['approved-avx','approved','max',2],
                   ['approved-sse','approved','max,-avx,-avx2,-xsave',2],
                   *[[p,p,'max',1] for p in ['denied','unapproved','unsupported','partial']]]
RUST=['src/timekeeping/mod.rs','src/timekeeping/service.rs','src/timekeeping/trust/mod.rs',
      'src/timekeeping/trust/tests.rs','src/user_runtime/mod.rs','src/user_runtime/syscall.rs',
      'src/user_runtime/time/mod.rs','src/user_runtime/time/tests.rs',
      'src/user_runtime/baremetal/platform_time.rs']

def full(out):
    provider.require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh target batch')
    before=base.source();out.mkdir(parents=True)
    clock.build();provider.native();clock.native()
    for name,path in [('provider-build.json',provider.BASE/'build.json'),
                      ('platform-native.json',provider.BASE/'platform-native.json'),
                      ('probe.elf',provider.BASE/'tls_provider_probe.elf'),
                      ('upstream.tar.bz2',provider.ARCHIVE),
                      ('time-build.json',clock.BASE/'build.json'),
                      ('time-native.json',clock.BASE/'native.json'),
                      ('time-probe.elf',clock.BASE/'tls_time_probe.elf')]:
        shutil.copyfile(path,out/name)
    base.native(out/'native',expected_tests=1384,extra_rust=RUST)
    for name,profile,cpu,repeats in TIME_PROFILES:clock.ring3(out/name,profile,cpu,repeats)
    for name,profile,cpu,repeats in PROVIDER_PROFILES:provider.ring3(out/name,profile,cpu,repeats)
    import netd_supervision_acceptance as netd
    netd.regressions(out/'regressions')
    provider.require(base.source()==before,'one frozen source through all tests')
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
           for p in sorted(out.rglob('*')) if p.is_file() and 'compiler-temp' not in p.parts}
    base.save(out/'full.json',dict(schema='elara.tls-provider.v1',
        status='formal_results_complete_pending_independent_verification',source=before,files=files,
        profiles=PROVIDER_PROFILES,provider_boots=8,regression_boots=6,
        time_extension=dict(schema='elara.tls-time.v1',profiles=TIME_PROFILES,boots=10,
        assertion='fixture_operator_assertion',c_checks=76,rust_clock_checks=10,controls=16,
            snapshot_only=True,production_time_source=False,certificate_callback=False),
        tools={p.relative_to(ROOT).as_posix():provider.digest(p) for p in
               [provider.ZIG,ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe']},
        authenticated_tls=False,https=False,trusted_time=False,root_certificates=False,
        host_network_configuration_changes=0,public_connections=0,network_transport='none'))
    print('TLS_TIME_FULL_RESULTS_OK time_boots=10 provider_boots=8 regression_boots=6',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args();full((ROOT/args.out_dir).resolve())
