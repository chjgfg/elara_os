"""Frozen Ring3 root-store acceptance; fixture time, no HTTPS/public claim."""
from __future__ import annotations
import argparse
from pathlib import Path
import shutil
import sys
sys.dont_write_bytecode = True
import tls_provider as provider
import tls_provider_acceptance as base
import tls_time as clock
import tls_time_acceptance as prior
import tls_root_store as roots
import tls_roots as generator

ROOT = provider.ROOT
PROFILES = [['roots-avx', 'max', 2], ['roots-sse', 'max,-avx,-avx2,-xsave', 2]]


def full(out: Path) -> None:
    provider.require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh target batch')
    before = base.source()
    out.mkdir(parents=True)
    source = generator.source_bytes(False)
    bundle = generator.verify_bundle(source, provider.PLATFORM/'roots')
    base.save(out/'root-generator.json', dict(bundle=bundle, cases=generator.parser_self_test(source)))
    (out/'certdata.txt').write_bytes(source)
    clock.build()
    probe = roots.build()
    provider.native()
    clock.native()
    for name, path in [('provider-build.json',provider.BASE/'build.json'),
                       ('platform-native.json',provider.BASE/'platform-native.json'),
                       ('probe.elf',provider.BASE/'tls_provider_probe.elf'),
                       ('upstream.tar.bz2',provider.ARCHIVE),
                       ('time-build.json',clock.BASE/'build.json'),
                       ('time-native.json',clock.BASE/'native.json'),
                       ('time-probe.elf',clock.BASE/'tls_time_probe.elf'),
                       ('root-build.json',provider.BASE/'tls-root-store-build.json'),
                       ('root-probe.elf',probe)]:
        shutil.copyfile(path,out/name)
    base.native(out/'native', expected_tests=1385, extra_rust=prior.RUST)
    for name,cpu,repeats in PROFILES:
        roots.positive(out/name,repeats,probe,cpu)
    roots.controls(out/'root-controls',probe,'max','controls')
    for mutation,expected,features in [
            ('bundle-digest',10,['network-tls-root-store-probe','network-tls-root-store-corrupt-control']),
            ('candidate-reset',14,['network-tls-root-store-probe']),
            ('issuer-fallback',16,['network-tls-root-store-probe','network-tls-cert-chain-probe'])]:
        changed = roots.build(mutation)
        folder = out/'root-necessity'/mutation
        if mutation == 'issuer-fallback':
            roots.write_test_chain(folder)
        provider.ring3(folder,'approved','max',1,
                       extra_features=features,
                       probe=changed,expected_probe_error=expected)
        shutil.copyfile(provider.BASE/('tls-root-store-build-'+mutation+'.json'),folder/'mutation-build.json')
        shutil.copyfile(provider.BASE/('root-control-'+mutation+'.c'),folder/'mutation.c')
    for name,profile,cpu,repeats in prior.TIME_PROFILES:
        clock.ring3(out/name,profile,cpu,repeats)
    for name,profile,cpu,repeats in prior.PROVIDER_PROFILES:
        provider.ring3(out/name,profile,cpu,repeats)
    import netd_supervision_acceptance as netd
    netd.regressions(out/'regressions')
    provider.require(base.source()==before,'one frozen source through all root/provider/regression gates')
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
           for p in sorted(out.rglob('*')) if p.is_file() and 'compiler-temp' not in p.parts}
    base.save(out/'full.json',dict(schema='elara.tls-provider.v1',
        status='formal_results_complete_pending_independent_verification',source=before,files=files,
        profiles=prior.PROVIDER_PROFILES,provider_boots=8,regression_boots=6,
        time_extension=dict(schema='elara.tls-time.v1',profiles=prior.TIME_PROFILES,boots=10,
            assertion='fixture_operator_assertion',c_checks=76,rust_clock_checks=10,controls=16,
            snapshot_only=True,production_time_source=False,certificate_callback=False),
        root_extension=dict(schema='elara.tls-root-store-acceptance.v1',profiles=PROFILES,
            positive_boots=4,failure_boots=2,necessity_boots=3,roots=113,native_checks=21,
            bundle_sha256=bundle['store_sha256'],default_image_integrated=False,
            certificate_callback=True,time_assertion='fixture_operator_assertion'),
        tools={p.relative_to(ROOT).as_posix():provider.digest(p) for p in
               [provider.ZIG,ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe']},
        authenticated_tls=False,https=False,trusted_time=False,root_certificates=False,
        host_network_configuration_changes=0,public_connections=0,network_transport='none'))
    print('TLS_ROOT_STORE_FULL_RESULTS_OK roots=113 root_boots=9 time_boots=10 provider_boots=8 regression_boots=6 necessity_boots=3',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args()
    full((ROOT/args.out_dir).resolve())
