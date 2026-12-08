"""Frozen acceptance for the real Ring3 freestanding provider dependency.

No authenticated handshake, root store, trusted wall clock or HTTPS is claimed.
The existing userspace and network Shell regressions retain their original gates.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
sys.dont_write_bytecode = True
import tls_provider as provider
import build_cache

ROOT, CACHE = provider.ROOT, provider.CACHE
BASE = provider.BASE
require, sha = provider.require, provider.digest


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n'); handle.flush(); os.fsync(handle.fileno())
    require(json.loads(path.read_text(encoding='utf-8')) == value, 'JSON roundtrip')


def source():
    import netd_supervision_acceptance as netd
    entries = dict(netd.source()['entries'])
    entries.update(provider.source_identity())
    # Original network Shell regression consumes this immutable contract.
    for name in ['docs/network-shell-acceptance-2026-12-02.json',
                 'src/user_runtime/sdk/tls/README.md']:
        entries[name] = sha(ROOT / name)
    encoded = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    return dict(entries=entries, files=len(entries), sha256=hashlib.sha256(encoded).hexdigest())


def command(args, env=None, timeout=1800, show_output=True):
    args = list(map(str, args))
    print('COMMAND', subprocess.list2cmdline(args), flush=True)
    result = subprocess.run(args, cwd=ROOT, env=env or provider.environment(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    output = result.stdout.decode('utf-8', errors='replace')
    if show_output:
        print(output, end='', flush=True)
    require(result.returncode == 0, 'formal command failed: ' + str(args))
    return dict(command=args, exit_code=result.returncode, output=output)


def native(out, expected_tests=1375, extra_rust=()):
    out.mkdir(parents=True)
    dependency_dir = CACHE / 'native/trusted-entropy/dependencies/debug/deps'
    libraries = list(dependency_dir.glob('libsmoltcp-*.rlib'))
    require(len(libraries) == 1, 'unique locked smoltcp dependency')
    library = libraries[0]
    common = ['rustc', '--edition=2021', '-D', 'warnings', '--extern', 'smoltcp='+str(library),
              '-L', 'dependency='+str(dependency_dir)]
    evidence = dict(dependency=dict(path=library.relative_to(ROOT).as_posix(), sha256=sha(library)))
    env = provider.environment(); env['RUST_MIN_STACK'] = '16777216'
    target = out / 'shared.exe'
    evidence['compile'] = command([*common, '--cfg', 'feature="large-exec"', '--test',
                                   ROOT/'src/network_runtime/harness.rs', '-o', target], env)
    evidence['listing'] = command([target, '--list', '--format', 'terse'], env, show_output=False)
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', evidence['listing']['output'], re.M)
    require(len(names) == len(set(names)) == expected_tests, 'complete shared large-exec test identities')
    evidence['identities'] = names
    evidence['run'] = command([target, '--test-threads=1', '--quiet'], env)
    require(str(expected_tests)+' passed; 0 failed; 0 ignored;' in evidence['run']['output'], 'complete shared run')
    evidence['binary_sha256'] = sha(target)
    evidence['no_std'] = {}
    for name, root, features in [('network', 'src/network/standalone.rs', []),
                                  ('runtime', 'src/network_runtime/harness.rs', []),
                                  ('user', 'src/user_runtime/harness.rs', []),
                                  ('user-large', 'src/user_runtime/harness.rs', ['--cfg', 'feature="large-exec"'])]:
        evidence['no_std'][name] = command([*common, *features, '--crate-type', 'lib', ROOT/root,
                                            '-o', out/(name+'.rlib')], env)
    rust = ['src/user_runtime/elf.rs', 'src/user_runtime/journal.rs', 'src/user_runtime/large_exec/mod.rs',
            'src/user_runtime/linker.rs', 'src/user_runtime/process.rs', 'src/user_runtime/program.rs',
            'src/user_runtime/tests.rs', 'src/user_runtime/baremetal/main.rs',
            'src/user_runtime/baremetal/tls_provider_probe.rs']
    evidence['format'] = command(['rustfmt', '--check', '--edition=2021', '--config',
                                  'skip_children=true,reorder_modules=false', *[ROOT/p for p in rust+list(extra_rust)]], env)
    evidence['clippy'] = command(['cargo', 'clippy', '--offline', '--locked', '--lib', '--bins',
                                  '--', '-D', 'warnings'], build_cache.native_environment(env, CACHE))
    save(out/'native.json', evidence)
    print('TLS_PROVIDER_SHARED_OK tests='+str(expected_tests)+' no_std=4', flush=True)


def full(out):
    require(not out.exists(), 'fresh formal batch only')
    before = source(); out.mkdir(parents=True)
    # Pin build/probe bytes locally; later reuse of the shared cache cannot
    # invalidate already collected formal evidence.
    provider.build(); provider.native()
    for name, origin in [('provider-build.json', BASE/'build.json'),
                         ('platform-native.json', BASE/'platform-native.json'),
                         ('probe.elf', BASE/'tls_provider_probe.elf'),
                         ('upstream.tar.bz2', provider.ARCHIVE)]:
        shutil.copyfile(origin, out/name)
    native(out/'native')
    profiles = [['approved-avx', 'approved', 'max', 2],
                ['approved-sse', 'approved', 'max,-avx,-avx2,-xsave', 2],
                ['denied', 'denied', 'max', 1], ['unapproved', 'unapproved', 'max', 1],
                ['unsupported', 'unsupported', 'max', 1], ['partial', 'partial', 'max', 1]]
    for name, branch, cpu, repeats in profiles:
        provider.ring3(out/name, branch, cpu, repeats)
    # Loader/journal changes also affect the default and real network Shell.
    import netd_supervision_acceptance as netd
    netd.regressions(out/'regressions')
    require(source() == before, 'one source freeze through all gates')
    files = {p.relative_to(out).as_posix(): dict(bytes=p.stat().st_size, sha256=sha(p))
             for p in sorted(out.rglob('*')) if p.is_file() and 'compiler-temp' not in p.parts}
    save(out/'full.json', dict(schema='elara.tls-provider.v1',
         status='formal_results_complete_pending_independent_verification', source=before,
         files=files, profiles=profiles, provider_boots=8, regression_boots=6,
         tools={str(p.relative_to(ROOT).as_posix()): sha(p) for p in
                [provider.ZIG, ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe']},
         authenticated_tls=False, https=False, trusted_time=False, root_certificates=False,
         host_network_configuration_changes=0, public_connections=0, network_transport='none'))
    print('TLS_PROVIDER_FULL_RESULTS_OK provider_boots=8 regression_boots=6', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args(); out = (ROOT/args.out_dir).resolve()
    require(out.is_relative_to((ROOT/'target').resolve()), 'target products only')
    full(out)


if __name__ == '__main__': main()

