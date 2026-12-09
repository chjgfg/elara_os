"""Default boot trust integration; bounded offline Ring3 and archive gates."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
sys.dont_write_bytecode = True
import tls_root_store as roots
import tls_provider as provider
import config_ring3_acceptance as config
import netd_supervision_acceptance as netd
import build_cache

ROOT = provider.ROOT


def archive_bytes(path):
    with path.open('rb') as disk:
        disk.seek(1048576)
        return disk.read(1048576)


def run(out):
    provider.require(not out.exists() and out.is_relative_to(ROOT/'target'), 'fresh target evidence')
    out.mkdir(parents=True)
    before = provider.source_identity()
    provider.save(out/'source.json', before)
    tests = subprocess.run([sys.executable, '-X', 'utf8', '-B', '-u',
                            str(ROOT/'tools/user_runtime/boot_trust_tests.py')],
                           cwd=ROOT, capture_output=True, encoding='utf-8')
    print(tests.stdout+tests.stderr, flush=True)
    provider.require(tests.returncode == 0, 'archive gate unit tests')
    provider.save(out/'unit.json', dict(exit_code=tests.returncode, stdout=tests.stdout, stderr=tests.stderr))
    # No TLS feature: the ordinary user-runtime image and real same-disk reboot.
    app = config.users(argparse.Namespace(qemu=netd.QEMU, zig=netd.ZIG))
    app.snapshot = provider.source_identity
    build_cache.wrap_guest_capture(app, provider.CACHE)
    default = out/'default'; default.mkdir()
    app.OUTPUT = default
    app.build_kernel(output=default)
    app.baremetal()
    provider.save(default/'trust.json', app.boot_trust.audit(archive_bytes(default/'swap.raw')))
    # Construct every changed wrapper with real executables. These checks only
    # prove image composition; they do not claim network or netd runtime tests.
    rows = {}
    for name, builder in [('unified', config.u.disk), ('shell', config.shell.disk), ('config', config.disk)]:
        folder = out/('archive-'+name); folder.mkdir()
        shutil.copytree(default/'users', folder/'users')
        shutil.copytree(default/'app', folder/'app')
        disk = builder(app, folder)[0]
        rows[name] = dict(path=disk.relative_to(ROOT).as_posix(),
                          trust=app.boot_trust.audit(archive_bytes(disk)))
    folder = out/'archive-netd'; folder.mkdir()
    # These cached executables are inputs only to an archive construction check.
    names = ['init', 'service-a', 'netd', 'shell', 'linked', 'completion']
    for name in names:
        shutil.copyfile(provider.CACHE/'users'/name, folder/name)
    shutil.copyfile(default/'app/x86_64-unknown-none/release/elara-user-fixture', folder/'prog')
    provider.save(folder/'build.json', dict(images={name:provider.digest(folder/name) for name in names}))
    disk = netd.disk(folder, False)[0]
    rows['netd'] = dict(path=disk.relative_to(ROOT).as_posix(),
                        trust=app.boot_trust.audit(archive_bytes(disk)), runtime_test=False)
    provider.save(out/'archive-checks.json', rows)
    roots.run(out/'positive', 1, 'positive')
    roots.run(out/'controls', 1, 'controls')
    provider.require(before == provider.source_identity(), 'source unchanged through acceptance')
    provider.save(out/'full.json', dict(status='formal_results_complete_pending_verification',
        default_boots=2, root_positive_boots=1, root_failure_boots=2, wrapper_archives=4,
        source_sha256=hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest(),
        authenticated_tls=False, https=False, public_network=False, production_time_source=False,
        windows_network_configuration_changed=False))
    print('DEFAULT_TRUST_FORMAL_RESULTS_OK boots=5 archives=4', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    run((ROOT/args.out_dir).resolve())
