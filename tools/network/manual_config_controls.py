"""Necessity of waiting for the original TCP pool during manual reconfiguration."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

import tcp_retirement_acceptance as retirement

ROOT = retirement.ROOT
FILE = 'src/network/engine/manual_config/mod.rs'
GUARD = 'same_address_manual_change_retires_old_tcp_and_listener_without_losing_ipv6'


def run(out: Path, dependency_receipt: Path):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('use a new control directory under target')
    dependency = json.loads(dependency_receipt.read_text(encoding='utf-8'))['dependency']
    library = ROOT / dependency['path']
    if hashlib.sha256(library.read_bytes()).hexdigest() != dependency['sha256']:
        raise ValueError('pinned protocol library changed')
    tree = retirement.sources()
    tree.update({path.relative_to(ROOT).as_posix(): path.read_text(encoding='utf-8')
                 for path in (ROOT / 'tests').rglob('*.rs')})
    source = tree[FILE]
    if source.count('        let retire = ') != 1:
        raise ValueError('expected exactly one retirement admission gate')
    begin = source.index('        let retire = ')
    end = source.index(';', begin) + 1
    old = source[begin:end]
    if 'tcp_ipv4_lost' not in old or 'tcp_ipv4_retired' not in old:
        raise ValueError('expected original family-retirement proof gate')
    replacement = '        let retire = false;'
    tree[FILE] = source[:begin] + replacement + source[end:]
    expanded = retirement.inline(tree, focused=False).encode('utf-8')
    out.mkdir(parents=True)
    (out / 'control-source.rs').write_bytes(expanded)
    binary = out / 'without-retirement-wait.exe'
    command = ['rustc', '--edition=2021', '-D', 'warnings', '--cfg', 'feature="large-exec"',
               '--extern', 'smoltcp=' + str(library), '-L', 'dependency=' + str(library.parent),
               '--test', '--crate-name', 'manual_retirement_control', '-', '-o', str(binary)]
    env = os.environ.copy()
    env['RUST_MIN_STACK'] = '16777216'
    print('MANUAL_CONTROL_BUILD', flush=True)
    build = subprocess.run(command, input=expanded, cwd=ROOT, env=env, timeout=300, check=False)
    if build.returncode != 0:
        raise AssertionError('control must compile strictly before execution')
    listing = subprocess.check_output([str(binary), '--list', '--format', 'terse'],
                                      cwd=ROOT, env=env, text=True)
    identities = [line[:-6] for line in listing.splitlines() if line.endswith(': test')]
    selected = [name for name in identities if name.endswith('::' + GUARD)]
    if len(selected) != 1:
        raise AssertionError('exactly one real same-address wire guard')
    identity = selected[0]
    print('MANUAL_CONTROL_TEST', identity, 'ascii_hex=' + identity.encode('ascii').hex(), flush=True)
    tested = subprocess.run([str(binary), identity, '--exact', '--nocapture', '--test-threads=1'],
                            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    print(tested.stdout, end='', flush=True)
    print(tested.stderr, end='', flush=True)
    proven = (tested.returncode == 101 and 'test result: FAILED. 0 passed; 1 failed;' in tested.stdout
              and 'left: Ok(Applied)' in tested.stderr
              and 'right: Ok(RetiringTcp)' in tested.stderr)
    receipt = dict(schema='elara.manual-config-retirement-control.v1', formal_acceptance=False,
                   mechanism_removal_proven=proven, file=FILE, old=old, replacement=replacement,
                   identity=identity, command=command, compile_exit_code=build.returncode,
                   test_exit_code=tested.returncode, stdout=tested.stdout, stderr=tested.stderr,
                   source_sha256=hashlib.sha256(expanded).hexdigest(),
                   binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    path = out / 'control.json'
    path.write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    if json.loads(path.read_text(encoding='utf-8')) != receipt or not proven:
        raise AssertionError('specific business assertion and JSON roundtrip required')
    print('MANUAL_RETIREMENT_CONTROL_OK compile=0 designated_test=101', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--dependency-receipt', type=Path, default=
                        ROOT / 'target/network-dhcp-policy/formal-r1/native/native.json')
    arguments = parser.parse_args()
    run(arguments.out_dir, arguments.dependency_receipt)
