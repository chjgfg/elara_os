"""Actual boot-VFS authority/namespace/exit necessity controls for netd.manual."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True
import tcp_retirement_acceptance as retirement
from manual_config_service_acceptance import execute
ROOT = retirement.ROOT


def run(out, dependency_receipt):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('new target VFS control directory required')
    dependency = json.loads(dependency_receipt.read_text(encoding='utf-8'))['dependency']
    library = ROOT / dependency['path']
    if hashlib.sha256(library.read_bytes()).hexdigest() != dependency['sha256']:
        raise AssertionError('original pinned smoltcp artifact')
    tree = retirement.sources()
    tree.update({p.relative_to(ROOT).as_posix(): p.read_text(encoding='utf-8')
                 for p in (ROOT / 'tests').rglob('*.rs')})
    out.mkdir(parents=True)
    os.environ['RUST_MIN_STACK'] = '16777216'
    records = []
    path = 'src/user_runtime/archive.rs'
    lineage = 'manual_config_file_writer_is_independent_and_follows_only_authorized_lineage'
    namespace = 'manual_config_file_grant_does_not_grant_policy_or_reserved_namespace_mutation'
    cases = [
        ('file-write-gate', 'if o.write() && !self.config_writer(pid, path) {',
         'if o.write() && !self.config_writer(pid, path) && false {', lineage),
        ('independent-capability', 'MANUAL_PATH => self.manual_writer(pid),',
         'MANUAL_PATH => self.manual_writer(pid) || self.policy_writer(pid),', lineage),
        ('reserved-namespace', 'path == POLICY_PATH || path == MANUAL_PATH',
         'path == POLICY_PATH || (path == MANUAL_PATH && false)', namespace),
        ('exit-clears-authority', 'self.manual_writers[i] = false;',
         'self.manual_writers[i] |= false;', lineage),
    ]
    for name, old, new, guard in cases:
        changed = dict(tree)
        if changed[path].count(old) != 1:
            raise AssertionError('unique actual VFS gate: ' + name)
        changed[path] = changed[path].replace(old, new, 1)
        encoded = retirement.inline(changed, focused=False).encode('utf-8')
        (out / (name + '.rs')).write_bytes(encoded)
        binary = out / (name + '.exe')
        compiled = execute(['rustc', '--edition=2021', '-D', 'warnings', '--cfg',
            'feature="large-exec"', '--extern', 'smoltcp=' + str(library),
            '-L', 'dependency=' + str(library.parent), '--test', '--crate-name',
            'manual_file_control', '-', '-o', binary], encoded)
        row = dict(name=name, compile=compiled, source_sha256=hashlib.sha256(encoded).hexdigest())
        (out / (name + '.json')).write_text(json.dumps(row, indent=2), encoding='utf-8')
        if compiled['exit_code']:
            raise AssertionError('strict compilation of VFS control: ' + name)
        listing = subprocess.check_output([binary, '--list', '--format', 'terse'], cwd=ROOT, text=True)
        matches = [line[:-6] for line in listing.splitlines() if line.endswith('::' + guard + ': test')]
        if len(matches) != 1:
            raise AssertionError('unique exact VFS refusal test: ' + name)
        identity = matches[0]
        print('CONTROL_IDENTITY', identity, 'ascii_hex=' + identity.encode('ascii').hex(), flush=True)
        failed = execute([binary, identity, '--exact', '--nocapture', '--test-threads=1'])
        proven = (failed['exit_code'] == 101 and '0 passed; 1 failed;' in failed['stdout']
                  and 'left: Ok(' in failed['stderr'] and 'right: Err(Permission)' in failed['stderr'])
        row.update(test=failed, identity=identity, mechanism_removal_proven=proven,
                   binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        (out / (name + '.json')).write_text(json.dumps(row, indent=2), encoding='utf-8')
        if not proven:
            raise AssertionError('designated VFS authority assertion: ' + name)
        records.append(row)
    value = dict(schema='elara.manual-config-file-controls.v1', formal_acceptance=False,
                 ring3=False, controls=records, windows_configuration_changes=0)
    receipt = out / 'controls.json'
    receipt.write_text(json.dumps(value, indent=2), encoding='utf-8')
    if json.loads(receipt.read_text(encoding='utf-8')) != value:
        raise AssertionError('VFS control receipt roundtrip')
    print('MANUAL_CONFIG_FILE_CONTROLS_OK compiled=4 designated_failures=4 formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--dependency-receipt', type=Path, required=True)
    args = parser.parse_args()
    run(args.out_dir, args.dependency_receipt)
