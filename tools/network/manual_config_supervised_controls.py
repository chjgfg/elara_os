"""Necessity controls for actual Manager/Runtime manual-configuration grants."""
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
        raise ValueError('new target control directory required')
    dependency = json.loads(dependency_receipt.read_text(encoding='utf-8'))['dependency']
    library = ROOT / dependency['path']
    if hashlib.sha256(library.read_bytes()).hexdigest() != dependency['sha256']:
        raise AssertionError('pinned original smoltcp artifact')
    tree = retirement.sources()
    tree.update({p.relative_to(ROOT).as_posix(): p.read_text(encoding='utf-8')
                 for p in (ROOT / 'tests').rglob('*.rs')})
    out.mkdir(parents=True)
    os.environ['RUST_MIN_STACK'] = '16777216'
    records = []
    access = 'src/service_manager/access.rs'
    for name, path, old, new, guard in [
        ('actual-service-domain', access,
         '|| process.service_domain != Some(instance.domain)',
         '|| (process.service_domain != Some(instance.domain) && false)',
         'manual_config_supervised_grant_rejects_forged_records_before_binding_or_configuration'),
        ('root-parent', access, '|| process.parent != Some(owner)',
         '|| (process.parent != Some(owner) && false)',
         'manual_config_supervised_grant_uses_actual_root_without_controller_or_descendant_authority'),
        ('manager-generation', access, '|| instance.domain.generation != row.generation',
         '|| (instance.domain.generation != row.generation && false)',
         'manual_config_supervised_grant_rejects_forged_records_before_binding_or_configuration'),
        ('fixed-executable', 'src/network_runtime/sockets/manual_config/supervised/mod.rs',
         'definition.path.text() != "/bin/netd"',
         '(definition.path.text() != "/bin/netd" && false)',
         'manual_config_supervised_grant_rejects_name_path_args_kind_ready_and_environment_substitution'),
    ]:
        changed = dict(tree)
        if changed[path].count(old) != 1:
            raise AssertionError('unique production gate ' + name)
        changed[path] = changed[path].replace(old, new, 1)
        encoded = retirement.inline(changed, focused=False).encode('utf-8')
        (out / (name + '.rs')).write_bytes(encoded)
        binary = out / (name + '.exe')
        compiled = execute(['rustc', '--edition=2021', '-D', 'warnings', '--cfg',
            'feature="large-exec"', '--extern', 'smoltcp=' + str(library),
            '-L', 'dependency=' + str(library.parent), '--test', '--crate-name',
            'manual_supervised_control', '-', '-o', binary], encoded)
        if compiled['exit_code']:
            raise AssertionError('strictly compiled necessity ' + name)
        listing = subprocess.check_output([binary, '--list', '--format', 'terse'], cwd=ROOT, text=True)
        matches = [line[:-6] for line in listing.splitlines() if line.endswith('::' + guard + ': test')]
        if len(matches) != 1:
            raise AssertionError('one actual guard ' + name)
        identity = matches[0]
        print('CONTROL_IDENTITY', identity, 'ascii_hex=' + identity.encode('ascii').hex(), flush=True)
        failed = execute([binary, identity, '--exact', '--nocapture', '--test-threads=1'])
        if (failed['exit_code'] != 101 or '0 passed; 1 failed;' not in failed['stdout']
                or 'left: Ok(' not in failed['stderr'] or 'right: Err(Permission)' not in failed['stderr']):
            raise AssertionError('designated authority refusal assertion ' + name)
        row = dict(name=name, compile=compiled, failure=failed, identity=identity,
                   source_sha256=hashlib.sha256(encoded).hexdigest(),
                   binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                   path=path, replacement=[old, new])
        records.append(row)
        (out / (name + '.json')).write_text(json.dumps(row, indent=2), encoding='utf-8')
    value = dict(schema='elara.manual-config-supervised-controls.v1', formal_acceptance=False,
                 dependency=dependency, controls=records, ring3=False, windows_configuration_changes=0)
    receipt = out / 'controls.json'
    receipt.write_text(json.dumps(value, indent=2), encoding='utf-8')
    if json.loads(receipt.read_text(encoding='utf-8')) != value:
        raise AssertionError('supervised controls JSON roundtrip')
    print('MANUAL_CONFIG_SUPERVISED_CONTROLS_OK compiled=4 designated_failures=4 formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--dependency-receipt', type=Path, required=True)
    args = parser.parse_args()
    run(args.out_dir, args.dependency_receipt)
