"""Compiled business-failure controls for crash checksum/commit/identity gates."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics/crash'

def capture(command, expected):
    print('COMMAND', subprocess.list2cmdline([str(p) for p in command]), flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, encoding='utf-8', errors='replace',
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    print(result.stdout, end='', flush=True)
    print('COMMAND_EXIT', result.returncode, flush=True)
    if result.returncode != expected:
        raise RuntimeError('unexpected exit code')
    return dict(command=[str(p) for p in command], exit_code=result.returncode,
        expected_exit=expected, stdout=result.stdout)

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    original = {name: (ROOT / 'src/diagnostics' / name).read_text(encoding='utf-8') for name in ['crash.rs', 'persistence.rs']}
    tests = (ROOT / 'tests/diagnostics/crash.rs').read_text(encoding='utf-8')
    # Test the same production files against the same real SectorDevice trait;
    # only the named gate changes in the target-only candidate copy.
    start = tests.index('#[cfg(test)]')
    test_body = tests[start:]
    prefix = '#![cfg_attr(not(test),no_std)]\n'
    for module, path in [('runtime_policy', ROOT / 'src/task_runtime/policy/mod.rs'),
                         ('memory', ROOT / 'src/memory/mod.rs')]:
        prefix += '#[path="' + path.as_posix() + '"] pub mod ' + module + ';\n'
    prefix += 'pub mod task_runtime { pub use crate::runtime_policy as policy; }\n'
    prefix += '#[path="' + (ROOT / 'src/diagnostics/mod.rs').as_posix() + '"] pub mod diagnostics;\n'
    prefix += 'pub mod crash; pub mod persistence;\n'
    cases = [
        ('crash-checksum', 'crash.rs', 'if crc32(&b[..CRASH_BYTES - 4])',
            'if false && crc32(&b[..CRASH_BYTES - 4])',
            'capsule_roundtrip_strict_lengths_checksums_and_image'),
        ('disk-identity', 'persistence.rs', 'if observed != region.identity {',
            'if observed != region.identity && false {',
            'region_rejects_overlap_capacity_and_identity_before_io'),
        ('commit-flush', 'persistence.rs', 'disk.flush_emergency()\n        })();',
            'Ok::<(), BackendError>(())\n        })();',
            'every_write_and_flush_boundary_keeps_previous_record'),
        ('read-uncertain-quarantine', 'persistence.rs',
            'let prepared = !read_uncertain && !core::matches!(recovery, Recovery::Damaged { .. });',
            'let prepared = !core::matches!(recovery, Recovery::Damaged { .. });',
            'unreadable_bank_quarantines_store_before_it_can_overwrite_newer_record'),
        ('disk-commit-marker', 'persistence.rs', '|| word(&h, 64) != 0xc011_17ed_5afe_cafe',
            '|| (word(&h, 64) != 0xc011_17ed_5afe_cafe && false)',
            'durable_commit_roundtrip_retains_previous_and_costs'),
    ]
    # The commit-marker case needs a checksum-correct corrupt marker fixture;
    # append a focused original-API test rather than weakening existing tests.
    marker_test = '''
#[test]fn marker_required_even_with_matching_checksums(){
let mut d=Disk::new(); let mut s=Store::recover(&mut d,ID,region()).unwrap();
s.persist(&mut d,ID,&mut record());
d.data[16][64..72].copy_from_slice(&0u64.to_le_bytes());
let c=crc32(&d.data[16][..508]); d.data[16][508..].copy_from_slice(&c.to_le_bytes());
assert!(matches!(Store::recover(&mut d,ID,region()).unwrap().recovery,Recovery::Damaged{..}),"uncommitted marker recovered");
}
'''
    marker_body = test_body.rsplit('}', 1)[0] + marker_test + '}\n'
    results = []
    run = OUT / ('negative-' + str(time.time_ns()))
    for name, source, old, new, test in cases:
        candidate = run / name
        candidate.mkdir(parents=True)
        if name == 'disk-commit-marker':
            test = 'marker_required_even_with_matching_checksums'
        (candidate / 'main.rs').write_text(prefix.replace('\\n', '\n') + (marker_body if name == 'disk-commit-marker' else test_body), encoding='utf-8')
        binary = candidate / 'tests.exe'
        identity = 'crash_tests::' + test
        for file, body in original.items():
            (candidate / file).write_text(body, encoding='utf-8')
        positive_build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test', candidate / 'main.rs', '-o', binary], 0)
        positive = capture([binary, identity, '--exact', '--nocapture'], 0)
        if original[source].count(old) != 1:
            raise RuntimeError('mutation anchor differs: ' + name)
        (candidate / source).write_text(original[source].replace(old, new), encoding='utf-8')
        build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test', candidate / 'main.rs', '-o', binary], 0)
        result = capture([binary, identity, '--exact', '--nocapture'], 101)
        markers = ['assertion', 'uncommitted marker recovered', 'boundary 1']
        if '0 passed; 1 failed;' not in result['stdout'] or not any(marker in result['stdout'] for marker in markers):
            raise RuntimeError('not the intended business assertion: ' + name)
        results.append(dict(gate=name, test=identity, mutation=dict(path=source, old=old, new=new), positive_build=positive_build, positive=positive, build=build, result=result,
            binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest()))
    report = dict(schema='elara.diagnostics.crash-controls.v1', source={name: hashlib.sha256(body.encode()).hexdigest() for name, body in original.items()}, results=results)
    path = run / 'report.json'
    path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    if json.loads(path.read_text(encoding='utf-8')) != report:
        raise RuntimeError('receipt roundtrip')
    print('CRASH_NEGATIVE_OK', len(results), str(path), flush=True)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
