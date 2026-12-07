"""Strict no_std diagnostics and necessary-gate controls; artifacts only in target/."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'target/diagnostics/core'
_VERIFY_SPEC = importlib.util.spec_from_file_location('diagnostics_protocol_verifier', ROOT / 'tools/diagnostics/verify.py')
VERIFIER = importlib.util.module_from_spec(_VERIFY_SPEC)
_VERIFY_SPEC.loader.exec_module(VERIFIER)

def manifest():
    files = [Path(__file__).resolve(), ROOT / 'tools/diagnostics/verify.py']
    for directory in ['src/diagnostics', 'src/memory', 'src/task_runtime/policy', 'tests/diagnostics']:
        for parent, directories, names in os.walk(ROOT / directory, topdown=True):
            directories[:] = [name for name in directories if name != 'target']
            files.extend(Path(parent) / name for name in names
                         if Path(name).suffix == '.rs' and (Path(parent) / name).is_file())
    rows = [{'path': p.relative_to(ROOT).as_posix(), 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(set(files))]
    return {'files': rows, 'sha256': hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()}

def capture(command, expected=0):
    command = [str(p) for p in command]
    print('COMMAND', subprocess.list2cmdline(command), flush=True)
    start = time.monotonic()
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding='utf-8', errors='replace', timeout=120)
    print(result.stdout, end='', flush=True)
    print('COMMAND_EXIT', result.returncode, flush=True)
    entry = {'command': command, 'exit_code': result.returncode, 'expected_exit': expected, 'stdout': result.stdout,
             'seconds': round(time.monotonic() - start, 6)}
    if result.returncode != expected:
        raise RuntimeError(f'Unexpected exit {result.returncode}, expected {expected}')
    return entry

def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise RuntimeError('Refuse to overwrite existing receipt: ' + str(path))
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    assert json.loads(path.read_text(encoding='utf-8')) == value, 'JSON import/export differs'

def positive(directory):
    source = manifest()
    executable = directory / ('tests.exe' if os.name == 'nt' else 'tests')
    build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                     ROOT / 'src/diagnostics/harness.rs', '-o', executable])
    no_std = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--crate-type', 'lib',
                      ROOT / 'src/diagnostics/harness.rs', '-o', directory / 'libdiagnostics.rlib'])
    run = capture([executable, '--test-threads=1', '--nocapture'])
    names = re.findall(r'^test (\S+) \.\.\.', run['stdout'], re.M)
    summary = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', run['stdout'])
    assert len(summary) == 1 and tuple(map(int, summary[0])) == (len(names), 0, 0), 'test identities differ'
    assert manifest() == source, 'Source changed during positive acceptance'
    return {'source': source, 'build': build, 'no_std': no_std, 'run': run, 'test_names': names,
            'diagnostics_tests': [n for n in names if n.startswith(('core_tests::', 'diagnostics::'))]}

CASES = [
    ('syscall-real-elapsed', 'syscall.rs', 'let ticks = end.ticks - start.ticks;',
     'let ticks = 1;',
     'diagnostics::syscall::tests::actual_elapsed_ticks_and_error_subset_are_per_cpu', 'assertion'),
    ('syscall-cpu-domain', 'syscall.rs',
     'start.domain != expected_domain || end.domain != start.domain',
     '(start.domain != expected_domain || end.domain != start.domain) && false',
     'diagnostics::syscall::tests::invalid_zero_cross_cpu_and_reversed_measurements_are_missing', 'assertion'),
    ('syscall-zero-delta', 'syscall.rs', 'end.ticks == start.ticks {',
     'end.ticks == start.ticks && false {',
     'diagnostics::syscall::tests::invalid_zero_cross_cpu_and_reversed_measurements_are_missing', 'assertion'),
    ('syscall-error-subset', 'syscall.rs',
     'if is_error {\n            row.errors.observe(ticks);',
     'if !is_error {\n            row.errors.observe(ticks);',
     'diagnostics::syscall::tests::actual_elapsed_ticks_and_error_subset_are_per_cpu', 'assertion'),
    ('syscall-error-overflow', 'syscall.rs',
     'if !row.all.fits(ticks) || is_error && !row.errors.fits(ticks) {',
     'if !row.all.fits(ticks) || false && is_error && !row.errors.fits(ticks) {',
     'diagnostics::syscall::tests::error_overflow_leaves_both_distributions_unchanged', 'assertion'),
    ('service-source-binding', 'syscall.rs',
     'if source != 0 && proposed != 0 && source != proposed',
     'if false && source != 0 && proposed != 0 && source != proposed',
     'diagnostics::syscall::tests::service_sources_bind_and_never_mix_units_or_ledgers', 'assertion'),
    ('service-actual-cpu', 'syscall.rs',
     'Self::Hardware { cpu, stamp } if cpu == requested => Ok(stamp),',
     'Self::Hardware { cpu, stamp } if cpu == requested || cpu != requested => Ok(stamp),',
     'diagnostics::syscall::tests::service_platform_unavailable_cpu_and_mixed_endpoints_are_missing', 'assertion'),
    ('service-source-forward', 'syscall.rs',
     'flags: flags | ServiceSource::flags(source),',
     'flags: flags | (ServiceSource::flags(source) & 0),',
     'diagnostics::syscall::tests::service_sources_bind_and_never_mix_units_or_ledgers', 'assertion'),
    ('service-platform-unavailable', 'syscall.rs',
     'Self::Unavailable(error) => Err(error),',
     'Self::Unavailable(error) => { let _ = error; Ok(Stamp { domain: SYSCALL_CLOCK_BASE + requested as u64, ticks: 1, flags: STAMP_VALID }) },',
     'diagnostics::syscall::tests::service_platform_unavailable_cpu_and_mixed_endpoints_are_missing', 'assertion'),
    ('publication', 'buffer.rs', 'slot.published.store(sequence, Ordering::Release);',
     'slot.published.store(0, Ordering::Release);',
     'diagnostics::buffer::tests::fully_published_record_has_visible_committed_payload', 'fully published record was not visible'),
    ('consumer-publication', 'buffer.rs', 'if slot.published.load(Ordering::Acquire) != sequence {',
     'if slot.published.load(Ordering::Acquire) != sequence && false {',
     'diagnostics::buffer::tests::unpublished_words_are_never_returned', 'assertion'),
    ('slot-generation', 'buffer.rs', 'if event.sequence != sequence || event.generation != generation || event.cpu != cursor.cpu {',
     'if (event.sequence != sequence || event.generation != generation || event.cpu != cursor.cpu) && false {',
     'diagnostics::buffer::tests::valid_crc_does_not_allow_slot_generation_aba', 'slot generation ABA accepted'),
    ('cursor-generation', 'buffer.rs', 'if cursor.generation != generation && cursor.generation != 0 {',
     'if cursor.generation != generation && cursor.generation != 0 && false {',
     'core_tests::clear_invalidates_old_cursor_and_stale_clear_has_no_effect', 'assertion'),
    ('event-checksum', 'event.rs', 'if get32(b, 252) != crc32c(&b[..252]) {',
     'if get32(b, 252) != crc32c(&b[..252]) && false {',
     'core_tests::wire_rejects_truncation_longer_version_checksum_and_reserved', 'assertion'),
    ('trace-owner', 'trace.rs', 'if owner_read(&self.owner) != owner {',
     'if owner_read(&self.owner) != owner && false {',
     'core_tests::trace_generation_owner_revocation_and_sampling_are_bounded', 'assertion'),
    ('task-identity', 'trace.rs', '&& self.identity == event.identity)',
     '&& (self.identity == event.identity || true))',
     'core_tests::trace_filter_checks_all_dimensions_and_missing_time_never_passes', 'assertion'),
    ('clock-domain', 'stats.rs', 'if old_domain != 0 && old_domain != domain {',
     'if old_domain != 0 && old_domain != domain && false {',
     'core_tests::duration_rejects_missing_domain_change_and_reverse', 'assertion'),
    ('deferred-shaper', '../task_runtime/policy/bandwidth.rs',
     'let permit = proof.0;\n        if permit.namespace != self.namespace',
     'let permit = proof.0;\n        if (permit.namespace != self.namespace && false)',
     'core_tests::deferred_io_is_bound_to_the_admitting_shaper', 'foreign shaper settled original charge'),
    ('deferred-owner-admission', '../task_runtime/policy/bandwidth.rs',
     'self.validate(&permit)?;\n        Ok(DeferredIoPermit(permit))',
     'Ok(DeferredIoPermit(permit))',
     'core_tests::deferred_io_requires_live_owner_when_deferred_and_retains_failed_charge', 'assertion'),
]

def negative(directory):
    source = manifest()
    results = []
    for name, filename, old, new, test, marker in CASES:
        candidate = directory / name
        for relative in ['src/diagnostics', 'src/memory', 'src/task_runtime/policy', 'tests/diagnostics']:
            shutil.copytree(ROOT / relative, candidate / relative,
                            ignore=shutil.ignore_patterns('target'))
        path = candidate / 'src/diagnostics' / filename
        original = path.read_text(encoding='utf-8')
        assert original.count(old) >= 1, 'Gate not found: ' + name
        path.write_text(original.replace(old, new, 1), encoding='utf-8')
        executable = candidate / ('tests.exe' if os.name == 'nt' else 'tests')
        build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                         candidate / 'src/diagnostics/harness.rs', '-o', executable])
        run = capture([executable, test, '--exact', '--nocapture'], expected=101)
        assert marker in run['stdout'] and '0 passed; 1 failed; 0 ignored' in run['stdout'], 'Wrong business failure: ' + name
        results.append({'gate': name, 'test': test, 'mutation': {'file': filename, 'old': old, 'new': new},
                        'build': build, 'run': run, 'binary_sha256': hashlib.sha256(executable.read_bytes()).hexdigest()})
    for name, spec in VERIFIER.CORE_CONTROL_CASES.items():
        candidate = directory / name
        for relative in VERIFIER.CORE_SOURCE_DIRECTORIES:
            shutil.copytree(ROOT / relative, candidate / relative, ignore=shutil.ignore_patterns('target'))
        path = candidate / 'src/diagnostics/trace.rs'
        path.write_text(VERIFIER.scoped_mutation(path.read_text(encoding='utf-8'), spec), encoding='utf-8')
        executable = candidate / ('tests.exe' if os.name == 'nt' else 'tests')
        build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                         candidate / 'src/diagnostics/harness.rs', '-o', executable])
        run = capture([executable, spec['test'], '--exact', '--nocapture'], expected=101)
        results.append({'gate': name, 'test': spec['test'],
                        'mutation': {key: spec[key] for key in ['scope', 'old', 'new']}
                                    | {'file': 'src/diagnostics/trace.rs'},
                        'build': build, 'run': run, 'binary': binary_identity(executable)})
    assert manifest() == source, 'Source changed during negative acceptance'
    return {'source': source, 'results': results}

def binary_identity(path):
    data = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}

def hardware_positive(directory):
    entries = []
    for protocol, spec in VERIFIER.HARDWARE_PROTOCOLS.items():
        binary = directory / (protocol + ('-positive.exe' if os.name == 'nt' else '-positive'))
        build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                         ROOT / spec['harness'], '-o', binary])
        run = capture([binary, '--test-threads=1', '--nocapture'])
        names = re.findall(r'^test (\S+) \.\.\. ok$', run['stdout'], re.M)
        entries.append({'protocol': protocol, 'source': spec['source'], 'harness': spec['harness'],
                        'build': build, 'run': run, 'test_names': names, 'binary': binary_identity(binary)})
    return entries

def hardware_negative(directory):
    entries = []
    for protocol, spec in VERIFIER.HARDWARE_PROTOCOLS.items():
        candidate = directory / (protocol + '-negative-source')
        for relative in [spec['source'], spec['harness'], spec['tests']]:
            target = candidate / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / relative).read_bytes())
        path = candidate / spec['source']
        original = path.read_text(encoding='utf-8')
        assert original.count(spec['old']) == 1, 'Hardware gate not found: ' + protocol
        path.write_text(original.replace(spec['old'], spec['new'], 1), encoding='utf-8')
        binary = directory / (protocol + ('-negative.exe' if os.name == 'nt' else '-negative'))
        build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                         candidate / spec['harness'], '-o', binary])
        run = capture([binary, spec['test'], '--exact', '--nocapture'], expected=101)
        entries.append({'protocol': protocol, 'source': spec['source'], 'harness': spec['harness'],
                        'gate': spec['gate'], 'test': spec['test'],
                        'mutation': {'file': spec['source'], 'old': spec['old'], 'new': spec['new']},
                        'build': build, 'run': run, 'binary': binary_identity(binary)})
    return entries

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['positive', 'negative', 'all'])
    args = parser.parse_args()
    directory = OUTPUT / ('acceptance-' + str(time.time_ns()))
    directory.mkdir(parents=True)
    report = {'schema': 'elara.diagnostics.core.acceptance.v1', 'phase': args.phase,
              'environment': {'platform': sys.platform, 'python': sys.version}}
    before = manifest()
    protocols = {'schema': VERIFIER.HARDWARE_PROTOCOL_SCHEMA, 'scope': VERIFIER.HARDWARE_PROTOCOL_SCOPE}
    if args.phase in ['positive', 'all']:
        report['positive'] = positive(directory)
        protocols['positive'] = hardware_positive(directory)
    if args.phase in ['negative', 'all']:
        report['negative'] = negative(directory)
        protocols['negative'] = hardware_negative(directory)
    assert manifest() == before, 'Source changed during hardware protocol acceptance'
    report['hardware_protocols'] = protocols
    if args.phase == 'all':
        try:
            VERIFIER.verify_hardware_protocols(protocols, ROOT)
            VERIFIER.verify_core_controls(report['negative'], report['positive'], ROOT)
        except Exception as error:
            report['status'] = 'failed'
            report['error'] = {'stage': 'independent-core-verification',
                               'type': type(error).__name__, 'message': str(error)}
            path = directory / 'receipt.json'
            save(path, report)
            print('DIAGNOSTICS_CORE_ACCEPTANCE_FAILED', path, flush=True)
            raise
    report['status'] = 'passed'
    path = directory / 'receipt.json'
    save(path, report)
    print('DIAGNOSTICS_CORE_ACCEPTANCE_OK', path, flush=True)

if __name__ == '__main__':
    main()
