"""Aggregate diagnostics evidence without promoting incomplete scope to acceptance."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import struct
import tarfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
EXTENSIONS = {'.rs', '.S', '.c', '.h', '.ld', '.toml', '.lock', '.py'}
OFFLINE_TESTS = ('decode_test.py', 'abi_test.py', 'verify_test.py', 'report_test.py',
                 'normal_log_test.py', 'crash_acceptance_test.py', 'pic_mask_test.py',
                 'cli_retry_test.py', 'sampling_test.py', 'event_acceptance_test.py',
                 'device_regression_test.py', 'admin_cli_test.py', 'irq_workload_test.py',
                 'irq_policy_test.py', 'target_trace_test.py', 'admin_acceptance_test.py',
                 'health_acceptance_test.py')
_PROTOCOL_SPEC = importlib.util.spec_from_file_location('diagnostics_report_protocol_verifier', ROOT / 'tools/diagnostics/verify.py')
PROTOCOL_VERIFIER = importlib.util.module_from_spec(_PROTOCOL_SPEC)
_PROTOCOL_SPEC.loader.exec_module(PROTOCOL_VERIFIER)

def row(path):
    data = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}

def digest_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verified_artifact(item):
    if not isinstance(item, dict) or not {'path', 'bytes', 'sha256'} <= set(item):
        return None
    name = item['path']
    path = Path(name)
    if not name or path.is_absolute() or '..' in path.parts or ':' in name or chr(92) in name:
        return None
    candidate = (ROOT / path).resolve()
    if not candidate.is_relative_to(ROOT) or not candidate.is_file():
        return None
    return candidate if row(candidate) == item else None

def source():
    paths = set()
    for directory in ['src', 'tests', 'tools']:
        for parent, directories, names in os.walk(ROOT / directory, topdown=True):
            directories[:] = [name for name in directories if name != 'target']
            paths.update(Path(parent) / name for name in names
                         if Path(name).suffix in EXTENSIONS and (Path(parent) / name).is_file())
    paths |= {ROOT / name for name in ['Cargo.toml', 'Cargo.lock'] if (ROOT / name).is_file()}
    return {'files': [row(p) for p in sorted(paths)]}

def save(path, value):
    if path.exists():
        raise ValueError('Refuse to overwrite evidence: ' + str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if json.loads(path.read_text(encoding='utf-8')) != value:
        raise ValueError('JSON semantic roundtrip failed')

def run(command, environment):
    print('COMMAND', subprocess.list2cmdline(command), flush=True)
    start = time.monotonic()
    child = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace')
    lines = []
    for line in child.stdout:
        print(line, end='', flush=True)
        lines.append(line)
    code = child.wait()
    print('COMMAND_EXIT', code, flush=True)
    return {'command': command, 'exit_code': code, 'expected_exit': 0,
            'stdout': ''.join(lines), 'seconds': round(time.monotonic() - start, 6)}

def root_checks():
    directory = OUT / 'root' / ('checks-' + str(time.time_ns()))
    directory.mkdir(parents=True)
    before = source()
    environment = dict(os.environ, CARGO_TARGET_DIR=str(OUT / 'root/cargo-target'))
    results = []
    for command in [['cargo', 'clippy', '--lib', '--tests', '--', '-D', 'warnings'],
                    ['cargo', 'test', '--lib', '--', '--test-threads=1']]:
        result = run(command, environment)
        results.append(result)
        if result['exit_code'] != 0:
            break
    receipt = {'schema': 'elara.diagnostics.root.v1', 'source': before, 'observed_source': source(),
               'results': results, 'status': 'passed' if len(results) == 2 and all(r['exit_code'] == 0 for r in results)
               and before == source() else 'incomplete'}
    save(directory / 'receipt.json', receipt)
    print('DIAGNOSTICS_ROOT_RECEIPT', directory / 'receipt.json', flush=True)
    return 0 if receipt['status'] == 'passed' else 1

def source_binding(value):
    """Check every recorded source file, even legacy manifests with no byte count."""
    manifests = []
    def visit(v):
        if isinstance(v, dict):
            for key, child in v.items():
                if key == 'source' and isinstance(child, dict) and isinstance(child.get('files'), list):
                    manifests.append(child['files'])
                else:
                    visit(child)
        elif isinstance(v, list):
            for child in v:
                visit(child)
    visit(value)
    checked, changed = set(), set()
    for manifest in manifests:
        for item in manifest:
            name = item.get('path', '')
            path = Path(name)
            if not name or path.is_absolute() or '..' in path.parts or ':' in name or chr(92) in name:
                changed.add(name or '<missing>')
                continue
            candidate = (ROOT / path).resolve()
            checked.add(name)
            if not candidate.is_relative_to(ROOT) or not candidate.is_file() or row(candidate)['sha256'] != item.get('sha256'):
                changed.add(name)
    legacy = value.get('source') if isinstance(value, dict) else None
    if isinstance(legacy, dict) and legacy and all(isinstance(v, str) for v in legacy.values()):
        for name, digest in legacy.items():
            candidate = ROOT / 'src/diagnostics' / name
            checked.add('src/diagnostics/' + name)
            if Path(name).name != name or not candidate.is_file() or row(candidate)['sha256'] != digest:
                changed.add('src/diagnostics/' + name)
    return {'source_files_checked': len(checked), 'changed': sorted(changed), 'matches_current_source': bool(checked) and not changed}

def command_evidence(value, location='receipt', negative_control=False):
    commands = []
    if isinstance(value, dict):
        negative_control = negative_control or ('gate' in value and 'mutation' in value)
        if 'command' in value and 'exit_code' in value:
            command = copy.deepcopy(value)
            code = command['exit_code']
            # Legacy negative receipts carry the compiler/test split explicitly.
            # Preserve their raw receipt as an artifact and label expected 101 only
            # for a single failed test with no successful tests.
            output = command.get('stdout', '')
            expected = command.get('expected_exit', command.get('expected', 0))
            if negative_control and code == 101 and '0 passed; 1 failed; 0 ignored' in output:
                expected = 101
            elif code == 33 and 'USER_ACCEPTANCE_OK' in output:
                expected = 33
            elif code == 35 and 'DIAG_CRASH_RESULT' in output:
                expected = 35
            command['expected_exit'] = expected
            command['origin'] = location
            commands.append(command)
        for key, child in value.items():
            commands += command_evidence(child, location + '.' + key, negative_control or key == 'negative')
    elif isinstance(value, list):
        for index, child in enumerate(value):
            commands += command_evidence(child, location + '[' + str(index) + ']', negative_control)
    return commands

def aggregate(paths, destination):
    stages, artifacts, matrix = [], [], []
    for path in paths:
        path = path.resolve()
        if not path.is_relative_to(OUT.resolve()):
            raise ValueError('Evidence must be under target/diagnostics')
        value = json.loads(path.read_text(encoding='utf-8'))
        binding = source_binding(value)
        commands = command_evidence(value)
        rejected = [{'argv': c['command'], 'actual_exit': c['exit_code'], 'expected_exit': c['expected_exit'],
                     'stdout': c['stdout'], 'origin': c['origin']} for c in commands if c['exit_code'] != c['expected_exit']]
        commands = [c for c in commands if c['exit_code'] == c['expected_exit']]
        artifact = row(path)
        artifacts.append(artifact)
        capability = path.relative_to(OUT).as_posix()
        stages.append({'evidence_path': artifact['path'], 'binding': binding, 'commands': commands, 'rejected_commands': rejected})
        matrix.append({'capability': capability, 'status': 'partial' if binding['matches_current_source'] and commands and not rejected else 'unverified',
                       'evidence': [artifact['path']]})
    if not matrix:
        raise ValueError('At least one evidence receipt is required')
    receipt = {'schema': 'elara.diagnostics.aggregate.v1', 'source': source(), 'artifacts': artifacts,
               'stages': stages, 'capability_matrix': matrix, 'status': 'incomplete',
               'unverified': ['mandatory end-to-end kernel, Ring3, crash/reboot and comparable performance coverage requires the formal acceptance producer',
                              'legacy child receipts are preserved; source bindings and raw command outcomes must be reviewed individually']}
    save(destination, receipt)
    spec = importlib.util.spec_from_file_location('diagnostics_verifier', ROOT / 'tools/diagnostics/verify.py')
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    print('DIAGNOSTICS_AGGREGATE_VERIFIED', json.dumps(verifier.verify(receipt, ROOT), ensure_ascii=False), flush=True)
    print('DIAGNOSTICS_AGGREGATE_RECEIPT', destination, flush=True)
    return 0

FINAL_SCHEMAS = {
    'baseline': 'elara.diagnostics.baseline.v1',
    'root': 'elara.diagnostics.root.v1',
    'core': 'elara.diagnostics.core.acceptance.v1',
    'crash-controls': 'elara.diagnostics.crash-controls.v1',
    'crash': 'elara.diagnostics.crash-acceptance.v1',
    'performance': 'elara.diagnostics.performance.v1',
    'module-regression': 'elara.diagnostics.module-regression.v1',
}
FINAL_ROLES = (*FINAL_SCHEMAS, 'normal')
CRASH_PROBES = {
    'panic', 'page-fault', 'peer-missing', 'simultaneous', 'secondary',
    'serial-unavailable', 'storage-busy', 'storage-absent',
}
CRASH_CONTROL_CASES = {
    'crash-checksum': ('capsule_roundtrip_strict_lengths_checksums_and_image',
        'CrashRecord::decode(&bad).is_err()', 'crash.rs',
        'if crc32(&b[..CRASH_BYTES - 4])', 'if false && crc32(&b[..CRASH_BYTES - 4])'),
    'disk-identity': ('region_rejects_overlap_capacity_and_identity_before_io',
        'Err(StoreError::Identity)', 'persistence.rs',
        'if observed != region.identity {', 'if observed != region.identity && false {'),
    'commit-flush': ('every_write_and_flush_boundary_keeps_previous_record',
        'boundary 1', 'persistence.rs', 'disk.flush_emergency()\n        })();',
        'Ok::<(), BackendError>(())\n        })();'),
    'read-uncertain-quarantine': ('unreadable_bank_quarantines_store_before_it_can_overwrite_newer_record',
        'StoreError::ReadUncertain', 'persistence.rs',
        'let prepared = !read_uncertain && !core::matches!(recovery, Recovery::Damaged { .. });',
        'let prepared = !core::matches!(recovery, Recovery::Damaged { .. });'),
    'disk-commit-marker': ('marker_required_even_with_matching_checksums',
        'uncommitted marker recovered', 'persistence.rs',
        '|| word(&h, 64) != 0xc011_17ed_5afe_cafe',
        '|| (word(&h, 64) != 0xc011_17ed_5afe_cafe && false)'),
}
CRASH_CONTROL_GATES = set(CRASH_CONTROL_CASES)
MODULE_REGRESSIONS = {'target-trace-history-clear-restart', 'representative-network-path', 'normal-log-persistence-restart',
                      'device-async-irq-dma-regression', 'real-idle-device-stall-health'}

def receipt_role(value):
    schema = value.get('schema') if isinstance(value, dict) else None
    for role, expected in FINAL_SCHEMAS.items():
        if schema == expected:
            return role
    if isinstance(value, dict) and all(key in value for key in
            ('source', 'observed_source', 'development_only', 'build', 'command', 'exit_code', 'stdout', 'uart_commands')):
        return 'normal'
    return None

def full_source_matches(manifest, current):
    return isinstance(manifest, dict) and isinstance(manifest.get('files'), list) and manifest['files'] == current['files']

def normalize_raw(value, in_negative=False):
    """Keep source receipts readable while separating observed failures from runnable commands."""
    if isinstance(value, dict):
        negative = in_negative or ('gate' in value and 'mutation' in value)
        if 'command' in value and 'exit_code' in value:
            result = {key: normalize_raw(child, negative) for key, child in value.items()
                      if key not in {'command', 'exit_code', 'expected_exit', 'expected'}}
            result['argv'] = value['command']
            result['actual_exit'] = value['exit_code']
            expected = value.get('expected_exit', value.get('expected', 0))
            output = value.get('stdout', '')
            if negative and value['exit_code'] == 101 and '0 passed; 1 failed; 0 ignored' in output:
                expected = 101
            elif value['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in output:
                expected = 33
            elif value['exit_code'] == 35 and 'DIAG_CRASH_RESULT' in output:
                expected = 35
            result['expected_exit'] = expected
            return result
        return {key: normalize_raw(child, negative) for key, child in value.items()}
    if isinstance(value, list):
        return [normalize_raw(child, in_negative) for child in value]
    return value

def verify_crash_controls(value):
    """Check recorded strict positive/control pairs without executing receipt commands."""
    results = value.get('results')
    if (not isinstance(results, list) or len(results) != len(CRASH_CONTROL_GATES)
            or any(not isinstance(item, dict) for item in results)
            or {item.get('gate') for item in results} != CRASH_CONTROL_GATES):
        raise ValueError('exactly five distinct checksum, identity, flush, read-quarantine, and marker gates are required')
    dependencies = []
    for item in results:
        gate = item['gate']
        test, marker, path, old, new = CRASH_CONTROL_CASES[gate]
        identity = 'crash_tests::' + test
        if item.get('test') != identity or item.get('mutation') != {'path': path, 'old': old, 'new': new}:
            raise ValueError(gate + ': designated test or gate mutation differs')
        builds = [item.get(key) for key in ('positive_build', 'build')]
        if any(not isinstance(result, dict) for result in builds):
            raise ValueError(gate + ': both original and mutant strict builds are required')
        command = builds[0].get('command')
        if (not isinstance(command, list) or len(command) != 9
                or any(not isinstance(argument, str) for argument in command)
                or command[:6] != ['rustc', '--edition', '2021', '-D', 'warnings', '--test']
                or command[7] != '-o'):
            raise ValueError(gate + ': original build is not the designated strict rustc command')
        source, binary = Path(command[6]).resolve(), Path(command[8]).resolve()
        if (not source.is_relative_to((OUT / 'crash').resolve()) or source.name != 'main.rs'
                or source.parent.name != gate or binary != source.with_name('tests.exe')
                or not source.is_file() or not binary.is_file()):
            raise ValueError(gate + ': build inputs or executable are absent or outside the gate directory')
        for result in builds:
            if (result.get('command') != command or result.get('exit_code') != 0
                    or result.get('expected_exit') != 0 or not isinstance(result.get('stdout'), str)):
                raise ValueError(gate + ': original and mutant strict builds did not both pass')
        if item.get('binary_sha256') != digest_file(binary):
            raise ValueError(gate + ': mutant executable hash differs')
        dependencies.extend((row(source), row(binary)))
        run_command = [command[8], identity, '--exact', '--nocapture']
        for key, code, summary, outcome in (
                ('positive', 0, 'ok. 1 passed; 0 failed; 0 ignored;', 'ok'),
                ('result', 101, 'FAILED. 0 passed; 1 failed; 0 ignored;', 'FAILED')):
            result = item.get(key)
            if (not isinstance(result, dict) or result.get('command') != run_command
                    or result.get('exit_code') != code or result.get('expected_exit') != code
                    or not isinstance(result.get('stdout'), str)):
                raise ValueError(gate + ': ' + key + ' is not the designated exact single-test run')
            output = result['stdout']
            named = re.findall(r'^test \S+ \.\.\. (?:ok|FAILED)$', output, re.M)
            summaries = re.findall(r'^test result: .*$', output, re.M)
            if (named != ['test ' + identity + ' ... ' + outcome] or len(summaries) != 1
                    or not summaries[0].startswith('test result: ' + summary)):
                raise ValueError(gate + ': ' + key + ' did not report exactly the designated single-test outcome')
            if key == 'result' and (marker not in output or not re.search(
                    r"^thread '" + re.escape(identity) + r"'(?: \(\d+\))? panicked at ", output, re.M)):
                raise ValueError(gate + ': counterfactual missed its designated business assertion')
    return dependencies

def check_receipt(role, value, current, evidence_paths):
    problems = []
    if role != 'baseline':
        binding = source_binding(value)
        if not binding['matches_current_source']:
            problems.append('recorded source hashes do not match current files')
        if role in {'root', 'crash', 'performance', 'normal', 'module-regression'}:
            if not full_source_matches(value.get('source'), current):
                problems.append('source manifest is not the exact current src/tests/tools set')
        if role == 'root' and value.get('observed_source') != value.get('source'):
            problems.append('root regression source changed during its commands')
        if role == 'module-regression' and value.get('observed_source') != value.get('source'):
            problems.append('module regression source changed during its commands')
    if role == 'baseline':
        results = value.get('results', [])
        if value.get('status') != 'passed' or value.get('revision') != 'e3b885e8556934442a1ee665275fa5b5847d4640':
            problems.append('original-kernel baseline is absent, failed, or from a different revision')
        if len(results) != 2 or any(item.get('exit_code') != 0 for item in results):
            problems.append('original-kernel build and binary conversion are not both passed')
    elif role == 'root':
        results = value.get('results', [])
        if value.get('status') != 'passed' or len(results) != 2 or any(item.get('exit_code') != 0 for item in results):
            problems.append('strict clippy and full library regression are not both passed')
        elif not (results[0].get('command', [])[:2] == ['cargo', 'clippy']
                and results[1].get('command', [])[:2] == ['cargo', 'test']):
            problems.append('root receipt commands are not the strict clippy and library test gates')
    elif role == 'normal':
        output = value.get('stdout', '')
        commands = value.get('uart_commands', [])
        required = {'/bin/diag status', '/bin/diag log hello-diagnostics', '/bin/diag events --limit 6',
            '/bin/diag events --kind 4096 --limit 6',
            '/bin/diag events --kind 4096 --limit 6 --hex',
            '/bin/diag trace start --kind 4096', '/bin/diag stats',
            '/bin/diag snapshot', '/bin/diag trace start', '/bin/diag trace show',
            '/bin/diag trace stop', '/bin/diag profile start', '/bin/diag profile report',
            '/bin/diag profile stop', '/bin/diag history --limit 6 --tail', '/bin/diag crash list',
            '/bin/diag-sample-workload', '/bin/diag thaw --cpu 0', '/bin/diag thaw --cpu 1',
            '/bin/diag-check denied', '/bin/diag-check boundary',
            '/bin/diag-check cancel', '/bin/diag-check shortwrite', '/bin/diag-check events'}
        if value.get('exit_code') != 33 or value.get('development_only') is not False:
            problems.append('normal guest run did not exit successfully from a frozen build')
        if not full_source_matches(value.get('observed_source'), current):
            problems.append('normal guest run observed a changed or incomplete source manifest')
        if 'USER_ACCEPTANCE_OK' not in output or len(re.findall(r'^PASS \S+$', output, re.M)) != 19:
            problems.append('original 19 guest scenarios did not all pass')
        if not required.issubset(set(commands)):
            problems.append('required Ring3 diagnostics and failure-path commands are missing')
        if any(marker not in output for marker in ('DIAG_CHECK_DENIED_OK', 'DIAG_CHECK_BOUNDARY_OK',
                'DIAG_CHECK_CANCEL_OK', 'DIAG_CHECK_SHORTWRITE_OK')) or 'diag error=' in output:
            problems.append('Ring3 diagnostic assertions failed or are absent')
        try:
            sample_spec = importlib.util.spec_from_file_location('diagnostics_final_sampling_verifier',
                ROOT / 'tools/diagnostics/sampling_acceptance.py')
            sample_verifier = importlib.util.module_from_spec(sample_spec)
            sample_spec.loader.exec_module(sample_verifier)
            sample_verifier.verify_sampling(value, ROOT)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            problems.append('real timer sampling and exact-image symbol proof failed: ' + str(error))
        try:
            event_spec = importlib.util.spec_from_file_location('diagnostics_final_event_verifier',
                ROOT / 'tools/diagnostics/event_acceptance.py')
            event_verifier = importlib.util.module_from_spec(event_spec)
            event_spec.loader.exec_module(event_verifier)
            event_verifier.verify_events(value, ROOT)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            problems.append('real production event evidence failed: ' + str(error))
        qemu = value.get('command', [])
        if not any(qemu[i:i + 2] == ['-smp', '2'] for i in range(len(qemu) - 1)):
            problems.append('normal guest command is not a two-CPU QEMU run')
        disk = value.get('disk', {})
        if disk.get('path') is None or disk.get('sha256') is None:
            problems.append('normal guest disk identity is missing')
        else:
            disk_path = (ROOT / disk['path']).resolve()
            if not disk_path.is_relative_to(ROOT) or not disk_path.is_file() or digest_file(disk_path) != disk['sha256']:
                problems.append('normal guest disk artifact changed or is outside the workspace')
        identity_path = evidence_paths.get('normal')
        if identity_path is not None:
            identity_file = identity_path.parent / 'identity.json'
            try:
                identity = json.loads(identity_file.read_text(encoding='utf-8'))
                if identity.get('source') != value.get('source') or identity.get('build') != value.get('build'):
                    problems.append('normal boot does not match its build identity')
                for artifact in identity.get('artifacts', []):
                    if verified_artifact(artifact) is None:
                        problems.append('normal build artifact changed: ' + str(artifact.get('path')))
            except (OSError, ValueError, KeyError, TypeError):
                problems.append('normal build identity is missing or malformed')
    elif role == 'core':
        positive = value.get('positive', {})
        negative = value.get('negative', {}).get('results', [])
        if value.get('status') != 'passed' or value.get('phase') != 'all':
            problems.append('core acceptance did not complete its positive and negative phases')
        for key in ('build', 'no_std', 'run'):
            if positive.get(key, {}).get('exit_code') != 0:
                problems.append('core positive phase failed or is missing: ' + key)
        if len(negative) < 9 or len({item.get('gate') for item in negative}) != len(negative):
            problems.append('nine distinct necessary-gate counterfactuals are required')
        if any(item.get('build', {}).get('exit_code') != 0 or item.get('run', {}).get('exit_code') != 101
               or '0 passed; 1 failed; 0 ignored' not in item.get('run', {}).get('stdout', '') for item in negative):
            problems.append('a core counterfactual did not compile and fail its intended single test')
        try:
            PROTOCOL_VERIFIER.verify_hardware_protocols(value.get('hardware_protocols'), ROOT)
            PROTOCOL_VERIFIER.verify_core_controls(value.get('negative'), positive, ROOT)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append('required hardware protocol gates failed: ' + str(exc))
    elif role == 'crash-controls':
        try:
            verify_crash_controls(value)
        except (OSError, ValueError, KeyError, TypeError) as error:
            problems.append('required crash necessity gates failed: ' + str(error))
    elif role == 'crash':
        stages = value.get('stages', [])
        probes = {item.get('probe') for item in stages if item.get('status') == 'verified'}
        if (value.get('status') != 'passed' or value.get('unverified') != []
                or probes != CRASH_PROBES or len(stages) != len(CRASH_PROBES)):
            problems.append('all eight real crash/restart probes must be verified')
        matrix = {item.get('capability'): item.get('status') for item in value.get('capability_matrix', [])}
        if any(matrix.get(probe + '-restart-ring3-forensics') != 'verified' for probe in CRASH_PROBES):
            problems.append('crash capability matrix is incomplete')
        try:
            boot_spec = importlib.util.spec_from_file_location('diagnostics_final_boot_verifier',
                ROOT / 'tools/diagnostics/boot_acceptance.py')
            boot_verifier = importlib.util.module_from_spec(boot_spec)
            boot_spec.loader.exec_module(boot_verifier)
            crash_spec = importlib.util.spec_from_file_location('diagnostics_final_crash_verifier',
                ROOT / 'tools/diagnostics/crash_acceptance.py')
            crash_verifier = importlib.util.module_from_spec(crash_spec)
            crash_spec.loader.exec_module(crash_verifier)
            for stage in stages:
                capsules = [item for item in stage.get('artifacts', [])
                            if isinstance(item, dict) and str(item.get('path', '')).endswith('/crash-reimport.bin')]
                if len(capsules) != 1:
                    raise ValueError('one raw reimported capsule is required for each crash probe')
                capsule = verified_artifact(capsules[0])
                if capsule is None:
                    raise ValueError('raw crash capsule identity is missing or stale')
                computed = boot_verifier.verify_boot_event(capsule.read_bytes(), stage.get('crash', {}).get('build'))
                if computed != stage.get('boot_event'):
                    raise ValueError('raw Boot event differs from the recorded crash proof')
                crash_verifier.verify_restart_transport(stage, capsule.read_bytes())
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError) as error:
            problems.append('real Boot event crash-capsule proof failed: ' + str(error))
    elif role == 'performance':
        trials = value.get('trials', [])
        pairs = {(item.get('pair'), item.get('mode')) for item in trials}
        expected = {(pair, mode) for pair in range(1, 4) for mode in ('disabled', 'base', 'heavy')}
        if value.get('status') != 'passed' or pairs != expected or len(trials) != 9:
            problems.append('three matched boots per disabled/base/heavy mode are required')
        if any(item.get('result', {}).get('exit_code') != 33 or item.get('result', {}).get('expected_exit') != 33
               for item in trials):
            problems.append('a performance trial did not finish the original guest workload')
        root_path = evidence_paths.get('root')
        if root_path is not None:
            expected_path = root_path.relative_to(ROOT).as_posix()
            if not any(item.get('path') == expected_path for item in value.get('artifacts', [])):
                problems.append('performance receipt is not bound to the supplied root regression receipt')
    elif role == 'module-regression':
        if value.get('status') != 'passed' or value.get('unverified') != []:
            problems.append('module regression receipt is not complete')
        matrix_items = value.get('capability_matrix')
        matrix = {}
        if not isinstance(matrix_items, list):
            problems.append('module regression capability matrix is missing or malformed')
            matrix_items = []
        for item in matrix_items:
            if not isinstance(item, dict) or not isinstance(item.get('capability'), str):
                problems.append('module regression capability entry is malformed')
                continue
            name = item['capability']
            if name in matrix:
                problems.append('duplicate module regression capability: ' + name)
            matrix[name] = item
        if set(matrix) != MODULE_REGRESSIONS:
            problems.append('module regression capability matrix does not match the required set')
        checks = value.get('checks')
        if not isinstance(checks, dict) or set(checks) != MODULE_REGRESSIONS:
            problems.append('source-bound raw checks for network, normal-log restart, device IRQ/DMA, admin and idle health are required')
            checks = checks if isinstance(checks, dict) else {}
        artifact_manifest = value.get('artifacts')
        if not isinstance(artifact_manifest, list):
            problems.append('module regression artifact manifest is missing')
            artifact_manifest = []
        artifacts = {item.get('path'): item for item in artifact_manifest
                     if isinstance(item, dict) and isinstance(item.get('path'), str)}
        for name in MODULE_REGRESSIONS:
            row_value = matrix.get(name, {})
            evidence = row_value.get('evidence')
            if row_value.get('status') != 'verified' or not isinstance(evidence, list) or not evidence:
                problems.append('required module regression is not verified with evidence: ' + name)
            elif any(not isinstance(path, str) or path not in artifacts
                     or verified_artifact(artifacts.get(path)) is None for path in evidence):
                problems.append('module regression evidence is absent or stale: ' + name)
            check = checks.get(name)
            if not isinstance(check, dict) or check.get('status') != 'passed':
                problems.append('module regression check is absent or incomplete: ' + name)
                continue
            check_evidence = check.get('evidence')
            if not isinstance(check_evidence, list) or not check_evidence or any(
                    not isinstance(path, str) or path not in artifacts
                    or verified_artifact(artifacts.get(path)) is None for path in check_evidence):
                problems.append('module regression check evidence is absent or stale: ' + name)
            if evidence != check_evidence:
                problems.append('module regression matrix and check evidence paths differ: ' + name)
            if name == 'device-async-irq-dma-regression':
                try:
                    require_device_regression(check, current)
                except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                    problems.append('real device IRQ/DMA regression failed: ' + str(error))
            elif name == 'target-trace-history-clear-restart':
                try:
                    require_admin_regression(check, current)
                except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                    problems.append('real target trace/history clear regression failed: ' + str(error))
            elif name == 'real-idle-device-stall-health':
                try:
                    require_health_regression(check, current)
                except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                    problems.append('real idle device stall health regression failed: ' + str(error))
            elif name == 'representative-network-path':
                if isinstance(check_evidence, list) and check_evidence and isinstance(check_evidence[0], str):
                    try:
                        if json.loads((ROOT / check_evidence[0]).read_text(encoding='utf-8')) != check:
                            problems.append('network evidence artifact does not match its check')
                    except (OSError, ValueError):
                        problems.append('network evidence artifact is unreadable')
                commands = check.get('commands')
                if not isinstance(commands, list) or len(commands) != 1:
                    problems.append('representative network path requires one raw test command')
                    continue
                command = commands[0]
                if (not isinstance(command, dict) or not isinstance(command.get('command'), list)
                        or not command['command'] or any(not isinstance(arg, str) for arg in command['command'])
                        or command.get('exit_code') != 0 or command.get('expected_exit') != 0
                        or not isinstance(command.get('stdout'), str)):
                    problems.append('representative network command did not record a successful raw execution')
                    continue
                argv = command['command']
                if (len(argv) != 10 or argv[:7] != ['cargo', 'test', '--offline', '--locked', '--lib',
                        'network_runtime::', '--target-dir'] or argv[8:] != ['--', '--test-threads=1']):
                    problems.append('representative network command is not the prescribed offline library regression')
                else:
                    target_dir = Path(argv[7]).resolve()
                    if not target_dir.is_relative_to(OUT.resolve()):
                        problems.append('representative network test output directory escapes target/diagnostics')
                output = command['stdout']
                passed = re.findall(r'^test (network_runtime::\S+) ... ok$', output, re.M)
                if ('test result: ok.' not in output or not passed
                        or len(passed) != len(set(passed))):
                    problems.append('representative network test output is incomplete or failed')
            elif name == 'normal-log-persistence-restart':
                try:
                    spec = importlib.util.spec_from_file_location('diagnostics_normal_log_verifier',
                        ROOT / 'tools/diagnostics/normal_log_acceptance.py')
                    checker = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(checker)
                    checker.verify_proof(check.get('proof', {}), current)
                except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                    problems.append('normal-log original producer/raw proof verification: ' + str(error))
                if (not full_source_matches(check.get('source'), current)
                        or check.get('observed_source') != check.get('source')):
                    problems.append('normal-log proof source identity is stale or incomplete')
                proof = check.get('proof')
                if not isinstance(proof, dict):
                    problems.append('normal-log restart proof is missing')
                    continue
                written = proof.get('written')
                recovered = proof.get('recovered')
                writer = proof.get('writer')
                restart = proof.get('restart')
                if (not isinstance(written, dict) or not isinstance(recovered, dict)
                        or not isinstance(writer, dict) or not isinstance(restart, dict)):
                    problems.append('normal-log restart proof is malformed')
                    continue
                marker, sequence = written.get('marker'), written.get('sequence')
                if (not isinstance(marker, str) or not marker or len(marker) > 128
                        or not isinstance(sequence, int) or sequence <= 0
                        or recovered.get('marker') != marker or recovered.get('sequence') != sequence):
                    problems.append('normal-log record was not recovered with matching marker and sequence')
                if (not isinstance(writer.get('boot_id'), str) or not writer['boot_id']
                        or not isinstance(restart.get('boot_id'), str) or not restart['boot_id']
                        or writer['boot_id'] == restart['boot_id']):
                    problems.append('normal-log recovery is not bound to a distinct later boot')
                if (not isinstance(writer.get('medium_id'), str) or not writer['medium_id']
                        or writer.get('medium_id') != restart.get('medium_id')):
                    problems.append('normal-log write and recovery do not identify the same persistent medium')
                for label, run, needle in (('writer', writer, marker), ('restart', restart, marker)):
                    if (not isinstance(run.get('command'), list) or not run['command']
                            or any(not isinstance(arg, str) for arg in run['command'])
                            or run.get('exit_code') != run.get('expected_exit')
                            or run.get('exit_code') not in {0, 33}
                            or not isinstance(run.get('stdout'), str)
                            or not isinstance(needle, str) or needle not in run['stdout']):
                        problems.append('normal-log ' + label + ' run lacks successful raw output')
                    elif (not any(Path(arg).name.lower().startswith('qemu-system-x86_64') for arg in run['command'])
                          or not any(run['command'][i:i + 2] == ['-smp', '2']
                                     for i, arg in enumerate(run['command'][:-1]) if arg == '-smp')):
                        problems.append('normal-log ' + label + ' run is not a two-CPU x86-64 QEMU boot')
                disk = proof.get('medium')
                if not isinstance(disk, dict) or verified_artifact(disk) is None:
                    problems.append('normal-log restart medium identity is missing or stale')
                if isinstance(check_evidence, list) and check_evidence and isinstance(check_evidence[0], str):
                    try:
                        saved_proof = json.loads((ROOT / check_evidence[0]).read_text(encoding='utf-8'))
                        if (saved_proof.get('schema') != 'elara.diagnostics.normal-log-restart-proof.v1'
                                or saved_proof.get('source') != check.get('source')
                                or saved_proof.get('observed_source') != check.get('observed_source')
                                or saved_proof.get('proof') != proof):
                            problems.append('normal-log proof artifact does not match the checked reboot proof')
                    except (OSError, ValueError, AttributeError):
                        problems.append('normal-log proof artifact is unreadable')
                if not isinstance(check_evidence, list) or len(check_evidence) < 2:
                    problems.append('normal-log proof must bind both its receipt and persistent medium')
                elif isinstance(disk, dict) and check_evidence[1] != disk.get('path'):
                    problems.append('normal-log proof medium evidence path does not match its identity')
    return problems

def require_admin_regression(check, current):
    proof, evidence = check.get('proof'), check.get('evidence')
    if not isinstance(proof, dict) or not isinstance(evidence, list) or len(evidence) != 1:
        raise ValueError('one original admin acceptance receipt is required')
    path = (ROOT / evidence[0]).resolve()
    if not path.is_relative_to(OUT.resolve()) or not path.is_file():
        raise ValueError('admin acceptance receipt is missing or outside target/diagnostics')
    if json.loads(path.read_text(encoding='utf-8')) != proof:
        raise ValueError('admin acceptance artifact differs from checked proof')
    if not full_source_matches(proof.get('source'), current):
        raise ValueError('admin acceptance source does not match current source')
    spec = importlib.util.spec_from_file_location('diagnostics_final_admin_verifier', ROOT/'tools/diagnostics/admin_acceptance.py')
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier.verify(proof, root=ROOT, expected_source=proof['source'])


def require_health_regression(check, current):
    """Reopen the original actual idle-stall proof under its trusted verifier."""
    proof = check.get('proof')
    evidence = check.get('evidence')
    if not isinstance(proof, dict) or not isinstance(evidence, list) or len(evidence) != 1:
        raise ValueError('one original idle health receipt is required')
    path = (ROOT / evidence[0]).resolve()
    if not path.is_relative_to(OUT.resolve()) or not path.is_file():
        raise ValueError('idle health receipt is missing or outside target/diagnostics')
    if json.loads(path.read_text(encoding='utf-8')) != proof:
        raise ValueError('idle health receipt differs from the checked proof')
    if not full_source_matches(proof.get('source'), current):
        raise ValueError('idle health source does not match current source')
    spec = importlib.util.spec_from_file_location('diagnostics_final_health_verifier',
        ROOT / 'tools/diagnostics/health_acceptance.py')
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier.verify(proof, root=ROOT, expected_source=proof['source'])


def require_device_regression(check, current):
    """Read the original hardware proof and re-run its trusted business gates."""
    proof = check.get('proof')
    evidence = check.get('evidence')
    if not isinstance(proof, dict) or not isinstance(evidence, list) or len(evidence) != 1:
        raise ValueError('one original device regression receipt is required')
    path = (ROOT / evidence[0]).resolve()
    if not path.is_relative_to(OUT.resolve()) or not path.is_file():
        raise ValueError('device regression receipt is missing or outside target/diagnostics')
    if json.loads(path.read_text(encoding='utf-8')) != proof:
        raise ValueError('device regression receipt differs from the checked proof')
    if not full_source_matches(proof.get('source'), current):
        raise ValueError('device regression source does not match the current source')
    spec = importlib.util.spec_from_file_location('diagnostics_final_device_verifier',
        ROOT / 'tools/diagnostics/device_regression.py')
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier.verify(proof, root=ROOT, expected_source=proof['source'])

def artifact_rows(value):
    rows = []
    if isinstance(value, dict):
        artifacts = value.get('artifacts')
        if isinstance(artifacts, list):
            rows.extend(item for item in artifacts if isinstance(item, dict) and {'path', 'bytes', 'sha256'} <= set(item))
        for key, child in value.items():
            if key not in {'source', 'artifacts'}:
                rows.extend(artifact_rows(child))
    elif isinstance(value, list):
        for child in value:
            rows.extend(artifact_rows(child))
    return rows

def role_artifact_rows(role, value):
    """Close verifier-read dependencies without modifying historical raw receipts."""
    rows = artifact_rows(value)
    if role == 'crash-controls':
        rows.extend(verify_crash_controls(value))
    return rows

def final_aggregate(paths, destination):
    """Produce a strict final receipt; absent or stale evidence remains incomplete."""
    current = source()
    loaded, rejected_inputs, evidence_paths = {}, [], {}
    for given in paths:
        path = given.resolve()
        if not path.is_relative_to(OUT.resolve()) or not path.is_file():
            rejected_inputs.append({'path': str(given), 'reason': 'evidence must be an existing file under target/diagnostics'})
            continue
        try:
            value = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            rejected_inputs.append({'path': path.relative_to(ROOT).as_posix(), 'reason': 'invalid JSON: ' + str(error)})
            continue
        role = receipt_role(value)
        if role is None:
            rejected_inputs.append({'path': path.relative_to(ROOT).as_posix(), 'reason': 'unsupported evidence schema'})
            continue
        if role in loaded:
            rejected_inputs.append({'path': path.relative_to(ROOT).as_posix(), 'reason': 'duplicate evidence role: ' + role})
            continue
        loaded[role] = value
        evidence_paths[role] = path
    problems_by_role = {role: ['required evidence is missing'] for role in FINAL_ROLES if role not in loaded}
    for role, value in loaded.items():
        try:
            problems_by_role[role] = check_receipt(role, value, current, evidence_paths)
            if role != 'baseline' and any(item['exit_code'] != item['expected_exit']
                    for item in command_evidence(value)):
                problems_by_role[role].append('one or more recorded commands have unexpected exit codes')
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            problems_by_role[role] = ['malformed evidence: ' + str(error)]
    required_roles_present = set(loaded) == set(FINAL_ROLES)
    all_categories_valid = required_roles_present and not rejected_inputs and all(not issues for issues in problems_by_role.values())
    stages = []
    artifacts_by_path = {}
    for role in FINAL_ROLES:
        if role not in loaded:
            stages.append({'name': role, 'status': 'unverified', 'issues': problems_by_role[role], 'commands': []})
            continue
        path, value = evidence_paths[role], loaded[role]
        commands = command_evidence(value)
        accepted = [dict(command) for command in commands if command['exit_code'] == command['expected_exit']]
        rejected = [normalize_raw(command) for command in commands if command['exit_code'] != command['expected_exit']]
        binding = {'matches_current_source': role == 'baseline' or source_binding(value)['matches_current_source']}
        stage = {'name': role, 'evidence_path': path.relative_to(ROOT).as_posix(),
            'status': 'verified' if not problems_by_role[role] else 'partial',
            'binding': binding, 'issues': problems_by_role[role], 'commands': accepted,
            'rejected_commands': rejected, 'raw_evidence': normalize_raw(value)}
        stages.append(stage)
        artifact = row(path)
        artifacts_by_path[artifact['path']] = artifact
        try:
            role_artifacts = role_artifact_rows(role, value)
        except (OSError, ValueError, KeyError, TypeError) as error:
            role_artifacts = artifact_rows(value)
            stage['issues'].append('verifier-read artifact closure failed: ' + str(error))
            stage['status'] = 'partial'
            all_categories_valid = False
        for item in role_artifacts:
            name = item['path']
            candidate = (ROOT / name).resolve()
            if candidate.is_relative_to(ROOT) and candidate.is_file() and row(candidate) == item:
                artifacts_by_path[name] = item
            else:
                stage['issues'].append('reported artifact is missing, changed, or outside the workspace: ' + str(name))
                stage['status'] = 'partial'
                all_categories_valid = False
        if role == 'normal':
            identity_file = path.parent / 'identity.json'
            if identity_file.is_file():
                identity_row = row(identity_file)
                artifacts_by_path[identity_row['path']] = identity_row
                try:
                    identity = json.loads(identity_file.read_text(encoding='utf-8'))
                    for item in identity.get('artifacts', []):
                        artifacts_by_path[item['path']] = item
                    disk_path = (ROOT / value['disk']['path']).resolve()
                    artifacts_by_path[disk_path.relative_to(ROOT).as_posix()] = row(disk_path)
                except (OSError, ValueError, KeyError, TypeError):
                    stage['issues'].append('normal boot artifact manifest could not be recorded')
                    stage['status'] = 'partial'
                    all_categories_valid = False
    if rejected_inputs:
        stages.append({'name': 'rejected-inputs', 'status': 'unverified', 'issues': rejected_inputs, 'commands': []})
    offline = []
    for name in OFFLINE_TESTS:
        entry = run([sys.executable, '-B', '-u', '-X', 'utf8', 'tests/diagnostics/' + name], dict(os.environ))
        entry['expected_exit'] = 0
        offline.append(entry)
    observed = source()
    offline_ok = observed == current and all(item['exit_code'] == 0 for item in offline)
    if not offline_ok:
        all_categories_valid = False
    stages.append({'name': 'offline-format-and-receipt-tests',
        'status': 'verified' if offline_ok else 'partial', 'binding': {'matches_current_source': observed == current},
        'commands': [dict(item) for item in offline if item['exit_code'] == 0],
        'rejected_commands': [normalize_raw(item) for item in offline if item['exit_code'] != 0]})
    matrix = []
    for role in FINAL_ROLES:
        matrix.append({'capability': role, 'status': 'verified' if role in loaded and not problems_by_role[role] else 'unverified',
            'evidence': [evidence_paths[role].relative_to(ROOT).as_posix()] if role in evidence_paths else []})
    matrix.append({'capability': 'offline-format-and-independent-receipt-validation',
        'status': 'verified' if offline_ok else 'unverified', 'evidence': ['offline-format-and-receipt-tests']})
    receipt = {'schema': 'elara.diagnostics.final-acceptance.v1', 'source': current,
        'artifacts': list(artifacts_by_path.values()), 'stages': stages, 'capability_matrix': matrix,
        'status': 'passed' if all_categories_valid and offline_ok else 'incomplete',
        'unverified': [role + ': ' + '; '.join(problems_by_role[role]) for role in FINAL_ROLES if problems_by_role.get(role)] +
            ([] if offline_ok else ['offline-format-and-independent-receipt-validation did not pass on unchanged source']) +
            (['one or more supplied evidence files were rejected'] if rejected_inputs else []),
        'environment': {'platform': sys.platform, 'python': sys.version}, 'rejected_inputs': rejected_inputs}
    save(destination, receipt)
    spec = importlib.util.spec_from_file_location('diagnostics_verifier', ROOT / 'tools/diagnostics/verify.py')
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verification = verifier.verify(receipt, ROOT)
    saved = json.loads(destination.read_text(encoding='utf-8'))
    if verifier.verify(saved, ROOT) != verification:
        raise ValueError('Saved final receipt differs from verified in-memory receipt')
    print('DIAGNOSTICS_FINAL_RECEIPT', destination, flush=True)
    print('DIAGNOSTICS_FINAL_VERIFIED', json.dumps(verification, ensure_ascii=False), flush=True)
    if receipt['status'] != 'passed':
        print('DIAGNOSTICS_FINAL_INCOMPLETE', json.dumps(receipt['unverified'], ensure_ascii=False), flush=True)
        return 1
    print('DIAGNOSTICS_FINAL_PASSED', flush=True)
    return 0

def footprint(path):
    data = path.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('ELF64 little endian required')
    offset = struct.unpack_from('<Q', data, 40)[0]
    width, count, names_index = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + width * i) for i in range(count)]
    names = sections[names_index]
    names_data = data[names[4]:names[4] + names[5]]
    result = []
    for name, kind, flags, address, at, size, link, info, alignment, entry in sections:
        if flags & 2:
            label = names_data[name:].split(b'\0', 1)[0].decode('utf-8')
            result.append({'name': label, 'bytes': size, 'file_bytes': 0 if kind == 8 else size,
                           'address': address, 'alignment': alignment})
    return {'elf': row(path), 'allocated_sections': result,
            'allocated_memory_bytes': sum(s['bytes'] for s in result),
            'allocated_file_bytes': sum(s['file_bytes'] for s in result)}

def baseline():
    revision = 'e3b885e8556934442a1ee665275fa5b5847d4640'
    candidate = OUT / 'baseline-source'
    output = OUT / 'baseline'
    if candidate.exists() or output.exists():
        raise ValueError('Baseline directories already exist; preserve them and inspect their receipt')
    archive = subprocess.run(['git', 'archive', '--format=tar', revision], cwd=ROOT,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    candidate.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as bundle:
        for member in bundle.getmembers():
            destination = (candidate / member.name).resolve()
            if not destination.is_relative_to(candidate.resolve()) or not (member.isfile() or member.isdir()):
                raise ValueError('Unexpected Git archive member')
        bundle.extractall(candidate, filter='data')
    output.mkdir(parents=True)
    environment = dict(os.environ, CARGO_INCREMENTAL='0')
    # Identical fixture ELF to the current diagnostic build isolates kernel cost.
    fixture = OUT / 'normal/app/x86_64-unknown-none/release/elara-user-fixture'
    if not fixture.is_file():
        raise ValueError('Current fixture ELF must be built before the baseline')
    environment['ELARA_USER_ELF'] = str(fixture)
    environment['RUSTFLAGS'] = '-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T' + (candidate / 'src/memory/baremetal/link.ld').as_posix()
    common = ['--offline', '--locked', '--manifest-path', str(candidate / 'src/user_runtime/baremetal/Cargo.toml'),
              '--release', '--target', 'x86_64-unknown-none', '--target-dir', str(output / 'kernel')]
    commands = [run(['cargo', 'build', *common], environment)]
    if commands[-1]['exit_code'] != 0:
        save(output / 'failed.json', {'schema': 'elara.diagnostics.baseline.v1', 'revision': revision, 'results': commands, 'status': 'failed'})
        return 1
    elf = output / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
    binary = output / 'kernel.bin'
    commands.append(run([str(zig), 'objcopy', '-O', 'binary', str(elf), str(binary)], environment))
    receipt = {'schema': 'elara.diagnostics.baseline.v1', 'revision': revision, 'archive_sha256': hashlib.sha256(archive).hexdigest(),
               'fixture': row(fixture), 'results': commands, 'footprint': footprint(elf), 'binary': row(binary),
               'source': {'files': [row(p) for p in sorted(candidate.rglob('*')) if p.is_file()]},
               'status': 'passed' if all(c['exit_code'] == 0 for c in commands) else 'failed'}
    save(output / 'receipt.json', receipt)
    print('DIAGNOSTICS_BASELINE_RECEIPT', output / 'receipt.json', flush=True)
    print('DIAGNOSTICS_BASELINE_FOOTPRINT', json.dumps(receipt['footprint'], ensure_ascii=False), flush=True)
    return 0 if receipt['status'] == 'passed' else 1

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['root', 'aggregate', 'baseline', 'final'])
    parser.add_argument('--evidence', action='append', type=Path, default=[])
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.phase == 'root':
        return root_checks()
    if args.phase == 'baseline':
        return baseline()
    destination = args.output or OUT / 'reports' / ('aggregate-' + str(time.time_ns()) + '.json')
    if args.phase == 'final':
        destination = args.output or OUT / 'reports' / ('final-' + str(time.time_ns()) + '.json')
        if not destination.resolve().is_relative_to(OUT.resolve()):
            raise ValueError('Output must stay under target/diagnostics')
        return final_aggregate(args.evidence, destination)
    if not destination.resolve().is_relative_to(OUT.resolve()):
        raise ValueError('Output must stay under target/diagnostics')
    return aggregate(args.evidence, destination)

if __name__ == '__main__':
    raise SystemExit(main())
