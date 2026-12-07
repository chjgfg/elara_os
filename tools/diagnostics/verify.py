"""Independent read-only verifier for source-bound diagnostics receipts.

The producer may include additional evidence. This verifier never executes a
stored command or follows a receipt-supplied absolute path. It validates every
source/artifact path under an explicit root, hashes bytes, and checks command
results against explicit expected exit codes. Incomplete scope stays incomplete.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

class VerificationError(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise VerificationError(message)

HARDWARE_PROTOCOL_SCHEMA = 'elara.diagnostics.hardware-protocols.v1'
HARDWARE_PROTOCOL_SCOPE = 'production-source-host-protocol-not-qemu'
HARDWARE_PROTOCOLS = {
    'tlb-shootdown-publication': {
        'source': 'src/memory/baremetal/smp.rs',
        'harness': 'tests/diagnostics/shootdown_harness.rs',
        'tests': 'tests/diagnostics/shootdown.rs',
        'test_names': [
            'smp::tests::epoch_exhaustion_is_typed_and_never_wraps_or_replaces_root',
            'smp::tests::stale_acknowledgement_never_completes_a_new_publication',
            'smp::tests::two_cpu_publishers_serve_each_others_ipis_while_contending',
            'smp::tests::unacknowledged_publication_cannot_be_overwritten'],
        'gate': 'tlb-publication-owner',
        'test': 'smp::tests::unacknowledged_publication_cannot_be_overwritten',
        'marker': 'unacknowledged root/epoch was overwritten by a competing publisher',
        'old': '        self.publishing\n            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)\n            .is_ok()',
        'new': '        true'},
    'ata-emergency-poll-budget': {
        'source': 'src/memory/baremetal/disk.rs',
        'harness': 'tests/diagnostics/disk_wait_harness.rs',
        'tests': 'tests/diagnostics/disk_wait.rs',
        'test_names': [
            'disk::tests::calibrated_deadline_still_expires_before_emergency_poll_limit',
            'disk::tests::frozen_clock_secondary_emergency_stops_at_status_poll_limit',
            'disk::tests::normal_media_and_normal_flush_keep_deadline_only_budget'],
        'gate': 'ata-emergency-status-poll-limit',
        'test': 'disk::tests::frozen_clock_secondary_emergency_stops_at_status_poll_limit',
        'marker': 'frozen clock escaped the finite emergency status-poll budget',
        'old': '                if *remaining == 0 {\n                    WaitDecision::PollLimit\n                }',
        'new': '                if *remaining == 0 {\n                    WaitDecision::Continue\n                }'},
}
CORE_SOURCE_DIRECTORIES = ['src/diagnostics', 'src/memory', 'src/task_runtime/policy', 'tests/diagnostics']
_REVOKE = '    pub fn revoke(&self, owner: Identity) -> Result<bool, ControlError> {\n'
_GENERATION_CAS = ('        && active_generation\n'
                   '            .compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire)\n'
                   '            .is_ok()')
CORE_CONTROL_CASES = {
    kind + '-revoke-busy': {
        'scope': 'impl ' + control + ' {', 'old': _REVOKE,
        'new': _REVOKE + '        let _gate = self.lock()?;\n',
        'test': 'diagnostics::trace::tests::' + kind + '_revoke_bypasses_busy_gate_and_preserves_foreign_owner',
        'markers': ['left: Err(Busy)', 'right: Ok(true)']}
    for kind, control in [('trace', 'TraceControl'), ('profile', 'ProfileControl')]
}
CORE_CONTROL_CASES.update({
    kind + '-revoke-generation-cas': {
        'scope': None, 'old': _GENERATION_CAS,
        'new': '        && {\n            active_generation.store(0, Ordering::Release);\n            true\n        }',
        'test': 'diagnostics::trace::tests::' + kind + '_stale_revoker_cannot_stop_replacement_session',
        'markers': ['assertion failed: !revoke_generation(']}
    for kind in ['trace', 'profile']
})


def scoped_mutation(original, spec):
    scope = spec['scope']
    start, end = 0, len(original)
    if scope is not None:
        require(original.count(scope) == 1, 'core control scope differs')
        start = original.index(scope)
        end = original.index('\n}', start) + 2
    selected = original[start:end]
    require(selected.count(spec['old']) == 1, 'core control gate anchor differs')
    return original[:start] + selected.replace(spec['old'], spec['new'], 1) + original[end:]


def raw_command(entry):
    require(isinstance(entry, dict), 'raw command must be an object')
    return dict(entry, command=entry.get('command', entry.get('argv')),
                exit_code=entry.get('exit_code', entry.get('actual_exit')))


def strict_test_build(entry, root, binary):
    build = raw_command(entry)
    command = build.get('command')
    require(isinstance(command, list) and len(command) == 9 and all(isinstance(x, str) for x in command),
            'strict test compiler command shape differs')
    require(Path(command[0]).name in {'rustc', 'rustc.exe'}
            and command[1:6] == ['--edition', '2021', '-D', 'warnings', '--test']
            and command[7] == '-o', 'strict test compiler gate differs')
    require(build.get('exit_code') == build.get('expected_exit') == 0
            and isinstance(build.get('stdout'), str), 'designated control did not strictly compile')
    verify_manifest(root, [binary], 'designated control binary')
    binary_path = local_path(root, binary['path'])
    require(Path(command[8]).resolve() == binary_path, 'designated control compiled artifact differs')
    harness = Path(command[6]).resolve()
    require(harness.is_relative_to(root) and harness.is_file(), 'designated control harness escapes root')
    return harness, binary_path


def verify_core_controls(negative, positive, root):
    """Require each named revoke control, including unchanged test/source copies."""
    root = Path(root).resolve()
    require(isinstance(negative, dict) and isinstance(positive, dict), 'core revoke controls missing')
    results = negative.get('results', [])
    require(isinstance(results, list) and all(isinstance(x, dict) for x in results), 'core revoke result type')
    names = positive.get('test_names')
    require(isinstance(names, list) and names and len(names) == len(set(names)), 'core positive test identities missing')
    output = raw_command(positive.get('run', {})).get('stdout', '')
    require(re.findall(r'^test (\S+) \.\.\.', output, re.M) == names, 'core positive names differ from raw output')
    summary = 'test result: ok. ' + str(len(names)) + ' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
    require(summary in output and len(re.findall(r'^test result:', output, re.M)) == 1, 'core positive summary differs')
    for gate, spec in CORE_CONTROL_CASES.items():
        matches = [entry for entry in results if entry.get('gate') == gate]
        require(len(matches) == 1, 'required named core control missing or duplicated: ' + gate)
        entry = matches[0]
        require(entry.get('test') == spec['test'] and spec['test'] in names, 'core control designated test differs')
        require(entry.get('mutation') == {key: spec[key] for key in ['scope', 'old', 'new']}
                | {'file': 'src/diagnostics/trace.rs'}, 'core control designated mutation differs')
        harness, binary = strict_test_build(entry.get('build'), root, entry.get('binary'))
        candidate = harness.parents[2]
        require(candidate != root and harness.relative_to(candidate).as_posix() == 'src/diagnostics/harness.rs',
                'core control compiled the wrong harness')
        expected_source = scoped_mutation((root / 'src/diagnostics/trace.rs').read_text(encoding='utf-8'), spec)
        for directory in CORE_SOURCE_DIRECTORIES:
            for parent, directories, files in os.walk(root / directory, topdown=True):
                directories[:] = [name for name in directories if name != 'target']
                for name in files:
                    source = Path(parent) / name
                    if source.suffix != '.rs':
                        continue
                    relative = source.relative_to(root)
                    copied = local_path(root, (candidate / relative).relative_to(root).as_posix())
                    if relative.as_posix() == 'src/diagnostics/trace.rs':
                        require(copied.read_text(encoding='utf-8') == expected_source, 'core control changed more than its designated gate')
                    else:
                        require(copied.read_bytes() == source.read_bytes(), 'core control changed another source or assertion')
        run = raw_command(entry.get('run'))
        output = run.get('stdout', '')
        require(run.get('command') == [str(binary), spec['test'], '--exact', '--nocapture']
                and run.get('exit_code') == run.get('expected_exit') == 101, 'core control command/exit differs')
        require(re.findall(r'^test (\S+) \.\.\. FAILED$', output, re.M) == [spec['test']]
                and all(marker in output for marker in spec['markers'])
                and len(re.findall(r'^test result:', output, re.M)) == 1
                and ('test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; '
                     + str(len(names) - 1) + ' filtered out;') in output,
                'core control missed its designated business assertion')
    return {'revoke_controls': len(CORE_CONTROL_CASES)}

def verify_hardware_protocols(evidence, root):
    """Validate named production-protocol runs and their designated controls."""
    root = Path(root).resolve()
    require(isinstance(evidence, dict) and evidence.get('schema') == HARDWARE_PROTOCOL_SCHEMA,
            'hardware protocol evidence schema is missing or unsupported')
    require(evidence.get('scope') == HARDWARE_PROTOCOL_SCOPE, 'hardware protocol scope differs')
    for phase in ['positive', 'negative']:
        entries = evidence.get(phase)
        require(isinstance(entries, list) and len(entries) == len(HARDWARE_PROTOCOLS),
                'both hardware protocols require ' + phase + ' evidence')
        require(all(isinstance(item, dict) for item in entries), 'hardware protocol entry type')
        require({item.get('protocol') for item in entries} == set(HARDWARE_PROTOCOLS),
                'hardware protocol identities differ in ' + phase)
        for entry in entries:
            spec = HARDWARE_PROTOCOLS[entry['protocol']]
            require(entry.get('harness') == spec['harness'] and entry.get('source') == spec['source'],
                    'hardware protocol source/harness differs')
            build, run = entry.get('build', {}), entry.get('run', {})
            require(isinstance(build, dict) and isinstance(run, dict), 'hardware protocol command type')
            # Final receipts retain command evidence under argv/actual_exit so
            # historical rejected commands cannot masquerade as executable ones.
            build = dict(build, command=build.get('command', build.get('argv')),
                         exit_code=build.get('exit_code', build.get('actual_exit')))
            run = dict(run, command=run.get('command', run.get('argv')),
                       exit_code=run.get('exit_code', run.get('actual_exit')))
            command = build.get('command', [])
            require(isinstance(command, list) and len(command) == 9 and all(isinstance(x, str) for x in command),
                    'hardware protocol compiler command shape')
            require(Path(command[0]).name in {'rustc', 'rustc.exe'}
                    and command[1:6] == ['--edition', '2021', '-D', 'warnings', '--test']
                    and command[7] == '-o', 'hardware protocol strict compiler gate differs')
            # The producer passes --test <harness> -o <binary>, with no hidden
            # alternate source/flags; compare the concrete source and artifact.
            require(command[7] == '-o', 'hardware protocol compiler output flag differs')
            require(build.get('exit_code') == build.get('expected_exit') == 0
                    and isinstance(build.get('stdout'), str), 'hardware protocol did not strictly compile')
            binary = entry.get('binary')
            require(isinstance(binary, dict), 'hardware protocol binary identity missing')
            verify_manifest(root, [binary], 'hardware protocol binary')
            binary_path = local_path(root, binary['path'])
            require(Path(command[-1]).resolve() == binary_path, 'hardware protocol build artifact differs')
            harness = Path(command[6]).resolve()
            require(harness.is_relative_to(root) and harness.is_file(), 'hardware protocol harness path escapes root')
            require(harness.read_bytes() == local_path(root, spec['harness']).read_bytes(),
                    'hardware protocol compiled a changed harness')
            require(isinstance(run.get('command'), list) and isinstance(run.get('stdout'), str),
                    'hardware protocol raw run evidence missing')
            output = run['stdout']
            if phase == 'positive':
                require(harness == local_path(root, spec['harness']), 'positive protocol uses an alternate source tree')
                require(run.get('exit_code') == run.get('expected_exit') == 0, 'hardware protocol positive exit differs')
                require(run['command'] == [str(binary_path), '--test-threads=1', '--nocapture'],
                        'hardware protocol positive command differs')
                names = re.findall(r'^test (\S+) \.\.\. ok$', output, re.M)
                require(entry.get('test_names') == names and sorted(names) == sorted(spec['test_names']),
                        'hardware protocol positive test identities differ')
                expected = 'test result: ok. ' + str(len(names)) + ' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
                require(len(re.findall(r'^test result:', output, re.M)) == 1 and expected in output,
                        'hardware protocol positive summary differs')
            else:
                require(entry.get('gate') == spec['gate'] and entry.get('test') == spec['test'],
                        'hardware protocol designated negative test differs')
                mutation = entry.get('mutation', {})
                require(mutation == {'file': spec['source'], 'old': spec['old'], 'new': spec['new']},
                        'hardware protocol mutation differs')
                require(run.get('exit_code') == run.get('expected_exit') == 101,
                        'hardware protocol negative exit differs')
                require(run['command'] == [str(binary_path), spec['test'], '--exact', '--nocapture'],
                        'hardware protocol negative command differs')
                require(re.findall(r'^test (\S+) \.\.\. FAILED$', output, re.M) == [spec['test']]
                        and spec['marker'] in output
                        and len(re.findall(r'^test result:', output, re.M)) == 1
                        and ('test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; '
                             + str(len(spec['test_names']) - 1) + ' filtered out;') in output,
                        'hardware protocol negative missed its designated business assertion')
                candidate = harness.parents[2]
                require(candidate != root, 'negative protocol overwrote the working source tree')
                original = local_path(root, spec['source']).read_text(encoding='utf-8')
                require(original.count(spec['old']) == 1, 'hardware protocol gate anchor differs')
                require((candidate / spec['source']).read_text(encoding='utf-8')
                        == original.replace(spec['old'], spec['new'], 1), 'hardware protocol negative source differs')
                require((candidate / spec['tests']).read_bytes() == local_path(root, spec['tests']).read_bytes(),
                        'hardware protocol negative changed its test assertions')
    return {'positive_protocols': len(HARDWARE_PROTOCOLS), 'negative_protocols': len(HARDWARE_PROTOCOLS)}

def local_path(root, name):
    require(isinstance(name, str) and name and chr(92) not in name and ':' not in name, 'nonportable receipt path')
    path = Path(name)
    require(not path.is_absolute() and '..' not in path.parts, 'receipt path escapes root')
    resolved = (root / path).resolve()
    require(resolved.is_relative_to(root), 'receipt symlink escapes root')
    return resolved

def verify_manifest(root, manifest, label):
    files = manifest.get('files') if isinstance(manifest, dict) else manifest
    require(isinstance(files, list) and 0 < len(files) <= 100000, label + ' manifest capacity')
    seen, rows = set(), []
    for item in files:
        require(isinstance(item, dict), label + ' item type')
        name = item.get('path')
        require(isinstance(name, str), label + ' path type')
        require(name not in seen, label + ' duplicate path')
        seen.add(name)
        path = local_path(root, name)
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        require(len(data) == item.get('bytes') and digest == item.get('sha256'), label + ' changed: ' + str(name))
        rows.append(f'{name}:{len(data)}:{digest}')
    if isinstance(manifest, dict):
        if 'count' in manifest:
            require(manifest['count'] == len(files), label + ' count differs')
        if 'sha256' in manifest:
            aggregate = hashlib.sha256(chr(10).join(rows).encode()).hexdigest()
            require(aggregate == manifest['sha256'], label + ' aggregate differs')
    return len(files)

def walk_commands(value, location='receipt'):
    commands = []
    if isinstance(value, dict):
        if 'command' in value and 'exit_code' in value:
            command = value['command']
            require(isinstance(command, list) and command and all(isinstance(x, str) for x in command), location + ' command shape')
            require(isinstance(value.get('stdout'), str), location + ' missing raw stdout')
            code = value['exit_code']
            expected = value.get('expected_exit', value.get('expected', 0))
            require(isinstance(code, int) and isinstance(expected, int), location + ' exit type')
            require(code == expected, location + ' unexpected exit; negative controls must state expected_exit')
            commands.append(dict(location=location, exit_code=code, expected_exit=expected))
        for key, child in value.items():
            commands += walk_commands(child, location + '.' + key)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            commands += walk_commands(child, location + '[' + str(index) + ']')
    return commands


def final_business_validator(root):
    """Load trusted sibling definitions only; never invoke an acceptance producer.

    report imports this verifier's definitions but does not call verify at import
    time, so this one-way call to check_receipt cannot recurse into aggregation.
    No path or module name is taken from the receipt.
    """
    spec = importlib.util.spec_from_file_location('diagnostics_independent_final_business',
                                                Path(__file__).resolve().with_name('report.py'))
    report = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(report)
    report.ROOT, report.OUT = root, root / 'target/diagnostics'
    return report


def verify_passed_final(receipt, root):
    """Revalidate every mandatory role from its hashed original JSON artifact.

    normalize_raw discards original command key names and infers expected exits.
    It is deliberately not inverted: the original artifact is authoritative and
    its normalized projection must exactly match the embedded readable copy.
    """
    report = final_business_validator(root)
    roles = tuple(report.FINAL_ROLES)
    offline_name = 'offline-format-and-receipt-tests'
    offline_capability = 'offline-format-and-independent-receipt-validation'
    stages = receipt.get('stages')
    require(isinstance(stages, list) and all(isinstance(s, dict) for s in stages), 'final stages must be objects')
    names = [s.get('name') for s in stages]
    require(len(names) == len(roles) + 1 and len(set(names)) == len(names)
            and set(names) == set(roles) | {offline_name},
            'passed final receipt requires each mandatory role and offline stage exactly once')
    by_name = {s['name']: s for s in stages}
    matrix = receipt.get('capability_matrix')
    require(isinstance(matrix, list) and all(isinstance(m, dict) for m in matrix), 'final matrix must be objects')
    capabilities = [m.get('capability') for m in matrix]
    require(len(capabilities) == len(roles) + 1 and len(set(capabilities)) == len(capabilities)
            and set(capabilities) == set(roles) | {offline_capability},
            'passed final capability matrix requires the exact unique mandatory set')
    by_capability = {m['capability']: m for m in matrix}
    artifacts = {item['path']: item for item in receipt.get('artifacts', [])}
    originals, evidence_paths = {}, {}
    for role in roles:
        stage = by_name[role]
        require(stage.get('status') == 'verified' and stage.get('issues') == []
                and stage.get('rejected_commands') == []
                and stage.get('binding') == {'matches_current_source': True},
                'passed final stage has incomplete claims: ' + role)
        name = stage.get('evidence_path')
        require(isinstance(name, str) and name in artifacts, 'final evidence is not bound by the artifact manifest: ' + role)
        path = local_path(root, name)
        require(path.is_relative_to((root / 'target/diagnostics').resolve()), 'final role evidence leaves target/diagnostics')
        require(path not in evidence_paths.values(), 'final roles reuse an evidence artifact')
        original = json.loads(path.read_text(encoding='utf-8'))
        require(isinstance(original, dict) and report.receipt_role(original) == role, 'final raw receipt role/schema differs: ' + role)
        if role in report.FINAL_SCHEMAS:
            require(original.get('schema') == report.FINAL_SCHEMAS[role], 'final raw schema differs: ' + role)
        else:
            require(role == 'normal' and 'schema' not in original, 'normal boot receipt has an unsupported schema')
        require(stage.get('raw_evidence') == report.normalize_raw(original), 'final normalized raw evidence differs from original artifact: ' + role)
        commands = report.command_evidence(original)
        require(stage.get('commands') == commands and stage.get('commands'), 'final stage command evidence differs: ' + role)
        require(all(c['exit_code'] == c['expected_exit'] for c in commands), 'final raw command failed: ' + role)
        require(by_capability[role] == {'capability': role, 'status': 'verified', 'evidence': [name]},
                'final capability claim is not bound to its role artifact: ' + role)
        for item in report.role_artifact_rows(role, original):
            require(artifacts.get(item.get('path')) == item, 'final omitted a role artifact: ' + role)
        originals[role], evidence_paths[role] = original, path
    current = report.source()
    for role in roles:
        issues = report.check_receipt(role, originals[role], current, evidence_paths)
        require(not issues, 'independent final business gate failed for ' + role + ': ' + '; '.join(issues))
    offline = by_name[offline_name]
    require(offline.get('status') == 'verified' and offline.get('rejected_commands') == []
            and offline.get('binding') == {'matches_current_source': True}, 'final offline stage is incomplete')
    entries = offline.get('commands')
    require(isinstance(entries, list) and len(entries) == len(report.OFFLINE_TESTS), 'final offline command set is incomplete')
    expected = ['tests/diagnostics/' + name for name in report.OFFLINE_TESTS]
    observed = []
    for entry in entries:
        require(isinstance(entry, dict), 'final offline command is malformed')
        command = entry.get('command')
        require(isinstance(command, list) and len(command) == 6 and all(isinstance(x, str) for x in command)
                and command[1:5] == ['-B', '-u', '-X', 'utf8']
                and re.fullmatch(r'python(?:[0-9]+(?:\.[0-9]+)*)?(?:\.exe)?', Path(command[0]).name, re.I) is not None
                and entry.get('exit_code') == entry.get('expected_exit') == 0
                and isinstance(entry.get('stdout'), str), 'final offline command is not the prescribed successful test')
        observed.append(command[5])
    require(observed == expected, 'final offline tests are missing, reordered or duplicated')
    require(by_capability[offline_capability] == {'capability': offline_capability, 'status': 'verified', 'evidence': [offline_name]},
            'final offline capability is not bound to the offline test stage')
    require(receipt.get('rejected_inputs') == [], 'passed final receipt contains rejected input evidence')
    return {'roles': len(roles), 'offline_tests': len(entries)}

def verify(receipt, root):
    root = Path(root).resolve()
    require(isinstance(receipt, dict), 'receipt object required')
    require(str(receipt.get('schema', '')).startswith('elara.diagnostics.'), 'unsupported diagnostics receipt')
    source = receipt.get('source')
    require(source is not None, 'source manifest required')
    source_count = verify_manifest(root, source, 'source')
    listed = {item['path'] for item in (source['files'] if isinstance(source, dict) else source)}
    extensions = {'.rs', '.S', '.c', '.h', '.ld', '.toml', '.lock', '.py'}
    expected = set()
    for directory in ['src', 'tests', 'tools']:
        for parent, directories, names in os.walk(root / directory, topdown=True):
            directories[:] = [name for name in directories if name != 'target']
            expected.update((Path(parent) / name).relative_to(root).as_posix() for name in names
                            if Path(name).suffix in extensions and (Path(parent) / name).is_file())
    expected |= {name for name in ['Cargo.toml', 'Cargo.lock'] if (root / name).is_file()}
    require(listed == expected, 'source manifest omitted or added build inputs')
    artifacts = receipt.get('artifacts', [])
    artifact_count = verify_manifest(root, artifacts, 'artifact') if artifacts else 0
    commands = walk_commands(receipt.get('stages', receipt.get('results', {})))
    require(commands, 'receipt has no executable evidence')
    matrix = receipt.get('capability_matrix', receipt.get('capabilities'))
    require(isinstance(matrix, list) and matrix, 'explicit capability matrix required')
    allowed = {'verified', 'implemented', 'model-only', 'unverified', 'unsupported', 'partial', 'pending'}
    for item in matrix:
        require(isinstance(item, dict) and item.get('status') in allowed and item.get('capability'), 'capability status invalid')
        require(isinstance(item.get('evidence'), list), 'capability evidence list required')
    status = receipt.get('status', receipt.get('receipt', {}).get('status'))
    require(status in {'passed', 'partial', 'incomplete', 'failed'}, 'overall receipt status required')
    if receipt['schema'] == 'elara.diagnostics.final-acceptance.v1':
        stages = receipt.get('stages', [])
        require(isinstance(stages, list), 'final stages must be a list')
        cores = [stage for stage in stages if isinstance(stage, dict) and stage.get('name') == 'core']
        if status == 'passed':
            try:
                verify_passed_final(receipt, root)
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
                raise VerificationError('independent final receipt rejected: ' + str(error)) from error
        for core in cores:
            if core.get('status') == 'verified':
                raw = core.get('raw_evidence', {})
                require(isinstance(raw, dict), 'core raw protocol evidence missing')
                verify_hardware_protocols(raw.get('hardware_protocols'), root)
                verify_core_controls(raw.get('negative'), raw.get('positive'), root)
    elif receipt['schema'] == 'elara.diagnostics.module-regression.v1' and status == 'passed':
        report = final_business_validator(root)
        try:
            issues = report.check_receipt('module-regression', receipt, report.source(), {})
            require(not issues, 'independent module business gate failed: ' + '; '.join(issues))
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            raise VerificationError('independent module receipt rejected: ' + str(error)) from error
    require(isinstance(receipt.get('unverified'), list), 'explicit unverified list required')
    if status == 'passed':
        require(not receipt['unverified'], 'passed receipt contains unverified mandatory scope')
        require(all(item['status'] in {'verified', 'unsupported'} for item in matrix), 'passed receipt has incomplete capability')
    require(json.loads(json.dumps(receipt, ensure_ascii=False)) == receipt, 'JSON semantic roundtrip')
    return dict(status=status, source_files=source_count, artifact_files=artifact_count,
        command_count=len(commands), capability_count=len(matrix), unverified=receipt['unverified'])

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipt', type=Path)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)
    try:
        require(args.receipt.stat().st_size <= 64 * 1024 * 1024, 'receipt capacity')
        receipt = json.loads(args.receipt.read_text(encoding='utf-8'))
        result = verify(receipt, args.root)
        print('DIAGNOSTICS_RECEIPT_VERIFIED ' + json.dumps(result, ensure_ascii=False))
        return 0
    except (VerificationError, OSError, ValueError) as exc:
        print('DIAGNOSTICS_RECEIPT_REJECTED ' + str(exc), file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
