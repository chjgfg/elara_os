"""Adversarial receipt verification; fixtures are explicitly not run evidence."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import os
import time
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('diagnostics_verify', ROOT / 'tools/diagnostics/verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)

def fixture_row(root, path):
    data = path.read_bytes()
    return {'path': path.relative_to(root).as_posix(), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}

def fixture_command(command, code, output):
    return {'command': [str(x) for x in command], 'exit_code': code, 'expected_exit': code, 'stdout': output}

def make_hardware_fixture(root):
    """Synthetic validator input, never a compiler or hardware run."""
    evidence = {'schema': v.HARDWARE_PROTOCOL_SCHEMA, 'scope': v.HARDWARE_PROTOCOL_SCOPE,
                'positive': [], 'negative': []}
    for protocol, spec in v.HARDWARE_PROTOCOLS.items():
        for name in [spec['source'], spec['harness'], spec['tests']]:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        for phase in ['positive', 'negative']:
            binary = root / 'target' / (protocol + '-' + phase + '.exe')
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.write_bytes(b'explicitly synthetic validator binary, never executed')
            harness = root / spec['harness']
            entry = {'protocol': protocol, 'source': spec['source'], 'harness': spec['harness'],
                     'binary': fixture_row(root, binary)}
            if phase == 'positive':
                names = spec['test_names']
                output = '\n'.join('test ' + name + ' ... ok' for name in names)
                output += '\ntest result: ok. ' + str(len(names)) + ' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n'
                entry.update(test_names=names.copy(), run=fixture_command([binary, '--test-threads=1', '--nocapture'], 0, output))
            else:
                candidate = root / 'target' / (protocol + '-candidate')
                for name in [spec['source'], spec['harness'], spec['tests']]:
                    path = candidate / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes((root / name).read_bytes())
                path = candidate / spec['source']
                path.write_text(path.read_text(encoding='utf-8').replace(spec['old'], spec['new'], 1), encoding='utf-8')
                harness = candidate / spec['harness']
                output = ('test ' + spec['test'] + ' ... FAILED\n' + spec['marker']
                          + '\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; '
                          + str(len(spec['test_names']) - 1) + ' filtered out;\n')
                entry.update(gate=spec['gate'], test=spec['test'],
                    mutation={'file': spec['source'], 'old': spec['old'], 'new': spec['new']},
                    run=fixture_command([binary, spec['test'], '--exact', '--nocapture'], 101, output))
            entry['build'] = fixture_command(['rustc', '--edition', '2021', '-D', 'warnings', '--test', harness, '-o', binary], 0,
                                             'explicitly synthetic successful compiler stdout')
            evidence[phase].append(entry)
    return evidence

def make_control_fixture(root):
    originals = []
    for directory in v.CORE_SOURCE_DIRECTORIES:
        for parent, directories, names in os.walk(ROOT / directory, topdown=True):
            directories[:] = [name for name in directories if name != 'target']
            for name in names:
                source = Path(parent) / name
                if source.suffix == '.rs':
                    relative = source.relative_to(ROOT)
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(source.read_bytes())
                    originals.append(relative)
    names = [spec['test'] for spec in v.CORE_CONTROL_CASES.values()]
    output = '\n'.join('test ' + name + ' ... ok' for name in names)
    output += '\ntest result: ok. ' + str(len(names)) + ' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n'
    positive = {'test_names': names, 'run': fixture_command(['synthetic core binary, never executed'], 0, output)}
    negative = {'results': []}
    for gate, spec in v.CORE_CONTROL_CASES.items():
        candidate = root / 'target' / gate
        for relative in originals:
            path = candidate / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((root / relative).read_bytes())
        path = candidate / 'src/diagnostics/trace.rs'
        path.write_text(v.scoped_mutation(path.read_text(encoding='utf-8'), spec), encoding='utf-8')
        binary = candidate / 'synthetic.exe'
        binary.write_bytes(b'explicitly synthetic control binary, never executed')
        output = ('test ' + spec['test'] + ' ... FAILED\n' + '\n'.join(spec['markers'])
                  + '\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; '
                  + str(len(names) - 1) + ' filtered out;\n')
        negative['results'].append({'gate': gate, 'test': spec['test'],
            'mutation': {key: spec[key] for key in ['scope', 'old', 'new']} | {'file': 'src/diagnostics/trace.rs'},
            'binary': fixture_row(root, binary),
            'build': fixture_command(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                                      candidate / 'src/diagnostics/harness.rs', '-o', binary], 0, 'synthetic compiler stdout'),
            'run': fixture_command([binary, spec['test'], '--exact', '--nocapture'], 101, output)})
    return positive, negative

class HardwareProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / ('protocol-verifier-test-' + str(time.time_ns()))
        cls.evidence = make_hardware_fixture(cls.root)

    def test_named_positive_and_business_negative_protocols_validate(self):
        self.assertEqual(v.verify_hardware_protocols(self.evidence, self.root),
                         {'positive_protocols': 2, 'negative_protocols': 2})

    def test_old_receipt_and_missing_or_duplicate_protocol_are_rejected(self):
        for change in ['missing', 'duplicate', 'old']:
            value = copy.deepcopy(self.evidence)
            if change == 'missing': value['negative'].pop()
            elif change == 'duplicate': value['positive'][1] = value['positive'][0]
            else: value = None
            with self.subTest(change=change), self.assertRaises(v.VerificationError):
                v.verify_hardware_protocols(value, self.root)

    def test_compiler_warning_gate_and_exit_are_required(self):
        for change in ['warning', 'compile-failed', 'run-passed', 'expectation']:
            value = copy.deepcopy(self.evidence)
            entry = value['negative'][0]
            if change == 'warning': entry['build']['command'][4] = 'allow'
            elif change == 'compile-failed': entry['build']['exit_code'] = 1
            elif change == 'run-passed': entry['run']['exit_code'] = 0
            else: del entry['run']['expected_exit']
            with self.subTest(change=change), self.assertRaises(v.VerificationError):
                v.verify_hardware_protocols(value, self.root)

    def test_names_summary_and_designated_business_assertion_cannot_be_forged(self):
        for change in ['name', 'count', 'assertion', 'test', 'binary', 'mutation']:
            value = copy.deepcopy(self.evidence)
            if change == 'name': value['positive'][0]['test_names'][0] = 'forged::test'
            elif change == 'count': value['positive'][0]['run']['stdout'] = value['positive'][0]['run']['stdout'].replace('4 passed;', '44 passed;')
            elif change == 'assertion': value['negative'][0]['run']['stdout'] = value['negative'][0]['run']['stdout'].replace(v.HARDWARE_PROTOCOLS['tlb-shootdown-publication']['marker'], 'wrong assertion')
            elif change == 'test': value['negative'][0]['test'] = 'another_test'
            elif change == 'binary': value['negative'][0]['binary']['sha256'] = '00' * 32
            else: value['negative'][0]['mutation']['new'] = 'forged source'
            with self.subTest(change=change), self.assertRaises(v.VerificationError):
                v.verify_hardware_protocols(value, self.root)

    def test_mutated_test_assertion_or_extra_source_change_is_rejected(self):
        entry = self.evidence['negative'][0]
        candidate = Path(entry['build']['command'][6]).parents[2]
        spec = v.HARDWARE_PROTOCOLS[entry['protocol']]
        for relative in [spec['tests'], spec['source'], spec['harness']]:
            path = candidate / relative
            before = path.read_bytes()
            try:
                path.write_bytes(before + b'// forged extra mutation\n')
                with self.subTest(file=relative), self.assertRaises(v.VerificationError):
                    v.verify_hardware_protocols(self.evidence, self.root)
            finally:
                path.write_bytes(before)

class CoreControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / ('control-verifier-test-' + str(time.time_ns()))
        cls.positive, cls.negative = make_control_fixture(cls.root)

    def test_four_scoped_revoke_controls_validate(self):
        self.assertEqual(v.verify_core_controls(self.negative, self.positive, self.root), {'revoke_controls': 4})

    def test_nocapture_print_preserves_exact_test_identity(self):
        positive, negative = copy.deepcopy(self.positive), copy.deepcopy(self.negative)
        name = 'core_tests::shared_health_monitor_preserves_streak_and_cooldown'
        positive['test_names'].insert(0, name)
        positive['run']['stdout'] = ('test ' + name + ' ... DIAGNOSTICS_CORE_RESERVED_BYTES 19849'
            + chr(10) + 'ok' + chr(10) + positive['run']['stdout'].replace('4 passed;', '5 passed;'))
        for entry in negative['results']:
            entry['run']['stdout'] = entry['run']['stdout'].replace('3 filtered out;', '4 filtered out;')
        self.assertEqual(v.verify_core_controls(negative, positive, self.root), {'revoke_controls': 4})
        positive['test_names'].remove(name)
        with self.assertRaises(v.VerificationError):
            v.verify_core_controls(negative, positive, self.root)

    def test_each_required_named_control_is_mandatory(self):
        for index in range(len(v.CORE_CONTROL_CASES)):
            value = copy.deepcopy(self.negative)
            value['results'].pop(index)
            with self.subTest(index=index), self.assertRaises(v.VerificationError):
                v.verify_core_controls(value, self.positive, self.root)

    def test_wrong_assertion_scope_exit_summary_and_binary_are_rejected(self):
        for change in ['assertion', 'scope', 'exit', 'summary', 'binary']:
            value = copy.deepcopy(self.negative)
            entry = value['results'][0]
            if change == 'assertion': entry['run']['stdout'] = entry['run']['stdout'].replace('left: Err(Busy)', 'left: invalid')
            elif change == 'scope': entry['mutation']['scope'] = 'impl ProfileControl {'
            elif change == 'exit': entry['build']['exit_code'] = 1
            elif change == 'summary': entry['run']['stdout'] = entry['run']['stdout'].replace('3 filtered out;', '4 filtered out;')
            else: entry['binary']['sha256'] = '00' * 32
            with self.subTest(change=change), self.assertRaises(v.VerificationError):
                v.verify_core_controls(value, self.positive, self.root)

    def test_unchanged_assertions_and_other_dependencies_are_required(self):
        candidate = Path(self.negative['results'][0]['build']['command'][6]).parents[2]
        for relative in ['src/diagnostics/trace.rs', 'src/diagnostics/buffer.rs', 'tests/diagnostics/core.rs']:
            path = candidate / relative
            before = path.read_bytes()
            try:
                path.write_bytes(before + b'// forged extra mutation\n')
                with self.subTest(file=relative), self.assertRaises(v.VerificationError):
                    v.verify_core_controls(self.negative, self.positive, self.root)
            finally:
                path.write_bytes(before)

class FinalCoreProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / ('final-core-verifier-test-' + str(time.time_ns()))
        hardware = make_hardware_fixture(cls.root)
        positive, negative = make_control_fixture(cls.root)
        files = []
        for directory in ['src', 'tests']:
            for parent, directories, names in os.walk(cls.root / directory, topdown=True):
                directories[:] = [name for name in directories if name != 'target']
                files += [fixture_row(cls.root, Path(parent) / name) for name in sorted(names) if Path(name).suffix == '.rs']
        cls.receipt = {'schema': 'elara.diagnostics.final-acceptance.v1', 'status': 'partial',
            'source': {'files': files}, 'artifacts': [], 'unverified': ['explicitly synthetic validator fixture'],
            'capability_matrix': [{'capability': 'synthetic fixture', 'status': 'model-only', 'evidence': []}],
            'stages': [{'name': 'core', 'status': 'verified',
                'commands': [fixture_command(['synthetic fixture, never executed'], 0, 'synthetic validator output')],
                'raw_evidence': {'hardware_protocols': hardware, 'positive': positive, 'negative': negative}}]}

    def test_independent_final_verifier_checks_nested_core_protocols(self):
        self.assertEqual(v.verify(self.receipt, self.root)['status'], 'partial')
        def normalized(value):
            if isinstance(value, list): return [normalized(x) for x in value]
            if not isinstance(value, dict): return value
            result = {key: normalized(child) for key, child in value.items()}
            if 'command' in result:
                result['argv'] = result.pop('command')
                result['actual_exit'] = result.pop('exit_code')
            return result
        value = copy.deepcopy(self.receipt)
        value['stages'][0]['raw_evidence'] = normalized(value['stages'][0]['raw_evidence'])
        self.assertEqual(v.verify(value, self.root)['status'], 'partial')

    def test_verified_core_cannot_omit_any_new_protocol_family(self):
        for family in ['hardware_protocols', 'negative']:
            value = copy.deepcopy(self.receipt)
            del value['stages'][0]['raw_evidence'][family]
            with self.subTest(family=family), self.assertRaises(v.VerificationError):
                v.verify(value, self.root)

    def test_passed_final_receipt_cannot_omit_verified_core(self):
        value = copy.deepcopy(self.receipt)
        value['status'], value['unverified'] = 'passed', []
        value['capability_matrix'][0]['status'] = 'verified'
        value['stages'][0]['name'] = 'legacy-unrelated-stage'
        with self.assertRaises(v.VerificationError):
            v.verify(value, self.root)

class FinalRoleBindingTests(unittest.TestCase):
    """Synthetic dispatcher fixtures, never compiler, guest or acceptance proof.

    Positive structural tests substitute a business callback so each independent
    boundary is observable. The separate business test uses the real validator
    to reject dishonest passed claims; it does not promote fixtures to VM proof.
    """
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / ('final-role-verifier-test-' + str(time.time_ns()))
        cls.report = v.final_business_validator(cls.root)
        hardware = make_hardware_fixture(cls.root)
        positive, negative = make_control_fixture(cls.root)
        positive.update(build=fixture_command(['synthetic positive compiler'], 0, 'synthetic compiler output'),
                        no_std=fixture_command(['synthetic no_std compiler'], 0, 'synthetic compiler output'))
        for i in range(9):
            negative['results'].append({'gate': 'synthetic-old-' + str(i), 'mutation': {'synthetic': True},
                'build': fixture_command(['synthetic old compiler'], 0, 'synthetic compiler output'),
                'run': fixture_command(['synthetic old control'], 101, '0 passed; 1 failed; 0 ignored')})
        source = cls.report.source()
        cls.originals = {}
        directory = cls.root / 'target/diagnostics/evidence'
        directory.mkdir(parents=True)
        for role in cls.report.FINAL_ROLES:
            row = {'source': source, 'status': 'passed', 'synthetic_fixture': True,
                   'results': [fixture_command(['synthetic ' + role + ', never executed'], 0, 'synthetic validator stdout')]}
            if role in cls.report.FINAL_SCHEMAS:
                row['schema'] = cls.report.FINAL_SCHEMAS[role]
            if role == 'normal':
                row.update(observed_source=source, development_only=False, build='synthetic-only', uart_commands=[],
                           **fixture_command(['qemu-system-x86_64', '-smp', '2'], 33, 'synthetic USER_ACCEPTANCE_OK'))
            elif role == 'core':
                row.update(phase='all', positive=positive, negative=negative, hardware_protocols=hardware)
            elif role == 'crash-controls':
                # Real checker structure with explicitly synthetic bytes and
                # stdout; no compiler, binary, or crash probe is executed.
                controls = []
                for gate, (test, marker, name, old, new) in cls.report.CRASH_CONTROL_CASES.items():
                    candidate = cls.root / 'target/diagnostics/crash/synthetic-controls' / gate
                    candidate.mkdir(parents=True)
                    main, binary = candidate / 'main.rs', candidate / 'tests.exe'
                    main.write_bytes(b'// synthetic checker source, never compiled\n')
                    binary.write_bytes(b'synthetic checker binary, never executed\n')
                    identity = 'crash_tests::' + test
                    build = fixture_command(['rustc', '--edition', '2021', '-D', 'warnings',
                                             '--test', main, '-o', binary], 0, '')
                    command = [binary, identity, '--exact', '--nocapture']
                    controls.append({'gate': gate, 'test': identity,
                        'mutation': {'path': name, 'old': old, 'new': new},
                        'positive_build': copy.deepcopy(build), 'build': build,
                        'positive': fixture_command(command, 0, 'test ' + identity + ' ... ok\n'
                            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n'),
                        'result': fixture_command(command, 101, "thread '" + identity + "' panicked at fixture:1:\n"
                            + marker + '\ntest ' + identity + ' ... FAILED\n'
                            'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n'),
                        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest()})
                row['results'] = controls
            elif role == 'baseline':
                row.update(revision='e3b885e8556934442a1ee665275fa5b5847d4640',
                           results=[fixture_command(['synthetic baseline build'], 0, 'synthetic'),
                                    fixture_command(['synthetic baseline conversion'], 0, 'synthetic')])
            elif role == 'root':
                row.update(observed_source=source, results=[
                    fixture_command(['cargo', 'clippy'], 0, 'synthetic'),
                    fixture_command(['cargo', 'test'], 0, 'synthetic')])
            cls.originals[role] = row
        artifacts, stages, matrix = [], [], []
        for role, original in cls.originals.items():
            path = directory / (role + '.json')
            path.write_text(json.dumps(original), encoding='utf-8')
            entry = fixture_row(cls.root, path)
            artifacts.append(entry)
            artifacts.extend(cls.report.role_artifact_rows(role, original))
            stages.append({'name': role, 'status': 'verified', 'issues': [], 'rejected_commands': [],
                'binding': {'matches_current_source': True}, 'evidence_path': entry['path'],
                'commands': cls.report.command_evidence(original), 'raw_evidence': cls.report.normalize_raw(original)})
            matrix.append({'capability': role, 'status': 'verified', 'evidence': [entry['path']]})
        stages.append({'name': 'offline-format-and-receipt-tests', 'status': 'verified',
            'binding': {'matches_current_source': True}, 'rejected_commands': [],
            'commands': [fixture_command(['python', '-B', '-u', '-X', 'utf8', 'tests/diagnostics/' + name],
                                         0, 'explicitly synthetic validator output, never run')
                         for name in cls.report.OFFLINE_TESTS]})
        matrix.append({'capability': 'offline-format-and-independent-receipt-validation',
                       'status': 'verified', 'evidence': ['offline-format-and-receipt-tests']})
        cls.fixture = {'schema': 'elara.diagnostics.final-acceptance.v1', 'source': source,
            'status': 'passed', 'artifacts': artifacts, 'stages': stages, 'capability_matrix': matrix,
            'unverified': [], 'rejected_inputs': [], 'synthetic_fixture': True}

    def setUp(self):
        self.value = copy.deepcopy(self.fixture)

    def validate(self, value=None, callback=None):
        with patch.object(v, 'final_business_validator', return_value=self.report), \
                patch.object(self.report, 'check_receipt', side_effect=callback or (lambda *args: [])):
            return v.verify(value if value is not None else self.value, self.root)

    def stage(self, role, value=None):
        return next(s for s in (value if value is not None else self.value)['stages'] if s['name'] == role)

    def bind_variant(self, role, original):
        path = self.root / 'target/diagnostics/evidence' / (role + '-variant-' + str(time.time_ns()) + '.json')
        path.write_text(json.dumps(original), encoding='utf-8')
        entry = fixture_row(self.root, path)
        self.value['artifacts'].append(entry)
        stage = self.stage(role)
        stage.update(evidence_path=entry['path'], commands=self.report.command_evidence(original),
                     raw_evidence=self.report.normalize_raw(original))
        next(m for m in self.value['capability_matrix'] if m['capability'] == role)['evidence'] = [entry['path']]

    def test_complete_synthetic_shape_dispatches_every_original_role_once(self):
        seen = []
        def observe(role, original, current, paths):
            seen.append(role)
            self.assertEqual(original, self.originals[role])
            self.assertEqual(set(paths), set(self.report.FINAL_ROLES))
            self.assertEqual(current, self.report.source())
            return []
        self.assertEqual(self.validate(callback=observe)['status'], 'passed')
        self.assertEqual(seen, list(self.report.FINAL_ROLES))
        restored = json.loads(json.dumps(self.value))
        self.assertEqual(self.validate(restored)['status'], 'passed')

    def test_passed_standalone_module_dispatches_the_five_item_business_gate(self):
        value = copy.deepcopy(self.value)
        value['schema'] = 'elara.diagnostics.module-regression.v1'
        seen = []
        def observe(role, original, current, paths):
            seen.append(role)
            self.assertEqual(original, value)
            self.assertEqual(current, self.report.source())
            self.assertEqual(paths, {})
            return []
        self.assertEqual(self.validate(value, callback=observe)['status'], 'passed')
        self.assertEqual(seen, ['module-regression'])

    def test_passed_standalone_module_cannot_skip_actual_idle_health_proof(self):
        value = copy.deepcopy(self.value)
        value['schema'] = 'elara.diagnostics.module-regression.v1'
        with patch.object(v, 'final_business_validator', return_value=self.report):
            with self.assertRaisesRegex(v.VerificationError, 'independent module receipt rejected'):
                v.verify(value, self.root)

    def test_each_missing_duplicate_or_renamed_mandatory_role_is_rejected(self):
        for role in self.report.FINAL_ROLES:
            for change in ['missing', 'duplicate', 'renamed']:
                value = copy.deepcopy(self.fixture)
                stage = self.stage(role, value)
                if change == 'missing': value['stages'].remove(stage)
                elif change == 'duplicate': value['stages'].append(copy.deepcopy(stage))
                else: stage['name'] = 'unrelated'
                with self.subTest(role=role, change=change), self.assertRaisesRegex(v.VerificationError, 'exactly once'):
                    self.validate(value)

    def test_core_only_passed_claim_is_rejected(self):
        self.value['stages'] = [self.stage('core')]
        self.value['capability_matrix'] = [{'capability': 'core', 'status': 'verified', 'evidence': []}]
        with self.assertRaises(v.VerificationError): self.validate()

    def test_each_wrong_original_raw_schema_is_rejected_even_after_rehash(self):
        for role in self.report.FINAL_ROLES:
            self.value = copy.deepcopy(self.fixture)
            original = copy.deepcopy(self.originals[role])
            original['schema'] = 'elara.diagnostics.unrelated.v1'
            self.bind_variant(role, original)
            with self.subTest(role=role), self.assertRaisesRegex(v.VerificationError, 'role/schema|unsupported schema'):
                self.validate()

    def test_evidence_paths_hashes_and_normalized_projection_are_bound(self):
        for change in ['missing-artifact', 'missing-path', 'wrong-path', 'hash', 'raw', 'commands']:
            self.value = copy.deepcopy(self.fixture)
            stage = self.stage('root')
            if change == 'missing-artifact':
                self.value['artifacts'] = [a for a in self.value['artifacts'] if a['path'] != stage['evidence_path']]
            elif change == 'missing-path': del stage['evidence_path']
            elif change == 'wrong-path': stage['evidence_path'] = self.stage('baseline')['evidence_path']
            elif change == 'hash':
                next(a for a in self.value['artifacts'] if a['path'] == stage['evidence_path'])['sha256'] = '00' * 32
            elif change == 'raw': stage['raw_evidence']['results'][0]['actual_exit'] = 88
            else: stage['commands'][0]['stdout'] = 'forged command output'
            with self.subTest(change=change), self.assertRaises(v.VerificationError): self.validate()

    def test_matrix_cannot_replace_business_evidence_or_invent_scope(self):
        for change in ['missing', 'duplicate', 'unsupported', 'wrong-evidence', 'unknown']:
            value = copy.deepcopy(self.fixture)
            matrix = value['capability_matrix']
            if change == 'missing': matrix.pop(0)
            elif change == 'duplicate': matrix.append(copy.deepcopy(matrix[0]))
            elif change == 'unsupported': matrix[0]['status'] = 'unsupported'
            elif change == 'wrong-evidence': matrix[0]['evidence'] = matrix[1]['evidence']
            else: matrix[0]['capability'] = 'synthetic-unrelated'
            with self.subTest(change=change), self.assertRaisesRegex(v.VerificationError, 'matrix|capability'):
                self.validate(value)

    def test_each_crash_checker_dependency_must_appear_in_final_manifest(self):
        dependencies = self.report.role_artifact_rows('crash-controls', self.originals['crash-controls'])
        self.assertEqual(len(dependencies), 10)
        for dependency in dependencies:
            value = copy.deepcopy(self.fixture)
            value['artifacts'] = [item for item in value['artifacts'] if item['path'] != dependency['path']]
            with self.subTest(path=dependency['path']), self.assertRaisesRegex(
                    v.VerificationError, 'final omitted a role artifact: crash-controls'):
                self.validate(value)

    def test_each_crash_checker_dependency_hash_and_file_are_required(self):
        dependencies = self.report.role_artifact_rows('crash-controls', self.originals['crash-controls'])
        original_is_file = Path.is_file
        for dependency in dependencies:
            value = copy.deepcopy(self.fixture)
            next(item for item in value['artifacts'] if item['path'] == dependency['path'])['sha256'] = '00' * 32
            with self.subTest(path=dependency['path'], change='hash'), self.assertRaises(v.VerificationError):
                self.validate(value)
            missing = self.root / dependency['path']
            with self.subTest(path=dependency['path'], change='file'), \
                    patch.object(Path, 'is_file', lambda path: path != missing and original_is_file(path)), \
                    self.assertRaises(v.VerificationError):
                self.validate()

    def test_raw_passed_claim_does_not_bypass_any_business_callback(self):
        for target in self.report.FINAL_ROLES:
            def fail(role, original, current, paths):
                return ['synthetic designated business assertion failed'] if role == target else []
            with self.subTest(role=target), self.assertRaisesRegex(v.VerificationError, 'business gate failed for ' + target):
                self.validate(callback=fail)

    def test_real_business_validator_rejects_rehashed_invalid_root(self):
        original = copy.deepcopy(self.originals['root'])
        original['results'][1]['command'] = ['echo', 'not cargo test']
        self.bind_variant('root', original)
        real_check = self.report.check_receipt
        def only_root(role, value, current, paths):
            return real_check(role, value, current, paths) if role == 'root' else []
        with self.assertRaisesRegex(v.VerificationError, 'business gate failed for root'):
            self.validate(callback=only_root)

    def test_business_loader_uses_trusted_definitions_without_running_producers(self):
        loaded = v.final_business_validator(self.root)
        self.assertEqual(loaded.ROOT, self.root)
        self.assertEqual(loaded.OUT, self.root / 'target/diagnostics')
        self.assertEqual(loaded.FINAL_ROLES, self.report.FINAL_ROLES)
        with patch.object(loaded, 'final_aggregate', side_effect=AssertionError('must not aggregate')):
            self.assertTrue(loaded.check_receipt('root', {'results': [], 'source': self.report.source()},
                                               self.report.source(), {}))

    def test_offline_set_and_rejected_inputs_cannot_be_declared_passed(self):
        for change in ['missing', 'duplicate', 'script', 'flags', 'claim', 'rejected']:
            value = copy.deepcopy(self.fixture)
            offline = self.stage('offline-format-and-receipt-tests', value)
            if change == 'missing': offline['commands'].pop()
            elif change == 'duplicate': offline['commands'][-1] = copy.deepcopy(offline['commands'][0])
            elif change == 'script': offline['commands'][0]['command'][-1] = 'tools/unrelated.py'
            elif change == 'flags': offline['commands'][0]['command'][1] = '--version'
            elif change == 'claim': value['capability_matrix'][-1]['evidence'] = ['unrelated']
            else: value['rejected_inputs'] = [{'path': 'ignored-evidence.json', 'reason': 'failed'}]
            with self.subTest(change=change), self.assertRaises(v.VerificationError): self.validate(value)

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.root = ROOT / 'target/diagnostics/crash/verify-fixture'
        (self.root / 'src').mkdir(parents=True, exist_ok=True)
        self.path = self.root / 'src/fixture.rs'
        self.path.write_bytes(b'// explicitly synthetic integrity fixture\n')
        raw = self.path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        entry = dict(path='src/fixture.rs', bytes=len(raw), sha256=digest)
        self.receipt = dict(schema='elara.diagnostics.acceptance.v1', status='partial',
            source=dict(count=1, files=[entry], sha256=hashlib.sha256(f'src/fixture.rs:{len(raw)}:{digest}'.encode()).hexdigest()),
            artifacts=[], stages=dict(fixture=dict(command=['fixture, never executed'], stdout='synthetic fixture', exit_code=0)),
            capability_matrix=[dict(capability='fixture', status='model-only', evidence=[])], unverified=['real hardware'])
    def test_valid_partial_stays_partial(self):
        result = v.verify(self.receipt, self.root)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['source_files'], 1)
    def test_current_source_and_manifest_digest_binding(self):
        self.path.write_bytes(b'// changed')
        with self.assertRaises(v.VerificationError): v.verify(self.receipt, self.root)
    def test_unlisted_build_input_rejected(self):
        added = self.root / 'src/other.rs'
        added.write_bytes(b'// extra')
        try:
            with self.assertRaises(v.VerificationError): v.verify(self.receipt, self.root)
        finally:
            added.unlink()
    def test_nested_targets_are_pruned_from_expected_source(self):
        cached = self.root / 'src/baremetal/target/generated.rs'
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(b'// explicitly synthetic generated cache\n')
        original_scandir = os.scandir
        def guarded_scandir(path):
            relative = Path(path).relative_to(self.root)
            if 'target' in relative.parts:
                raise RuntimeError('receipt traversal entered a build cache')
            return original_scandir(path)
        with patch.object(os, 'scandir', guarded_scandir):
            self.assertEqual(v.verify(self.receipt, self.root)['source_files'], 1)
    def test_no_path_execution_or_path_escape(self):
        for bad in ['../outside.rs', 'C:/outside.rs', 'src' + chr(92) + 'fixture.rs']:
            with self.assertRaises(v.VerificationError): v.local_path(self.root.resolve(), bad)
    def test_incomplete_evidence_cannot_be_passed(self):
        receipt = copy.deepcopy(self.receipt)
        receipt['status'] = 'passed'
        with self.assertRaises(v.VerificationError): v.verify(receipt, self.root)
    def test_negative_exit_requires_explicit_expectation(self):
        self.receipt['stages']['fixture']['exit_code'] = 101
        with self.assertRaises(v.VerificationError): v.verify(self.receipt, self.root)
        self.receipt['stages']['fixture']['expected_exit'] = 101
        self.assertEqual(v.verify(self.receipt, self.root)['command_count'], 1)
    def test_missing_raw_output_rejected(self):
        del self.receipt['stages']['fixture']['stdout']
        with self.assertRaises(v.VerificationError): v.verify(self.receipt, self.root)

if __name__ == '__main__': unittest.main(verbosity=2)
