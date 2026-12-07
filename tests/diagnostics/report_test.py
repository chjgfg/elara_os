"""Strict final module-regression receipt checks; fixtures never count as run evidence."""
from pathlib import Path
import copy
import importlib.util
import hashlib
import json
import os
import shutil
import struct
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('diagnostics_report', ROOT / 'tools/diagnostics/report.py')
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)
FIXTURE_SPEC = importlib.util.spec_from_file_location('diagnostics_protocol_fixtures', ROOT / 'tests/diagnostics/verify_test.py')
fixtures = importlib.util.module_from_spec(FIXTURE_SPEC)
FIXTURE_SPEC.loader.exec_module(fixtures)

NETWORK = 'representative-network-path'
LOG = 'normal-log-persistence-restart'
DEVICE = 'device-async-irq-dma-regression'
ADMIN = 'target-trace-history-clear-restart'
HEALTH = 'real-idle-device-stall-health'

class SourceManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def load(name, relative):
            spec = importlib.util.spec_from_file_location(name, ROOT / relative)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        with patch.dict(os.environ):
            cls.user = load('source_manifest_user_acceptance', 'tools/user_runtime/acceptance.py')
        cls.core = load('source_manifest_core_acceptance', 'tools/diagnostics/core_acceptance.py')

    def setUp(self):
        self.directory = ROOT / 'target/diagnostics' / ('source-manifest-test-' + str(time.time_ns()))
        self.real = ['src/diagnostics/harness.rs', 'src/memory/real.rs',
                     'src/task_runtime/policy/mod.rs', 'tests/diagnostics/core.rs',
                     'tools/fixture.py', 'tools/diagnostics/core_acceptance.py', 'tools/diagnostics/verify.py',
                     'Cargo.toml', 'Cargo.lock']
        self.cached = ['src/memory/baremetal/target/generated.rs',
                       'src/memory/baremetal/target/debug/incremental/cache.lock',
                       'src/task_runtime/policy/target/generated.rs',
                       'tests/diagnostics/target/generated.py', 'tools/nested/target/cache.py']
        for name in self.real + self.cached:
            path = self.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('# explicitly synthetic source manifest fixture\n', encoding='utf-8')
        self.addCleanup(patch.stopall)
        for module in [report, self.user, self.core]:
            patch.object(module, 'ROOT', self.directory).start()
        patch.object(self.core, '__file__', str(self.directory / 'tools/diagnostics/core_acceptance.py')).start()

    def manifests(self):
        return {'report': report.source(), 'user': self.user.snapshot(), 'core': self.core.manifest()}

    def test_source_producers_prune_targets_and_keep_real_inputs(self):
        original_scandir = os.scandir
        def guarded_scandir(path):
            relative = Path(path).relative_to(self.directory)
            if 'target' in relative.parts:
                raise RuntimeError('source traversal entered a build cache')
            return original_scandir(path)
        with patch.object(os, 'scandir', guarded_scandir):
            manifests = self.manifests()
        expected = set(self.real)
        for name in ['report', 'user']:
            self.assertEqual({item['path'] for item in manifests[name]['files']}, expected)
        core_expected = {name for name in self.real if name.endswith('.rs')}
        core_expected.add('tools/diagnostics/core_acceptance.py')
        core_expected.add('tools/diagnostics/verify.py')
        self.assertEqual({item['path'] for item in manifests['core']['files']}, core_expected)
        self.assertEqual(manifests['report']['files'], manifests['user']['files'])

    def test_cache_changes_do_not_change_source_but_real_changes_do(self):
        before = self.manifests()
        for name in self.cached:
            (self.directory / name).write_bytes(b'changed build cache\n')
        (self.directory / 'src/memory/baremetal/target/new.rs').write_bytes(b'new generated file\n')
        self.assertEqual(self.manifests(), before)
        (self.directory / 'src/memory/real.rs').write_bytes(b'changed real source\n')
        after = self.manifests()
        for name in before:
            self.assertNotEqual(after[name], before[name])

class CoreProtocolReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / ('core-report-test-' + str(time.time_ns()))
        hardware = fixtures.make_hardware_fixture(cls.root)
        positive, negative = fixtures.make_control_fixture(cls.root)
        positive.update(build={'exit_code': 0}, no_std={'exit_code': 0})
        negative['results'] += [{'gate': 'synthetic-legacy-' + str(i), 'build': {'exit_code': 0},
            'run': {'exit_code': 101, 'stdout': '0 passed; 1 failed; 0 ignored'}} for i in range(9)]
        cls.value = {'status': 'passed', 'phase': 'all', 'positive': positive, 'negative': negative,
            'hardware_protocols': hardware, 'source': {'files': [
                fixtures.fixture_row(cls.root, cls.root / 'src/diagnostics/trace.rs')]}}

    def issues(self, value):
        with patch.object(report, 'ROOT', self.root):
            return report.check_receipt('core', value, report.source(), {})

    def test_core_receipt_requires_all_named_protocol_gates(self):
        self.assertEqual(self.issues(self.value), [])

    def test_legacy_core_receipt_cannot_pass_without_new_protocols(self):
        value = copy.deepcopy(self.value)
        del value['hardware_protocols']
        self.assertTrue(self.issues(value))

    def test_each_revoke_gate_is_required_even_with_many_old_counterfactuals(self):
        for gate in fixtures.v.CORE_CONTROL_CASES:
            value = copy.deepcopy(self.value)
            value['negative']['results'] = [x for x in value['negative']['results'] if x['gate'] != gate]
            with self.subTest(gate=gate):
                self.assertTrue(self.issues(value))

    def test_wrong_hardware_assertion_or_summary_cannot_pass(self):
        value = copy.deepcopy(self.value)
        value['hardware_protocols']['negative'][0]['run']['stdout'] = '0 passed; 1 failed; 0 ignored'
        self.assertTrue(self.issues(value))

    def test_final_offline_gate_includes_abi_and_normal_log_validation(self):
        self.assertEqual(report.OFFLINE_TESTS,
            ('decode_test.py', 'abi_test.py', 'verify_test.py', 'report_test.py',
             'normal_log_test.py', 'crash_acceptance_test.py', 'pic_mask_test.py',
             'cli_retry_test.py', 'sampling_test.py', 'event_acceptance_test.py',
             'device_regression_test.py', 'admin_cli_test.py', 'irq_workload_test.py',
             'irq_policy_test.py', 'target_trace_test.py', 'admin_acceptance_test.py',
             'health_acceptance_test.py'))

class NormalSamplingReceiptTests(unittest.TestCase):
    def test_normal_receipt_requires_independent_actual_sampling_proof(self):
        for sampling in (None, {'status': 'passed'},
                         {'status': 'passed', 'artifact': {'path': 'target/diagnostics/not-a-proof.json'}}):
            value = {'source': {'files': []}, 'stdout': '', 'uart_commands': []}
            if sampling is not None:
                value['sampling'] = sampling
            with self.subTest(sampling=sampling):
                issues = report.check_receipt('normal', value, {'files': []}, {})
                self.assertTrue(any('real timer sampling and exact-image symbol proof failed:' in issue
                                    for issue in issues))

    def test_normal_receipt_requires_independent_real_event_proof(self):
        for events in (None, {'status': 'passed'},
                       {'status': 'passed', 'artifact': {'path': 'target/diagnostics/not-a-proof.json'}}):
            value = {'source': {'files': []}, 'stdout': '', 'uart_commands': []}
            if events is not None:
                value['production_events'] = events
            with self.subTest(events=events):
                issues = report.check_receipt('normal', value, {'files': []}, {})
                self.assertTrue(any('real production event evidence failed:' in issue for issue in issues))

class CrashBootReceiptTests(unittest.TestCase):
    def test_passed_probe_names_cannot_replace_original_boot_capsules(self):
        current = report.source()
        value = {'status': 'passed', 'source': current, 'unverified': [],
                 'stages': [{'probe': probe, 'status': 'verified', 'artifacts': []}
                            for probe in sorted(report.CRASH_PROBES)],
                 'capability_matrix': [{'capability': probe + '-restart-ring3-forensics',
                                        'status': 'verified'} for probe in report.CRASH_PROBES]}
        issues = report.check_receipt('crash', value, current, {})
        self.assertTrue(any('real Boot event crash-capsule proof failed:' in issue for issue in issues))


class CrashControlReceiptTests(unittest.TestCase):
    # Deliberately synthetic command receipts: these test the checker, never a
    # compiler, crash kernel, or real necessity-gate execution.
    CASES = (
        ('crash-checksum', 'capsule_roundtrip_strict_lengths_checksums_and_image',
         'CrashRecord::decode(&bad).is_err()', 'crash.rs',
         'if crc32(&b[..CRASH_BYTES - 4])', 'if false && crc32(&b[..CRASH_BYTES - 4])'),
        ('disk-identity', 'region_rejects_overlap_capacity_and_identity_before_io',
         'Err(StoreError::Identity)', 'persistence.rs',
         'if observed != region.identity {', 'if observed != region.identity && false {'),
        ('commit-flush', 'every_write_and_flush_boundary_keeps_previous_record',
         'boundary 1', 'persistence.rs', 'disk.flush_emergency()\n        })();',
         'Ok::<(), BackendError>(())\n        })();'),
        ('read-uncertain-quarantine', 'unreadable_bank_quarantines_store_before_it_can_overwrite_newer_record',
         'StoreError::ReadUncertain', 'persistence.rs',
         'let prepared = !read_uncertain && !core::matches!(recovery, Recovery::Damaged { .. });',
         'let prepared = !core::matches!(recovery, Recovery::Damaged { .. });'),
        ('disk-commit-marker', 'marker_required_even_with_matching_checksums',
         'uncommitted marker recovered', 'persistence.rs',
         '|| word(&h, 64) != 0xc011_17ed_5afe_cafe',
         '|| (word(&h, 64) != 0xc011_17ed_5afe_cafe && false)'),
    )

    @classmethod
    def setUpClass(cls):
        cls.directory = ROOT / 'target/diagnostics/crash' / ('report-fixture-' + str(time.time_ns()))
        results = []
        for gate, test, marker, path, old, new in cls.CASES:
            directory = cls.directory / gate
            directory.mkdir(parents=True)
            source, binary = directory / 'main.rs', directory / 'tests.exe'
            source.write_text('// synthetic checker fixture, never compiled\n', encoding='utf-8')
            binary.write_bytes(b'explicitly synthetic checker fixture, never executed\n')
            identity = 'crash_tests::' + test
            build = {'command': ['rustc', '--edition', '2021', '-D', 'warnings', '--test',
                                  str(source), '-o', str(binary)],
                     'exit_code': 0, 'expected_exit': 0, 'stdout': ''}
            command = [str(binary), identity, '--exact', '--nocapture']
            positive = {'command': command, 'exit_code': 0, 'expected_exit': 0,
                        'stdout': 'running 1 test\ntest ' + identity + ' ... ok\n'
                                  'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n'}
            negative = {'command': command, 'exit_code': 101, 'expected_exit': 101,
                        'stdout': "running 1 test\nthread '" + identity + "' panicked at fixture:1:\n"
                                  + marker + '\ntest ' + identity + ' ... FAILED\n'
                                  'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n'}
            results.append({'gate': gate, 'test': identity,
                            'mutation': {'path': path, 'old': old, 'new': new},
                            'positive_build': copy.deepcopy(build), 'positive': positive,
                            'build': build, 'result': negative,
                            'binary_sha256': report.digest_file(binary)})
        cls.value = {'schema': 'elara.diagnostics.crash-controls.v1', 'source': {'files': [
            report.row(ROOT / 'src/diagnostics/crash.rs'),
            report.row(ROOT / 'src/diagnostics/persistence.rs')]}, 'results': results}

    def issues(self, value):
        return report.check_receipt('crash-controls', value, {'files': []}, {})

    def test_all_five_controls_require_complete_positive_and_negative_evidence(self):
        self.assertEqual(self.issues(self.value), [])

    def test_each_named_gate_including_read_uncertain_quarantine_is_required(self):
        for gate, *_ in self.CASES:
            value = copy.deepcopy(self.value)
            value['results'] = [item for item in value['results'] if item['gate'] != gate]
            with self.subTest(gate=gate):
                self.assertTrue(self.issues(value))

    def test_duplicate_or_unknown_gate_cannot_replace_a_required_gate(self):
        for replacement in ('crash-checksum', 'unknown-gate'):
            value = copy.deepcopy(self.value)
            value['results'][3]['gate'] = replacement
            with self.subTest(replacement=replacement):
                self.assertTrue(self.issues(value))

    def test_both_positive_records_are_mandatory(self):
        for key in ('positive_build', 'positive'):
            value = copy.deepcopy(self.value)
            del value['results'][3][key]
            with self.subTest(key=key):
                self.assertTrue(self.issues(value))

    def test_each_compile_and_test_outcome_is_checked(self):
        for key in ('positive_build', 'positive', 'build', 'result'):
            value = copy.deepcopy(self.value)
            value['results'][3][key]['exit_code'] = 1
            with self.subTest(key=key):
                self.assertTrue(self.issues(value))

    def test_both_compiles_must_use_the_designated_strict_rustc_command(self):
        for key in ('positive_build', 'build'):
            for index, wrong in ((0, 'echo'), (2, '2018'), (3, '-A'), (5, '--version')):
                value = copy.deepcopy(self.value)
                value['results'][3][key]['command'][index] = wrong
                with self.subTest(key=key, index=index):
                    self.assertTrue(self.issues(value))

    def test_positive_and_negative_commands_must_run_the_designated_exact_test(self):
        for key in ('positive', 'result'):
            for index, wrong in ((0, 'other.exe'), (1, 'crash_tests::other'), (2, '--ignored')):
                value = copy.deepcopy(self.value)
                value['results'][3][key]['command'][index] = wrong
                with self.subTest(key=key, index=index):
                    self.assertTrue(self.issues(value))

    def test_success_exit_without_single_named_positive_test_cannot_pass(self):
        for output in ('', 'test result: ok. 0 passed; 0 failed; 0 ignored;',
                       'test crash_tests::other ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;'):
            value = copy.deepcopy(self.value)
            value['results'][3]['positive']['stdout'] = output
            with self.subTest(output=output):
                self.assertTrue(self.issues(value))

    def test_negative_exit_must_hit_its_designated_business_assertion(self):
        for gate, _, marker, *_ in self.CASES:
            value = copy.deepcopy(self.value)
            item = next(item for item in value['results'] if item['gate'] == gate)
            item['result']['stdout'] = item['result']['stdout'].replace(marker, 'unrelated assertion')
            with self.subTest(gate=gate):
                self.assertTrue(self.issues(value))

    def test_gate_identity_mutation_and_binary_hash_are_bound(self):
        for key, wrong in (('test', 'crash_tests::other'), ('mutation', {}), ('binary_sha256', '00' * 32)):
            value = copy.deepcopy(self.value)
            value['results'][3][key] = wrong
            with self.subTest(key=key):
                self.assertTrue(self.issues(value))

    def test_checker_reads_exactly_ten_dependencies_without_changing_raw_receipt(self):
        original = copy.deepcopy(self.value)
        dependencies = report.role_artifact_rows('crash-controls', self.value)
        expected = {report.row(path)['path'] for gate, *_ in self.CASES
                    for path in (self.directory / gate / 'main.rs', self.directory / gate / 'tests.exe')}
        self.assertEqual({item['path'] for item in dependencies}, expected)
        self.assertEqual(len(dependencies), 10)
        self.assertEqual(self.value, original)

    def test_missing_source_or_binary_dependency_is_rejected(self):
        original_is_file = Path.is_file
        for name in ('main.rs', 'tests.exe'):
            missing = self.directory / 'read-uncertain-quarantine' / name
            with self.subTest(name=name), patch.object(
                    Path, 'is_file', lambda path: path != missing and original_is_file(path)):
                self.assertTrue(self.issues(self.value))

    def test_final_aggregation_binds_checker_dependencies_and_preserves_raw_artifact(self):
        original_path = self.directory / 'synthetic-controls.json'
        destination = self.directory / 'synthetic-incomplete-final.json'
        original_path.write_text(json.dumps(self.value), encoding='utf-8')
        before = original_path.read_bytes()
        with patch.object(report, 'OFFLINE_TESTS', ()):
            self.assertEqual(report.final_aggregate([original_path], destination), 1)
        saved = json.loads(destination.read_text(encoding='utf-8'))
        artifacts = {item['path']: item for item in saved['artifacts']}
        dependencies = report.role_artifact_rows('crash-controls', self.value)
        for item in dependencies:
            with self.subTest(path=item['path']):
                self.assertEqual(artifacts.get(item['path']), item)
        self.assertEqual(original_path.read_bytes(), before)
        self.assertEqual(len(artifacts), 11)  # raw JSON plus five source/binary pairs


class ModuleRegressionReceiptTests(unittest.TestCase):
    def setUp(self):
        self.directory = ROOT / 'target/diagnostics' / ('report-test-' + str(time.time_ns()))
        self.directory.mkdir(parents=True)
        self.source = report.source()
        self.network_path = self.directory / 'network.json'
        self.medium_path = self.directory / 'diagnostic-log.img'
        self.network_path.write_text('{}\n', encoding='utf-8')
        self.medium_path.write_bytes(b'fixture persistent medium, never booted\n')
        self.network_rel = self.network_path.relative_to(ROOT).as_posix()
        self.medium_row = report.row(self.medium_path)
        self.network_command = ['cargo', 'test', '--offline', '--locked', '--lib', 'network_runtime::',
                                '--target-dir', (self.directory / 'cargo').as_posix(), '--', '--test-threads=1']
        network = {'status': 'passed', 'commands': [{'command': self.network_command, 'exit_code': 0,
            'expected_exit': 0, 'stdout': 'test network_runtime::tests::socket::works ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'}],
            'test_identities': ['network_runtime::tests::socket::works'], 'scope': 'fixture',
            'evidence': [self.network_rel]}
        self.network_path.write_text(json.dumps(network, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        self.network_row = report.row(self.network_path)
        boot_args = ['qemu-system-x86_64.exe', '-smp', '2', '-drive', self.medium_row['path']]
        spec = importlib.util.spec_from_file_location('report_log_fixtures', ROOT/'tests/diagnostics/normal_log_test.py')
        log = importlib.util.module_from_spec(spec); spec.loader.exec_module(log)
        marker = log.MARKER
        users = self.directory/'users'; users.mkdir()
        elf = bytearray(256); elf[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<Q',elf,32,64); struct.pack_into('<HH',elf,54,56,1)
        struct.pack_into('<IIQQQQQQ',elf,64,1,5,0,0,0,256,256,4096)
        build = hashlib.sha256(elf).hexdigest()
        (users/'diag').write_bytes(elf); (users/'diag.elf').write_bytes(elf)
        (users/'diag-admin-check').write_bytes(elf); (users/'diag-admin-check.elf').write_bytes(elf)
        symbols = self.directory/'symbols-diag.json'
        symbols.write_text(json.dumps(dict(schema='elara.diagnostics.symbols.v1',build=build,
            images=[dict(name='diag',sha256=build,load_bias=0x40000000)])),encoding='utf-8')
        reader = dict(source=self.source,build='11'*32,
            artifacts=[report.row(users/'diag'),report.row(users/'diag.elf'),report.row(symbols),
                       report.row(users/'diag-admin-check'),report.row(users/'diag-admin-check.elf')])
        raw = log.event(build=build)
        wire = log.row(raw,sequence=7)
        record = log.n.history_record(wire,marker,build,7)
        self.medium_path.write_bytes(log.disk(raw,sequence=7)); self.medium_row=report.row(self.medium_path)
        storage = 'DIAG_STORAGE boot={boot} recovery=Empty log_sequence=7 log_damaged=false sectors=2048\n'
        writer = {'boot_id': '7', 'medium_id': 'ata-log-identity:17', 'command': boot_args, 'build':reader['build'],
                  'uart_commands': ['/bin/diag-admin-check history-write '+marker+' 96', 'exec /bin/linked'],
                  'exit_code': 33, 'expected_exit': 33, 'stdout': storage.format(boot=7)+wire}
        restart = {'boot_id': '8', 'medium_id': 'ata-log-identity:17', 'command': boot_args, 'build':reader['build'],
                   'uart_commands': ['/bin/diag-admin-check history-read '+marker+' 96', 'exec /bin/linked'],
                   'exit_code': 33, 'expected_exit': 33, 'stdout': storage.format(boot=8)+wire}
        self.proof = {'written': record, 'recovered': copy.deepcopy(record), 'reader_identity': reader,
                      'producer': 'diag-admin-check', 'drain_ticks': 96,
                      'writer': writer, 'restart': restart, 'medium': self.medium_row, 'writer_medium':self.medium_row}
        self.proof_receipt = {'schema': 'elara.diagnostics.normal-log-restart-proof.v1',
                              'source': self.source, 'observed_source': self.source, 'proof': self.proof}
        self.proof_path = self.directory / 'normal-proof.json'
        self.proof_path.write_text(json.dumps(self.proof_receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        self.proof_row = report.row(self.proof_path)
        # These fixtures isolate the network/log aggregation contract. The real
        # device verifier and its fail-closed gates have their own tests.
        self.device_path = self.directory / 'device-fixture.json'
        self.device_path.write_text('{}\n', encoding='utf-8')
        self.device_row = report.row(self.device_path)
        self.device_guard = patch.object(report, 'require_device_regression', return_value={})
        self.device_guard.start()
        self.addCleanup(self.device_guard.stop)
        self.admin_path = self.directory/'admin-fixture.json'
        self.admin_path.write_text('{}\n',encoding='utf-8')
        self.admin_row = report.row(self.admin_path)
        # Admin wire/CRC/restart gates have separate production-parser controls.
        self.admin_guard = patch.object(report,'require_admin_regression',return_value={})
        self.admin_guard.start();self.addCleanup(self.admin_guard.stop)
        self.health_path = self.directory/'health-fixture.json'
        self.health_path.write_text('{}\n',encoding='utf-8')
        self.health_row = report.row(self.health_path)
        self.health_guard = patch.object(report,'require_health_regression',return_value={})
        self.health_guard.start();self.addCleanup(self.health_guard.stop)
        self.artifacts = [self.network_row, self.proof_row, self.medium_row, self.device_row,self.admin_row,self.health_row]
        self.receipt = {'schema': 'elara.diagnostics.module-regression.v1', 'source': self.source,
            'observed_source': self.source, 'status': 'passed', 'unverified': [], 'artifacts': self.artifacts,
            'checks': {
                NETWORK: network,
                LOG: {'status': 'passed', 'source': self.source, 'observed_source': self.source,
                      'proof': self.proof, 'evidence': [self.proof_row['path'], self.medium_row['path']]},
                DEVICE: {'status': 'passed', 'proof': {}, 'evidence': [self.device_row['path']]},
                ADMIN: {'status': 'passed', 'proof': {}, 'evidence': [self.admin_row['path']]},
                HEALTH: {'status': 'passed', 'proof': {}, 'evidence': [self.health_row['path']]}},
            'capability_matrix': [
                {'capability': NETWORK, 'status': 'verified', 'evidence': [self.network_row['path']]},
                {'capability': LOG, 'status': 'verified',
                 'evidence': [self.proof_row['path'], self.medium_row['path']]},
                {'capability': DEVICE, 'status': 'verified', 'evidence': [self.device_row['path']]},
                {'capability': ADMIN, 'status': 'verified', 'evidence': [self.admin_row['path']]},
                {'capability': HEALTH, 'status': 'verified', 'evidence': [self.health_row['path']]}]}

    def tearDown(self):
        shutil.rmtree(self.directory)

    def issues(self, receipt):
        return report.check_receipt('module-regression', receipt, report.source(), {})

    def test_valid_source_bound_network_and_two_boot_log_proof(self):
        self.assertEqual(self.issues(self.receipt), [])

    def test_missing_required_capability_is_rejected(self):
        value = copy.deepcopy(self.receipt)
        value['capability_matrix'].pop()
        self.assertTrue(self.issues(value))

    def test_forged_pass_without_raw_commands_or_proof_is_rejected(self):
        value = copy.deepcopy(self.receipt)
        value['checks'][NETWORK] = {'status': 'passed', 'evidence': [self.network_row['path']]}
        value['checks'][LOG] = {'status': 'passed', 'evidence': [self.proof_row['path']]}
        self.assertTrue(self.issues(value))

    def test_stale_artifact_hash_is_rejected(self):
        value = copy.deepcopy(self.receipt)
        value['artifacts'][0]['sha256'] = '00' * 32
        self.assertTrue(self.issues(value))

    def test_network_command_and_output_must_match_designated_run(self):
        value = copy.deepcopy(self.receipt)
        value['checks'][NETWORK]['commands'][0]['command'] = ['echo', 'fake pass']
        self.assertTrue(self.issues(value))
        value = copy.deepcopy(self.receipt)
        value['checks'][NETWORK]['commands'][0]['stdout'] = 'test result: ok.\n'
        self.assertTrue(self.issues(value))

    def test_restart_must_recover_same_record_from_distinct_boots(self):
        value = copy.deepcopy(self.receipt)
        value['checks'][LOG]['proof']['restart']['boot_id'] = '7'
        self.assertTrue(self.issues(value))
        value = copy.deepcopy(self.receipt)
        value['checks'][LOG]['proof']['recovered']['sequence'] = 8
        self.assertTrue(self.issues(value))

    def test_changed_source_manifest_is_rejected(self):
        value = copy.deepcopy(self.receipt)
        value['observed_source'] = {'files': []}
        self.assertTrue(self.issues(value))

    def test_hardware_validator_rejection_cannot_be_hidden_by_passed_matrix(self):
        with patch.object(report, 'require_device_regression', side_effect=ValueError('missing real IRQ evidence')):
            self.assertTrue(any('real device IRQ/DMA regression failed:' in issue
                                for issue in self.issues(self.receipt)))

    def test_missing_hardware_proof_is_rejected_by_real_gate(self):
        self.device_guard.stop()
        self.assertTrue(any('real device IRQ/DMA regression failed:' in issue
                            for issue in self.issues(self.receipt)))

    def test_admin_validator_cannot_be_hidden_by_a_passed_matrix(self):
        with patch.object(report,'require_admin_regression',side_effect=ValueError('missing real clear reboot proof')):
            self.assertTrue(any('real target trace/history clear regression failed:' in issue for issue in self.issues(self.receipt)))
        self.admin_guard.stop()
        self.assertTrue(any('real target trace/history clear regression failed:' in issue for issue in self.issues(self.receipt)))

    def test_missing_idle_health_cannot_reuse_the_previous_four_item_matrix(self):
        value = copy.deepcopy(self.receipt)
        del value['checks'][HEALTH]
        value['capability_matrix'] = [row for row in value['capability_matrix'] if row['capability'] != HEALTH]
        self.assertTrue(self.issues(value))

    def test_idle_health_validator_cannot_be_hidden_by_a_passed_matrix(self):
        with patch.object(report,'require_health_regression',side_effect=ValueError('missing actual idle hardware age')):
            self.assertTrue(any('real idle device stall health regression failed:' in issue for issue in self.issues(self.receipt)))
        self.health_guard.stop()
        self.assertTrue(any('real idle device stall health regression failed:' in issue for issue in self.issues(self.receipt)))

    def test_normal_log_kernel_build_cannot_replace_actual_producer_identity(self):
        value=copy.deepcopy(self.receipt)
        value['checks'][LOG]['proof']['reader_identity']['build']='ff'*32
        self.assertTrue(any('normal-log original producer/raw proof verification:' in issue for issue in self.issues(value)))

if __name__ == '__main__':
    unittest.main(verbosity=2)
