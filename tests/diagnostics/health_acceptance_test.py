"""Health-proof parser rejection controls. Synthetic artifacts are never VM evidence."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import struct
import time
import unittest
from unittest import mock
import zlib

ROOT = Path(__file__).resolve().parents[2]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


h = module('diagnostics_health_tested', ROOT / 'tools/diagnostics/health_acceptance.py')
fixture = module('diagnostics_health_fixture', ROOT / 'tests/diagnostics/device_regression_test.py')
log_fixture = module('diagnostics_health_log_fixture', ROOT / 'tests/diagnostics/normal_log_test.py')
ALERT = 'DIAG_HEALTH_STALLED domain=7 tick=103 oldest=0 pending=2 flags=8 idle=true log_confirmed_delta=512'
COMPLETE = ('DIAG_HEALTH_PROBE_OK published=2 completed=2'
            ' retained_after_alert=true resources_reclaimed=true')
SYNTHETIC = 'SYNTHETIC PARSER FIXTURE; NEVER HARDWARE EVIDENCE'


def make_fixture(root):
    with mock.patch.object(fixture.d, 'CPUS', ('max',)):
        proof, directory = fixture.make_fixture(root)
    media = [directory / name for name in
             ('diagnostics-initial.raw', 'diagnostics-first.raw', 'diagnostics.raw')]
    media[0].write_bytes(bytes(h.DIAGNOSTIC_BYTES))
    first = log_fixture.disk(log_fixture.event(boot=1), sequence=1)
    struct.pack_into('<Q', first, 64*512+32, 1)
    struct.pack_into('<I', first, 64*512+508, zlib.crc32(first[64*512:65*512-4]))
    def boot_header(generation):
        sector = bytearray(512); sector[:8] = b'ELDBOOT1'
        struct.pack_into('<QQQ', sector, 8, 1, 17, generation)
        struct.pack_into('<I', sector, 508, zlib.crc32(sector[:508]))
        return sector
    first[:512] = boot_header(1)
    media[1].write_bytes(first)
    final = bytearray(first)
    additional = log_fixture.disk(log_fixture.event(boot=2), sequence=2)
    final[65*512:66*512] = additional[65*512:66*512]
    struct.pack_into('<Q', final, 65*512+32, 2)
    struct.pack_into('<I', final, 65*512+508, zlib.crc32(final[65*512:66*512-4]))
    final[512:1024] = boot_header(2)
    media[2].write_bytes(final)
    commands = []
    for item in proof['commands']:
        path = root / item['path']
        entry = json.loads(path.read_text(encoding='utf-8'))
        result = entry['result']
        if entry['kind'] == 'build' and '--features' in result['command']:
            at = result['command'].index('--features')
            result['command'][at+1] = ','.join(h.FEATURES)
        if entry['kind'] == 'vm':
            result['command'] += ['-drive',
                f'file={media[2]},format=raw,if=none,id=diag,cache=writeback',
                '-device', h.DIAGNOSTIC_DEVICE]
            result['stdout'] = result['stdout'].replace('DEVICE_ASYNC_SUBMITTED 2\n',
                'DEVICE_ASYNC_SUBMITTED 2\n' + ALERT + '\n').replace(
                'DEVICE_ASYNC_COMPLETED 2 irq=2\n', 'DEVICE_ASYNC_COMPLETED 2 irq=2\n' + COMPLETE + '\n')
            boot = 1 if entry['phase'] == 'result' else 2
            result['stdout'] += (f'DIAG_STORAGE boot={boot} recovery=Empty log_sequence={boot-1}'
                                 ' log_damaged=false sectors=2048\n')
        fixture.write_json(path, entry)
        commands.append(entry)
    build_path = root / proof['build']['path']
    build = json.loads(build_path.read_text(encoding='utf-8'))
    build['features'] = h.FEATURES
    for phase in ('build', 'clippy'):
        build[phase] = next(entry['result'] for entry in commands if entry['kind'] == 'build'
            and entry['result']['command'][:2] == ['cargo', phase]
            and '--features' in entry['result']['command'])
    fixture.write_json(build_path, build)
    retained_path = root / proof['modes'][0]['receipt']['path']
    retained = json.loads(retained_path.read_text(encoding='utf-8'))
    for entry in commands:
        if entry['kind'] == 'vm':
            retained[entry['phase']] = entry['result']
    fixture.write_json(retained_path, retained)
    proof.update(schema=h.SCHEMA, scope=h.SCOPE, features=h.FEATURES, cpus=h.CPUS,
                 health=[h.health_rows(retained[phase]['stdout']) for phase in ('result', 'reboot')],
                 diagnostic_media=[h.d.row(path, root) for path in media])
    proof['artifacts'] += proof['diagnostic_media']

    def refresh(value):
        if isinstance(value, dict):
            if set(value) == {'path', 'bytes', 'sha256'} and not Path(value['path']).is_absolute():
                value.update(h.d.row(root / value['path'], root))
            else:
                for child in value.values():
                    refresh(child)
        elif isinstance(value, list):
            for child in value:
                refresh(child)
    refresh(proof)
    return proof, directory


class HealthRowsTests(unittest.TestCase):
    def output(self):
        return '\n'.join((SYNTHETIC, 'DEVICE_ASYNC_SUBMITTED 2', ALERT,
                         'DEVICE_ASYNC_COMPLETED 2 irq=3', COMPLETE))

    def test_real_age_pending_and_order_are_recomputed_from_full_rows(self):
        parsed = h.health_rows(self.output())
        self.assertEqual((parsed['domain'], parsed['age'], parsed['pending'], parsed['flags']), (7, 103, 2, 8))

    def test_age_and_domain_cannot_be_unavailable_reversed_or_too_short(self):
        for old, new in [('domain=7', 'domain=0'), ('tick=103', 'tick=99'),
                         ('oldest=0', 'oldest=104'), ('oldest=0', 'oldest=4')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                h.health_rows(self.output().replace(old, new))

    def test_queue_threshold_or_unrelated_flags_cannot_impersonate_stall(self):
        for old, new in [('pending=2', 'pending=0'), ('pending=2', 'pending=8'),
                         ('pending=2', 'pending=3'), ('flags=8', 'flags=1'),
                         ('flags=8', 'flags=24'), ('idle=true', 'idle=false')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                h.health_rows(self.output().replace(old, new))

    def test_integer_overflow_noncanonical_values_and_extra_fields_fail(self):
        for old, new in [('tick=103', 'tick=18446744073709551616'),
                         ('tick=103', 'tick=0103'), ('tick=103', 'tick=-1'),
                         ('idle=true', 'idle=true extra=true')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                h.health_rows(self.output().replace(old, new))

    def test_live_confirmed_log_progress_cannot_be_zero_or_partial_sector(self):
        for value in ('0', '1', '513', '18446744073709551616'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                h.health_rows(self.output().replace('log_confirmed_delta=512', 'log_confirmed_delta='+value))

    def test_dropped_duplicate_truncated_and_out_of_order_rows_fail(self):
        for output in [self.output().replace(ALERT, ''), self.output() + '\n' + ALERT,
                       self.output().replace(COMPLETE, COMPLETE[:-1]),
                       self.output().replace(ALERT, 'SWAP').replace(COMPLETE, ALERT).replace('SWAP', COMPLETE),
                       ALERT + '\n' + self.output().replace(ALERT, '')]:
            with self.subTest(output=output), self.assertRaises(ValueError):
                h.health_rows(output)

    def test_real_irq_and_exact_request_ownership_reclamation_are_required(self):
        for old, new in [('irq=3', 'irq=0'), ('completed=2', 'completed=1'),
                         ('published=2', 'published=1'), ('retained_after_alert=true', 'retained_after_alert=false'),
                         ('resources_reclaimed=true', 'resources_reclaimed=false')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                h.health_rows(self.output().replace(old, new))


class HealthProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / ('health-parser-test-' + str(time.time_ns()))
        cls.proof, cls.directory = make_fixture(cls.root)

    def check(self, value):
        return h.verify(value, root=self.root, expected_source=self.proof['source'])

    def test_full_synthetic_proof_is_read_only_and_executes_nothing(self):
        before = {str(path): path.stat().st_mtime_ns for path in self.directory.rglob('*') if path.is_file()}
        with mock.patch.object(subprocess, 'run', side_effect=AssertionError('read-only verifier executed a command')):
            result = self.check(self.proof)
        self.assertEqual(result['vm_starts'], 2)
        self.assertEqual(result['scenarios_per_boot'], 20)
        self.assertEqual(before, {str(path): path.stat().st_mtime_ns for path in self.directory.rglob('*') if path.is_file()})

    def test_incomplete_schema_scope_feature_and_cpu_rejected(self):
        for key, value in [('status', 'incomplete'), ('schema', h.d.SCHEMA), ('scope', h.d.SCOPE),
                           ('features', ['device-async']), ('cpus', ['max', 'qemu64']),
                           ('unverified', ['not tested'])]:
            proof = copy.deepcopy(self.proof); proof[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(proof)

    def test_current_full_source_and_observed_source_cannot_be_rebound(self):
        for key in ('source', 'observed_source'):
            proof = copy.deepcopy(self.proof); proof[key] = dict(files=[])
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(proof)
        with self.assertRaises(ValueError):
            h.verify(self.proof, root=self.root, expected_source=dict(files=[]))

    def test_summary_is_not_a_substitute_for_original_stdout(self):
        proof = copy.deepcopy(self.proof); proof['health'][0]['age'] += 1
        with self.assertRaisesRegex(ValueError, 'summary differs'):
            self.check(proof)

    def test_artifact_byte_hash_path_and_recursive_inventory_required(self):
        for field, value in [('sha256', '00'*32), ('bytes', 0), ('path', '../escape')]:
            proof = copy.deepcopy(self.proof); proof['artifacts'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(proof)
        proof = copy.deepcopy(self.proof); proof['artifacts'] = proof['artifacts'][1:]
        with self.assertRaises(ValueError):
            self.check(proof)

    def test_missing_reordered_duplicate_and_extra_raw_commands_rejected(self):
        for mutate in [lambda a:a.pop(), lambda a:a.reverse(), lambda a:a.append(a[0])]:
            proof = copy.deepcopy(self.proof); mutate(proof['commands'])
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                self.check(proof)

    def test_boot_proof_must_retain_exact_original_hardware_and_shell_gates(self):
        scenarios, uart = h.d.original_gates(self.root)
        retained = h.d.load_row(self.proof['modes'][0]['receipt'], self.root)
        result = retained['result']
        for original, changed in [('DEVICE_ASYNC_SUBMITTED 2', 'DEVICE_ASYNC_SUBMITTED 1'),
                                  ('irq=2', 'irq=0'), ('USER_ACCEPTANCE_OK', ''),
                                  ('PASS ' + scenarios[0], ''), ('pipeline-ok', '')]:
            value = copy.deepcopy(result); value['stdout'] = value['stdout'].replace(original, changed)
            with self.subTest(original=original), self.assertRaises(ValueError):
                h.check_health_boot(value, False, scenarios, uart,
                    self.root / self.proof['kernel']['path'], h.d.existing_tools(self.root)['QEMU'],
                    self.root / self.proof['diagnostic_media'][2]['path'])

    def test_secondary_command_requires_exact_serial_bus_and_exclusive_disk(self):
        scenarios, uart = h.d.original_gates(self.root)
        result = h.d.load_row(self.proof['modes'][0]['receipt'], self.root)['result']
        kernel = self.root / self.proof['kernel']['path']
        disk = self.root / self.proof['diagnostic_media'][2]['path']
        for old, new in [('serial=ELARA-DIAG-01', 'serial=ELARA-DIAG-02'),
                         ('bus=ide.1', 'bus=ide.0'), ('unit=0', 'unit=1'),
                         ('if=none,id=diag', 'if=ide,index=2'),
                         (str(disk), str(kernel.parent/'swap.raw'))]:
            value = copy.deepcopy(result)
            value['command'] = [arg.replace(old, new) for arg in value['command']]
            with self.subTest(new=new), self.assertRaises(ValueError):
                h.check_health_boot(value, False, scenarios, uart, kernel,
                                    h.d.existing_tools(self.root)['QEMU'], disk)
        value = copy.deepcopy(result); value['command'] += ['-drive', 'file=foreign.raw,if=ide']
        with self.assertRaises(ValueError):
            h.check_health_boot(value, False, scenarios, uart, kernel,
                                h.d.existing_tools(self.root)['QEMU'], disk)
        with self.assertRaises(ValueError):
            h.d.check_boot(result, 'max', False, scenarios, uart, kernel,
                           h.d.existing_tools(self.root)['QEMU'])

    def test_secondary_initial_snapshot_inventory_and_raw_crc_required(self):
        proof = copy.deepcopy(self.proof); proof['diagnostic_media'].pop()
        with self.assertRaises(ValueError):
            self.check(proof)
        proof = copy.deepcopy(self.proof)
        proof['artifacts'] = [row for row in proof['artifacts'] if row != proof['diagnostic_media'][1]]
        with self.assertRaises(ValueError):
            self.check(proof)
        disk = self.root / self.proof['diagnostic_media'][1]['path']
        output = h.d.load_row(self.proof['modes'][0]['receipt'], self.root)['result']['stdout']
        original = disk.read_bytes()
        try:
            corrupted = bytearray(original); corrupted[508] ^= 1; disk.write_bytes(corrupted)
            with self.assertRaises(ValueError):
                h.diagnostic_storage(disk, output, 1)
        finally:
            disk.write_bytes(original)

    def test_secondary_current_boot_and_backend_availability_are_required(self):
        disk = self.root / self.proof['diagnostic_media'][1]['path']
        output = h.d.load_row(self.proof['modes'][0]['receipt'], self.root)['result']['stdout']
        for old, new in [('boot=1 recovery=', 'boot=2 recovery='),
                         ('log_damaged=false', 'log_damaged=true'),
                         ('sectors=2048', 'sectors=192')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                h.diagnostic_storage(disk, output.replace(old, new), 1)
        with self.assertRaises(ValueError):
            h.diagnostic_storage(disk, output+'DIAG_STORAGE Unavailable reason=Identify\n', 1)

    def test_strict_compile_lint_features_and_actual_exit_are_required(self):
        build = h.d.load_row(self.proof['build'], self.root)
        manifest = self.root / 'src/user_runtime/baremetal/Cargo.toml'
        for phase in ('build', 'clippy'):
            original = build[phase]
            for flag in ('--offline', '--locked', '--release'):
                value = copy.deepcopy(original); value['command'].remove(flag)
                with self.subTest(phase=phase, flag=flag), self.assertRaises(ValueError):
                    h.d.strict_cargo(value, phase, manifest, h.FEATURES)
            value = copy.deepcopy(original); value['exit_code'] = 1
            with self.assertRaises(ValueError):
                h.d.strict_cargo(value, phase, manifest, h.FEATURES)
        value = copy.deepcopy(build['clippy']); value['command'][-1] = 'unused'
        with self.assertRaises(ValueError):
            h.d.strict_cargo(value, 'clippy', manifest, h.FEATURES)


if __name__ == '__main__':
    unittest.main(verbosity=2)
