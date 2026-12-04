"""Offline controls for the real crash acceptance state/environment contract.

Executes the production probe_run function with explicit synthetic process,
filesystem and capsule boundaries. These are script controls, never VM evidence.
"""
from __future__ import annotations
import ast
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import time
from types import SimpleNamespace
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'tools/diagnostics/crash_acceptance.py'


def transport_module():
    spec = importlib.util.spec_from_file_location('diagnostics_crash_transport',
        ROOT / 'tools/diagnostics/transport.py')
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def exercise(source, probe='storage-absent', reply=None, boot_check=None):
    memory, calls = {}, []

    class VirtualPath:
        def __init__(self, name):
            self.name = name

        def __truediv__(self, name):
            return VirtualPath(self.name + '/' + str(name))

        def read_bytes(self):
            return memory.get(self.name, b'')

        def write_bytes(self, value):
            memory[self.name] = value

        def read_text(self, **_kwargs):
            return memory.get(self.name, b'{}').decode('utf-8')

        def write_text(self, value, **_kwargs):
            self.write_bytes(value.encode('utf-8'))

    def run(name, **kwargs):
        calls.append(dict(name=name, **kwargs))
        if len(calls) == 1:
            if probe == 'storage-absent' and not kwargs.get('no_secondary', False):
                return dict(stdout='DIAG_CRASH_RESULT Persisted\n')
            reason = 'Unprepared' if probe == 'storage-absent' else 'Busy'
            return dict(build='42' * 32, stdout='DIAG_CRASH_RESULT SerialOnly attempted_bytes: 0 reason: '
                + reason + '\nDIAG_PROBE_RUNTIME_LOCK held=true\n')
        stdout = reply
        if stdout is None:
            state = 3 if kwargs.get('no_secondary', False) else 0
            stdout = f'crash_sequence=0 boot=0 state={state} bytes=0 \n'
        return dict(stdout=stdout + 'DIAG_STORAGE boot=8\n')

    def check(ok, message):
        if not ok:
            raise RuntimeError(message)

    context = dict(kind=4, register_mask=0, cr3=4096,
        availability=dict(cr3=True, vector=False, error_code=False))
    record = dict(sequence=0, boot=0 if probe == 'storage-absent' else 7,
        owner=0, flags=0, cpus=[dict(status='complete', context=context)] * 2)
    capsule = bytes(4096)
    globals_ = dict(
        a=SimpleNamespace(OUT=VirtualPath('synthetic'), run=run,
            save=lambda path, data: path.write_text(json.dumps(data)),
            a=SimpleNamespace(UART_COMMANDS=['exec /bin/linked'])),
        d=SimpleNamespace(recover_disk=lambda _data: dict(status='empty'),
            serial=lambda _data: capsule,
            decode=lambda _data, _kind: dict(decoded=record),
            symbolize=lambda *_args: dict(addresses=[]), import_json=lambda _data: capsule),
        time=SimpleNamespace(time_ns=lambda: 1),
        shutil=SimpleNamespace(copyfile=lambda src, dst: dst.write_bytes(src.read_bytes())),
        json=json, re=re, check=check, artifact=lambda path: dict(path=path.name),
        transport=transport_module(),
        verify_boot_event=boot_check or (lambda *_args: dict(status='verified', synthetic_boundary=True)))
    nodes = [item for item in ast.parse(source).body
        if isinstance(item, ast.FunctionDef) and item.name in ('restart_output', 'probe_run')]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), 'exec'), globals_)
    result = globals_['probe_run']('writer', probe, 'reader')
    return result, calls


class CrashAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding='utf-8')

    def test_absent_keeps_both_boots_without_secondary(self):
        result, calls = exercise(self.source)
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(call.get('no_secondary', False) for call in calls))
        self.assertEqual(calls[0]['commands'], [])
        self.assertEqual(calls[0]['expected'], 35)
        self.assertEqual(calls[1]['commands'],
            ['/bin/diag crash list', 'exec /bin/linked'])
        self.assertEqual(calls[0]['store'].name, calls[1]['store'].name)

    def test_busy_keeps_both_boots_attached_and_empty(self):
        result, calls = exercise(self.source, probe='storage-busy')
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(not call.get('no_secondary', False) for call in calls))

    def test_real_probe_cannot_skip_boot_business_gate(self):
        def reject(*_args):
            raise RuntimeError('designated Boot business gate')
        with self.assertRaisesRegex(RuntimeError, 'designated Boot business gate'):
            exercise(self.source, boot_check=reject)

    def test_removing_first_absent_environment_gate_fails(self):
        gate = "no_secondary=probe == 'storage-absent'"
        self.assertEqual(self.source.count(gate), 2)
        changed = self.source.replace(gate, 'no_secondary=False', 1)
        with self.assertRaisesRegex(RuntimeError, 'storage fallback was not explicit'):
            exercise(changed)

    def test_removing_restart_absent_environment_gate_fails(self):
        old = ("    reboot = a.run(reader, commands=commands, store=store,\n"
            "        no_secondary=probe == 'storage-absent')")
        self.assertEqual(self.source.count(old), 1)
        changed = self.source.replace(old,
            '    reboot = a.run(reader, commands=commands, store=store)', 1)
        with self.assertRaisesRegex(RuntimeError, 'unavailable persistent backend'):
            exercise(changed)

    def test_old_errno38_contract_is_rejected(self):
        old = "    check('diag error=' not in reboot['stdout'], 'Ring3 crash command failed')"
        self.assertEqual(self.source.count(old), 1)
        changed = self.source.replace(old,
            "    check('diag error=38' in reboot['stdout'], 'old errno38 contract')", 1)
        with self.assertRaisesRegex(RuntimeError, 'old errno38 contract'):
            exercise(changed)

    def test_absent_requires_exact_unavailable_identity(self):
        for reply in (
            'crash_sequence=0 boot=0 state=0 bytes=0\n',
            'crash_sequence=1 boot=0 state=3 bytes=0\n',
            'crash_sequence=0 boot=1 state=3 bytes=0\n',
            'crash_sequence=0 boot=0 state=1 bytes=4096\n',
        ):
            with self.subTest(reply=reply):
                with self.assertRaisesRegex(RuntimeError, 'unavailable persistent backend'):
                    exercise(self.source, reply=reply)

    def test_absent_rejects_duplicate_missing_or_failed_readback(self):
        for reply, message in (
            ('crash_sequence=0 boot=0 state=3 bytes=0\n' * 2, 'response count differs'),
            ('', 'response count differs'),
            ('diag error=38\ncrash_sequence=0 boot=0 state=3 bytes=0\n', 'command failed'),
        ):
            with self.subTest(reply=reply):
                with self.assertRaisesRegex(RuntimeError, message):
                    exercise(self.source, reply=reply)

    def test_busy_is_neither_absent_nor_committed(self):
        for reply in (
            'crash_sequence=0 boot=0 state=3 bytes=0\n',
            'crash_sequence=1 boot=7 state=1 bytes=4096\n',
        ):
            with self.subTest(reply=reply):
                with self.assertRaisesRegex(RuntimeError, 'fabricated a commit'):
                    exercise(self.source, probe='storage-busy', reply=reply)


class CrashTransportTests(unittest.TestCase):
    """Only complete source-bound Shell frames may interrupt restart evidence."""
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding='utf-8')
        cls.raw = bytes(range(256)) * 16

    def functions(self, source=None, helper=None):
        def check(ok, message):
            if not ok:
                raise RuntimeError(message)
        namespace = dict(re=re, check=check, transport=helper or transport_module())
        nodes = [item for item in ast.parse(source or self.source).body
            if isinstance(item, ast.FunctionDef) and item.name in
            ('restart_output', 'ring3_exports', 'verify_restart_transport')]
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), 'exec'), namespace)
        return namespace

    def rows(self):
        return ['crash_offset=' + str(at) + ' hex=' + self.raw[at:at + 256].hex()
            for at in range(0, 4096, 256)]

    def capture(self, row=None):
        rows = self.rows()
        if row is not None:
            rows[0] = row
        return 'shell>\n' + '\n'.join(rows) + '\nshell>\n' + '\n'.join(self.rows()) + '\n'

    def test_every_multifield_or_hex_boundary_recovers_exact_bytes_and_trace(self):
        api = self.functions()
        first = self.rows()[0]
        for at in (1, 6, 13, 14, 18, 19, 20, 100, 276, len(first)):
            raw = self.capture(first[:at] + 'foreground=57\n' + first[at:])
            before = raw.encode('utf-8')
            derived, trace = api['restart_output'](raw)
            self.assertEqual(api['ring3_exports'](raw), [self.raw, self.raw])
            self.assertEqual(derived, self.capture())
            self.assertEqual(len(trace), 1)
            self.assertEqual(trace[0]['pid'], 57)
            self.assertEqual(trace[0]['binding'], 'shell-command-group-only')
            self.assertEqual(before[trace[0]['byte_offset']:][:trace[0]['byte_length']],
                b'foreground=57\n')
            self.assertEqual(raw.encode('utf-8'), before)

    def test_separate_commands_admit_one_frame_each_without_subject_pid_claim(self):
        api = self.functions()
        rows = self.rows()
        raw = ('shell>\n' + rows[0][:20] + 'foreground=57\n' + rows[0][20:] + '\n'
            + '\n'.join(rows[1:]) + '\nshell>\n' + rows[0][:30]
            + 'foreground=93\n' + rows[0][30:] + '\n' + '\n'.join(rows[1:]) + '\n')
        _, trace = api['restart_output'](raw)
        self.assertEqual([item['pid'] for item in trace], [57, 93])
        self.assertEqual([item['window'] for item in trace], [1, 2])
        self.assertTrue(all(item['binding'] == 'shell-command-group-only' for item in trace))
        self.assertEqual(api['ring3_exports'](raw), [self.raw, self.raw])

    def test_duplicate_control_noise_truncation_offsets_and_extra_blocks_fail(self):
        api = self.functions()
        first = self.rows()[0]
        for frame in ('foreground=0\n', 'foreground=01\n', 'foreground=57',
                      'untrusted=57\n', 'foreground=57\nforeground=93\n'):
            with self.subTest(frame=frame), self.assertRaises((RuntimeError, ValueError)):
                api['ring3_exports'](self.capture(first[:100] + frame + first[100:]))
        for raw in (self.capture().replace('crash_offset=256 ', 'crash_offset=0 ', 1),
                    self.capture() + first + '\n', self.capture().replace(first + '\n', '', 1)):
            with self.subTest(raw=raw[:80]), self.assertRaises(RuntimeError):
                api['ring3_exports'](raw)
        interrupted = self.capture(first[:100] + 'foreground=57\n' + first[100:])
        with self.assertRaises(ValueError):
            api['ring3_exports'](interrupted.replace('shell>\n', 'shell>\nforeground=93\n', 1))

    def test_list_reconstruction_and_disabled_transport_control(self):
        api = self.functions()
        row = 'crash_sequence=0 boot=0 state=3 bytes=0 '
        raw = 'shell>\n' + row[:20] + 'foreground=57\n' + row[20:] + '\n'
        result, _ = exercise(self.source, reply=raw)
        self.assertEqual(result['restart_transport'][0]['label'], 'crash-list')
        helper = SimpleNamespace(demultiplex_foreground=lambda stdout, _patterns: (stdout, []))
        disabled = self.functions(helper=helper)
        first = self.rows()[0]
        capture = self.capture(first[:100] + 'foreground=57\n' + first[100:])
        self.assertEqual(api['ring3_exports'](capture), [self.raw, self.raw])
        with self.assertRaisesRegex(RuntimeError, 'sixteen complete blocks'):
            disabled['ring3_exports'](capture)

    def test_final_review_recomputes_raw_trace_and_full_capsule(self):
        api = self.functions()
        first = self.rows()[0]
        raw = self.capture(first[:100] + 'foreground=57\n' + first[100:])
        _, trace = api['restart_output'](raw)
        stage = dict(probe='panic', restart=dict(stdout=raw), restart_transport=trace)
        self.assertEqual(api['verify_restart_transport'](stage, self.raw), trace)
        for field, replacement in (('byte_offset', 0), ('pid', 58),
                                   ('binding', 'same-self-pid'), ('window', 9)):
            changed = json.loads(json.dumps(stage))
            changed['restart_transport'][0][field] = replacement
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, 'recorded trace'):
                api['verify_restart_transport'](changed, self.raw)
        with self.assertRaisesRegex(RuntimeError, 'differs from capsule'):
            api['verify_restart_transport'](stage, bytes(4096))
        disabled = self.functions(helper=SimpleNamespace(
            demultiplex_foreground=lambda stdout, _patterns: (stdout, [])))
        with self.assertRaisesRegex(RuntimeError, 'recorded trace'):
            disabled['verify_restart_transport'](stage, self.raw)


def boot_validator():
    spec = importlib.util.spec_from_file_location('diagnostics_boot_acceptance',
        ROOT / 'tools/diagnostics/boot_acceptance.py')
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class BootWireTests(unittest.TestCase):
    """Synthetic raw formats exercise business checks; never VM evidence."""
    @classmethod
    def setUpClass(cls):
        cls.validator = boot_validator()

    def capsule(self, boot=7):
        raw = bytearray(4096)
        raw[:8] = b'ELCRSH01'
        for offset, value in [(8, 1), (16, 4096), (24, 1), (32, boot), (56, 1)]:
            struct.pack_into('<Q', raw, offset, value)
        raw[64:96] = bytes.fromhex('42' * 32)
        event = bytearray(256)
        event[:4] = b'ELDE'
        struct.pack_into('<HHHBBI', event, 4, 1, 256, 1, 2, 0, 1)
        struct.pack_into('<I', event, 20, 64 | (32 if boot else 0))
        for offset, value in [(24, boot), (40, 1), (48, 1), (112, 25516),
                              (120, 128), (128, 4096), (136, boot)]:
            struct.pack_into('<Q', event, offset, value)
        event[208:240] = raw[64:96]
        raw[1536:1792] = event
        return self.checksums(raw)

    def checksums(self, raw, inner=True):
        raw = bytearray(raw)
        if inner:
            for index in range(struct.unpack_from('<Q', raw, 56)[0]):
                at = 1536 + index * 256
                struct.pack_into('<I', raw, at + 252, self.validator.d.crc32c(raw[at:at + 252]))
        struct.pack_into('<I', raw, 4092, zlib.crc32(raw[:4092]))
        return bytes(raw)

    def test_original_boot_metadata_is_crc_checked_and_roundtrips(self):
        for boot in [0, 7]:
            proof = self.validator.verify_boot_event(self.capsule(boot), '42' * 32)
            self.assertEqual(proof['status'], 'verified')
            self.assertEqual(proof['event']['boot'], boot)
            self.assertEqual(proof['event']['clock'], dict(domain=0, ticks=0, flags=0))
            self.assertEqual(proof['availability']['task'], 'unavailable-at-initialization')
            self.assertEqual(json.loads(json.dumps(proof)), proof)

    def test_missing_or_duplicated_boot_cannot_pass(self):
        for count in [0, 2]:
            raw = bytearray(self.capsule())
            struct.pack_into('<Q', raw, 56, count)
            if count == 0:
                raw[1536:1792] = bytes(256)
            else:
                raw[1792:2048] = raw[1536:1792]
            with self.subTest(count=count), self.assertRaisesRegex(RuntimeError, 'Boot event missing or duplicated'):
                self.validator.verify_boot_event(self.checksums(raw), '42' * 32)

    def test_inner_crc_failure_survives_a_valid_outer_checksum(self):
        raw = bytearray(self.capsule())
        raw[1536 + 112] ^= 1
        with self.assertRaisesRegex(self.validator.d.DecodeError, 'event checksum'):
            self.validator.verify_boot_event(self.checksums(raw, inner=False), '42' * 32)

    def test_rechecksummed_wrong_build_or_availability_is_rejected(self):
        for change in ['build', 'boot', 'boot-flags', 'clock', 'task', 'publication', 'resources', 'producer']:
            raw = bytearray(self.capsule())
            if change == 'build': raw[1536 + 208:1536 + 240] = bytes.fromhex('43' * 32)
            elif change == 'boot': struct.pack_into('<Q', raw, 1536 + 24, 8)
            elif change == 'boot-flags': struct.pack_into('<I', raw, 1536 + 20, 64)
            elif change == 'clock':
                struct.pack_into('<QQ', raw, 1536 + 56, 1, 99)
                struct.pack_into('<H', raw, 1536 + 104, 1)
            elif change == 'task': struct.pack_into('<Q', raw, 1536 + 88, 1)
            elif change == 'publication': struct.pack_into('<Q', raw, 1536 + 40, 0)
            elif change == 'resources': struct.pack_into('<Q', raw, 1536 + 120, 129)
            else: struct.pack_into('<I', raw, 1536 + 12, 2)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.validator.verify_boot_event(self.checksums(raw), '42' * 32)
        with self.assertRaisesRegex(RuntimeError, 'capsule build identity differs'):
            self.validator.verify_boot_event(self.capsule(), '43' * 32)


class FatalBootSelectionTests(unittest.TestCase):
    """Compile the actual collector against the real no_std Recorder."""
    @classmethod
    def setUpClass(cls):
        cls.output = ROOT / 'target/diagnostics' / ('boot-selection-' + str(time.time_ns()))
        cls.output.mkdir(parents=True)
        source = (ROOT / 'src/user_runtime/baremetal/diagnostics.rs').read_text(encoding='utf-8')
        start, end = source.index('fn collect_events('), source.index('pub fn fatal(')
        cls.collector = source[start:end]
        cls.library = cls.output / 'libdiagnostics_boot_core.rlib'
        cls.command(['rustc', '--edition', '2021', '--crate-type', 'rlib', '--crate-name',
            'diagnostics_boot_core', '-D', 'warnings', str(ROOT / 'src/diagnostics/harness.rs'),
            '-o', str(cls.library)])

    @staticmethod
    def command(argv, expected=0):
        run = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace')
        if run.returncode != expected:
            raise AssertionError(str(argv) + '\n' + run.stdout + run.stderr)
        return run.stdout + run.stderr

    def compile(self, name, collector):
        path = self.output / (name + '.rs')
        path.write_text('extern crate diagnostics_boot_core;\n'
            'use diagnostics_boot_core::diagnostics::{self as d, crash::CrashRecord, Cursor, Event, Kind, Read};\n'
            + collector + '\ninclude!(' + json.dumps(str(ROOT / 'tests/diagnostics/crash_boot.rs')) + ');\n', encoding='utf-8')
        binary = self.output / (name + '.exe')
        self.command(['rustc', '--edition', '2021', '-D', 'warnings', '--test', str(path),
            '--extern', 'diagnostics_boot_core=' + str(self.library), '-o', str(binary)])
        return binary

    def test_real_recorder_boot_retention_and_overwrite_boundaries(self):
        binary = self.compile('positive', self.collector)
        output = self.command([str(binary), '--test-threads=1', '--nocapture'])
        self.assertIn('6 passed; 0 failed', output)

    def test_removing_original_boot_selection_fails_designated_assertion(self):
        needle = 'if event.kind == Kind::Boot {'
        self.assertEqual(self.collector.count(needle), 1)
        binary = self.compile('without-boot', self.collector.replace(needle, 'if false {', 1))
        output = self.command([str(binary), '--exact',
            'tests::retained_boot_keeps_original_bytes_and_each_cpu_share', '--nocapture'], expected=101)
        self.assertIn('original Boot must survive the fatal capsule selection', output)
        self.assertIn('0 passed; 1 failed', output)


if __name__ == '__main__':
    unittest.main()

