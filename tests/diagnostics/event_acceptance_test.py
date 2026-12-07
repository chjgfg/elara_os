"""Synthetic event-parser and compiled production-gate counterexamples."""
from pathlib import Path
import copy
import importlib.util
import json
import re
import struct
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('tested_event_acceptance', ROOT / 'tools/diagnostics/event_acceptance.py')
e = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e)
SELF = dict(namespace=9, slot=3, generation=4, pid=51, tid=61)


def put(data, offset, value, kind='Q'):
    struct.pack_into('<' + kind, data, offset, value)


def crc(data):
    put(data, 252, e.d.crc32c(data[:252]), 'I')
    return bytes(data)


def elf():
    data = bytearray(1024)
    data[:6] = b'\x7fELF\x02\x01'
    put(data, 18, 62, 'H')
    put(data, 32, 64)
    put(data, 40, 512)
    struct.pack_into('<HHHH', data, 54, 56, 1, 64, 3)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 256, 256, 4096)
    struct.pack_into('<IIQQQQIIQQ', data, 576, 0, 2, 0, 0, 768, 24, 2, 0, 0, 24)
    struct.pack_into('<IIQQQQIIQQ', data, 640, 0, 3, 0, 0, 800, 32, 0, 0, 0, 0)
    struct.pack_into('<IBBHQQ', data, 768, 1, 2, 0, 1, 0x1100, 2)
    data[800:818] = b'\0production_fault\0'
    return bytes(data)


def runtime():
    data = bytearray(elf()[:256])
    put(data, 40, 0)
    struct.pack_into('<HHH', data, 58, 0, 0, 0)
    return bytes(data)


def control(values):
    data = bytearray(256)
    data[:8] = b'ELDS0001'
    for index, value in enumerate(values):
        put(data, 8 + index * 8, value)
    return crc(data)


def snapshot(identity=SELF):
    return control([9, 1, identity['namespace'], identity['slot'], identity['generation'], identity['pid'], identity['tid']])


def event(kind):
    identity = dict(SELF, pid=100 + kind, tid=200 + kind, slot=5) if kind in (2, 5) else SELF
    values = {2: [51, 0, 0, 0], 3: [0, 61, 0, 0], 4: [51, 0, 0, 0],
              5: [0x40001100, 0x40001100, 0, 4096], 6: [0x40010000, 0, 0, 0], 7: [1, 0, 0, 0],
              8: [32, 0, 1, 0], 9: [0, 0, 0, 0], 10: [4, 0, 0, 0], 11: [7, 0, 0, 0], 12: [0, 0, 0, 0]}[kind]
    data = bytearray(256)
    data[:4] = b'ELDE'
    struct.pack_into('<HHH', data, 4, 1, 256, kind)
    data[10], data[11] = (4 if kind == 5 else 3 if kind == 11 else 2), (1 if kind == 12 else 0)
    put(data, 12, e.EXPECTED_IDS[kind], 'I')
    put(data, 16, 0 if kind in (5, 8) else 1, 'H')
    put(data, 20, 96 if kind == 8 else 113 if kind == 5 else 97, 'I')
    for offset, value in [(24, 7), (32, 100 + kind), (40, 1), (48, kind),
                          (56, 0 if kind == 5 else 256 if kind == 8 else 9), (64, 0 if kind == 5 else 1000)]:
        put(data, offset, value)
    if kind != 8:
        for offset, value in [(72, identity['namespace']), (80, identity['slot']), (84, identity['generation']),
                              (88, identity['pid']), (96, identity['tid'])]:
            put(data, offset, value, 'I' if offset in (80, 84) else 'Q')
    put(data, 104, 0 if kind == 5 else 1 if kind == 8 else 3, 'H')
    for index, value in enumerate(values):
        put(data, 112 + index * 8, value)
    if kind == 12:
        put(data, 106, 17, 'H')
        data[144:161] = b'production-events'
    data[208:240] = bytes.fromhex('42' * 32 if kind == 8 else e.sha(runtime()))
    return crc(data), identity


def stats(metric, count=None, cpu=0):
    count = (3 if metric == 3 else 7) if count is None else count
    values = [7, metric, 0x200 + cpu, count, count * 2, 2 if count else 0, 2 if count else 0, 0, 0]
    values += [0, count] + [0] * 14 + [cpu, 0, 0, 0, 1 << 17]
    return control(values)


def fixture():
    rows = ['production_self_pid=51 self_tid=61 self_hex=' + snapshot().hex()]
    value = {2: 51, 3: 0, 4: 51, 5: 0, 6: 0x40010000, 7: 1, 8: 0, 9: 0, 10: 4, 11: 7, 12: 0}
    result = {2: 23, 3: 0, 4: 51, 5: 0x100000006, 6: 0x40010000, 7: 1, 8: 0, 9: 0, 10: 1, 11: 2**64 - 13, 12: 17}
    for kind in e.KIND_NAMES:
        raw, identity = event(kind)
        rows.append('production_kind=' + str(kind) + ' coverage_hex=' + raw.hex() + ' subject_hex=' + snapshot(identity).hex()
                    + ' session=' + str(100 + kind) + ' expected_id=' + str(e.EXPECTED_IDS[kind])
                    + ' expected_value=' + str(value[kind]) + ' workload_result=' + str(result[kind]))
    rows += ['production_syscall_cpus=3 parent=1 child=2 bound=64']
    rows += ['production_metric=' + str(metric) + ' cpu=' + str(cpu) + ' stats_hex=' + stats(metric, cpu=cpu).hex()
             for cpu in (0, 1) for metric in (3, 2, 12)]
    return '\n'.join(rows + [e.MARKER]) + '\n'


def mutate_event(output, kind, offset, value, wire_kind='Q', recompute=True):
    original, _ = event(kind)
    raw = bytearray(original)
    put(raw, offset, value, wire_kind)
    return output.replace('coverage_hex=' + original.hex(), 'coverage_hex=' + (crc(raw) if recompute else bytes(raw)).hex())


def function(source, name):
    found = re.search(r'(?m)^.*\b' + re.escape(name) + r'\([^;\n]*\)\s*\{', source)
    if not found:
        raise AssertionError('production function not found: ' + name)
    start, cursor, depth = found.start(), found.end(), 1
    while depth:
        depth += (source[cursor] == '{') - (source[cursor] == '}')
        cursor += 1
    return source[start:cursor]


class TransportTests(unittest.TestCase):
    def test_every_evidence_row_character_boundary_uses_the_original_full_grammar(self):
        boundaries = 0
        for line in fixture().splitlines():
            for offset in range(1, len(line) + 1):
                raw = line[:offset] + 'foreground=51\n' + line[offset:] + '\n'
                normalized, trace = e.transport.demultiplex_foreground(raw, e.TRANSPORT_ROWS)
                self.assertEqual(normalized, line + '\n')
                self.assertEqual(len(trace), 1)
                self.assertEqual(trace[0]['byte_offset'], offset)
                self.assertEqual(trace[0]['row'], line)
                self.assertEqual(trace[0]['binding'], 'shell-command-group-only')
                boundaries += 1
        print('TRANSPORT_ALL_ROW_BOUNDARIES_OK rows=20 boundaries=' + str(boundaries), flush=True)

    def test_complete_control_lines_and_unknown_noise_are_never_globally_removed(self):
        line = fixture().splitlines()[0]
        for raw in ['foreground=51\n' + line + '\n', 'unrelatedforeground=51\nnoise\n',
                    line[:7] + 'other=51\n' + line[7:] + '\n',
                    line[:7] + 'foreground=051\n' + line[7:] + '\n']:
            self.assertEqual(e.transport.demultiplex_foreground(raw, e.TRANSPORT_ROWS), (raw, []))
        for frame in ['foreground=18446744073709551616\n']:
            with self.assertRaisesRegex(ValueError, 'PID is out of bounds'):
                e.transport.demultiplex_foreground(line[:7] + frame + line[7:] + '\n', e.TRANSPORT_ROWS)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            e.transport.demultiplex_foreground(line[:7] + 'foreground=51\n' + line[7:] + '\n',
                                               [('first', e.SELF_ROW), ('second', e.SELF_ROW)])

    def test_one_frame_per_original_shell_window_and_utf8_offsets(self):
        first, second = fixture().splitlines()[:2]
        one = first[:7] + 'foreground=51\n' + first[7:] + '\n'
        two = second[:11] + 'foreground=51\n' + second[11:] + '\n'
        with self.assertRaisesRegex(ValueError, 'unique per Shell window'):
            e.transport.demultiplex_foreground(one + two, e.TRANSPORT_ROWS)
        with self.assertRaisesRegex(ValueError, 'unique per Shell window'):
            e.transport.demultiplex_foreground('foreground=17\n' + one, e.TRANSPORT_ROWS)
        with self.assertRaisesRegex(ValueError, 'unique per Shell window'):
            e.transport.demultiplex_foreground('foreground=17\nforeground=51\n' + first + '\n', e.TRANSPORT_ROWS)
        raw = '中文前缀\nshell>\n' + one + 'shell>\n' + two
        normalized, trace = e.transport.demultiplex_foreground(raw, e.TRANSPORT_ROWS)
        self.assertEqual(normalized, '中文前缀\nshell>\n' + first + '\nshell>\n' + second + '\n')
        self.assertEqual([item['window'] for item in trace], [1, 2])
        self.assertEqual(trace[0]['byte_offset'], len(('中文前缀\nshell>\n' + first[:7]).encode()))
        for item in trace:
            start = item['byte_offset']
            self.assertEqual(raw.encode()[start:start + item['byte_length']].decode(), item['original_frame'])


class ProductionEventsTests(unittest.TestCase):
    def analyze(self, output=None):
        return e.analyze(fixture() if output is None else output, runtime(), elf(), '42' * 32)

    def test_transport_all_production_rows_keep_every_original_semantic_gate(self):
        original = fixture()
        expected = self.analyze()
        self.assertEqual(expected.pop('transport_interleaving'), [])
        cases = 0
        for line in original.splitlines():
            offsets = {1, len(line) // 2, len(line)}
            offsets.update(match.end() for match in re.finditer(r'[^ ]+=', line))
            for match in re.finditer(r'[a-z_]*hex=', line):
                offsets.update(match.end() + delta for delta in (1, 255, 256, 511))
            for offset in sorted(offsets):
                raw = '诊断窗口\nshell>\n' + original.replace(line + '\n', line[:offset] + 'foreground=51\n' + line[offset:] + '\n', 1)
                raw_hash = e.sha(raw.encode())
                result = self.analyze(raw)
                trace, = result.pop('transport_interleaving')
                self.assertEqual(result, expected)
                self.assertEqual(trace['pid'], SELF['pid'])
                self.assertEqual(trace['window'], 1)
                self.assertEqual(trace['binding'], 'same-self-pid')
                self.assertEqual(trace['reconstructed_row'], line)
                start = trace['byte_offset']
                self.assertEqual(raw.encode()[start:start + trace['byte_length']], b'foreground=51\n')
                self.assertEqual(e.sha(raw.encode()), raw_hash)
                cases += 1
        self.assertEqual(self.analyze('foreground=51\n' + original)['transport_interleaving'], [])
        print('PRODUCTION_TRANSPORT_BOUNDARIES_OK rows=20 semantic_cases=' + str(cases) + ' raw_preserved=1 same_self_pid=1', flush=True)

    def test_transport_rejects_wrong_pid_extra_frames_noise_crc_and_changed_fields(self):
        original = fixture()
        def inject(text, frame='foreground=51\n'):
            return text[:7] + frame + text[7:]
        with self.assertRaisesRegex(ValueError, 'PID differs from self'):
            self.analyze(inject(original, 'foreground=52\n'))
        for frame in ['foreground=0\n', 'foreground=051\n', 'foreground=51\r\n',
                      'foreground=51\nnoise', 'other=51\n']:
            with self.subTest(frame=frame), self.assertRaises(ValueError):
                self.analyze(inject(original, frame))
        lines = original.splitlines()
        twice = inject(original).replace(lines[1] + '\n', lines[1][:9] + 'foreground=51\n' + lines[1][9:] + '\n', 1)
        with self.assertRaisesRegex(ValueError, 'unique per Shell window'):
            self.analyze(twice)
        with self.assertRaisesRegex(ValueError, 'unique per Shell window'):
            self.analyze('foreground=17\n' + inject(original))
        with self.assertRaises(ValueError):
            self.analyze(inject(mutate_event(original, 4, 88, 999, recompute=False)))
        for damaged in [original.replace('expected_id=10 ', 'expected_id=11 ', 1),
                        original.replace('bound=64', 'bound=65'),
                        original.replace('production_metric=3 cpu=0', 'production_metric=3 cpu=1', 1)]:
            with self.assertRaises(ValueError):
                self.analyze(inject(damaged))

    def test_transport_same_pid_and_unique_window_gates_are_necessary(self):
        directory = ROOT / 'target/diagnostics' / ('transport-gates-' + str(time.time_ns()))
        directory.mkdir()
        event_path = ROOT / 'tools/diagnostics/event_acceptance.py'
        event_source = event_path.read_text(encoding='utf-8')
        transport_path = ROOT / 'tools/diagnostics/transport.py'
        transport_source = transport_path.read_text(encoding='utf-8')
        original = fixture()
        wrong_pid = original[:7] + 'foreground=52\n' + original[7:]
        self.assertRaisesRegex(ValueError, 'PID differs from self', self.analyze, wrong_pid)
        same_pid_gate = "frame['pid'] == own['pid']"
        self.assertEqual(event_source.count(same_pid_gate), 1)
        candidate = event_source.replace(same_pid_gate, 'True', 1)
        path = directory / 'event-without-same-pid.py'
        path.write_text(candidate, encoding='utf-8')
        namespace = dict(__file__=str(event_path), __name__='event_without_same_pid')
        exec(compile(candidate, str(path), 'exec'), namespace)
        result = namespace['analyze'](wrong_pid, runtime(), elf(), '42' * 32)
        self.assertEqual(result['status'], 'passed')
        self.assertNotEqual(result['transport_interleaving'][0]['pid'], result['self']['pid'])
        first, second = original.splitlines()[:2]
        twice = original.replace(first, first[:7] + 'foreground=51\n' + first[7:], 1)
        twice = twice.replace(second, second[:9] + 'foreground=51\n' + second[9:], 1)
        self.assertRaisesRegex(ValueError, 'unique per Shell window', self.analyze, twice)
        unique_gate = 'any(count != 1 for count in frame_counts.values())'
        self.assertEqual(transport_source.count(unique_gate), 1)
        candidate = transport_source.replace(unique_gate, 'False', 1)
        path = directory / 'transport-without-unique-window.py'
        path.write_text(candidate, encoding='utf-8')
        helper = dict(__name__='transport_without_unique_window')
        exec(compile(candidate, str(path), 'exec'), helper)
        namespace = dict(__file__=str(event_path), __name__='event_without_unique_window')
        exec(compile(event_source, str(event_path), 'exec'), namespace)
        namespace['transport'].demultiplex_foreground = helper['demultiplex_foreground']
        result = namespace['analyze'](twice, runtime(), elf(), '42' * 32)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual([item['window'] for item in result['transport_interleaving']], [0, 0])
        mixed = 'foreground=17\n' + original[:7] + 'foreground=51\n' + original[7:]
        self.assertRaisesRegex(ValueError, 'unique per Shell window', self.analyze, mixed)
        result = namespace['analyze'](mixed, runtime(), elf(), '42' * 32)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(len(result['transport_interleaving']), 1)
        self.assertIn('foreground=17\n', helper['demultiplex_foreground'](mixed, e.TRANSPORT_ROWS)[0])
        print('PRODUCTION_TRANSPORT_GATES_NECESSARY same_pid=red_without_gate unique_window=red_without_gate', flush=True)

    def test_transport_independent_readback_preserves_raw_hash_and_recomputes_trace(self):
        output = ROOT / 'target/diagnostics' / ('transport-readback-' + str(time.time_ns()))
        (output / 'users').mkdir(parents=True)
        (output / 'users/diag-check').write_bytes(runtime())
        (output / 'users/diag-check.elf').write_bytes(elf())
        original = fixture()
        raw = '中文\nshell>\n' + original[:7] + 'foreground=51\n' + original[7:]
        boot = dict(stdout=raw, build='42' * 32, uart_commands=['/bin/diag-check events'])
        boot['production_events'] = e.capture_events(output, boot, dict(build=boot['build']))
        self.assertEqual(boot['stdout'], raw)
        self.assertEqual(e.verify_events(boot)['transport_interleaving'], boot['production_events']['transport_interleaving'])
        receipt_path = e.checked(boot['production_events']['artifact'], ROOT)
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        self.assertEqual(receipt['stdout_sha256'], e.sha(raw.encode()))
        bad = copy.deepcopy(boot)
        bad['production_events']['transport_interleaving'][0]['byte_offset'] += 1
        with self.assertRaisesRegex(ValueError, 'summary'):
            e.verify_events(bad)
        path = e.checked(receipt['files']['analysis'], ROOT)
        analysis = json.loads(path.read_text(encoding='utf-8'))
        analysis['transport_interleaving'][0]['pid'] += 1
        path = output / 'tampered-analysis.json'
        e.s.write_json(path, analysis)
        receipt['files']['analysis'] = e.row(path, ROOT)
        receipt_path = output / 'tampered-receipt.json'
        e.s.write_json(receipt_path, receipt)
        artifact = e.row(receipt_path, ROOT)
        boot['production_events'].update(artifact=artifact, artifacts=[artifact, *receipt['files'].values()])
        with self.assertRaisesRegex(ValueError, 'semantics'):
            e.verify_events(boot)

    def test_exact_11_producers_identity_results_exception_scope_and_roundtrip(self):
        result = self.analyze()
        self.assertEqual(result['event_count'], 11)
        self.assertEqual(result['kinds'], list(range(2, 13)))
        self.assertEqual(result['exception_clock'], 'unavailable')
        self.assertIn('UART', result['device_scope'])
        self.assertEqual([metric['count'] for metric in result['metrics']], [3, 7, 7, 3, 7, 7])
        self.assertEqual([(metric['cpu'], metric['metric']) for metric in result['metrics']], [(0, 3), (0, 2), (0, 12), (1, 3), (1, 2), (1, 12)])
        self.assertTrue(all(metric['total'] > 0 and metric['clock_source'] == 'hardware-tsc' for metric in result['metrics']))
        self.assertEqual(result['syscall_duration_scope'], e.SYSCALL_DURATION_SCOPE)
        self.assertEqual(result['syscall_workload'], dict(cpus=3, parent_cpus=1, child_cpus=2, bound=64))
        self.assertEqual(result['sync_io_duration_scope'], e.SYNC_IO_DURATION_SCOPE)
        for metric in result['metrics']:
            self.assertEqual(metric['duration_scope'], e.SYNC_IO_DURATION_SCOPE if metric['metric'] == 12 else e.SYSCALL_DURATION_SCOPE)
        self.assertEqual(e.d.import_json(json.loads(json.dumps(result['export']))),
                         b''.join(event(kind)[0] for kind in e.KIND_NAMES))

    def test_removing_any_actual_producer_class_fails(self):
        for kind in e.KIND_NAMES:
            output = '\n'.join(line for line in fixture().splitlines() if not line.startswith('production_kind=' + str(kind) + ' ')) + '\n'
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'coverage missing'):
                self.analyze(output)

    def test_malicious_wire_crc_truncation_duplicate_and_reorder_fail(self):
        original = fixture()
        cases = [mutate_event(original, 4, 112, 52, recompute=False),
                 original.replace(event(4)[0].hex(), event(4)[0].hex()[:-2]),
                 original + next(line for line in original.splitlines() if line.startswith('production_kind=4 ')) + '\n',
                 original.replace('production_kind=4 ', 'production_kind=3 '),
                 original.replace(e.MARKER, ''), original.replace('production_metric=3 ', 'production_metric=2 ')]
        for output in cases:
            with self.subTest(output=output[:80]), self.assertRaises(ValueError):
                self.analyze(output)

    def test_forged_identity_wrong_task_source_build_and_semantic_results_fail(self):
        original = fixture()
        cases = [mutate_event(original, 4, 88, 52), mutate_event(original, 4, 80, 4, 'I'),
                 mutate_event(original, 4, 84, 5, 'I'), mutate_event(original, 2, 88, 51),
                 mutate_event(original, 4, 11, 1, 'B'), mutate_event(original, 12, 11, 0, 'B'),
                 mutate_event(original, 4, 208, 123), mutate_event(original, 4, 12, 9, 'I'),
                 mutate_event(original, 4, 112, 52), mutate_event(original, 7, 112, 0),
                 mutate_event(original, 11, 112, 0), mutate_event(original, 8, 112, 33),
                 mutate_event(original, 5, 112, 0x40002000), mutate_event(original, 3, 120, 62),
                 mutate_event(original, 5, 104, 1, 'H'), mutate_event(original, 8, 56, 999),
                 mutate_event(original, 4, 20, 97 | 256, 'I')]
        for index, output in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.analyze(output)

    def test_zero_or_inconsistent_stats_and_runtime_elf_mismatch_fail(self):
        original = fixture()
        for cpu in (0, 1):
            for metric in (2, 3, 12):
                with self.subTest(cpu=cpu, metric=metric), self.assertRaisesRegex(ValueError, 'stats are zero'):
                    self.analyze(original.replace(stats(metric, cpu=cpu).hex(), stats(metric, 0, cpu).hex()))
        broken = bytearray(stats(2))
        put(broken, 80, 6)
        with self.assertRaisesRegex(ValueError, 'stats are zero'):
            self.analyze(original.replace(stats(2).hex(), crc(broken).hex()))
        with self.assertRaisesRegex(ValueError, 'runtime differs'):
            e.analyze(original, runtime() + b'wrong', elf(), '42' * 32)

    def test_positive_count_with_no_elapsed_ticks_is_not_a_measurement(self):
        for cpu in (0, 1):
            for metric in (2, 3, 12):
                raw = bytearray(stats(metric, cpu=cpu))
                for at in (40, 48, 56):
                    put(raw, at, 0)
                with self.subTest(cpu=cpu, metric=metric), self.assertRaisesRegex(ValueError, 'stats are zero'):
                    self.analyze(fixture().replace(stats(metric, cpu=cpu).hex(), crc(raw).hex()))

    def test_per_cpu_hardware_source_domain_missing_and_reserved_contract(self):
        for cpu in (0, 1):
            for metric in (3, 2, 12):
                original = stats(metric, cpu=cpu)
                cases = [(24, 9), (24, 0x100 + cpu), (24, 0x400 + cpu), (208, 1 - cpu), (216, 1), (224, 1), (248, 1),
                         (240, 0), (240, 1 << 16), (240, (1 << 16) | (1 << 17)),
                         (240, (1 << 17) | 128), (232, 1), (72, 1), (48, 0), (56, 0)]
                for offset, value in cases:
                    raw = bytearray(original)
                    put(raw, offset, value)
                    with self.subTest(cpu=cpu, metric=metric, offset=offset, value=value), self.assertRaises(ValueError):
                        self.analyze(fixture().replace(original.hex(), crc(raw).hex()))
                raw = bytearray(original)
                put(raw, 240, 0)
                with self.subTest(cpu=cpu, metric=metric, crc=False), self.assertRaisesRegex(ValueError, 'checksum'):
                    self.analyze(fixture().replace(original.hex(), raw.hex()))
                for missing, reasons in [(1, 2), (0, 1 | 32), (5, 64)]:
                    raw = bytearray(original)
                    put(raw, 232, missing)
                    put(raw, 240, (1 << 17) | reasons)
                    result = self.analyze(fixture().replace(original.hex(), crc(raw).hex()))
                    selected = next(row for row in result['metrics'] if (row['cpu'], row['metric']) == (cpu, metric))
                    self.assertEqual(selected['missing'], missing)
                    self.assertEqual(selected['flags'], (1 << 17) | reasons)
                    self.assertEqual(selected['missing_is_lower_bound'], bool(reasons & 32))
                    self.assertEqual(selected['measurement'], 'measured-with-missing')

    def test_six_frames_and_real_two_cpu_workload_are_required(self):
        original = fixture()
        lines = original.splitlines()
        for cpu in (0, 1):
            for metric in (3, 2, 12):
                row = next(line for line in lines if line.startswith('production_metric=' + str(metric) + ' cpu=' + str(cpu) + ' '))
                for broken in [original.replace(row + '\n', ''), original + row + '\n',
                               original.replace(row, row.replace('cpu=' + str(cpu), 'cpu=' + str(1 - cpu), 1))]:
                    with self.subTest(cpu=cpu, metric=metric), self.assertRaisesRegex(ValueError, 'stats missing or malformed'):
                        self.analyze(broken)
        for replacement in ('', 'production_syscall_cpus=0', 'production_syscall_cpus=1', 'production_syscall_cpus=2',
                            'production_syscall_cpus=3\nproduction_syscall_cpus=3'):
            with self.subTest(mask=replacement), self.assertRaisesRegex(ValueError, 'both CPUs'):
                self.analyze(original.replace('production_syscall_cpus=3', replacement))
        for masks in ('parent=1 child=1', 'parent=2 child=2', 'parent=0 child=3', 'parent=3 child=4'):
            with self.subTest(masks=masks), self.assertRaisesRegex(ValueError, 'both CPUs'):
                self.analyze(original.replace('parent=1 child=2', masks))
        for bound in (63, 65, 1024):
            with self.subTest(bound=bound), self.assertRaisesRegex(ValueError, 'both CPUs'):
                self.analyze(original.replace('bound=64', 'bound=' + str(bound)))
        first, second = [line for line in lines if line.startswith('production_metric=')][:2]
        with self.assertRaisesRegex(ValueError, 'stats missing or malformed'):
            self.analyze(original.replace(first + '\n' + second, second + '\n' + first))

    def test_error_count_total_and_each_bucket_are_subsets_of_later_all(self):
        for cpu in (0, 1):
            error = stats(3, cpu=cpu)
            for change in ('count', 'total', 'bucket'):
                raw = bytearray(error)
                if change == 'count':
                    raw = bytearray(stats(3, 8, cpu))
                elif change == 'total':
                    put(raw, 40, 18)
                    put(raw, 48, 6)
                    put(raw, 56, 6)
                    put(raw, 88, 0)
                    put(raw, 96, 3)
                else:
                    put(raw, 88, 0)
                    put(raw, 96, 3)
                with self.subTest(cpu=cpu, gate=change), self.assertRaisesRegex(ValueError, 'not a subset'):
                    self.analyze(fixture().replace(error.hex(), crc(raw).hex()))

    def test_irq_context_depth_and_missing_bits_are_bounded(self):
        original = fixture()
        self.analyze(mutate_event(original, 8, 128, 16))
        self.analyze(mutate_event(original, 8, 136, 1023))
        zero = mutate_event(original, 8, 128, 0)
        with self.assertRaisesRegex(ValueError, 'timer IRQ vector/ring'):
            self.analyze(zero)
        raw, _ = event(8)
        missing = bytearray(raw)
        put(missing, 128, 0)
        put(missing, 136, 257)
        self.analyze(original.replace(raw.hex(), crc(missing).hex()))
        for offset, value in [(128, 17), (136, 1024), (136, 2048)]:
            with self.subTest(offset=offset, value=value), self.assertRaisesRegex(ValueError, 'timer IRQ vector/ring'):
                self.analyze(mutate_event(original, 8, offset, value))

    def test_independent_artifact_readback_rejects_passed_string_or_tamper(self):
        output = ROOT / 'target/diagnostics' / ('production-events-model-' + str(time.time_ns()))
        (output / 'users').mkdir(parents=True)
        (output / 'users/diag-check').write_bytes(runtime())
        (output / 'users/diag-check.elf').write_bytes(elf())
        boot = dict(stdout=fixture(), build='42' * 32, uart_commands=['/bin/diag-check events'])
        boot['production_events'] = e.capture_events(output, boot, dict(build=boot['build']))
        self.assertEqual(e.verify_events(boot)['event_count'], 11)
        bad = copy.deepcopy(boot)
        bad['production_events']['event_count'] = 12
        with self.assertRaisesRegex(ValueError, 'summary'):
            e.verify_events(bad)
        bad = copy.deepcopy(boot)
        bad['stdout'] = mutate_event(bad['stdout'], 4, 88, 999)
        with self.assertRaisesRegex(ValueError, 'stdout identity'):
            e.verify_events(bad)
        bad = dict(boot, production_events=dict(status='passed'))
        with self.assertRaises(ValueError):
            e.verify_events(bad)
        receipt = json.loads(e.checked(boot['production_events']['artifact'], ROOT).read_text())
        path = e.checked(receipt['files']['raw'], ROOT)
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            e.verify_events(boot)

    def test_compiled_actual_c_syscall_duration_and_two_cpu_workload_gates(self):
        directory = ROOT / 'target/diagnostics' / ('syscall-timing-native-' + str(time.time_ns()))
        directory.mkdir(parents=True)
        header = (ROOT / 'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
        header = header.replace('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;')
        header = header.replace('typedef long el_i64;', 'typedef long long el_i64;')
        begin, end = header.index('static inline el_i64 el_call('), header.index('static inline el_i64 el_read(')
        header = header[:begin] + 'el_i64 el_call(el_u64,el_u64,el_u64,el_u64);\n' + header[end:]
        (directory / 'elara.h').write_text(header, encoding='utf-8')
        diag = (ROOT / 'src/user_runtime/sdk/diagnostics/diagnostics.h').read_text(encoding='utf-8')
        (directory / 'diagnostics.h').write_text(diag.replace('../elara.h', 'elara.h'), encoding='utf-8')
        production = function((ROOT / 'src/user_runtime/apps/diagnostics/checks.c').read_text(encoding='utf-8'), 'production_metrics')
        mutations = [
            ('crc', '!el_diag_valid(b)||', '', 7),
            ('elapsed', '||!el_diag_u64(b+40)', '', 1),
            ('domain', '||el_diag_u64(b+24)!=EL_DIAG_SYSCALL_CLOCK_BASE+cpu', '', 2),
            ('source', '(el_diag_u64(b+240)&~(el_u64)EL_DIAG_SYSCALL_FLAGS_ALL)!=EL_DIAG_SYSCALL_TIMING_HARDWARE_TSC', '0', 3),
            ('cpu', '||el_diag_u64(b+208)!=cpu', '', 5),
            ('missing', '(el_diag_u64(b+232)&&!(el_diag_u64(b+240)&EL_DIAG_SYSCALL_FLAGS_ALL))', '0', 6),
            ('actual_mask', '||(cpus|(el_u64)seen)!=3', '', 21),
            ('yield', 'el_yield();', '(void)0;', 0),
            ('bound', 'attempt<64', 'attempt<65', 0),
            ('error_work', 'el_close(~(el_u64)0)!=-9', '0', 0),
            ('reap', 'el_wait((el_u64)child)', '2', 0),
            ('io_work', r'el_write_wait(output,"\n",1)!=1', '0', 0),
            ('io_result', r'el_write_wait(output,"\n",1)!=1', r'el_write_wait(output,"\n",1)<0', 40),
        ]
        code = r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "diagnostics.h"
static int mode,queries,forks,waits,yields,closes,cpus,printed,io_writes;
static el_u64 output=1;
static void say(const char *s){if(!strcmp(s,"production_syscall_cpus=3 parent="))printed++;}
static void number(el_u64 n){(void)n;}
static void production_hex(const unsigned char *p){(void)p;}
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
el_i64 el_fork(void){forks++;return mode==20?-12:(mode>=26&&mode<=28)?0:92;}
void el_exit(int status){
    int broken=forks!=1||waits||queries||printed||status!=(mode==27?2:mode==28?0:1)
        ||(mode!=28&&(cpus!=64||closes!=64||yields!=64||io_writes!=64));
    printf("SYSCALL_C_CHILD_EXIT mode=%d mask=%d broken=%d\n",mode,status,broken);exit(broken);
}
el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==23){if(a!=1||c!=1||*(const unsigned char *)b!='\n')abort();io_writes++;return mode==40?0:1;}
    if(b||c)abort();
    if(n==21){cpus++;return mode==24?2:mode==27?1:0;}
    if(n==8){if(a!=~(el_u64)0)abort();closes++;return mode==23||mode==28?-13:-9;}
    if(n==9){yields++;return 0;}
    if(n==3){if(a!=92)abort();waits++;return mode==21?1:mode==22?-4:mode==25?4:2;}
    abort();
}
static void put(unsigned char *p,el_u64 n){for(int i=0;i<8;i++){p[i]=(unsigned char)n;n>>=8;}}
static el_i64 production_diag(el_u64 op,el_diag_request *r){
    unsigned char *p=(unsigned char *)r->words[4];el_u64 cpu=(el_u64)queries/3,index=(el_u64)queries%3,metric=index==2?12:3-index;
    if(op!=EL_DIAG_STATS||r->words[1]!=cpu||r->words[3]!=metric||queries>=6)abort();queries++;
    memset(p,0,256);memcpy(p,"ELDS0001",8);put(p+8,7);put(p+16,metric);put(p+24,0x200+cpu);
    el_u64 count=metric==3?3:7;put(p+32,count);put(p+40,count*2);put(p+48,2);put(p+56,2);put(p+88,count);put(p+208,cpu);put(p+240,1UL<<17);
    if(cpu==1&&metric==3){
        if(mode==1)put(p+40,0);if(mode==2)put(p+24,0x101);
        if(mode==3)put(p+240,1UL<<16);if(mode==4)put(p+240,(1UL<<16)|(1UL<<17));
        if(mode==5)put(p+208,0);if(mode==6)put(p+232,1);if(mode==8)put(p+16,2);
        if(mode==9)put(p+240,0);
        if(mode==10){put(p+232,1);put(p+240,(1UL<<17)|2);}
        if(mode==11)put(p+240,(1UL<<17)|1|32);
    }
    if(cpu==1&&metric==12){
        if(mode==30)put(p+40,0);if(mode==31)put(p+24,9);if(mode==32)put(p+240,1UL<<16);
        if(mode==33)put(p+208,0);if(mode==34)put(p+232,1);if(mode==35)put(p+88,8);if(mode==37)put(p+32,0);
    }
    unsigned crc=el_diag_crc(p,252);for(int i=0;i<4;i++){p[252+i]=(unsigned char)crc;crc>>=8;}
    if(((mode==7&&metric==3)||(mode==36&&metric==12))&&cpu==1)p[64]^=1;return 256;
}
'''
        code += production + '\n'
        for name, old, new, _ in mutations:
            self.assertEqual(production.count(old), 1, name)
            code += production.replace(old, new, 1).replace('production_metrics(', 'metrics_' + name + '(', 1) + '\n'
        code += ('static el_i64 (*probes[])(void)={production_metrics,'
                 + ','.join('metrics_' + name for name, *_ in mutations) + '};\n')
        code += '#define VARIANTS ' + str(len(mutations)) + '\n'
        code += r'''int main(int argc,char **argv){
    if(argc!=3)return 90;mode=atoi(argv[1]);int variant=atoi(argv[2]);
    if(variant<0||variant>VARIANTS)return 91;el_i64 actual=probes[variant]();
    el_i64 wanted=(mode==0||mode==10||mode==11)?0:mode==20?-12:-5;
    int normal_work=mode<20||mode==21||mode==22||mode==25||(mode>=30&&mode<40);
    if(actual!=wanted||forks!=1||(mode==20?waits!=0:waits!=1)
       ||(normal_work&&(cpus!=64||closes!=64||yields!=64||io_writes!=64))
       ||(!wanted&&(queries!=6||printed!=1))){
        printf("SYSCALL_C_GATE_RED mode=%d variant=%d actual=%lld wanted=%lld queries=%d forks=%d waits=%d getcpu=%d close=%d yield=%d printed=%d\n",
               mode,variant,actual,wanted,queries,forks,waits,cpus,closes,yields,printed);return 1;
    }
    printf("SYSCALL_C_CASE_OK mode=%d variant=%d result=%lld\n",mode,variant,actual);return 0;
}
'''
        path, binary = directory / 'syscall-gates.c', directory / 'syscall-gates.exe'
        path.write_text(code, encoding='utf-8')
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        self.assertTrue(zig.is_file())
        result = subprocess.run([str(zig), 'cc', '-target', 'x86_64-windows-gnu', '-Oz', '-Wall', '-Wextra', '-Werror',
                                 str(path), '-o', str(binary)], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding='utf-8', errors='replace', timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout)
        def run_case(mode, variant=0):
            return subprocess.run([str(binary), str(mode), str(variant)], cwd=ROOT, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', timeout=5)
        for mode in list(range(12)) + list(range(20, 26)) + list(range(30, 38)) + [40]:
            result = run_case(mode)
            self.assertEqual(result.returncode, 0, result.stdout)
        for mode in (26, 27, 28):
            result = run_case(mode)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('broken=0', result.stdout)
        for variant, (name, _, _, mode) in enumerate(mutations, 1):
            result = run_case(mode, variant)
            with self.subTest(removed=name):
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('SYSCALL_C_GATE_RED', result.stdout)
        print('SYSCALL_SYNC_IO_PRODUCTION_C_OK cases=30 removed_gates=13 cpus=2 frames=6 order=error-before-all bound=64 uart_result=1 child_reaped=1', flush=True)

    def test_compiled_actual_c_match_loop_and_workload_result_gates(self):
        # LP64 user ABI stays 64-bit in the LLP64 host model. No Windows settings change.
        directory = ROOT / 'target/diagnostics' / ('production-events-native-' + str(time.time_ns()))
        directory.mkdir(parents=True)
        header = (ROOT / 'src/user_runtime/sdk/elara.h').read_text()
        header = header.replace('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;')
        header = header.replace('typedef long el_i64;', 'typedef long long el_i64;')
        begin, end = header.index('static inline el_i64 el_call('), header.index('static inline el_i64 el_read(')
        header = header[:begin] + 'el_i64 el_call(el_u64,el_u64,el_u64,el_u64);\n' + header[end:]
        (directory / 'elara.h').write_text(header)
        diag_header = (ROOT / 'src/user_runtime/sdk/diagnostics/diagnostics.h').read_text().replace('../elara.h', 'elara.h')
        (directory / 'diagnostics.h').write_text(diag_header)
        source = (ROOT / 'src/user_runtime/apps/diagnostics/checks.c').read_text()
        code = r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "diagnostics.h"
typedef struct {el_u64 ns,slot,generation,pid,tid;} production_identity;
static production_identity production_subject_id={9,3,4,51,61},production_self={9,3,4,51,61};
static unsigned char production_subject_wire[256],record[256];
static el_u64 production_expected_id=10,production_expected_value=51,production_result,output=1;
static volatile el_u64 production_irq_sink;
static unsigned production_irq_blocks;
static int mode,read_once,bad_result;
static int gate_created,child_captured,release_early,released,closed_read,closed_write,reaped;
static int fail_gate,fail_fork,fail_snapshot,fail_release,bad_wait;
static int io_failed,cancel_enabled,cancel_mode,cancel_polls,cancel_interrupts,cancel_premature,cancel_killed,cancel_waited;
static el_u64 child_kind;
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
void *el_memcpy(void *a,const void *b,el_u64 n){return memcpy(a,b,(size_t)n);}
el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    (void)c;if(n==10)return bad_result?52:51;
    if(cancel_enabled){
        if(n==24){cancel_interrupts++;if(cancel_polls<3||cancel_mode==1||cancel_mode==7){cancel_premature++;return -11;}return cancel_mode==4?-13:0;}
        if(n==26)return cancel_mode==3?-4:0;
        if(n==4)return 100;
        if(n==41){if(b!=9)return -22;cancel_killed++;return 0;}
        if(n==3){cancel_waited++;return cancel_killed?0x300000009LL:cancel_mode==5?1:0;}
    }
    if(n==38){if(fail_gate)return -12;el_u64 *pair=(el_u64 *)a;pair[0]=11;pair[1]=12;gate_created=1;return 0;}
    if(n==8){if(a==11)closed_read++;if(a==12)closed_write++;return 0;}
    if(n==23&&a==12){if(fail_release)return -4;if(!child_captured)release_early=1;released=*(const unsigned char *)b==0xa7&&child_captured;return 1;}
    if(n==3){reaped++;return bad_wait?0:(child_kind==5?0x100000006LL:23);}
    return 0;
}
el_i64 el_fork(void){return fail_fork?-12:92;}
void el_exit(int status){(void)status;abort();}
void *el_malloc(el_u64 n){(void)n;return 0;}
el_i64 el_free(void *p){(void)p;return 0;}
el_i64 el_open(const char *p,el_u64 n,el_u64 flags){(void)p;(void)n;(void)flags;return -5;}
static void say(const char *p){(void)p;}
static void number(el_u64 n){(void)n;}
static int fail(el_i64 n){(void)n;return 1;}
static void production_hex(const unsigned char *p){(void)p;}
static int production_subject(el_u64 pid){
    if(cancel_enabled){
        if(pid!=92||cancel_mode==2)return 0;cancel_polls++;memset(production_subject_wire,0,256);
        production_subject_wire[64]=cancel_polls>=3&&cancel_mode!=1?4:1;
        production_subject_wire[120]=cancel_polls>=3&&cancel_mode!=1&&cancel_mode!=7?1:0;return 1;
    }
    if(pid==51)return 1;if(pid!=92||!gate_created||release_early||fail_snapshot)return 0;child_captured=1;return 1;
}
static void reset_child(el_u64 kind){
    child_kind=kind;gate_created=child_captured=release_early=released=closed_read=closed_write=reaped=0;
    fail_gate=fail_fork=fail_snapshot=fail_release=bad_wait=0;
}
static void reset_cancel(int kind){
    cancel_enabled=1;cancel_mode=kind;cancel_polls=cancel_interrupts=cancel_premature=cancel_killed=cancel_waited=0;
    fail_fork=0;
}
static void store64(unsigned char *p,el_u64 n){for(int i=0;i<8;i++){p[i]=(unsigned char)n;n>>=8;}}
static void checksum(unsigned char *p){unsigned n=el_diag_crc(p,252);for(int i=0;i<4;i++){p[252+i]=(unsigned char)n;n>>=8;}}
static el_i64 production_diag(el_u64 op,el_diag_request *r){
    unsigned char *p=(unsigned char *)r->words[4];
    if(op==EL_DIAG_TRACE_START)return 10;
    if(op==EL_DIAG_CLEAR)return 2;
    if(op==EL_DIAG_FREEZE)return 0;
    memset(p,0,256);memcpy(p,"ELDS0001",8);
    if(op==EL_DIAG_STATUS){store64(p+8,1);store64(p+40,1);}
    else if(op==EL_DIAG_EVENTS){
        if(!r->words[1]&&!read_once++&&mode!=1){memcpy(p,record,256);if(mode==2)p[11]=1;if(mode==3)store64(p+88,52);checksum(p);return 256;}
        store64(p+8,3);
    }else return -5;
    checksum(p);return 256;
}
static el_i64 production_cleanup(el_u64 session){(void)session;return 0;}
'''
        for name in ['production_failure', 'production_fault', 'production_same', 'production_matches',
                     'production_irq_cancelled', 'production_irq_workload', 'production_workload', 'production_kind',
                     'cancel_wait_blocked', 'cancel_failure', 'check_cancel']:
            code += function(source, name) + '\n'
        workload = function(source, 'production_workload')
        without_gate = workload.replace('production_workload(', 'production_workload_without_gate(', 1)
        without_gate = without_gate.replace('el_i64 opened=el_pipe(gate);', 'gate[0]=11;gate[1]=12;el_i64 opened=0;', 1)
        early_release = workload.replace('production_workload(', 'production_workload_early_release(', 1)
        early_release = early_release.replace('int captured=production_subject((el_u64)child);',
                                              'unsigned char early=0xa7;el_write_wait(gate[1],&early,1);int captured=production_subject((el_u64)child);', 1)
        self.assertNotEqual(without_gate, workload)
        self.assertIn('unsigned char early=0xa7;', early_release)
        code += without_gate + '\n' + early_release + '\n'
        blocked = function(source, 'cancel_wait_blocked')
        proof = 'el_diag_u64(production_subject_wire+64)==4&&el_diag_u64(production_subject_wire+120)==1'
        self.assertIn(proof, blocked)
        no_proof = blocked.replace('cancel_wait_blocked(', 'cancel_wait_blocked_without_proof(', 1).replace(proof, '1', 1)
        no_pending = blocked.replace('cancel_wait_blocked(', 'cancel_wait_blocked_without_pending(', 1).replace(proof, 'el_diag_u64(production_subject_wire+64)==4', 1)
        code += no_proof + '\n' + no_pending + '\n'
        code += r'''int main(void){
    memcpy(record,"ELDE",4);record[4]=1;record[6]=0;record[7]=1;record[8]=4;record[10]=2;record[12]=10;record[16]=1;record[20]=97;
    store64(record+24,7);store64(record+32,10);store64(record+40,1);store64(record+48,1);store64(record+56,9);
    store64(record+72,9);record[80]=3;record[84]=4;store64(record+88,51);store64(record+96,61);record[104]=3;store64(record+112,51);checksum(record);
    for(mode=0;mode<4;mode++){read_once=0;el_i64 result=production_kind(4);if(result!=(mode?-5:0))return 10+mode;}
    bad_result=1;if(production_workload(4)!=-5)return 20;
    for(el_u64 kind=2;kind<=5;kind+=3){
        reset_child(kind);if(production_workload(kind)||!child_captured||!released||reaped!=1||closed_read!=1||closed_write!=1)return 21;
        reset_child(kind);if(production_workload_without_gate(kind)!=-5||reaped!=1||closed_read!=1||closed_write!=1)return 22;
        reset_child(kind);if(production_workload_early_release(kind)!=-5||!release_early||reaped!=1||closed_read!=1||closed_write!=1)return 23;
        reset_child(kind);fail_gate=1;if(production_workload(kind)!=-12||reaped||closed_read||closed_write)return 24;
        reset_child(kind);fail_fork=1;if(production_workload(kind)!=-12||reaped||closed_read!=1||closed_write!=1)return 25;
        reset_child(kind);fail_snapshot=1;if(production_workload(kind)!=-5||released||reaped!=1||closed_read!=1||closed_write!=1)return 26;
        reset_child(kind);fail_release=1;if(production_workload(kind)!=-4||reaped!=1||closed_read!=1||closed_write!=1)return 27;
        reset_child(kind);bad_wait=1;if(production_workload(kind)!=-5||reaped!=1||closed_read!=1||closed_write!=1)return 28;
    }
    puts("PRODUCTION_EVENT_C_GATES_OK baseline=0 removed=-5 wrong_source=-5 forged_identity=-5 wrong_syscall_result=-5");
    puts("PRODUCTION_CHILD_GATE_OK kinds=2,5 snapshot_before_release=1 no_gate=-5 early_release=-5 failure_fds_closed=1 child_reaped=1");
    memset(record,0,256);memcpy(record,"ELDE",4);record[4]=1;record[7]=1;record[8]=8;record[10]=2;record[12]=32;record[20]=97;
    store64(record+24,7);store64(record+32,10);store64(record+40,1);store64(record+48,1);store64(record+56,256);store64(record+64,99);
    store64(record+72,9);record[80]=3;record[84]=4;store64(record+88,51);store64(record+96,61);record[104]=1;store64(record+112,32);store64(record+120,3);store64(record+128,1);
    production_expected_id=32;checksum(record);if(!production_matches(8,record,10))return 42;
    store64(record+128,0);checksum(record);if(production_matches(8,record,10))return 43;
    store64(record+136,257);checksum(record);if(!production_matches(8,record,10))return 44;
    store64(record+136,1024);checksum(record);if(production_matches(8,record,10))return 45;
    store64(record+128,17);store64(record+136,0);checksum(record);if(production_matches(8,record,10))return 46;
    store64(record+128,1);store64(record+88,52);checksum(record);if(production_matches(8,record,10))return 47;
    store64(record+88,51);store64(record+112,240);checksum(record);if(production_matches(8,record,10))return 48;
    store64(record+112,32);store64(record+56,257);checksum(record);if(production_matches(8,record,10))return 49;
    puts("IRQ_CONTEXT_C_GATE_OK bounded_depth=1 missing_explicit=1 wrong_task=red ap_vector240=red wrong_cpu_clock=red");
    reset_cancel(0);el_sleep_until(el_ticks()+5);if(el_interrupt(92)!=-11||cancel_premature!=1)return 30;
    reset_cancel(0);if(check_cancel()||cancel_interrupts!=1||cancel_premature||cancel_waited!=1||cancel_killed)return 31;
    reset_cancel(0);if(cancel_wait_blocked_without_proof(92)||!cancel_premature)return 32;
    reset_cancel(7);if(cancel_wait_blocked(92)!=-11||cancel_interrupts)return 33;
    reset_cancel(7);if(cancel_wait_blocked_without_pending(92)!=-11||!cancel_premature)return 34;
    for(int failure=1;failure<=4;failure++){reset_cancel(failure);if(check_cancel()!=1||cancel_killed!=1||cancel_waited!=1)return 35+failure;}
    reset_cancel(5);if(check_cancel()!=1||cancel_waited!=1||cancel_killed)return 40;
    reset_cancel(0);fail_fork=1;if(check_cancel()!=1||cancel_waited||cancel_killed)return 41;
    puts("CANCEL_BLOCKED_GATE_OK fixed_delay=-11 delayed_child=0 premature_interrupts=0 without_state_proof=red without_pending_proof=red failure_children_reaped=1");return 0;
}
'''
        path, binary = directory / 'gates.c', directory / 'gates.exe'
        path.write_text(code, encoding='utf-8')
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        self.assertTrue(zig.is_file(), 'existing Zig tool is required; no installation is attempted')
        command = [str(zig), 'cc', '-target', 'x86_64-windows-gnu', '-Oz', '-Wall', '-Wextra', '-Werror', str(path), '-o', str(binary)]
        compiled = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace')
        self.assertEqual(compiled.returncode, 0, compiled.stdout)
        result = subprocess.run([str(binary)], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('PRODUCTION_EVENT_C_GATES_OK', result.stdout)
        print(result.stdout, end='', flush=True)


class SdkRestartProductionTests(unittest.TestCase):
    """Compile the real SDK helper and caller against ordered ABI results."""

    def test_sdk_restart_actual_c_bounded_retry_and_counterfactuals(self):
        """Require reaping, accepted EINTR, bounds, and child return isolation."""
        directory = ROOT / 'target/diagnostics' / (
            'sdk-restart-native-' + str(time.time_ns()))
        directory.mkdir(parents=True)
        header = (ROOT / 'src/user_runtime/sdk/elara.h').read_text()
        header = header.replace('typedef unsigned long el_u64;',
                                'typedef unsigned long long el_u64;')
        header = header.replace('typedef long el_i64;',
                                'typedef long long el_i64;')
        start = header.index('static inline el_i64 el_call(')
        end = header.index('static inline el_i64 el_read(')
        header = (header[:start]
                  + 'el_i64 el_call(el_u64,el_u64,el_u64,el_u64);\n'
                  + header[end:])
        (directory / 'elara.h').write_text(header, encoding='utf-8')
        source = (ROOT / 'src/user_runtime/apps/sdk.c').read_text()
        probe = function(source, 'restart_probe')
        caller = source.split('trace("SDK_THREADS_OK\\n");', 1)[1]
        caller = caller.split('trace("SDK_RESTART_OK\\n");', 1)[0]
        self.assertIn('int restarted=restart_probe();', caller)
        child_return = 'if(restarted)return restarted;'
        self.assertEqual(caller.count(child_return), 1)
        mutations = [
            ('accept_any_status', 'el_wait((el_u64)child)==Pass',
             'el_wait((el_u64)child)>=0', 2),
            ('unaccepted_pass',
             'if(status==WindowElapsed){window_elapsed=1;break;}',
             'if(status==Pass)return 0;'
             'if(status==WindowElapsed){window_elapsed=1;break;}', 12),
            ('reinterrupt', 'if(interrupted==0){accepted=1;break;}',
             'if(interrupted==0){accepted=1;continue;}', 0),
            ('retry_failure', 'if(status==WindowElapsed)',
             'if(status>=0)', 3),
            ('missing_wait', 'el_i64 waited=el_wait((el_u64)child);',
             'el_i64 waited=0;', 4),
            ('kill_race_skip_wait',
             'el_i64 waited=el_wait((el_u64)child);',
             'el_i64 waited=killed==0?el_wait((el_u64)child):0;', 5),
            ('poll_bound', 'Polls=64', 'Polls=65', 4),
            ('attempt_bound', 'Attempts=8', 'Attempts=9', 8),
            ('sleep_deadline', 'el_ticks()+10', 'el_ticks()+100', 20),
            ('skip_restart',
             'if(el_restart()!=0||el_restart()!=-EL_INVALID)return Failure;',
             'if(0)return Failure;', 20),
            ('retry_accepted_failure',
             'if(accepted)return el_wait((el_u64)child)==Pass?0:123;',
             'if(accepted){if(el_wait((el_u64)child)==Pass)return 0;'
             'continue;}', 2),
        ]

        def mutant(item):
            """Apply one verified change to the current production helper."""
            name, old, new, _ = item
            self.assertEqual(probe.count(old), 1, name)
            return probe.replace(old, new, 1).replace(
                'restart_probe(', 'restart_' + name + '(', 1)

        variants = list(map(mutant, mutations))
        code = r'''#include <stdio.h>
#include <stdlib.h>
#include "elara.h"
static int mode,forks,alive,reaped,accepted,interrupts,after_interrupt;
static int polls,local_polls,kills,waits,yields,sleeps,restarts,after_stage;
static el_u64 current;
#define CHECK(x) do {if(!(x)){printf("SDK_STUB_REJECT line=%d mode=%d\n",__LINE__,mode);exit(90);}}while(0)
el_i64 el_fork(void){
    CHECK(!alive);if(forks)CHECK(reaped==forks);forks++;
    if(mode==9)return -12;
    if(mode>=20)return 0;
    CHECK(forks<=10);current=(el_u64)(100+forks);
    alive=1;accepted=0;local_polls=0;return (el_i64)current;
}
el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    CHECK(c==0);
    if(n==4){CHECK(mode>=20);return 100;}
    if(n==26){
        CHECK(mode>=20&&a==110&&b==0);sleeps++;
        return mode==21?0:mode==22?-5:-EL_INTR;
    }
    if(n==25){
        CHECK(mode>=20&&a==0&&b==0);restarts++;CHECK(restarts<=2);
        if(mode==23)return -5;
        return restarts==1?0:mode==24?0:-EL_INVALID;
    }
    CHECK(mode<20&&a==(n==9?0:current));
    if(n==24){
        CHECK(alive&&b==0);interrupts++;
        if(accepted){after_interrupt++;return -13;}
        if(mode==5||mode==10)return -13;
        if(mode==0||mode==2||mode==7||mode==14||
           (mode==1&&forks==2)){accepted=1;return 0;}
        return -EL_AGAIN;
    }
    if(n==47){
        CHECK(alive&&b==1);polls++;local_polls++;
        if(mode==6)return -10;
        if(mode==13)return -5;
        if(mode==4||mode==11)return -EL_AGAIN;
        alive=0;reaped++;
        if(mode==2||mode==8||(mode==1&&forks==1))return 201;
        return mode==3||mode==14?122:37;
    }
    if(n==9){CHECK(b==0);yields++;return mode==11?-5:0;}
    if(n==41){
        CHECK(b==EL_SIGKILL);kills++;
        /* NotFound after exit still leaves a waitable, unreaped child. */
        return mode==5?-2:0;
    }
    if(n==3){
        CHECK(b==0);waits++;alive=0;reaped++;
        if(accepted&&!kills)return mode==2?201:mode==14?122:
                                  mode==7?-10:37;
        CHECK(kills==1);
        /* A late Pass must never turn timeout/cleanup into success. */
        return mode==6?-10:37;
    }
    CHECK(0);return -22;
}
'''
        code += probe + '\n' + '\n'.join(variants) + '\n'
        names = ['restart_probe'] + [
            'restart_' + item[0] for item in mutations]
        code += ('static int (*probes[])(void)={' + ','.join(names)
                 + '};\nstatic int (*selected_probe)(void);\n')
        code += '#define MUTANT_COUNT ' + str(len(mutations)) + '\n'
        call_selected = caller.replace('restart_probe()', 'selected_probe()')
        code += ('static int actual_caller(void){' + call_selected
                 + '\nafter_stage++;return 0;}\n')
        code += ('static int missing_child_return(void){'
                 + call_selected.replace(child_return, '(void)restarted;')
                 + '\nafter_stage++;return 0;}\n')
        code += r'''typedef struct {
    int mode,result,forks,interrupts,polls,kills,waits,yields,sleeps,restarts,after;
} expected;
static const expected cases[]={
    {0,0,1,1,0,0,1,0,0,0,1},
    {1,0,2,2,1,0,1,0,0,0,1},
    {2,123,1,1,0,0,1,0,0,0,0},
    {3,123,1,1,1,0,0,0,0,0,0},
    {4,123,1,64,64,1,1,64,0,0,0},
    {5,123,1,1,0,1,1,0,0,0,0},
    {6,123,1,1,1,1,1,0,0,0,0},
    {7,123,1,1,0,0,1,0,0,0,0},
    {8,123,8,8,8,0,0,0,0,0,0},
    {9,121,1,0,0,0,0,0,0,0,0},
    {10,123,1,1,0,1,1,0,0,0,0},
    {11,123,1,1,1,1,1,1,0,0,0},
    {12,123,1,1,1,0,0,0,0,0,0},
    {13,123,1,1,1,1,1,0,0,0,0},
    {14,123,1,1,0,0,1,0,0,0,0},
    {20,37,1,0,0,0,0,0,1,2,0},
    {21,201,1,0,0,0,0,0,1,0,0},
    {22,122,1,0,0,0,0,0,1,0,0},
    {23,122,1,0,0,0,0,0,1,1,0},
    {24,122,1,0,0,0,0,0,1,2,0}
};
int main(int argc,char **argv){
    CHECK(argc==3);mode=atoi(argv[1]);int variant=atoi(argv[2]);
    const expected *want=0;
    for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++)
        if(cases[i].mode==mode)want=&cases[i];
    CHECK(want);CHECK(variant>=0&&variant<=MUTANT_COUNT+1);
    selected_probe=probes[variant==MUTANT_COUNT+1?0:variant];
    int result=variant==MUTANT_COUNT+1?
               missing_child_return():actual_caller();
    if(result!=want->result||forks!=want->forks||
       interrupts!=want->interrupts||polls!=want->polls||
       kills!=want->kills||waits!=want->waits||yields!=want->yields||
       sleeps!=want->sleeps||restarts!=want->restarts||
       after_stage!=want->after||after_interrupt||alive){
        printf("SDK_RESTART_GATE_RED mode=%d variant=%d result=%d forks=%d interrupts=%d polls=%d kills=%d waits=%d yields=%d sleeps=%d restarts=%d after=%d\n",
            mode,variant,result,forks,interrupts,polls,kills,waits,
            yields,sleeps,restarts,after_stage);return 1;
    }
    printf("SDK_RESTART_C_CASE_OK mode=%d variant=%d result=%d\n",
           mode,variant,result);return 0;
}
'''
        path = directory / 'restart.c'
        binary = directory / 'restart.exe'
        path.write_text(code, encoding='utf-8')
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/'
                   'platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        self.assertTrue(zig.is_file(), 'existing Zig tool is required')
        command = [str(zig), 'cc', '-target', 'x86_64-windows-gnu', '-Oz',
                   '-Wall', '-Wextra', '-Werror', str(path), '-o', str(binary)]
        compiled = subprocess.run(
            command, cwd=ROOT, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding='utf-8',
            errors='replace', timeout=120)
        self.assertEqual(compiled.returncode, 0, compiled.stdout)

        def run_case(mode, variant):
            """Run one bounded production or single-gate-removal experiment."""
            return subprocess.run(
                [str(binary), str(mode), str(variant)], cwd=ROOT,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding='utf-8', errors='replace', timeout=5)

        cases = list(range(15)) + list(range(20, 25))
        for mode in cases:
            with self.subTest(mode=mode):
                result = run_case(mode, 0)
                self.assertEqual(result.returncode, 0, result.stdout)
        for variant, item in enumerate(mutations, 1):
            with self.subTest(removed=item[0]):
                result = run_case(item[3], variant)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertRegex(result.stdout, 'SDK_.*(RED|REJECT)')
        result = run_case(20, len(mutations) + 1)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('SDK_RESTART_GATE_RED', result.stdout)
        print('SDK_RESTART_PRODUCTION_C_OK cases=20 removed_gates=12 '
              'deadline=10 attempts=8 polls=64 child_return=isolated',
              flush=True)


class PmuPolicyProductionTests(unittest.TestCase):
    """Run source-exact PMU policy with its instrumented register backend."""

    def test_actual_rust_policy_and_necessary_hardware_gates(self):
        """Compile every control before requiring the original assertion red."""
        production = ROOT / 'src/diagnostics/pmu.rs'
        original = production.read_bytes()
        source = original.decode('utf-8').replace('\r\n', '\n')
        directory = ROOT / 'target/diagnostics' / (
            'pmu-policy-native-' + str(time.time_ns()))
        directory.mkdir(parents=True)
        absent = 'unsupported_never_reads_or_writes_msrs'
        occupied = 'occupied_counter_never_writes_or_runs_work'
        measured = 'real_delta_requires_enable_and_full_register_restore'
        unavailable = 'no_progress_and_restore_failure_never_report_available'
        wrapped = 'width_wrap_is_modulo_exact_architectural_width'
        sticky = 'overflow_clear_preserves_preexisting_and_other_counter_status'
        names = sorted([
            absent, occupied, measured, unavailable, wrapped, sticky,
            'invalid_counter_state_does_not_write',
        ])
        self.assertEqual(sorted(re.findall(
            r'#\[test\]\s+fn (\w+)\(', source)), names)
        restore_start = source.index('    if restored_control != control')
        restore_end = source.index(
            '\n    {\n        return Outcome::Unavailable('
            'UnavailableReason::RestoreMismatch);', restore_start)
        restore_gate = source[restore_start:restore_end]
        mutations = [
            ('premature-msr', 'let caps = backend.capabilities();',
             'let caps = backend.capabilities();'
             '\n    let _ = backend.read_msr(Register::FixedControl);', absent),
            ('absent-capability',
             'caps.maximum_leaf < 10 || caps.version == 0',
             '(caps.maximum_leaf < 10 || caps.version == 0) && false', absent),
            ('occupied-write',
             'let global = backend.read_msr(Register::GlobalControl);',
             'let global = backend.read_msr(Register::GlobalControl);'
             '\n    backend.write_msr(Register::FixedControl, control);',
             occupied),
            ('occupied-global', 'global & FIXED0_ENABLE != 0 {',
             'global & FIXED0_ENABLE != 0 && false {', occupied),
            ('zero-progress', 'if delta == 0 {',
             'if delta == 0 && false {', unavailable),
            ('counter-restore',
             'backend.write_msr(Register::FixedCounter0, saved_counter);',
             'let _ = saved_counter;', measured),
            ('control-restore',
             'backend.write_msr(Register::FixedControl, control);',
             'let _ = control;', measured),
            ('restore-readback', restore_gate,
             '    if false && (' + restore_gate[len('    if '):] + ')',
             unavailable),
            ('counter-enable',
             'backend.write_msr(Register::FixedControl, '
             'control | COUNT_KERNEL_ONLY);',
             'backend.write_msr(Register::FixedControl, control);', measured),
            ('bounded-work', 'backend.work(WORK_ITERATIONS);',
             'let _ = WORK_ITERATIONS;', measured),
            ('architectural-wrap',
             'after.wrapping_sub(before) & mask(width)',
             'after.wrapping_sub(before) | (mask(width) & 0)', wrapped),
            ('preexisting-overflow',
             'saved_status & FIXED0_ENABLE == 0 && '
             'status & FIXED0_ENABLE != 0',
             'status & FIXED0_ENABLE != 0', sticky),
        ]

        def artifact(path):
            """Bind an existing source, binary, or receipt to exact bytes."""
            data = path.read_bytes()
            return dict(path=path.relative_to(ROOT).as_posix(),
                        bytes=len(data), sha256=e.sha(data))

        def capture(command):
            """Capture one finite compiler or test process without shell IO."""
            command = list(map(str, command))
            started = time.monotonic()
            result = subprocess.run(
                command, cwd=ROOT, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                errors='replace', timeout=120)
            return dict(command=command, exit_code=result.returncode,
                        stdout=result.stdout,
                        seconds=round(time.monotonic() - started, 6))

        script = Path(__file__).resolve()
        report = dict(
            schema='elara.diagnostics.pmu-policy-controls.v1',
            scope='exact safe production policy with mock MSRs; no guest '
                  'or host hardware MSR access',
            status='running', production=artifact(production),
            script=artifact(script), results=[])

        def check_case(name, candidate, target=None, mutation=None):
            """Require strict build, then check the exact production test."""
            path = directory / (name + '.rs')
            binary = directory / (name + '.exe')
            path.write_bytes(candidate)
            row = dict(name=name, source=artifact(path), mutation=mutation)
            report['results'].append(row)
            row['build'] = capture([
                'rustc', '--edition', '2021', '-D', 'warnings',
                '--test', path, '-o', binary])
            self.assertEqual(row['build']['exit_code'], 0,
                             name + '\n' + row['build']['stdout'])
            row['binary'] = artifact(binary)
            command = [binary, '--test-threads=1']
            if target:
                command += ['tests::' + target, '--exact']
            row['run'] = capture(command)
            output = row['run']['stdout']
            if target:
                self.assertEqual(row['run']['exit_code'], 101, output)
                self.assertEqual(re.findall(
                    r'^test (\S+) \.\.\. FAILED$', output, re.M),
                    ['tests::' + target], output)
                self.assertIn('0 passed; 1 failed; 0 ignored', output)
                self.assertIn('assertion', output)
            else:
                self.assertEqual(row['run']['exit_code'], 0, output)
                self.assertEqual(re.findall(
                    r'^test tests::(\S+) \.\.\. ok$', output, re.M), names)
                self.assertIn('7 passed; 0 failed; 0 ignored', output)

        try:
            check_case('positive', original)
            for name, old, new, target in mutations:
                self.assertEqual(source.count(old), 1, name)
                candidate = source.replace(old, new, 1).encode('utf-8')
                check_case(name, candidate, target,
                           dict(old=old, new=new, test='tests::' + target))
            self.assertEqual(production.read_bytes(), original)
            self.assertEqual(artifact(script), report['script'])
            report['status'] = 'passed'
        except Exception as error:
            report['status'] = 'failed'
            report['error'] = dict(type=type(error).__name__, message=str(error))
            raise
        finally:
            receipt = directory / 'receipt.json'
            receipt.write_text(json.dumps(report, ensure_ascii=False, indent=2)
                               + '\n', encoding='utf-8')
            self.assertEqual(json.loads(receipt.read_text(encoding='utf-8')),
                             report)
            print('PMU_POLICY_PRODUCTION_' + report['status'].upper(),
                  'tests=7 compiled_negative_controls=12',
                  artifact(receipt), flush=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)

