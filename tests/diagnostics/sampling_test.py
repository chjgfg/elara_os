"""Synthetic parser/model counterexamples, never real-VM sampling evidence."""
from pathlib import Path
import ast
import copy
import hashlib
import importlib.util
import json
import re
import struct
import sys
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('sampling_acceptance_tested', ROOT / 'tools/diagnostics/sampling_acceptance.py')
s = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(s)


def elf(function='timer'):
    data = bytearray(512)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', data, 18, 62)
    struct.pack_into('<Q', data, 40, 64)
    struct.pack_into('<HH', data, 58, 64, 3)
    struct.pack_into('<IIQQQQIIQQ', data, 128, 0, 2, 0, 0, 256, 24, 2, 0, 0, 24)
    strings = b'\0' + function.encode() + b'\0'
    struct.pack_into('<IIQQQQIIQQ', data, 192, 0, 3, 0, 0, 280, len(strings), 0, 0, 0, 0)
    struct.pack_into('<IBBHQQ', data, 256, 1, 2, 0, 1, 0x1000, 0x40)
    data[280:280 + len(strings)] = strings
    return bytes(data)


def image(name='kernel', build='42' * 32, bias=0, function='timer'):
    payload = elf(function)
    return dict(name=name, elf=payload, manifest=dict(schema='elara.diagnostics.symbols.v1', build=build,
                images=[dict(name=name, sha256=hashlib.sha256(payload).hexdigest(), load_bias=bias)]))


def event(build='42' * 32, sequence=1, cpu=0, values=None, **overrides):
    data = bytearray(256)
    data[:4] = b'ELDE'
    struct.pack_into('<HHH', data, 4, 1, 256, overrides.get('kind', 13))
    data[10] = 2
    struct.pack_into('<I', data, 12, 1)
    struct.pack_into('<H', data, 18, cpu)
    flags = 4 | 8 | 16 | 32 | 64 | 0x80 | (1 << 16)
    struct.pack_into('<I', data, 20, overrides.get('flags', flags))
    for offset, value in [(24, 7), (32, 9), (40, sequence), (48, 1),
                          (56, overrides.get('domain', 0x100 + cpu)), (64, 123456789)]:
        struct.pack_into('<Q', data, offset, value)
    struct.pack_into('<H', data, 104, overrides.get('clock_flags', 1))
    struct.pack_into('<QQ', data, 88, overrides.get('pid', 0),
                     overrides.get('tid', 0))
    struct.pack_into('<Q', data, 32, overrides.get('session', 9))
    for index, value in enumerate(values or [0x1010, 0x8000, 0, 0x202]):
        struct.pack_into('<Q', data, 112 + index * 8, value)
    data[208:240] = bytes.fromhex(build)
    struct.pack_into('<I', data, 252, s.d.crc32c(data[:252]))
    return bytes(data)


def stdout(*records):
    return '\n'.join('event_hex=' + record.hex() + ' event=13' for record in records) + '\n'


def workload_stdout(*records):
    return (
        'DIAG_SAMPLE_WORK_BEGIN pid=17 tid=23 worker_tid=24 target_ticks=64 '
        'max_blocks=256 block_iterations=1048576 cancel_interval=4096\n'
        'DIAG_SAMPLE_WORK_END pid=17 tid=23 worker_tid=24 session=9 start=100 '
        'end=164 worker_end=165 blocks=100 worker_blocks=99 '
        'cpus=1 worker_cpus=2 checksum=1234 status=ok stop=0 '
        'freeze0=0 freeze1=0 join=0 reclaimed=1\n'
        + stdout(*records))


def producer_stdout(record):
    """One actual main.c hex-row grammar, still synthetic parser input."""
    return ('event_hex=' + record.hex() +
            ' kind=13 id=1 cpu=0 seq=1 generation=1 pid=17 tid=23 '
            'namespace=0 slot=0 task_generation=0 tick=123456789 '
            'domain=256 flags=65788 value0=1073745936 text=\n')


class SamplingTests(unittest.TestCase):
    def test_foreground_interleave_retains_raw_and_binds_workload_pid(self):
        build = s.sha(b'workload runtime')
        raw = event(build=build, pid=17, tid=23,
                    values=[0x40001010, 0x8000, 0, 0x202])
        images = [image(s.WORKLOAD, build, 0x40000000,
                        'diagnostics_sampling_work')]
        clean = workload_stdout(raw).replace(stdout(raw), producer_stdout(raw))
        for needle, offset, pid, binding in [
                ('DIAG_SAMPLE_WORK_BEGIN pid=', 27, 17, 'same-workload-pid'),
                ('DIAG_SAMPLE_WORK_END pid=', 25, 17, 'same-workload-pid'),
                ('event_hex=', 256, 91, 'shell-command-group-only')]:
            start = clean.index(needle)
            # BEGIN/END split immediately after their pid= label, as field()
            # does; the exporter splits at its real 256-byte buffer boundary.
            at = start + (len(needle) if needle != 'event_hex=' else offset)
            output = clean[:at] + 'foreground=' + str(pid) + '\n' + clean[at:]
            before = output.encode()
            normalized, trace = s.normalized_stdout(output)
            self.assertEqual(normalized, clean)
            self.assertEqual(output.encode(), before)
            self.assertEqual(len(trace), 1)
            self.assertEqual(trace[0]['pid'], pid)
            self.assertEqual(trace[0]['binding'], binding)
            result = s.analyze(output, images)
            self.assertEqual(result['transport']['raw_stdout_sha256'],
                             s.sha(before))
            self.assertEqual(result['transport']['foreground'], trace)
            self.assertEqual(s.summary(result)['transport'], result['transport'])
            self.assertEqual(s.extract(output), raw)
            self.assertEqual(s.validate_workload(output, result, build)['pid'], 17)
            with patch.object(s.transport, 'demultiplex_foreground',
                              side_effect=lambda text, patterns: (text, [])):
                with self.assertRaises(ValueError):
                    if needle == 'event_hex=':
                        s.extract(output)
                    else:
                        s.validate_workload(output, result, build)

    def test_foreground_cannot_hide_other_output_or_weaken_sampling_gates(self):
        raw = event()
        clean = producer_stdout(raw)
        at = 256
        for injected in ('foreground=91\nforeground=91\n',
                         'foreground=0\n', 'foreground=91',
                         'foreground=91 \n', 'arbitrary=91\n'):
            with self.subTest(injected=injected):
                with self.assertRaises(ValueError):
                    s.extract(clean[:at] + injected + clean[at:])
        bad = bytearray(raw)
        bad[120] ^= 1
        corrupted = producer_stdout(bytes(bad))
        output = corrupted[:at] + 'foreground=91\n' + corrupted[at:]
        with self.assertRaisesRegex(ValueError, 'checksum'):
            s.analyze(output, [image()])
        output = workload_stdout(raw).replace(
            'DIAG_SAMPLE_WORK_BEGIN pid=17',
            'DIAG_SAMPLE_WORK_BEGIN pid=foreground=18\n17')
        with self.assertRaisesRegex(ValueError, 'workload PID'):
            s.normalized_stdout(output)

    def test_kernel_exact_symbols_clock_registers_and_roundtrip(self):
        result = s.analyze(stdout(event()), [image()])
        sample = result['samples'][0]
        self.assertEqual(result['resolved_count'], 1)
        self.assertEqual(sample['symbolization']['symbol'], 'timer')
        self.assertEqual(sample['symbolization']['offset'], 16)
        self.assertEqual(sample['sample']['rflags'], 0x202)
        self.assertEqual(sample['sample']['frame_pointer'], 0)
        self.assertEqual(sample['sample']['stack_frames'], [])
        self.assertEqual(sample['sample']['stack_reason_code'], 1)
        self.assertEqual(sample['clock'], dict(domain=256, ticks=123456789, flags=1))
        self.assertEqual(s.d.import_json(json.loads(json.dumps(result['export']))), event())

    def test_diag_build_and_load_bias_use_its_exact_runtime_identity(self):
        build = s.sha(b'stripped diag runtime')
        result = s.analyze(stdout(event(build=build, cpu=1, values=[0x40001010, 0x8000, 0x7000, 0x202])),
                           [image(), image('diag', build, 0x40000000)])
        self.assertEqual(result['samples'][0]['symbolization']['image'], 'diag')
        self.assertEqual(result['samples'][0]['symbolization']['symbol'], 'timer')
        self.assertEqual(result['samples'][0]['symbolization']['offset'], 16)
        self.assertEqual(result['samples'][0]['clock']['domain'], 257)

    def test_wrong_build_crc_truncation_missing_and_unresolved_rip_fail(self):
        bad_crc = bytearray(event())
        bad_crc[120] ^= 1
        cases = [(stdout(event(build='43' * 32)), 'no sample RIP'),
                 (stdout(bytes(bad_crc)), 'checksum'),
                 (stdout(event())[:100], 'truncated or malformed'),
                 ('profile samples=100\n', 'no actual timer'),
                 (stdout(event(values=[0x2000, 0x8000, 0, 0x202])), 'no sample RIP'),
                 (stdout(event(kind=4, flags=32 | 64)), 'non-sample')]
        for output, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    s.analyze(output, [image()])
        wrong = image()
        wrong['manifest']['images'][0]['sha256'] = '00' * 32
        with self.assertRaisesRegex(ValueError, 'ELF identity'):
            s.analyze(stdout(event()), [wrong])

    def test_unknown_mixed_build_is_preserved_as_unavailable(self):
        result = s.analyze(stdout(event(), event(build='43' * 32, sequence=5)), [image()])
        self.assertEqual(result['sample_count'], 2)
        self.assertEqual(result['resolved_count'], 1)
        self.assertEqual(result['unavailable_count'], 1)
        self.assertEqual(result['samples'][1]['symbolization'],
                         dict(status='unavailable', reason='unknown build identity', build='43' * 32))
        self.assertIn('filtered sequence gaps', result['ordering'])
        self.assertEqual(result['export']['decoded']['gaps'], [dict(cpu=0, generation=1, after=1, before=5)])

    def test_provenance_clock_register_and_stack_failure_controls(self):
        full = 4 | 8 | 16 | 32 | 64 | 0x80 | (1 << 16)
        cases = [dict(clock_flags=0), dict(clock_flags=3), dict(domain=257),
                 dict(flags=full | 0x100), dict(flags=full & ~16),
                 dict(flags=full & ~32), dict(flags=full & ~64),
                 dict(flags=full & ~(0x80 | (1 << 16))),
                 dict(values=[0, 0x8000, 0, 0x202]), dict(values=[0x1010, 0, 0, 0x202]),
                 dict(values=[0x1010, 0x8000, 0, 0x08]), dict(values=[0x1010, 0x8000, 0, 0x1b])]
        for changes in cases:
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    s.analyze(stdout(event(**changes)), [image()])

    def test_actual_irq_expression_and_cs_mutation_have_opposite_outcomes(self):
        source = (ROOT / 'src/user_runtime/baremetal/diagnostics.rs').read_text(encoding='utf-8')
        matches = re.findall(r'sample\.values\s*=\s*(\[[^;]+\]);', source)
        self.assertEqual(len(matches), 1)
        expression = ast.parse(matches[0], mode='eval')
        allowed = (ast.Expression, ast.List, ast.Subscript, ast.Name, ast.Load, ast.Constant)
        self.assertTrue(all(isinstance(node, allowed) for node in ast.walk(expression)))
        self.assertTrue(all(node.id == 'frame' for node in ast.walk(expression) if isinstance(node, ast.Name)))
        for cs in [0x08, 0x1b]:
            frame = [0] * 22
            frame[10], frame[17], frame[18], frame[19], frame[20] = 0, 0x1010, cs, 0x202, 0x8000
            values = eval(compile(expression, '<actual irq sample values>', 'eval'), {'__builtins__': {}}, {'frame': frame})
            self.assertEqual(s.analyze(stdout(event(values=values)), [image()])['resolved_count'], 1)
            mutated = ast.parse(matches[0].replace('frame[19]', 'frame[18]'), mode='eval')
            wrong = eval(compile(mutated, '<counterexample CS instead of RFLAGS>', 'eval'), {'__builtins__': {}}, {'frame': frame})
            with self.assertRaisesRegex(ValueError, 'RFLAGS'):
                s.analyze(stdout(event(values=wrong)), [image()])

    def test_actual_sampler_accepts_pit_and_rejects_reschedule_ipi(self):
        source = (ROOT / 'src/user_runtime/baremetal/diagnostics.rs'
                  ).read_text(encoding='utf-8')
        conditions = re.findall(
            r'if ([^\n]+) \{\s*let mut sample = event;', source)
        self.assertEqual(len(conditions), 1)
        condition = conditions[0].replace(
            'd::PROFILE.sample_due(cpu as u16)', 'due').replace('&&', 'and')
        expression = ast.parse(condition, mode='eval')
        allowed = (ast.Expression, ast.BoolOp, ast.And, ast.Compare, ast.Eq,
                   ast.Subscript, ast.Name, ast.Load, ast.Constant)
        self.assertTrue(all(isinstance(node, allowed)
                            for node in ast.walk(expression)))
        def due(vector, active):
            frame = [0] * 22
            frame[15] = vector
            return eval(compile(expression, '<actual sample gate>', 'eval'),
                        {'__builtins__': {}},
                        {'frame': frame, 'due': active})
        self.assertTrue(due(32, True))
        self.assertFalse(due(32, False))
        self.assertFalse(due(240, True))
        self.assertFalse(due(35, True))

    def test_default_command_window_and_original_ring3_gates_remain(self):
        source = (ROOT / 'tools/diagnostics/acceptance.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        run = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'run')
        assignment = next(node for node in ast.walk(run) if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == 'commands' for target in node.targets))
        commands = [node.value for node in assignment.value.orelse.elts if isinstance(node, ast.Constant)]
        s.validate_window(commands)
        for command in ['/bin/diag trace start', '/bin/diag trace show', '/bin/diag trace stop',
                        '/bin/diag profile report', '/bin/diag events --kind 4096 --limit 6',
                        '/bin/diag-check denied', '/bin/diag-check boundary', '/bin/diag-check cancel', '/bin/diag-check shortwrite']:
            self.assertIn(command, commands)
        literals = [node.value for node in ast.walk(run) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        self.assertIn('DIAG_CHECK_DENIED_OK operations=20 invalid_pointer=permission_first includes_history=1', literals)
        for missing in s.WINDOW:
            with self.assertRaises(ValueError):
                s.validate_window([command for command in s.WINDOW if command != missing])

    def test_workload_requires_actual_cpu_symbol_session_identity_and_stop(self):
        build = s.sha(b'workload runtime')
        images = [image(s.WORKLOAD, build, 0x40000000,
                        'diagnostics_sampling_work')]
        output = workload_stdout(event(
            build=build, values=[0x40001010, 0x8000, 0, 0x202],
            pid=17, tid=23))
        result = s.analyze(output, images)
        self.assertEqual(
            s.validate_workload(output, result, build)
            ['resolved_cpu_loop_samples'], 1)
        for old, new in [
                ('end=164', 'end=163'), ('end=164', 'end=99'),
                ('blocks=100', 'blocks=257'),
                ('status=ok', 'status=cancelled'), ('stop=0', 'stop=16'),
                ('start=100', 'start=18446744073709551615'),
                ('session=9', 'session=10'),
                ('pid=17 tid=23 worker_tid=24 session',
                 'pid=18 tid=23 worker_tid=24 session'),
                ('worker_tid=24', 'worker_tid=23'),
                ('worker_cpus=2', 'worker_cpus=1'),
                ('worker_end=165', 'worker_end=163'),
                ('worker_blocks=99', 'worker_blocks=0'),
                ('freeze0=0', 'freeze0=16'),
                ('freeze1=0', 'freeze1=16'), ('join=0', 'join=4'),
                ('reclaimed=1', 'reclaimed=0'),
                ('target_ticks=64', 'target_ticks=1'),
                ('max_blocks=256', 'max_blocks=65536'),
                ('block_iterations=1048576', 'block_iterations=4096'),
                ('cancel_interval=4096', 'cancel_interval=8192')]:
            with self.subTest(old=old, new=new):
                with self.assertRaises(ValueError):
                    s.validate_workload(output.replace(old, new), result,
                                        build)
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
            s.validate_workload(output + output, result, build)
        with self.assertRaisesRegex(ValueError, 'follow the stopped'):
            s.validate_workload(stdout(event()) + output, result, build)
        kernel_only = s.analyze(stdout(event()), [image()])
        with self.assertRaisesRegex(ValueError, 'binding mismatch'):
            s.validate_workload(output, kernel_only, build)
        wrong_symbol = s.analyze(output, [image(s.WORKLOAD, build,
                                              0x40000000)])
        with self.assertRaisesRegex(ValueError, 'CPU-loop symbol'):
            s.validate_workload(output, wrong_symbol, build)
        worker_output = workload_stdout(event(
            build=build, values=[0x40001010, 0x8000, 0, 0x202],
            pid=17, tid=24))
        self.assertEqual(s.validate_workload(
            worker_output, s.analyze(worker_output, images), build)
            ['resolved_tids'], [24])
        foreign_output = workload_stdout(event(
            build=build, values=[0x40001010, 0x8000, 0, 0x202],
            pid=17, tid=25))
        with self.assertRaisesRegex(ValueError, 'binding mismatch'):
            s.validate_workload(foreign_output,
                                s.analyze(foreign_output, images), build)

    def test_copied_artifacts_independent_readback_and_tamper_fail(self):
        output = ROOT / 'target/diagnostics' / ('sampling-model-' + str(time.time_ns()))
        (output / 'kernel/x86_64-unknown-none/release').mkdir(parents=True)
        (output / 'users').mkdir()
        runtime = b'synthetic runtime model, not VM evidence'
        work_runtime = b'synthetic workload runtime model, not VM evidence'
        kernel, diag = image(), image('diag', s.sha(runtime), 0x40000000)
        workload = image(s.WORKLOAD, s.sha(work_runtime), 0x40000000,
                         'diagnostics_sampling_work')
        (output / 'kernel/x86_64-unknown-none/release/elara-user-kernel').write_bytes(kernel['elf'])
        (output / 'users/diag.elf').write_bytes(diag['elf'])
        (output / 'users/diag').write_bytes(runtime)
        (output / ('users/' + s.WORKLOAD + '.elf')).write_bytes(
            workload['elf'])
        (output / ('users/' + s.WORKLOAD)).write_bytes(work_runtime)
        (output / 'symbols.json').write_text(json.dumps(kernel['manifest']), encoding='utf-8')
        (output / 'symbols-diag.json').write_text(json.dumps(diag['manifest']), encoding='utf-8')
        (output / ('symbols-' + s.WORKLOAD + '.json')).write_text(
            json.dumps(workload['manifest']), encoding='utf-8')
        actual = workload_stdout(event(
            build=s.sha(work_runtime), pid=17, tid=23,
            values=[0x40001010, 0x8000, 0, 0x202]))
        evidence = dict(build='42' * 32, stdout=actual,
                        uart_commands=list(s.WINDOW))
        evidence['sampling'] = s.capture_sampling(output, evidence, dict(build=evidence['build']), ROOT)
        self.assertEqual(s.verify_sampling(evidence, ROOT)['resolved_count'], 1)
        # Subsequent mutable build outputs cannot replace a prior run's copied symbols.
        (output / 'users/diag.elf').write_bytes(b'later build')
        self.assertEqual(s.verify_sampling(evidence, ROOT)['resolved_count'], 1)
        bad = copy.deepcopy(evidence)
        bad['sampling']['resolved_count'] = 100
        with self.assertRaisesRegex(ValueError, 'summary'):
            s.verify_sampling(bad, ROOT)
        bad = copy.deepcopy(evidence)
        bad['stdout'] = stdout(event(build='43' * 32))
        with self.assertRaisesRegex(ValueError, 'stdout identity'):
            s.verify_sampling(bad, ROOT)
        bad = copy.deepcopy(evidence)
        bad['sampling']['artifact']['path'] = '../outside.json'
        with self.assertRaisesRegex(ValueError, 'escape'):
            s.verify_sampling(bad, ROOT)
        receipt = json.loads(s.checked(evidence['sampling']['artifact'], ROOT).read_text())
        elf_path = s.checked(receipt['images'][0]['elf'], ROOT)
        elf_path.write_bytes(elf_path.read_bytes() + b'wrong')
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            s.verify_sampling(evidence, ROOT)


if __name__ == '__main__':
    unittest.main(verbosity=2)

