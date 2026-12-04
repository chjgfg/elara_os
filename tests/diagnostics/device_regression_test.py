"""Synthetic device proof rejection tests; no fixture is VM evidence."""
from __future__ import annotations

import copy
import ast
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    'diagnostics_device_regression_tested',
    ROOT / 'tools/diagnostics/device_regression.py',
)
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)


def write_json(path, value):
    """Write a synthetic test artifact, never a production receipt."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def make_fixture(root):
    """Make a parser-only fixture; never run or claim guest hardware here."""
    root.mkdir(parents=True)
    (root / 'src').mkdir()
    (root / 'src/example.rs').write_text('// synthetic fixture\n')
    (root / 'Cargo.toml').write_text('[workspace]\n')
    (root / 'Cargo.lock').write_text('version = 4\n')
    for name in ('acceptance.py', 'completion.py'):
        path = root / 'tools/user_runtime' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / 'tools/user_runtime' / name, path)
    for name in d.TOOL_NAMES.values():
        path = root / 'target/platform-tools' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'synthetic parser fixture, never executable')
    source = d.snapshot(root)
    directory = root / 'target/diagnostics/synthetic-device-proof'
    output = directory / 'user-async'
    output.mkdir(parents=True)
    kernel = output / 'kernel.bin'
    kernel.write_bytes(
        struct.pack('<III', 0x1BADB002, 0, (-0x1BADB002) & 0xFFFFFFFF)
        + b'not executable; parser fixture'
    )
    elf = output / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    app = output / 'app/x86_64-unknown-none/release/elara-user-fixture'
    for path in (elf, app):
        path.parent.mkdir(parents=True)
        path.write_bytes(b'\x7fELF\x02' + b'parser fixture only, not ELF code')
    (output / 'users').mkdir()
    (output / 'users/shell').write_bytes(b'synthetic shell fixture')
    tools = d.existing_tools(root)
    inventory, command_rows, command_values = [], [], []

    def raw_command(kind, result, **kwargs):
        """Describe a synthetic command without executing it."""
        entry = dict(kind=kind, result=result,
                     expected_exit=33 if kind == 'vm' else 0, **kwargs)
        path = directory / 'commands' / f'{len(command_rows):04d}.json'
        write_json(path, entry)
        command_rows.append(d.row(path, root))
        command_values.append(entry)

    build_results = {}
    for phase in ('build', 'clippy'):
        args = ['cargo', phase, '--offline', '--locked', '--manifest-path',
                str(root / 'src/user_runtime/apps/Cargo.toml'),
                '--target', 'x86_64-unknown-none', '--release']
        if phase == 'clippy':
            args += ['--', '-D', 'warnings']
        raw_command('build', dict(command=args, exit_code=0, seconds=0.01,
                                  stdout='synthetic fixture build'))
    for phase in ('build', 'clippy'):
        args = ['cargo', phase, '--offline', '--locked', '--manifest-path',
                str(root / 'src/user_runtime/baremetal/Cargo.toml'),
                '--features', 'device-async', '--target',
                'x86_64-unknown-none', '--release']
        if phase == 'clippy':
            args += ['--', '-D', 'warnings']
        result = dict(command=args, exit_code=0, seconds=0.01,
                      stdout='synthetic successful build fixture')
        raw_command('build', result)
        build_results[phase] = result
    raw_command('build', dict(
        command=[str(tools['ZIG']), 'objcopy', '-O', 'binary',
                 str(elf), str(kernel)], exit_code=0, seconds=0.01,
        stdout='synthetic objcopy fixture',
    ))
    build_path = output / 'kernel-build.json'
    write_json(build_path, dict(
        source=source, features=['device-async'],
        artifact=dict(path=kernel.relative_to(root).as_posix(),
                      sha256=d.digest(kernel)),
        app_sha256=d.digest(app), **build_results,
    ))
    scenarios, uart = d.original_gates(root)
    modes = []
    for cpu in d.CPUS:
        context = 'xsave-avx' if cpu == 'max' else 'fxsave-sse'
        results = {}
        for phase in ('result', 'reboot'):
            text = '\n'.join([
                'SYNTHETIC PARSER FIXTURE; NOT HARDWARE EVIDENCE',
                'CONTEXT_MODE ' + context,
                'DEVICE_FRAMEWORK_BOOT virtio=true completion=interrupt',
                'DEVICE_ASYNC_SUBMITTED 2', 'DEVICE_ASYNC_COMPLETED 2 irq=2',
                *['PASS ' + scenario for scenario in scenarios],
                *d.COMPLETION, 'hello shell', 'disk-input!',
                'hello data\nagain', 'status=47', 'error=2',
                'DATA_CREATED' if phase == 'result' else 'DATA_RETAINED',
                'USER_ACCEPTANCE_OK', '',
            ])
            command = [
                str(tools['QEMU']), '-cpu', cpu, '-smp', '2',
                '-machine', 'pc', '-accel', 'tcg', '-m', '20M',
                '-net', 'none', '-no-reboot',
                '-kernel', str(kernel), '-drive',
                f'file={output / "swap.raw"},format=raw,'
                'if=none,id=asyncblock,cache=writeback',
                '-device',
                'virtio-blk-pci,disable-legacy=on,drive=asyncblock',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
            ]
            result = dict(command=command, exit_code=33, seconds=0.01,
                          stdout=text, uart_commands=uart,
                          uart_controls=[0, 1])
            raw_command('vm', result, cpu=cpu, phase=phase)
            results[phase] = result
        volume = bytes(10240)
        volume_hash = hashlib.sha256(volume).hexdigest()
        receipt_path = output / (
            'baremetal.json' if cpu == 'max' else 'baremetal-sse.json'
        )
        write_json(receipt_path, dict(
            source=source, cpu=cpu, context=context, scenarios=scenarios,
            image_sha256=d.digest(kernel), disk_elf_sha256=d.digest(app),
            boot_volume_unchanged=True, boot_volume_sha256=volume_hash,
            **results,
        ))
        medium = directory / (cpu + '-final.raw')
        with medium.open('wb') as stream:
            stream.truncate(16 * 1024 * 1024)
            stream.seek(1024 * 1024)
            stream.write(volume)
            stream.seek(-512, 2)
            fixture = bytearray(512)
            fixture[:4], fixture[252] = b'ELAR', 73
            stream.write(fixture)
        modes.append(dict(cpu=cpu, receipt=d.row(receipt_path, root),
                          medium=d.row(medium, root), boot_volume_bytes=10240,
                          boot_volume_sha256=volume_hash))
        inventory.extend([receipt_path, medium])
    inventory.extend([kernel, elf, app, build_path, output / 'users/shell'])
    proof = dict(
        schema=d.SCHEMA, scope=d.SCOPE, status='passed',
        source=source, observed_source=source, features=['device-async'],
        cpus=list(d.CPUS), modes=modes, build=d.row(build_path, root),
        kernel=d.row(kernel, root), elf=d.row(elf, root), app=d.row(app, root),
        commands=command_rows,
        artifacts=[d.row(path, root) for path in inventory] + command_rows,
        tools={name: dict(path=str(path), bytes=path.stat().st_size,
                         sha256=d.digest(path))
               for name, path in tools.items()},
        unverified=[],
    )
    return proof, directory


class DeviceRegressionProofTests(unittest.TestCase):
    """Reject a missing original gate instead of accepting summary status."""
    @classmethod
    def setUpClass(cls):
        cls.root = ROOT / 'target/diagnostics' / (
            'device-parser-test-' + str(time.time_ns())
        )
        cls.proof, cls.directory = make_fixture(cls.root)
        cls.scenarios, cls.uart = d.original_gates(cls.root)

    def proof_copy(self):
        """Return isolated metadata while retaining immutable fixture bytes."""
        return copy.deepcopy(self.proof)

    def boot_copy(self):
        """Return one synthetic original boot result."""
        mode = self.proof['modes'][0]
        return copy.deepcopy(d.load_row(mode['receipt'], self.root)['result'])

    def check_boot(self, result):
        """Call only the independent parser gate, without executing QEMU."""
        d.check_boot(result, 'max', False, self.scenarios, self.uart,
                     self.root / self.proof['kernel']['path'],
                     d.existing_tools(self.root)['QEMU'])

    def test_complete_synthetic_fixture_is_read_only_and_runs_nothing(self):
        files = list(self.directory.rglob('*'))
        before = {str(p): p.stat().st_mtime_ns for p in files if p.is_file()}
        with mock.patch.object(d, 'module', side_effect=AssertionError(
                'verifier must never execute a runner')):
            verdict = d.verify(self.proof, root=self.root)
        self.assertEqual(verdict['vm_starts'], 4)
        self.assertEqual(before, {str(p): p.stat().st_mtime_ns
                                  for p in files if p.is_file()})

    def test_report_files_only_source_shape_is_supported(self):
        expected = {'files': self.proof['source']['files']}
        self.assertEqual(d.verify(self.proof, root=self.root,
                                 expected_source=expected)['status'], 'passed')
        expected['files'] = []
        with self.assertRaisesRegex(ValueError, 'aggregate source'):
            d.verify(self.proof, root=self.root, expected_source=expected)

    def test_status_features_cpu_and_source_are_not_summary_authority(self):
        changes = [('status', 'incomplete'), ('features', []),
                   ('features', ['device-model']), ('cpus', ['max']),
                   ('source', {'files': []}), ('observed_source', {})]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                proof = self.proof_copy()
                proof[field] = value
                with self.assertRaises(ValueError):
                    d.verify(proof, root=self.root)

    def test_missing_reboot_or_sse_cannot_be_promoted(self):
        for modes in [[], self.proof['modes'][:1],
                      list(reversed(self.proof['modes']))]:
            proof = self.proof_copy()
            proof['modes'] = modes
            with self.assertRaises(ValueError):
                d.verify(proof, root=self.root)

    def test_unsafe_paths_and_omitted_recursive_artifacts_are_rejected(self):
        for name in ['../foreign.json', '/absolute.json',
                     'C:/Windows/example', 'target\\escape']:
            proof = self.proof_copy()
            proof['artifacts'][0]['path'] = name
            with self.assertRaises(ValueError):
                d.verify(proof, root=self.root)
        proof = self.proof_copy()
        proof['artifacts'] = proof['artifacts'][1:]
        with self.assertRaises(ValueError):
            d.verify(proof, root=self.root)

    def test_actual_artifact_hash_and_tool_hash_are_rechecked(self):
        for target in ['artifacts', 'tools']:
            proof = self.proof_copy()
            if target == 'artifacts':
                proof['artifacts'][0]['sha256'] = '00' * 32
            else:
                proof['tools']['QEMU']['sha256'] = '00' * 32
            with self.assertRaises(ValueError):
                d.verify(proof, root=self.root)

    def test_raw_build_commands_cannot_be_omitted_or_reordered(self):
        for change in ['drop', 'reverse', 'duplicate']:
            proof = self.proof_copy()
            if change == 'drop':
                proof['commands'] = proof['commands'][1:]
            elif change == 'reverse':
                proof['commands'].reverse()
            else:
                proof['commands'].append(proof['commands'][0])
            with self.assertRaises(ValueError):
                d.verify(proof, root=self.root)

    def test_irq_backend_and_nonzero_count_are_necessary(self):
        for old, new in [
            ('completion=interrupt', 'completion=polled'),
            ('DEVICE_ASYNC_SUBMITTED 2', 'DEVICE_ASYNC_SUBMITTED 1'),
            ('DEVICE_ASYNC_COMPLETED 2 irq=2',
             'DEVICE_ASYNC_COMPLETED 2 irq=0'),
            ('DEVICE_ASYNC_COMPLETED 2 irq=2', ''),
        ]:
            result = self.boot_copy()
            result['stdout'] = result['stdout'].replace(old, new)
            with self.assertRaises(ValueError):
                self.check_boot(result)

    def test_passed_summary_cannot_replace_original_scenarios(self):
        for old, new in [('PASS ' + d.SCENARIO, ''),
                         ('USER_ACCEPTANCE_OK', ''),
                         ('CONTEXT_MODE xsave-avx',
                          'CONTEXT_MODE fxsave-sse')]:
            result = self.boot_copy()
            result['stdout'] = result['stdout'].replace(old, new)
            with self.assertRaises(ValueError):
                self.check_boot(result)

    def test_original_shell_job_control_gates_remain_required(self):
        changes = [('uart_commands', []), ('uart_controls', [0]),
                   ('exit_code', 0)]
        for field, value in changes:
            result = self.boot_copy()
            result[field] = value
            with self.assertRaises(ValueError):
                self.check_boot(result)
        markers = ['IFUNC_CONSTRUCTOR_RING3_OK', 'nested-ok', 'hello shell']
        for marker in markers:
            result = self.boot_copy()
            result['stdout'] = result['stdout'].replace(marker, '')
            with self.assertRaises(ValueError):
                self.check_boot(result)

    def test_vm_must_use_real_async_virtio_and_two_cpus(self):
        for old, new in [
            ('2', '1'), ('max', 'qemu64'),
            ('virtio-blk-pci,disable-legacy=on,drive=asyncblock', 'e1000'),
        ]:
            result = self.boot_copy()
            result['command'][result['command'].index(old)] = new
            with self.assertRaises(ValueError):
                self.check_boot(result)

    def test_reboot_requires_retained_data_and_no_created_marker(self):
        result = self.boot_copy()
        with self.assertRaises(ValueError):
            d.check_boot(result, 'max', True, self.scenarios, self.uart,
                         self.root / self.proof['kernel']['path'],
                         d.existing_tools(self.root)['QEMU'])

    def test_hardware_failure_markers_cannot_hide_behind_exit_33(self):
        for marker in ['FAIL hidden_hardware_failure', 'ATA_ERROR timeout']:
            result = self.boot_copy()
            result['stdout'] += marker + '\n'
            with self.assertRaises(ValueError):
                self.check_boot(result)

    def test_source_snapshot_excludes_nested_cargo_target(self):
        path = self.root / 'src/nested/target/generated.rs'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('not source\n')
        self.assertEqual(d.snapshot(self.root), self.proof['source'])

    def test_medium_fixture_and_boot_volume_are_checked_from_bytes(self):
        mode = self.proof['modes'][0]
        path = self.root / mode['medium']['path']
        d.check_medium(path, mode)
        for at in [1024 * 1024, path.stat().st_size - 512 + 252]:
            with path.open('r+b') as stream:
                stream.seek(at)
                old = stream.read(1)
                stream.seek(at)
                stream.write(bytes([old[0] ^ 1]))
            try:
                with self.assertRaises(ValueError):
                    d.check_medium(path, mode)
            finally:
                with path.open('r+b') as stream:
                    stream.seek(at)
                    stream.write(old)

    def test_strict_cargo_requires_original_manifest_target_and_warnings(self):
        manifest = self.root / 'src/user_runtime/baremetal/Cargo.toml'
        receipt = d.load_row(self.proof['build'], self.root)
        original = receipt['clippy']
        d.strict_cargo(original, 'clippy', manifest, ('device-async',))
        for flag in ['--locked', '--offline', '--release', 'warnings']:
            result = copy.deepcopy(original)
            result['command'].remove(flag)
            with self.assertRaises(ValueError):
                d.strict_cargo(result, 'clippy', manifest, ('device-async',))
        for flag, value in [('--manifest-path', str(self.root / 'other')),
                            ('--target', 'x86_64-pc-windows-msvc'),
                            ('--features', 'device-model')]:
            result = copy.deepcopy(original)
            result['command'][result['command'].index(flag) + 1] = value
            with self.assertRaises(ValueError):
                d.strict_cargo(result, 'clippy', manifest, ('device-async',))


class UartAcceptanceControlTests(unittest.TestCase):
    """Exercise the real driver and completion assertions with model-only I/O."""

    def replay(self, sleep_windows, *, events=None):
        producer = ROOT / 'tools/user_runtime/acceptance.py'
        completion = ROOT / 'tools/user_runtime/completion.py'
        tree = ast.parse(producer.read_text(encoding='utf-8'))
        complete = ast.parse(completion.read_text(encoding='utf-8'))
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in ('uart_control_ready', 'capture_vm')]
        wrapper = next(node for node in complete.body if isinstance(node, ast.FunctionDef)
                       and node.name == 'capture_vm')
        original_events = ast.literal_eval(next(node.value for node in complete.body
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Attribute)
                and target.attr == 'UART_EVENTS' for target in node.targets)))
        events = original_events if events is None else events
        commands = list(d.original_gates(ROOT)[1])
        at = commands.index('sleep 100000')
        commands[at:at+1] = ['sleep 100000'] * len(sleep_windows)
        lines = ['shell>\n']
        fixture = '\n'.join([*d.COMPLETION, 'hello shell', 'disk-input!',
                              'error=2', 'hello data\nagain', 'status=47']) + '\n'
        windows = iter(sleep_windows)
        for index, command in enumerate(commands):
            if index == 0:
                lines.extend(fixture.splitlines(keepends=True))
            if command == 'sleep 100000':
                lines.extend(line + '\n' for line in next(windows))
            if command == 'fg':
                lines.extend(['foreground=77\n', 'foreground=77\n'])
            if command == 'sleep 2 &':
                lines.append('JOB_WAIT_READY\n')
            lines.append('shell>\n')
        state = dict(line=-1, command=None, ready=False, foreground=False, controls=[])

        def readline():
            state['line'] += 1
            if state['line'] == len(lines):
                return ''
            line = lines[state['line']]
            if state['command'] == 'sleep 100000':
                state['ready'] |= line == 'JOB_WAIT_READY\n'
                state['foreground'] |= line == 'foreground=77\n'
            return line

        def send(payload):
            if payload.endswith(b'\n'):
                state['command'] = payload.decode().rstrip('\n')
                state['ready'] = state['foreground'] = False
            else:
                state['controls'].append(dict(key=payload, command=state['command'],
                    ready=state['ready'], foreground=state['foreground']))

        connection, listener, child, timer = (mock.Mock() for _ in range(4))
        connection.makefile.return_value.readline.side_effect = readline
        connection.sendall.side_effect = send
        listener.getsockname.return_value = ('127.0.0.1', 12345)
        listener.accept.return_value = (connection, None)
        child.wait.return_value = child.poll.return_value = 33
        child.stdout.read.return_value = ''
        timer_factory = mock.Mock(return_value=timer)
        popen = mock.Mock(return_value=child)
        namespace = dict(ROOT=ROOT, UART_COMMANDS=commands, UART_EVENTS=events, require=d.require,
            socket=SimpleNamespace(socket=mock.Mock(return_value=listener)),
            subprocess=SimpleNamespace(list2cmdline=subprocess.list2cmdline, Popen=popen,
                DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT),
            threading=SimpleNamespace(Event=threading.Event, Timer=timer_factory),
            time=SimpleNamespace(monotonic=lambda: 0))
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(producer), 'exec'), namespace)
        checked = dict(_capture_vm=namespace['capture_vm'], a=SimpleNamespace(require=d.require),
                       re=__import__('re'))
        exec(compile(ast.Module(body=[wrapper], type_ignores=[]), str(completion), 'exec'), checked)
        error = None
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                result = checked['capture_vm'](['fixture-only-not-qemu', '-serial', 'stdio'], 33)
                self.assertEqual(result['uart_commands'], commands)
                self.assertEqual(result['uart_controls'], [0, 1])
            except ValueError as failure:
                error = str(failure)
        timer_factory.assert_called_once_with(180, mock.ANY)
        timer.start.assert_called_once_with()
        timer.cancel.assert_called_once_with()
        connection.settimeout.assert_called_once_with(180)
        listener.settimeout.assert_called_once_with(30)
        popen.assert_called_once()
        return state, error

    def test_both_legal_orders_wait_for_ready_and_foreground(self):
        for order in [('JOB_WAIT_READY', 'foreground=77'),
                      ('foreground=77', 'JOB_WAIT_READY')]:
            with self.subTest(order=order):
                state, error = self.replay([order])
                self.assertIsNone(error)
                stop = [entry for entry in state['controls'] if entry['key'] == b'\x1a']
                self.assertEqual(len(stop), 1)
                self.assertTrue(stop[0]['ready'])
                self.assertTrue(stop[0]['foreground'], 'UART_CTRL_Z_BEFORE_HANDOFF')

    def test_missing_either_marker_keeps_original_completion_assertion_red(self):
        for order in [('JOB_WAIT_READY',), ('foreground=77',)]:
            with self.subTest(order=order):
                state, error = self.replay([order])
                self.assertEqual(error, 'job control keys not consumed')
                self.assertFalse(any(entry['key'] == b'\x1a' for entry in state['controls']))

    def test_previous_command_observation_does_not_leak_to_same_command(self):
        state, error = self.replay([('JOB_WAIT_READY',), ('foreground=77',)])
        self.assertEqual(error, 'job control keys not consumed')
        self.assertFalse(any(entry['key'] == b'\x1a' for entry in state['controls']))

    def test_repeated_markers_send_each_control_only_once(self):
        state, error = self.replay([('JOB_WAIT_READY', 'JOB_WAIT_READY',
                                     'foreground=77', 'foreground=77', 'JOB_WAIT_READY')])
        self.assertIsNone(error)
        self.assertEqual([entry['key'] for entry in state['controls']], [b'\x1a', b'\x03'])

    def test_fg_preserves_original_single_foreground_gate(self):
        state, error = self.replay([('JOB_WAIT_READY', 'foreground=77')])
        self.assertIsNone(error)
        continued = [entry for entry in state['controls'] if entry['key'] == b'\x03']
        self.assertEqual(len(continued), 1)
        self.assertEqual(continued[0]['command'], 'fg')
        self.assertFalse(continued[0]['ready'])

    def test_platform_resume_string_marker_and_empty_payload_stay_supported(self):
        path = ROOT / 'tools/device/platform_resume.py'
        tree = ast.parse(path.read_text(encoding='utf-8'))
        events = ast.literal_eval(next(node.value for node in ast.walk(tree)
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Attribute)
                and target.attr == 'UART_EVENTS' for target in node.targets)))
        state, error = self.replay([('DEFERRED_SYSCALL_STOPPED',)], events=events)
        self.assertIsNone(error)
        self.assertEqual([entry['key'] for entry in state['controls']], [b'', b'\x03'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
