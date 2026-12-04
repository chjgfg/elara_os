"""Source-bound real device-async QEMU evidence and read-only verification.

run() reuses tools/device/platform.py::users and its original strict gates.
verify() never executes recorded commands or receipt-supplied Python code.
All generated artifacts remain below a new target/diagnostics directory.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
SCHEMA = 'elara.diagnostics.device-irq-regression.v1'
SCOPE = 'real-qemu-ring3-device-async-max-qemu64-reboot'
SCENARIO = 'ring3_async_device_block_irq_wake_shared_runtime'
CPUS = ('max', 'qemu64')
EXTENSIONS = {'.rs', '.S', '.c', '.h', '.ld', '.toml', '.lock', '.py'}
TOOL_ROOT = Path(
    'D:/develop/workspace/rust_workspace/elara_os/target/platform-tools'
)
TOOL_NAMES = {
    'QEMU': 'qemu-20260811/qemu-system-x86_64.exe',
    'ZIG': 'zig-x86_64-windows-0.14.1/zig.exe',
}
COMPLETION = (
    'IFUNC_CONSTRUCTOR_RING3_OK', 'DLOPEN_DLSYM_TLS_REOPEN_RING3_OK',
    'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK',
    'SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK', 'DLCLOSE_FINI_RING3_OK',
    'PROGRAM_FINI_2\nPROGRAM_FINI_1', 'status=79', 'pipeline-ok',
    'redirect-ok\nappend-ok', '/data/work', 'nested-ok',
    'stopped=', 'running=',
)


def require(condition, reason):
    """Reject incomplete or inconsistent evidence explicitly."""
    if not condition:
        raise ValueError(reason)


def digest(path):
    """Hash actual artifact bytes."""
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def row(path, root=ROOT):
    """Describe one workspace-relative file without following foreign paths."""
    path = Path(path).resolve()
    root = Path(root).resolve()
    require(path.is_relative_to(root), 'artifact outside workspace')
    return dict(path=path.relative_to(root).as_posix(),
                bytes=path.stat().st_size, sha256=digest(path))


def snapshot(root=ROOT):
    """Match the original producer snapshot, excluding nested target trees."""
    root = Path(root).resolve()
    paths = set()
    for directory in ('src', 'tests', 'tools'):
        for parent, directories, names in os.walk(root / directory):
            directories[:] = [name for name in directories if name != 'target']
            paths.update(
                Path(parent) / name for name in names
                if Path(name).suffix in EXTENSIONS
                and (Path(parent) / name).is_file()
            )
    paths.update(root / name for name in ('Cargo.toml', 'Cargo.lock')
                 if (root / name).is_file())
    files = [row(path, root) for path in sorted(paths)]
    encoded = '\n'.join(
        f"{item['path']}:{item['bytes']}:{item['sha256']}" for item in files
    ).encode()
    return dict(count=len(files), sha256=hashlib.sha256(encoded).hexdigest(),
                files=files)


def checked_path(item, root, *, artifact=True):
    """Check path syntax, containment, byte count and actual SHA-256."""
    require(isinstance(item, dict), 'missing artifact row')
    name = item.get('path')
    require(isinstance(name, str) and name and ':' not in name
            and '\\' not in name and not name.startswith('/')
            and '..' not in Path(name).parts, 'unsafe artifact path')
    path = (root / name).resolve()
    require(path.is_relative_to(root) and path.is_file(),
            'artifact missing or outside workspace: ' + name)
    if artifact:
        require(path.is_relative_to(root / 'target/diagnostics'),
                'device evidence outside target/diagnostics')
    require(item == row(path, root), 'artifact bytes/hash mismatch: ' + name)
    return path


def load_row(item, root):
    """Read a fully checked JSON artifact."""
    return json.loads(checked_path(item, root).read_text(encoding='utf-8'))


def save(path, value):
    """Write a new JSON file and verify semantic round-trip."""
    require(not path.exists(), 'refuse to overwrite evidence: ' + str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n',
                    encoding='utf-8')
    require(json.loads(path.read_text(encoding='utf-8')) == value,
            'JSON round-trip mismatch')


def existing_tools(root=ROOT):
    """Resolve only the existing local or established external toolkit."""
    def locate(name):
        candidates = [root / 'target/platform-tools' / name, TOOL_ROOT / name]
        found = next((p for p in candidates if p.is_file()), None)
        require(found is not None, 'missing existing tool: ' + name)
        return found.resolve()
    return {key: locate(name) for key, name in TOOL_NAMES.items()}


def literal_assignment(path, name, *, attribute=False):
    """Read an original literal gate without executing source code."""
    tree = ast.parse(path.read_text(encoding='utf-8'))
    matches = [node.value for node in tree.body
               if isinstance(node, ast.Assign)
               and any((isinstance(t, ast.Attribute) and t.attr == name)
                       if attribute else
                       (isinstance(t, ast.Name) and t.id == name)
                       for t in node.targets)]
    require(len(matches) == 1, 'ambiguous original gate: ' + name)
    return matches[0]


def original_gates(root):
    """Recover original scenario/UART contracts from source-bound literals."""
    base = root / 'tools/user_runtime/acceptance.py'
    completion = root / 'tools/user_runtime/completion.py'
    scenarios = ast.literal_eval(literal_assignment(base, 'SCENARIOS'))
    require(SCENARIO not in scenarios, 'duplicate original async scenario')
    index = scenarios.index('smp_ring3_preemption_migration_reclaim') + 1
    scenarios.insert(index, SCENARIO)
    uart = ast.literal_eval(literal_assignment(base, 'UART_COMMANDS'))
    extension = literal_assignment(
        completion, 'UART_COMMANDS', attribute=True
    )
    require(isinstance(extension, ast.BinOp)
            and isinstance(extension.op, ast.Add), 'completion gate changed')
    return scenarios, uart[:-1] + ast.literal_eval(extension.right)


def command_result(result, expected):
    """Require a complete recorded invocation and exact expected exit."""
    require(isinstance(result, dict), 'missing command result')
    command = result.get('command')
    require(isinstance(command, list) and bool(command)
            and all(isinstance(value, str) and value for value in command),
            'missing raw command')
    require(type(result.get('exit_code')) is int
            and result['exit_code'] == expected, 'unexpected command exit')
    require(isinstance(result.get('stdout'), str), 'missing raw stdout')
    require(isinstance(result.get('seconds'), (int, float))
            and result['seconds'] >= 0, 'missing command duration')


def option(command, key):
    """Read an unambiguous paired command option."""
    require(command.count(key) == 1,
            'missing/duplicate command option: ' + key)
    index = command.index(key)
    require(index + 1 < len(command), 'missing command option value')
    return command[index + 1]


def strict_cargo(result, phase, manifest, features=()):
    """Validate the original locked offline freestanding build/lint gate."""
    command_result(result, 0)
    args = result['command']
    require(args[:2] == ['cargo', phase]
            and Path(option(args, '--manifest-path')).resolve() == manifest
            and all(flag in args for flag in
                    ('--offline', '--locked', '--release'))
            and option(args, '--target') == 'x86_64-unknown-none',
            'missing strict original device build')
    if features:
        require(option(args, '--features') == ','.join(features),
                'wrong original build features')
    if phase == 'clippy':
        require(args[-3:] == ['--', '-D', 'warnings'],
                'original Clippy warnings were not denied')


def check_boot(result, cpu, reboot, scenarios, uart, kernel, qemu):
    """Independently verify real original IRQ, shell and reboot gates."""
    command_result(result, 33)
    command = result['command']
    require(Path(command[0]).resolve() == qemu, 'wrong QEMU executable')
    require(option(command, '-cpu') == cpu
            and option(command, '-smp') == '2'
            and Path(option(command, '-kernel')).resolve() == kernel,
            'wrong VM CPU/SMP/kernel')
    require(option(command, '-machine') == 'pc'
            and option(command, '-accel') == 'tcg'
            and option(command, '-m') == '20M'
            and option(command, '-net') == 'none'
            and '-no-reboot' in command, 'original VM platform changed')
    require(command.count('-device') == 2
            and 'virtio-blk-pci,disable-legacy=on,drive=asyncblock' in command
            and 'isa-debug-exit,iobase=0xf4,iosize=0x04' in command,
            'missing original real VirtIO device')
    drive = option(command, '-drive')
    require('if=none,id=asyncblock' in drive and 'if=ide' not in drive,
            'VM did not bind the original async block fixture')
    disk_name = drive.split(',')[0].removeprefix('file=')
    require(Path(disk_name).resolve() == kernel.parent / 'swap.raw',
            'VM disk is detached from the original build directory')
    output = result['stdout']
    require('DEVICE_FRAMEWORK_BOOT virtio=true completion=interrupt' in output
            and 'DEVICE_ASYNC_SUBMITTED 2' in output,
            'missing interrupt backend/submission')
    counts = re.findall(r'^DEVICE_ASYNC_COMPLETED 2 irq=([0-9]+)\s*$',
                        output, re.M)
    require(len(counts) == 1 and int(counts[0]) > 0,
            'missing real nonzero completion IRQ')
    require(re.findall(r'^PASS (\S+)', output, re.M) == scenarios,
            'original hardware scenarios mismatch')
    mode = 'xsave-avx' if cpu == 'max' else 'fxsave-sse'
    require('CONTEXT_MODE ' + mode in output
            and 'USER_ACCEPTANCE_OK' in output, 'incomplete original business')
    require(re.search(r'^FAIL(?:\s|$)', output, re.M) is None
            and 'ATA_ERROR' not in output, 'hardware failure in raw output')
    require(('DATA_RETAINED' in output and 'DATA_CREATED' not in output)
            if reboot else 'DATA_CREATED' in output,
            'missing real first/reboot persistence gate')
    require(all(marker in output for marker in COMPLETION),
            'original completion business missing')
    shell = ('hello shell', 'disk-input!', 'hello data\nagain', 'status=47')
    require(all(marker in output for marker in shell),
            'original shell response missing')
    require(result.get('uart_commands') == uart
            and result.get('uart_controls') == [0, 1]
            and re.findall(r'^error=([0-9]+)$', output, re.M) == ['2'],
            'original interactive/job-control gate missing')


def check_medium(path, mode):
    """Check retained fixture and exact original read-only boot volume."""
    require(path.stat().st_size == 16 * 1024 * 1024,
            'wrong original device medium size')
    size = mode.get('boot_volume_bytes')
    require(type(size) is int and 10240 <= size <= 1024 * 1024
            and size % 10240 == 0, 'invalid original boot volume size')
    with path.open('rb') as stream:
        stream.seek(-512, 2)
        fixture = stream.read(512)
        stream.seek(1024 * 1024)
        volume = stream.read(size)
    expected = bytearray(512)
    expected[:4], expected[252] = b'ELAR', 73
    require(fixture == expected, 'original reserved read fixture changed')
    require(hashlib.sha256(volume).hexdigest()
            == mode['boot_volume_sha256'], 'read-only boot volume changed')


def verify(path_or_dict, *, root=ROOT, expected_source=None):
    """Read-only recursive proof check; return passed or raise ValueError."""
    root = Path(root).resolve()
    if isinstance(path_or_dict, dict):
        proof = path_or_dict
    else:
        path = Path(path_or_dict).resolve()
        require(path.is_relative_to(root / 'target/diagnostics'),
                'receipt outside target/diagnostics')
        proof = json.loads(path.read_text(encoding='utf-8'))
    require(proof.get('schema') == SCHEMA and proof.get('scope') == SCOPE
            and proof.get('status') == 'passed',
            'unsupported/incomplete proof')
    current = snapshot(root)
    source = proof.get('source')
    require(source == current and proof.get('observed_source') == current,
            'device source differs before/after/current')
    if expected_source is not None:
        require(isinstance(expected_source, dict)
                and expected_source.get('files') == current['files'],
                'device source differs from aggregate source')
    require(proof.get('features') == ['device-async']
            and proof.get('cpus') == list(CPUS),
            'wrong device feature/CPU scope')
    artifacts = proof.get('artifacts')
    require(isinstance(artifacts, list) and bool(artifacts),
            'missing recursive device artifacts')
    paths = [checked_path(item, root) for item in artifacts]
    require(len(paths) == len(set(paths)), 'duplicate artifact path')
    by_path = {item['path']: item for item in artifacts}

    def artifact(item):
        """Reject a referenced file omitted from the recursive inventory."""
        require(isinstance(item, dict)
                and by_path.get(item.get('path')) == item,
                'referenced artifact omitted from inventory')
        return checked_path(item, root)

    tools = existing_tools(root)
    require(proof.get('tools') == {name: dict(path=str(path),
            bytes=path.stat().st_size, sha256=digest(path))
            for name, path in tools.items()}, 'tool identity changed')
    manifest = load_row(proof.get('build'), root)
    artifact(proof['build'])
    require(manifest.get('source') == source
            and manifest.get('features') == ['device-async'],
            'original build source/features differ')
    kernel = artifact(proof.get('kernel'))
    elf = artifact(proof.get('elf'))
    app = artifact(proof.get('app'))
    require(kernel.name == 'kernel.bin'
            and kernel.parent.name == 'user-async'
            and elf == kernel.parent
            / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
            and app == kernel.parent
            / 'app/x86_64-unknown-none/release/elara-user-fixture'
            and artifact(proof['build']) == kernel.parent
            / 'kernel-build.json', 'original build paths changed')
    require(elf.read_bytes()[:5] == b'\x7fELF\x02', 'missing kernel ELF64')
    require(app.read_bytes()[:5] == b'\x7fELF\x02'
            and manifest.get('app_sha256') == proof['app']['sha256'],
            'original user fixture ELF identity mismatch')
    original = manifest.get('artifact', {})
    require(original.get('path') == proof['kernel']['path']
            and original.get('sha256') == proof['kernel']['sha256'],
            'original kernel artifact mismatch')
    raw = kernel.read_bytes()[:8192]
    at = raw.find(struct.pack('<I', 0x1BADB002))
    require(at >= 0 and len(raw) >= at + 12
            and sum(struct.unpack_from('<III', raw, at)) & 0xFFFFFFFF == 0,
            'missing original Multiboot kernel')
    commands = [load_row(item, root) for item in proof.get('commands', [])]
    require(bool(commands), 'missing original raw commands')
    [artifact(item) for item in proof['commands']]
    command_paths = [root / item['path'] for item in proof['commands']]
    command_directory = kernel.parent.parent / 'commands'
    require(command_paths == [command_directory / f'{index:04d}.json'
                              for index in range(len(command_paths))]
            and set(command_paths) == set(command_directory.glob('*.json')),
            'raw command sequence omitted, reordered or duplicated')
    for entry in commands:
        require(entry.get('kind') in ('build', 'vm'), 'unknown command kind')
        expected = 33 if entry['kind'] == 'vm' else 0
        require(entry.get('expected_exit') == expected,
                'wrong declared command exit')
        command_result(entry.get('result'), expected)
    builds = [entry['result'] for entry in commands
              if entry['kind'] == 'build']
    require(manifest.get('build') in builds
            and manifest.get('clippy') in builds,
            'original build/clippy command omitted')
    require(any(result['command'][0] == str(tools['ZIG'])
                and result['command'][1:4] == ['objcopy', '-O', 'binary']
                and result['command'][-2:] == [str(elf), str(kernel)]
                for result in builds),
            'original ELF to kernel command omitted')
    for key, phase in [('build', 'build'), ('clippy', 'clippy')]:
        result = manifest[key]
        strict_cargo(result, phase, root
                     / 'src/user_runtime/baremetal/Cargo.toml',
                     ('device-async',))
    for phase in ('build', 'clippy'):
        app_manifest = root / 'src/user_runtime/apps/Cargo.toml'
        app_commands = [result for result in builds
                        if result['command'][:2] == ['cargo', phase]
                        and '--manifest-path' in result['command']
                        and Path(option(result['command'],
                                        '--manifest-path')).resolve()
                        == app_manifest]
        require(len(app_commands) == 1, 'original user fixture build omitted')
        strict_cargo(app_commands[0], phase, app_manifest)
    users = kernel.parent / 'users'
    require(users.is_dir() and any(users.iterdir())
            and all(path.relative_to(root).as_posix() in by_path
                    for path in users.iterdir() if path.is_file()),
            'original user build artifacts omitted')
    modes = proof.get('modes')
    require(isinstance(modes, list)
            and [mode.get('cpu') for mode in modes] == list(CPUS),
            'both original CPU modes are required')
    require(len({mode['medium']['path'] for mode in modes}) == 2,
            'CPU modes must retain separate final medium snapshots')
    scenarios, uart = original_gates(root)
    for mode in modes:
        retained = load_row(mode.get('receipt'), root)
        artifact(mode['receipt'])
        require(retained.get('source') == source
                and retained.get('cpu') == mode['cpu']
                and retained.get('scenarios') == scenarios
                and retained.get('image_sha256') == proof['kernel']['sha256']
                and retained.get('disk_elf_sha256') == proof['app']['sha256']
                and retained.get('boot_volume_unchanged') is True,
                'original VM receipt identity mismatch')
        require(mode.get('boot_volume_sha256')
                == retained.get('boot_volume_sha256'), 'boot hash detached')
        check_medium(artifact(mode.get('medium')), mode)
        vm_entries = [entry for entry in commands if entry['kind'] == 'vm'
                      and entry.get('cpu') == mode['cpu']]
        require(len(vm_entries) == 2, 'missing/extra first/reboot command')
        for index, phase in enumerate(('result', 'reboot')):
            result = retained.get(phase)
            require(vm_entries[index]['result'] == result
                    and vm_entries[index].get('phase') == phase,
                    'VM raw command differs from original receipt')
            check_boot(result, mode['cpu'], index == 1, scenarios, uart,
                       kernel, tools['QEMU'])
    require(sum(entry['kind'] == 'vm' for entry in commands) == 4,
            'require exactly four actual VM starts')
    return dict(status='passed', schema=SCHEMA, cpu_modes=list(CPUS),
                vm_starts=4, scope=SCOPE)


def module(name, path):
    """Load an original production runner without modifying its source."""
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


class Tee(io.TextIOBase):
    """Retain failure transcripts while preserving live console output."""
    def __init__(self, original):
        self.original, self.buffer = original, io.StringIO()

    def write(self, text):
        self.original.write(text)
        self.buffer.write(text)
        return len(text)

    def flush(self):
        self.original.flush()


def run(output):
    """Build original device-async and run both CPU modes, four boots total."""
    output = Path(output).resolve()
    require(output.is_relative_to(OUT.resolve()) and not output.exists(),
            'output must be a new target/diagnostics directory')
    tools = existing_tools()
    output.mkdir(parents=True)
    platform = module('diagnostics_device_platform',
                      ROOT / 'tools/device/platform.py')
    original_module = platform.module
    commands, modes, failures = [], [], []
    active = dict(cpu=None, boots=0)
    producer = module('diagnostics_device_source',
                      ROOT / 'tools/user_runtime/acceptance.py')
    before = producer.snapshot()
    require(before == snapshot(), 'unified producer snapshot differs')
    platform.OUT = output
    platform.device.snapshot = producer.snapshot

    def record(function, kind, args, kwargs):
        """Persist every successful raw call and any failure transcript."""
        tee = Tee(sys.stdout)
        entry = dict(kind=kind, expected_exit=33 if kind == 'vm' else 0)
        if kind == 'vm':
            entry.update(cpu=active['cpu'],
                         phase='result' if active['boots'] == 0 else 'reboot')
            active['boots'] += 1
        try:
            with contextlib.redirect_stdout(tee):
                result = function(*args, **kwargs)
            entry['result'] = result
            return result
        except Exception as error:
            entry.update(error=type(error).__name__ + ': ' + str(error),
                         transcript=tee.buffer.getvalue())
            raise
        finally:
            path = output / 'commands' / f'{len(commands):04d}.json'
            save(path, entry)
            commands.append(path)

    def adapted(name, path):
        """Patch only process-local paths, snapshot and capture boundaries."""
        loaded = original_module(name, path)
        if Path(path).resolve() == ROOT / 'tools/user_runtime/acceptance.py':
            loaded.QEMU, loaded.ZIG = tools['QEMU'], tools['ZIG']
            loaded.base.QEMU, loaded.base.ZIG = tools['QEMU'], tools['ZIG']
            loaded.snapshot = producer.snapshot
            capture, vm = loaded.capture, loaded.capture_vm
            loaded.capture = lambda *a, **k: record(capture, 'build', a, k)
            loaded.base.capture = loaded.capture
            loaded.capture_vm = lambda *a, **k: record(vm, 'vm', a, k)
        return loaded

    platform.module = adapted
    try:
        platform.users(build=True)
        for cpu in CPUS:
            active.update(cpu=cpu, boots=0)
            platform.users(cpu=cpu)
            directory = output / 'user-async'
            receipt_path = directory / (
                'baremetal.json' if cpu == 'max' else 'baremetal-sse.json'
            )
            receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
            medium = output / (cpu + '-final.raw')
            shutil.copyfile(directory / 'swap.raw', medium)
            data = medium.read_bytes()[1024 * 1024:2 * 1024 * 1024]
            size = next((size for size in range(10240, len(data) + 1, 10240)
                         if hashlib.sha256(data[:size]).hexdigest()
                         == receipt['boot_volume_sha256']), None)
            require(size is not None, 'cannot bind original boot volume bytes')
            modes.append(dict(cpu=cpu, receipt=row(receipt_path),
                              medium=row(medium), boot_volume_bytes=size,
                              boot_volume_sha256=receipt[
                                  'boot_volume_sha256']))
    except Exception as error:
        failures.append(type(error).__name__ + ': ' + str(error))
    after = producer.snapshot()
    directory = output / 'user-async'
    kernel = directory / 'kernel.bin'
    elf = directory / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    build = directory / 'kernel-build.json'
    selected = [*commands, kernel, elf, build]
    app = directory / 'app/x86_64-unknown-none/release/elara-user-fixture'
    selected += [app]
    selected += [p for p in (directory / 'users').glob('*') if p.is_file()]
    selected += [output / (cpu + '-final.raw') for cpu in CPUS]
    selected += [directory / name for name in
                 ('baremetal.json', 'baremetal-sse.json')]
    proof = dict(
        schema=SCHEMA, scope=SCOPE, status='incomplete', source=before,
        observed_source=after, features=['device-async'], cpus=list(CPUS),
        tools={name: dict(path=str(path), bytes=path.stat().st_size,
                         sha256=digest(path)) for name, path in tools.items()},
        commands=[row(path) for path in commands], modes=modes,
        artifacts=[row(path) for path in sorted(set(selected))
                   if path.is_file()],
        unverified=failures,
    )
    if all(path.is_file() for path in (kernel, elf, app, build)):
        proof.update(kernel=row(kernel), elf=row(elf), app=row(app),
                     build=row(build))
    if not failures and before == after:
        proof['status'] = 'passed'
        try:
            verify(proof)
        except Exception as error:
            proof['status'] = 'incomplete'
            proof['unverified'].append(
                type(error).__name__ + ': ' + str(error))
    if before != after:
        proof['unverified'].append(
            'source changed during real device regression')
    path = output / 'receipt.json'
    save(path, proof)
    print('DIAGNOSTICS_DEVICE_RECEIPT', path, flush=True)
    print('DIAGNOSTICS_DEVICE_STATUS', proof['status'], flush=True)
    return path


def main(argv=None):
    """Produce real evidence or verify a receipt without executing it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=OUT / ('device-' + str(time.time_ns())))
    parser.add_argument('--verify', type=Path)
    options = parser.parse_args(argv)
    try:
        if options.verify is not None:
            print(json.dumps(verify(options.verify), ensure_ascii=False))
            return 0
        path = run(options.output)
        return 0 if json.loads(path.read_text(encoding='utf-8'))[
            'status'] == 'passed' else 1
    except Exception as error:
        print('DIAGNOSTICS_DEVICE_ERROR', type(error).__name__, str(error),
              file=sys.stderr, flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
