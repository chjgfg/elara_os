"""Real idle hardware-request health evidence, reusing original device gates.

run() builds the opt-in health probe and runs the original two-boot Ring3 suite.
verify() only reads bound artifacts; it never executes receipt-supplied commands.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import time
import zlib

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
SCHEMA = 'elara.diagnostics.idle-health-acceptance.v1'
SCOPE = 'real-qemu-idle-published-device-stall-and-recovery'
FEATURES = ['diagnostics-health-probe']
CPUS = ['max']
CAPABILITY = 'real-idle-device-stall-health'
DIAGNOSTIC_BYTES = 1024 * 1024
DIAGNOSTIC_DEVICE = 'ide-hd,drive=diag,bus=ide.1,unit=0,serial=ELARA-DIAG-01'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


d = module('diagnostics_health_device_gates', ROOT / 'tools/diagnostics/device_regression.py')
decoder = module('diagnostics_health_disk_decoder', ROOT / 'tools/diagnostics/decode.py')
require = d.require


def check_health_boot(result, reboot, scenarios, uart, kernel, qemu, diagnostic):
    """Check only the extra dedicated ATA pair, then reuse the unchanged gate."""
    command = result.get('command', [])
    drive = f'file={diagnostic},format=raw,if=none,id=diag,cache=writeback'
    require(command.count('-drive') == 2 and command.count('-device') == 3
            and command.count(drive) == command.count(DIAGNOSTIC_DEVICE) == 1,
            'health VM requires the exact exclusive secondary-master diagnostics disk')
    indices = [command.index(drive), command.index(DIAGNOSTIC_DEVICE)]
    require(all(index > 0 and command[index-1] == option
                for index, option in zip(indices, ('-drive', '-device'))),
            'health diagnostics device options are detached')
    require(diagnostic.is_absolute() and diagnostic != kernel.parent / 'swap.raw',
            'health diagnostic disk aliases the original active medium')
    projected = dict(result, command=list(command))
    for index in sorted(indices, reverse=True):
        del projected['command'][index-1:index+1]
    d.check_boot(projected, 'max', reboot, scenarios, uart, kernel, qemu)


def diagnostic_storage(path, output, boot):
    """Bind actual boot-ledger CRCs and normal-log sectors to one raw boot."""
    require(path.stat().st_size == DIAGNOSTIC_BYTES, 'wrong exclusive diagnostic disk size')
    data = path.read_bytes()
    identities, generations = set(), []
    for bank in range(2):
        sector = data[bank*512:(bank+1)*512]
        if not any(sector):
            continue
        version, identity, generation = struct.unpack_from('<QQQ', sector, 8)
        require(sector[:8] == b'ELDBOOT1' and version == 1 and identity > 0
                and 1 <= generation <= boot and (generation-1) % 2 == bank
                and not any(sector[32:508])
                and zlib.crc32(sector[:508]) == struct.unpack_from('<I', sector, 508)[0],
                'health diagnostic boot ledger is invalid')
        identities.add(identity)
        generations.append(generation)
    require(len(identities) == 1 and sorted(generations) == list(range(1, boot+1)),
            'health diagnostic medium does not retain both fresh boot generations')
    rows = re.findall(r'^DIAG_STORAGE boot=([0-9]+) recovery=.* log_sequence=([0-9]+) '
                      r'log_damaged=(true|false) sectors=([0-9]+)\s*$', output, re.M)
    require(len(rows) == 1 and int(rows[0][0]) == boot and rows[0][2] == 'false'
            and int(rows[0][3]) == DIAGNOSTIC_BYTES//512
            and 'DIAG_STORAGE Unavailable' not in output and 'DIAG_NORMAL_UNAVAILABLE' not in output,
            'health original boot has no healthy dedicated persistent backend')
    logs = decoder.log_disk(data)['decoded']
    identity = identities.pop()
    require(logs['entries'] and all(entry['identity'] == identity for entry in logs['entries'])
            and any(entry['boot'] == boot for entry in logs['entries']),
            'health dedicated medium lacks original current-boot committed normal logs')
    return dict(identity=identity, boot=boot, recovered_sequence=int(rows[0][1]),
                final_sequence=logs['latest'])


def health_rows(output):
    """Parse complete unique rows and recompute age; no truth from passed labels."""
    require(isinstance(output, str), 'missing health stdout')
    stalled_prefix = 'DIAG_HEALTH_STALLED'
    complete_prefix = 'DIAG_HEALTH_PROBE_OK'
    rows = [(index, line) for index, line in enumerate(output.splitlines())
            if line.startswith((stalled_prefix, complete_prefix))]
    require(len(rows) == 2, 'require exactly one health alert and one completion row')
    uint = r'(0|[1-9][0-9]{0,19})'
    pattern = (stalled_prefix + r' domain=' + uint + r' tick=' + uint
               + r' oldest=' + uint + r' pending=' + uint
               + r' flags=' + uint + r' idle=true log_confirmed_delta=' + uint)
    first = re.fullmatch(pattern, rows[0][1])
    require(first is not None, 'malformed, duplicate or out-of-order health alert')
    domain, tick, oldest, pending, flags, log_delta = map(int, first.groups())
    require(all(value <= (1 << 64) - 1 for value in (domain, tick, oldest, pending, flags, log_delta)),
            'health integer overflow')
    require(domain != 0 and tick >= oldest and tick - oldest >= 100,
            'health alert has no real 100-tick request age')
    require(1 <= pending <= 2 and pending < 8 and flags & 8 != 0 and flags & ~15 == 0,
            'health alert must detect a small published queue through stalled flag')
    require(log_delta > 0 and log_delta % 512 == 0,
            'health probe lacks confirmed normal-log progress during hardware stall')
    require(rows[1][1] == complete_prefix + ' published=2 completed=2'
            ' retained_after_alert=true resources_reclaimed=true',
            'health request ownership/completion/reclamation proof is incomplete')
    lines = output.splitlines()
    submitted = [i for i, line in enumerate(lines) if line == 'DEVICE_ASYNC_SUBMITTED 2']
    completed = [i for i, line in enumerate(lines)
                 if re.fullmatch(r'DEVICE_ASYNC_COMPLETED 2 irq=[1-9][0-9]*', line)]
    require(len(submitted) == len(completed) == 1
            and submitted[0] < rows[0][0] < completed[0] <= rows[1][0],
            'health alert is detached from original submitted/IRQ-completed requests')
    return dict(domain=domain, tick=tick, oldest=oldest, age=tick-oldest,
                pending=pending, flags=flags, idle=True,
                published=2, completed=2, retained_after_alert=True,
                resources_reclaimed=True, log_confirmed_delta=log_delta)


def verify(path_or_dict, *, root=ROOT, expected_source=None):
    """Reopen original builds, both boots, disk and every claimed health row."""
    root = Path(root).resolve()
    if isinstance(path_or_dict, dict):
        proof = path_or_dict
    else:
        path = Path(path_or_dict).resolve()
        require(path.is_relative_to(root / 'target/diagnostics'), 'health receipt outside target/diagnostics')
        proof = json.loads(path.read_text(encoding='utf-8'))
    require(proof.get('schema') == SCHEMA and proof.get('scope') == SCOPE
            and proof.get('status') == 'passed' and proof.get('unverified') == [],
            'unsupported or incomplete health proof')
    current = d.snapshot(root)
    source = proof.get('source')
    require(source == proof.get('observed_source') == current,
            'health source differs before/after/current')
    if expected_source is not None:
        require(expected_source.get('files') == current['files'],
                'health source differs from aggregate source')
    require(proof.get('features') == FEATURES and proof.get('cpus') == CPUS,
            'wrong health feature/CPU scope')
    items = proof.get('artifacts')
    require(isinstance(items, list) and bool(items), 'missing health artifact inventory')
    checked = [d.checked_path(item, root) for item in items]
    require(len(checked) == len(set(checked)), 'duplicate health artifact')
    inventory = {item['path']: item for item in items}

    def artifact(item):
        require(isinstance(item, dict) and inventory.get(item.get('path')) == item,
                'health referenced artifact omitted from inventory')
        return d.checked_path(item, root)

    tools = d.existing_tools(root)
    require(proof.get('tools') == {name: dict(path=str(path), bytes=path.stat().st_size,
            sha256=d.digest(path)) for name, path in tools.items()}, 'health tool identity changed')
    kernel, elf, app = (artifact(proof.get(key)) for key in ('kernel', 'elf', 'app'))
    build_path = artifact(proof.get('build'))
    require(kernel.name == 'kernel.bin' and kernel.parent.name == 'user-async'
            and elf == kernel.parent / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
            and app == kernel.parent / 'app/x86_64-unknown-none/release/elara-user-fixture'
            and build_path == kernel.parent / 'kernel-build.json', 'health original build paths changed')
    build = json.loads(build_path.read_text(encoding='utf-8'))
    require(build.get('source') == source and build.get('features') == FEATURES,
            'health original build source/features differ')
    require(elf.read_bytes()[:5] == app.read_bytes()[:5] == b'\x7fELF\x02'
            and build.get('app_sha256') == proof['app']['sha256'], 'health actual ELF identity mismatch')
    require(build.get('artifact', {}).get('path') == proof['kernel']['path']
            and build['artifact'].get('sha256') == proof['kernel']['sha256'], 'health kernel identity mismatch')
    data = kernel.read_bytes()[:8192]
    at = data.find(struct.pack('<I', 0x1BADB002))
    require(at >= 0 and len(data) >= at+12
            and sum(struct.unpack_from('<III', data, at)) & 0xffffffff == 0,
            'health Multiboot kernel missing')
    command_items = proof.get('commands')
    require(isinstance(command_items, list) and bool(command_items), 'missing raw health commands')
    command_paths = [artifact(item) for item in command_items]
    command_dir = kernel.parent.parent / 'commands'
    require(command_paths == [command_dir / f'{i:04d}.json' for i in range(len(command_paths))]
            and set(command_paths) == set(command_dir.glob('*.json')), 'health raw command sequence is incomplete')
    commands = [json.loads(path.read_text(encoding='utf-8')) for path in command_paths]
    for entry in commands:
        require(entry.get('kind') in ('build', 'vm'), 'unknown health command kind')
        expected = 33 if entry['kind'] == 'vm' else 0
        require(entry.get('expected_exit') == expected, 'wrong health declared exit')
        d.command_result(entry.get('result'), expected)
    builds = [entry['result'] for entry in commands if entry['kind'] == 'build']
    for phase in ('build', 'clippy'):
        require(build.get(phase) in builds, 'health original strict build/lint omitted')
        d.strict_cargo(build[phase], phase, root / 'src/user_runtime/baremetal/Cargo.toml', FEATURES)
        app_builds = [result for result in builds if result['command'][:2] == ['cargo', phase]
                      and '--manifest-path' in result['command']
                      and Path(d.option(result['command'], '--manifest-path')).resolve()
                      == root / 'src/user_runtime/apps/Cargo.toml']
        require(len(app_builds) == 1, 'health original fixture build/lint omitted')
        d.strict_cargo(app_builds[0], phase, root / 'src/user_runtime/apps/Cargo.toml')
    require(any(result['command'][:4] == [str(tools['ZIG']), 'objcopy', '-O', 'binary']
                and result['command'][-2:] == [str(elf), str(kernel)] for result in builds),
            'health original ELF conversion omitted')
    users = kernel.parent / 'users'
    require(users.is_dir() and any(users.iterdir()) and all(
        path.relative_to(root).as_posix() in inventory for path in users.iterdir() if path.is_file()),
        'health original user images omitted')
    modes = proof.get('modes')
    require(isinstance(modes, list) and len(modes) == 1 and modes[0].get('cpu') == 'max',
            'health requires exactly the declared CPU model')
    mode = modes[0]
    retained = json.loads(artifact(mode.get('receipt')).read_text(encoding='utf-8'))
    scenarios, uart = d.original_gates(root)
    require(retained.get('source') == source and retained.get('cpu') == 'max'
            and retained.get('scenarios') == scenarios and retained.get('image_sha256') == proof['kernel']['sha256']
            and retained.get('disk_elf_sha256') == proof['app']['sha256']
            and retained.get('boot_volume_unchanged') is True
            and retained.get('boot_volume_sha256') == mode.get('boot_volume_sha256'),
            'health original VM receipt identity differs')
    d.check_medium(artifact(mode.get('medium')), mode)
    vm_entries = [entry for entry in commands if entry['kind'] == 'vm']
    require(len(vm_entries) == 2, 'health requires first boot and same-medium reboot')
    media = proof.get('diagnostic_media')
    require(isinstance(media, list) and len(media) == 3, 'health dedicated disk originals are missing')
    initial, first_disk, final_disk = map(artifact, media)
    require([initial, first_disk, final_disk] == [kernel.parent.parent / name for name in
            ('diagnostics-initial.raw', 'diagnostics-first.raw', 'diagnostics.raw')],
            'health dedicated media paths differ from the exclusive producer')
    require(initial.stat().st_size == DIAGNOSTIC_BYTES and not any(initial.read_bytes()),
            'health dedicated medium was not initially fresh')
    summaries, storage = [], []
    for index, phase in enumerate(('result', 'reboot')):
        entry, result = vm_entries[index], retained.get(phase)
        require(entry.get('cpu') == 'max' and entry.get('phase') == phase and entry.get('result') == result,
                'health original raw VM command detached from retained receipt')
        check_health_boot(result, index == 1, scenarios, uart, kernel, tools['QEMU'], final_disk)
        summaries.append(health_rows(result['stdout']))
        storage.append(diagnostic_storage((first_disk, final_disk)[index], result['stdout'], index+1))
    require(storage[0]['identity'] == storage[1]['identity']
            and storage[0]['recovered_sequence'] == 0
            and storage[1]['recovered_sequence'] == storage[0]['final_sequence']
            and storage[1]['final_sequence'] > storage[0]['final_sequence'],
            'health reboot did not reopen the same originally committed diagnostic medium')
    require(proof.get('health') == summaries, 'health summary differs from original raw stdout')
    return dict(status='passed', schema=SCHEMA, vm_starts=2, scenarios_per_boot=len(scenarios),
                cpu_modes=CPUS, scope=SCOPE, health=summaries, diagnostic_storage=storage)


def run(output):
    """Use original build, fixture, capture, UART and two-boot business paths."""
    output = Path(output).resolve()
    require(output.is_relative_to(OUT.resolve()) and not output.exists(),
            'health output must be a new target/diagnostics directory')
    tools = d.existing_tools()
    output.mkdir(parents=True)
    diagnostic = output / 'diagnostics.raw'
    initial_diagnostic = output / 'diagnostics-initial.raw'
    first_diagnostic = output / 'diagnostics-first.raw'
    with diagnostic.open('xb') as stream:
        stream.truncate(DIAGNOSTIC_BYTES)
    shutil.copyfile(diagnostic, initial_diagnostic)
    platform = module('diagnostics_health_platform', ROOT / 'tools/device/platform.py')
    producer = module('diagnostics_health_source', ROOT / 'tools/user_runtime/acceptance.py')
    before = producer.snapshot()
    require(before == d.snapshot(), 'health producer snapshot differs')
    platform.OUT = output
    platform.device.snapshot = producer.snapshot
    original_module = platform.module
    commands, failures = [], []
    boots = 0

    def record(function, kind, args, kwargs):
        nonlocal boots
        tee = d.Tee(sys.stdout)
        entry = dict(kind=kind, expected_exit=33 if kind == 'vm' else 0)
        if kind == 'vm':
            entry.update(cpu='max', phase='result' if boots == 0 else 'reboot')
            boots += 1
        try:
            with contextlib.redirect_stdout(tee):
                result = function(*args, **kwargs)
            entry['result'] = result
            return result
        except Exception as error:
            entry.update(error=type(error).__name__ + ': ' + str(error), transcript=tee.buffer.getvalue())
            raise
        finally:
            path = output / 'commands' / f'{len(commands):04d}.json'
            d.save(path, entry)
            commands.append(path)

    def adapted(name, path):
        loaded = original_module(name, path)
        if Path(path).resolve() == ROOT / 'tools/user_runtime/acceptance.py':
            loaded.QEMU, loaded.ZIG = tools['QEMU'], tools['ZIG']
            loaded.base.QEMU, loaded.base.ZIG = tools['QEMU'], tools['ZIG']
            loaded.snapshot = producer.snapshot
            capture, vm, build = loaded.capture, loaded.capture_vm, loaded.build_kernel
            loaded.capture = lambda *a, **k: record(capture, 'build', a, k)
            loaded.base.capture = loaded.capture
            def health_vm(args, *a, **k):
                require(list(args).count('-drive') == 1, 'original device disk count changed')
                arguments = [*args, '-drive',
                    f'file={diagnostic},format=raw,if=none,id=diag,cache=writeback',
                    '-device', DIAGNOSTIC_DEVICE]
                result = record(vm, 'vm', (arguments, *a), k)
                if boots == 1:
                    shutil.copyfile(diagnostic, first_diagnostic)
                return result
            loaded.capture_vm = health_vm
            def health_build(*, features):
                require(features == ['device-async'], 'original device feature selection changed')
                return build(features=FEATURES)
            loaded.build_kernel = health_build
        return loaded

    platform.module = adapted
    directory = output / 'user-async'
    medium = output / 'max-final.raw'
    summaries, modes = [], []
    try:
        platform.users(build=True)
        platform.users(cpu='max')
        retained = json.loads((directory / 'baremetal.json').read_text(encoding='utf-8'))
        summaries = [health_rows(retained[phase]['stdout']) for phase in ('result', 'reboot')]
        shutil.copyfile(directory / 'swap.raw', medium)
        data = medium.read_bytes()[1024*1024:2*1024*1024]
        size = next((size for size in range(10240, len(data)+1, 10240)
                     if hashlib.sha256(data[:size]).hexdigest() == retained['boot_volume_sha256']), None)
        require(size is not None, 'health original boot volume bytes not found')
        modes = [dict(cpu='max', receipt=d.row(directory / 'baremetal.json'), medium=d.row(medium),
                      boot_volume_bytes=size, boot_volume_sha256=retained['boot_volume_sha256'])]
    except Exception as error:
        failures.append(type(error).__name__ + ': ' + str(error))
    after = producer.snapshot()
    kernel = directory / 'kernel.bin'
    elf = directory / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    app = directory / 'app/x86_64-unknown-none/release/elara-user-fixture'
    build_path = directory / 'kernel-build.json'
    selected = [*commands, kernel, elf, app, build_path, medium, directory / 'baremetal.json',
                initial_diagnostic, first_diagnostic, diagnostic]
    selected.extend(path for path in (directory / 'users').glob('*') if path.is_file())
    proof = dict(schema=SCHEMA, scope=SCOPE, status='incomplete', source=before, observed_source=after,
        features=FEATURES, cpus=CPUS, modes=modes, health=summaries, commands=[d.row(path) for path in commands],
        artifacts=[d.row(path) for path in sorted(set(selected)) if path.is_file()], unverified=failures,
        diagnostic_media=[d.row(path) for path in (initial_diagnostic, first_diagnostic, diagnostic) if path.is_file()],
        tools={name: dict(path=str(path), bytes=path.stat().st_size, sha256=d.digest(path))
               for name, path in tools.items()})
    if all(path.is_file() for path in (kernel, elf, app, build_path)):
        proof.update(kernel=d.row(kernel), elf=d.row(elf), app=d.row(app), build=d.row(build_path))
    if before != after:
        failures.append('source changed during actual health builds/boots')
    if not failures:
        proof['status'] = 'passed'
        try:
            verify(proof)
        except Exception as error:
            proof['status'] = 'incomplete'
            failures.append(type(error).__name__ + ': ' + str(error))
    path = output / 'receipt.json'
    d.save(path, proof)
    print('DIAGNOSTICS_HEALTH_RECEIPT', path, flush=True)
    print('DIAGNOSTICS_HEALTH_STATUS', proof['status'], flush=True)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=OUT / ('health-' + str(time.time_ns())))
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.verify is not None:
            print(json.dumps(verify(args.verify), ensure_ascii=False))
            return 0
        path = run(args.output)
        return 0 if json.loads(path.read_text(encoding='utf-8'))['status'] == 'passed' else 1
    except Exception as error:
        print('DIAGNOSTICS_HEALTH_ERROR', type(error).__name__, str(error), file=sys.stderr, flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
