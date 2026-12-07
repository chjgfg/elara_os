"""Collect/replay current-source netd renewal evidence without builds or VMs."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/network_runtime/harness.rs').is_file() and (p / 'tools/network').is_dir())
BASE = 'b604332efdadde17bd5269f1ae11c280365fbe77'
PRIOR = 'docs/network-rx-mainline-acceptance-2026-12-03.json'
SCHEMA = 'elara.netd-renewal-mainline.v1'
SCOPE = 'bounded user netd T1/T2/NAK/expiry lease and applied DNS lifecycle'
LIMITS = ['old TCP retirement', 'new TCP recovery', 'independent service supervision',
          'lease persistence', 'file NSS publication', 'public Internet reachability',
          'TLS/HTTPS', 'complete network subsystem']
CONTROL_NAMES = ('source', 'native-baseline', 'shared-identity', 'native-filter', 'native-dependency-link',
                 'dependency-origin', 'dependency-artifact', 'no-std',
                 'formatting', 'clippy', 'build-feature', 'build-manifest', 'kernel-sha',
                 'entry-layout', 'vm-backend', 'vm-uart', 'boot-count', 'missing-boot',
                 'archive-members', 'raw-observation', 'output-count',
                 'uncompiled-output-control', 'false-tcp-claim', 'artifact-sha', 'prior-sha')


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def load_modules():
    global legacy, acceptance, config
    sys.path.insert(0, str(ROOT / 'tools/network'))
    import netd_renewal_evidence
    legacy = netd_renewal_evidence
    acceptance, config = legacy.acceptance, legacy.acceptance.config


def sha(path):
    require(path.is_file(), 'actual saved file exists: ' + str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def owned(path):
    path = Path(path).resolve()
    require(path.is_relative_to((ROOT / 'target').resolve()) and path.is_file(),
            'existing evidence file below this target: ' + str(path))
    return path


def relative(path):
    return Path(path).resolve().relative_to(ROOT.resolve()).as_posix()


def ref(path):
    path = owned(path)
    return dict(path=relative(path), sha256=sha(path))


def deref(item):
    require(set(item) == {'path', 'sha256'}, 'exact path/hash reference')
    path = owned(ROOT / item['path'])
    require(sha(path) == item['sha256'], 'referenced actual file SHA: ' + item['path'])
    return path


def options(command, option):
    return [command[i + 1] for i, word in enumerate(command[:-1]) if word == option]


def native_artifacts(value):
    paths = []
    for stage in [value['build'], *value['no_std'].values()]:
        output = options(stage['command'], '-o')
        require(len(output) == 1, 'one exact native output')
        paths.append(owned(output[0]))
    return paths


def native_guard(value, current):
    require(value['status'] == 'renewal_native_passed' and value['base'] == BASE
            and value['source'] == current and value['host_network_configuration_changes'] == 0,
            'native exact current source and delivered RX baseline')
    original = read(ROOT / PRIOR)['native']['shared']['identities']
    require(len(original) == len(set(original)) == 1017, 'exact prior RX 1017 identities')
    shared = value['shared']
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', shared['listing']['output'], re.M)
    require(names == shared['identities'] and len(names) == len(set(names)) == 1017
            and set(names) == set(original) and shared['original'] == sorted(original)
            and shared['added'] == [], 'all 1017 shared identities retained exactly')
    for stage in [value['build'], value['formatting'], value['clippy'], shared['listing'], shared['run']]:
        require(stage['exit'] == 0, 'actual strict native stage succeeded')
    require(re.search(r'test result: ok\. 1017 passed; 0 failed; 0 ignored;', shared['run']['output']),
            'complete unfiltered 1017 shared execution')
    outputs = options(value['build']['command'], '-o')
    require(len(outputs) == 1, 'one shared executable output')
    binary = owned(outputs[0])
    require(shared['listing']['command'] == [str(binary), '--list', '--format', 'terse']
            and shared['run']['command'] == [str(binary), '--test-threads=1', '--quiet'],
            'same exact executable listing and complete unfiltered run')
    common = value['build']['command']
    require(common[0] == 'rustc' and '--test' in common and '-D' in common
            and common[common.index('-D') + 1] == 'warnings'
            and str(ROOT / 'src/network_runtime/harness.rs') in common,
            'strict shared harness built from actual runtime source')
    require(set(value['no_std']) == {'network', 'runtime', 'user'}, 'three exact no_std components')
    for name, source in [('network', 'src/network/standalone.rs'),
                         ('runtime', 'src/network_runtime/harness.rs'), ('user', 'src/user_runtime/harness.rs')]:
        stage = value['no_std'][name]
        command = stage['command']
        require(stage['exit'] == 0 and command[0] == 'rustc'
                and options(command, '--crate-type') == ['lib'] and '--test' not in command
                and '-D' in command and command[command.index('-D') + 1] == 'warnings'
                and str(ROOT / source) in command, 'actual strict no_std library ' + name)
    clippy = value['clippy']['command']
    require(clippy[:5] == ['cargo', 'clippy', '--offline', '--locked', '--all-targets']
            and clippy[-3:] == ['--', '-D', 'warnings'], 'strict offline all-target Clippy')
    require(value['formatting']['command'][:2] == ['rustfmt', '--check'], 'actual Rust formatting check')
    require(native_artifacts(value), 'all native executable/library outputs exist')


def dependency_guard(native, output):
    path = owned(output / 'dependency.json')
    value = read(path)
    require(set(value) == {'origin', 'flags', 'artifacts'}, 'exact reused protocol dependency record')
    old_path = ROOT / 'target/network-rx-mainline-r3/dependency.json'
    old = read(old_path)
    require(value['origin'] == dict(path='target/network-rx-mainline-r3/dependency.json',
                                    sha256=sha(old_path)), 'dependency origin is exact delivered RX artifact')
    require(value['flags'] == old['flags'], 'native dependency flags are exact delivered RX flags')
    arguments = native['build']['command']
    require(arguments[0] == 'rustc' and arguments[4:4 + len(value['flags'])] == value['flags'],
            'shared harness rustc consumes the exact frozen dependency flags')
    extern = options(value['flags'], '--extern')
    library_dirs = options(value['flags'], '-L')
    require(len(extern) == len(library_dirs) == 1 and extern[0].startswith('smoltcp=')
            and library_dirs[0].startswith('dependency='), 'one exact original smoltcp library and dependency directory')
    library = owned(extern[0].split('=', 1)[1])
    dependency_dir = Path(library_dirs[0].split('=', 1)[1]).resolve()
    require(dependency_dir.is_relative_to((ROOT / 'target').resolve()) and dependency_dir.is_dir(),
            'actual reused dependency directory below target')
    expected_artifacts = {relative(dependency_dir / name): digest
                          for name, digest in old['copied_dependencies'].items()}
    require(value['artifacts'] == expected_artifacts,
            'all original reused dependency artifacts have exact paths and hashes')
    require(library.parent == dependency_dir and sha(library) == old['dependency']['protocol']['library_sha256'],
            'actual smoltcp library bytes match delivered RX dependency')
    require({Path(name).name for name in value['artifacts']} == set(old['copied_dependencies']),
            'dependency artifact basenames exactly match RX inventory')
    for name, digest in old['copied_dependencies'].items():
        artifact = owned(dependency_dir / name)
        require(artifact.parent == dependency_dir and sha(artifact) == digest
                and value['artifacts'][relative(artifact)] == digest,
                'actual frozen reused dependency artifact ' + name)


def build_guard(build, source, directory):
    feature = 'network-netd-renewal-probe'
    require(build['source'] == source and build['features'] == [feature],
            'actual kernel build frozen current source and renewal feature')
    targets = []
    for stage in ['build', 'clippy']:
        item = build[stage]
        command = item['command']
        manifest = options(command, '--manifest-path')
        target = options(command, '--target-dir')
        require(item['exit_code'] == 0 and len(manifest) == len(target) == 1
                and Path(manifest[0]).resolve() == (ROOT / 'src/user_runtime/baremetal/Cargo.toml').resolve(),
                'successful actual production kernel ' + stage + ' manifest')
        expected = ['cargo', stage, '--offline', '--locked', '--manifest-path', manifest[0],
                    '--release', '--target', 'x86_64-unknown-none', '--target-dir', target[0], '--features', feature]
        if stage == 'clippy':
            expected += ['--', '-D', 'warnings']
        require(command == expected, 'complete strict actual kernel ' + stage + ' command')
        targets.append(Path(target[0]).resolve())
    require(targets[0] == targets[1], 'same selected kernel build/Clippy target')
    require(deref(build['artifact']) == (directory / 'kernel.bin').resolve(), 'exact executed built kernel')
    require(build['app_sha256'] == sha(directory / 'app/x86_64-unknown-none/release/elara-user-fixture'),
            'original linked user fixture actual bytes')


def vm_guard(value, kernel):
    run = value['run']
    command = run['command']
    require(set(run) == config.RESULT_KEYS and run['exit_code'] == 33
            and run['uart_controls'] == [0, 1], 'complete successful kernel and original UART controls')
    uart = options(command, '-chardev')
    match = re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]{0,4})', uart[0]) if len(uart) == 1 else None
    require(match is not None and int(match[1]) < 65536, 'one exact private loopback UART')
    qemu = Path(command[0])
    require(qemu.is_file() and qemu.name.lower() == 'qemu-system-x86_64.exe', 'existing explicit QEMU executable')
    disk = owned(ROOT / value['volume']['disk'])
    expected = list(map(str, config.vm_command(argparse.Namespace(QEMU=qemu), kernel, disk)))
    port = value['port']
    require(type(port) is int and 0 < port < 65536, 'bounded private Ethernet socket port')
    expected[expected.index('-netdev') + 1] = 'socket,id=external,connect=127.0.0.1:' + str(port)
    expected[expected.index('-serial') + 1] = 'chardev:uart'
    expected += ['-chardev', uart[0]]
    require(command == expected, 'complete original dual-core VM command; private Ethernet and UART only')
    acceptance.command_guard(command[:-2], kernel, qemu, port, disk)
    raw = read(deref(value['raw_observation']))
    config.observation_guard(raw, run, value['identity'])
    config.observation_controls(raw, run, value['identity'])


def archive_guard(value, directory, candidate=None):
    volume = value['volume']
    disk = owned(ROOT / volume['disk'])
    require(type(volume['bytes']) is int and 0 < volume['bytes'] <= 1024 * 1024,
            'original bounded one MiB boot archive')
    with disk.open('rb') as handle:
        handle.seek(0, 2)
        require(handle.tell() == 16 * 1024 * 1024, 'original complete 16MiB disk')
        handle.seek(-512, 2)
        fixture = bytearray(512)
        fixture[:4], fixture[252] = b'ELAR', 73
        require(handle.read() == fixture, 'original block DMA fixture remains intact')
        handle.seek(1024 * 1024)
        actual = handle.read(volume['bytes'])
    data = actual if candidate is None else candidate
    require(len(data) == volume['bytes'] and hashlib.sha256(data).hexdigest() == volume['sha256'],
            'actual bounded boot archive byte count and SHA')
    expected = {'bin/prog': ((directory / 'app/x86_64-unknown-none/release/elara-user-fixture').read_bytes(), 0o111),
                'home/input': (b'disk-input!\n', 0o444)}
    names = ['linked', 'interpreted', 'sdk', 'kthreads', 'exec_threads', 'shell', 'completion',
             'compiler_memory', 'compiler_memory_override', 'ip', 'netcfg', 'netd', 'net_renewal']
    expected.update({'bin/' + name: ((directory / 'users' / name).read_bytes(), 0o111) for name in names})
    expected.update({'bin/' + name: ((directory / 'users/net_cli').read_bytes(), 0o111) for name in ['getent', 'curl']})
    expected.update({'lib/' + name: ((directory / 'users' / name).read_bytes(), 0o111) for name in
                     ['ld-elara.so', 'life.so', 'plugin.so', 'libsample.so', 'libsecond.so', 'libthird.so', 'libfourth.so']})
    if value.get('schema') == 'elara.netd-renewal-necessity.v1':
        expected['bin/netd'] = (owned(ROOT / value['elf']['path']).read_bytes(), 0o111)
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        members = archive.getmembers()
        require(len(members) == len({m.name for m in members}) and {m.name for m in members} == set(expected),
                'exact complete original boot archive member set')
        for member in members:
            payload, mode = expected[member.name]
            require(member.isfile() and member.mode == mode and member.mtime == 0
                    and archive.extractfile(member).read() == payload,
                    'actual original executable/config archive entry ' + member.name)
            entries[member.name] = dict(mode=mode, bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
    return entries


def output_guard(value):
    require(value['build']['exit'] == value['run']['exit'] == 0
            and value['run']['output'].strip() ==
            'NETD_RENEWAL_OUTPUT_NATIVE_OK checks=646 boundary=modeled_raw_write_tick_sleep',
            'all 646 actual output handling checks')
    names = ['partial-offset', 'original-deadline', 'zero-write']
    require([c['name'] for c in value['controls']] == names, 'three exact output control gates')
    records = value['artifacts']
    require(len(records) == 4 and len({a['path'] for a in records}) == 4,
            'one positive and three unique actual compiled output artifacts')
    files = {Path(a['path']).name: deref(a) for a in records}
    require(set(files) == {'output-tests.exe', *[name + '.exe' for name in names]}, 'four exact output executable identities')
    for label, build, run in [('output-tests', value['build'], value['run']),
                              *[(c['name'], c['build'], c['run']) for c in value['controls']]]:
        binary = files[label + '.exe']
        command = build['command']
        require(command[1:] == ['cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-', '-o', str(binary)]
                and build['exit'] == 0 and run['command'] == [str(binary)], 'actual exact compiled output executable')
        if label != 'output-tests':
            require(run['exit'] == 1 and re.fullmatch(r'OUTPUT_ASSERT line=[0-9]+\s*', run['output']),
                    'compiled output mutant reached designated assertion')


def observations(renewal):
    return [*[read(deref(group['observation'])) for group in renewal['groups']], read(deref(renewal['necessity']))]


def boot_summary(renewal):
    directory = deref(renewal['build']['artifact']).parent
    kernel = directory / 'kernel.bin'
    elf = owned(directory / 'kernel/x86_64-unknown-none/release/elara-user-kernel')
    build_guard(renewal['build'], renewal['source'], directory)
    require(read(directory / 'kernel-build.json') == renewal['build'], 'actual saved kernel build metadata')
    layout = config.sockets.entry_layout(elf)
    app = acceptance.users(argparse.Namespace(qemu=Path('unused-qemu'), zig=Path('unused-zig')))
    require(renewal['original_uart_commands'] == app.UART_COMMANDS, 'unaltered original Shell command suffix')
    records = observations(renewal)
    require(len(records) == 5 and [v.get('scenario') for v in records[:4]] == list(acceptance.SCENARIOS),
            'four positive scenarios and one isolated user failure')
    result = []
    for index, value in enumerate(records):
        require(value['source'] == renewal['source'] and value['host_network_configuration_changes'] is False
                and value['public_network_connections'] == 0, 'same frozen source and private-only boot scope')
        vm_guard(value, kernel)
        if index < 4:
            require(value['build'] == renewal['build'] and value['apps'] == renewal['apps'], 'same original kernel and actual apps')
            acceptance.basic(value['run'], value['scenario'], value['backend_events'])
            require('DATA_CREATED' in value['run']['stdout'] if index == 0 else
                    ('DATA_RETAINED' in value['run']['stdout'] and 'DATA_CREATED' not in value['run']['stdout']),
                    'original fresh then reboot data persistence markers')
        else:
            require(value['expected_application_exit'] == 215, 'one designated user failure status')
            require(legacy.control.verify(value, acceptance) == dict(guest_boots=1, application_exit=215,
                    kernel_exit=33, driver_gate_required=True), 'same failing user and successful full kernel')
        result.append(dict(scenario=value.get('scenario', 'bound-poll-omitted'), command=value['run']['command'],
                           raw_observation=value['raw_observation'], volume_entries=archive_guard(value, directory), identity=value['identity']))
    return result, ref(elf), layout


def artifacts(native, renewal_path, renewal, files, output):
    directory = deref(renewal['build']['artifact']).parent
    paths = {*files, *native_artifacts(native), renewal_path, output / 'dependency.json',
             directory / 'kernel-build.json',
             directory / 'kernel/x86_64-unknown-none/release/elara-user-kernel',
             directory / 'app/x86_64-unknown-none/release/elara-user-fixture'}
    paths.update(p for p in (directory / 'users').iterdir() if p.is_file())
    for value in observations(renewal):
        paths.add(owned(ROOT / value['volume']['disk']))
        paths.add(deref(value['raw_observation']))
    return {relative(p): sha(owned(p)) for p in sorted(paths)}


def audit(value, output):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'formal renewal mainline status')
    current = config.u.snapshot()
    require(value['source'] == current, 'current full source matches outer evidence')
    require(value['scope'] == SCOPE and value['not_verified'] == LIMITS
            and value['successful_lifetime_boots'] == 4 and value['necessity_boots'] == 1
            and value['recorded_guest_boots'] == 5 and value['necessity_application_exit'] == 215
            and value['kernel_exit'] == 33 and value['replayed_vm_executions'] == 0
            and value['host_network_configuration_changes'] == 0 and value['public_network_connections'] == 0
            and value['old_tcp_retirement_verified'] is False and value['new_tcp_recovery_verified'] is False,
            'precise bounded renewal and existing TCP limits')
    require(value['prior'] == dict(path=PRIOR, sha256=sha(ROOT / PRIOR)), 'immutable delivered RX receipt')
    native, renewal = value['native'], value['renewal']
    native_guard(native, current)
    require(renewal['source'] == current, 'inner current source unchanged')
    output_guard(renewal['output_native'])
    summary, elf, layout = boot_summary(renewal)
    require(value['boots'] == summary and len(value['boots']) == 5, 'all exact boot commands, archive entries and identities')
    require(value['kernel_elf'] == elf and value['entry_layout'] == layout, 'linked original kernel entry layout and SHA')
    require(set(value['inputs']) == {'native', 'renewal', 'dependency'}, 'exact native, renewal, and dependency inputs')
    native_path = deref(value['inputs']['native'])
    renewal_path = deref(value['inputs']['renewal'])
    dependency_path = deref(value['inputs']['dependency'])
    require(native == read(native_path) and renewal == read(renewal_path)
            and dependency_path == (output / 'dependency.json').resolve(),
            'embedded native/renewal and exact dependency record inputs')
    require(native_path.is_relative_to(output) and renewal_path.is_relative_to(output), 'current-batch actual records')
    dependency_guard(native, output)
    replayed, files = legacy.replay(renewal_path)
    require(replayed == renewal, 'original independent wire/raw/necessity replay retained')
    require(value['artifacts'] == artifacts(native, renewal_path, renewal, {*files, native_path}, output),
            'exact complete current native/kernel/ELF/disk/raw artifact SHAs')
    require(value['entrypoint'] == dict(path=relative(Path(__file__)), sha256=sha(Path(__file__))),
            'actual frozen outer replay entrypoint SHA')


def receipt_controls(value, output):
    results = []
    for name in CONTROL_NAMES:
        changed = copy.deepcopy(value)
        native, renewal = changed['native'], changed['renewal']
        if name == 'source': changed['source']['sha256'] = '0' * 64
        elif name == 'native-baseline': native['base'] = '0' * 40
        elif name == 'shared-identity': native['shared']['identities'].pop()
        elif name == 'native-filter': native['shared']['run']['command'].append('filtered_case')
        elif name == 'native-dependency-link': native['build']['command'][6] = 'smoltcp=wrong-library.rlib'
        elif name == 'dependency-origin': changed['inputs']['dependency']['sha256'] = '0' * 64
        elif name == 'dependency-artifact': changed['artifacts'][relative(output / 'dependency.json')] = '0' * 64
        elif name == 'no-std': native['no_std']['user']['exit'] = 1
        elif name == 'formatting': native['formatting']['exit'] = 1
        elif name == 'clippy': native['clippy']['exit'] = 1
        elif name == 'build-feature': renewal['build']['features'] = ['network-config-probe']
        elif name == 'build-manifest':
            command = renewal['build']['build']['command']
            command[command.index('--manifest-path') + 1] = str(ROOT / 'src/user_runtime/apps/Cargo.toml')
        elif name == 'kernel-sha': renewal['build']['artifact']['sha256'] = '0' * 64
        elif name == 'entry-layout': changed['entry_layout'] = {}
        elif name == 'vm-backend':
            command = changed['boots'][0]['command']
            command[command.index('-netdev') + 1] = 'user,id=external'
        elif name == 'vm-uart':
            command = changed['boots'][0]['command']
            command[-1] = command[-1].replace('127.0.0.1', '0.0.0.0')
        elif name == 'boot-count': changed['recorded_guest_boots'] = 4
        elif name == 'missing-boot': changed['boots'].pop()
        elif name == 'archive-members': changed['boots'][0]['volume_entries'].pop('bin/shell')
        elif name == 'raw-observation': changed['boots'][0]['raw_observation']['sha256'] = '0' * 64
        elif name == 'output-count': renewal['output_native']['run']['output'] = 'NETD_RENEWAL_OUTPUT_NATIVE_OK checks=645 boundary=modeled_raw_write_tick_sleep\n'
        elif name == 'uncompiled-output-control': renewal['output_native']['controls'][0]['build']['exit'] = 1
        elif name == 'false-tcp-claim': changed['old_tcp_retirement_verified'] = True
        elif name == 'artifact-sha': changed['artifacts'][next(iter(changed['artifacts']))] = '0' * 64
        elif name == 'prior-sha': changed['prior']['sha256'] = '0' * 64
        require(changed != value, 'actual receipt alteration: ' + name)
        try:
            audit(changed, output)
        except (AssertionError, KeyError, ValueError) as exc:
            results.append(dict(name=name, status='rejected', reason=str(exc)))
        else:
            raise AssertionError('accepted altered renewal receipt: ' + name)
    return results


def collect(output, native_path, renewal_path):
    native, renewal = read(native_path), read(renewal_path)
    replayed, files = legacy.replay(renewal_path)
    require(replayed == renewal, 'original inner receipt replay before collection')
    summary, elf, layout = boot_summary(renewal)
    value = dict(schema=SCHEMA, status='milestone_passed', source=config.u.snapshot(),
                 scope=SCOPE, not_verified=LIMITS, successful_lifetime_boots=4, necessity_boots=1,
                 recorded_guest_boots=5, necessity_application_exit=215, kernel_exit=33,
                 replayed_vm_executions=0, host_network_configuration_changes=0, public_network_connections=0,
                 old_tcp_retirement_verified=False, new_tcp_recovery_verified=False,
                 prior=dict(path=PRIOR, sha256=sha(ROOT / PRIOR)), native=native, renewal=renewal,
                 boots=summary, kernel_elf=elf, entry_layout=layout,
                 inputs=dict(native=ref(native_path), renewal=ref(renewal_path),
                             dependency=ref(output / 'dependency.json')),
                 artifacts=artifacts(native, renewal_path, renewal, {*files, native_path}, output),
                 entrypoint=dict(path=relative(Path(__file__)), sha256=sha(Path(__file__))))
    audit(value, output)
    value['receipt_controls'] = receipt_controls(value, output)
    return value


def verify(value, output):
    audit(value, output)
    require(value['receipt_controls'] == receipt_controls(value, output), 'all actual saved-receipt alterations rejected')
    print('NETD_RENEWAL_MAINLINE_EVIDENCE_OK shared=1017 no_std=3 recorded_boots=5 '
          'lifetime=4 necessity=1 app_failure=215 kernel_exit=33 output_checks=646 '
          'output_controls=3 receipt_controls=' + str(len(CONTROL_NAMES)) + ' fresh_boots=0', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--renewal-receipt', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--write-receipt', type=Path)
    modes.add_argument('--verify-receipt', type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    require(output.is_dir() and output.is_relative_to((ROOT / 'target').resolve()), 'existing current-batch target output')
    load_modules()
    if args.verify_receipt:
        verify(read(args.verify_receipt.resolve()), output)
        return
    native = owned(args.native or output / 'native/native.json')
    renewal = owned(args.renewal_receipt or output / 'renewal/receipt.json')
    value = collect(output, native, renewal)
    if args.write_receipt:
        receipt = args.write_receipt.resolve()
        require(receipt.parent == (ROOT / 'docs').resolve() and not receipt.exists(), 'new formal receipt in docs')
        with receipt.open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        saved = read(receipt)
        require(saved == value, 'durable full receipt JSON round trip')
        verify(saved, output)
    else:
        verify(value, output)


if __name__ == '__main__':
    main()
