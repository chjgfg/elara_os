"""Replay frozen mainline RX evidence without builds, sockets or VM execution.

Requires native/, controls/ and seven guest groups in an existing --output.
Scope: established TCP4 data/ACK and connected unfragmented UDP6 RX only.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import sys
import tarfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'elara.network-rx-mainline.v1'
PRIOR = 'docs/network-ping-mainline-acceptance-2026-12-03.json'
KINDS = ('tcp4', 'udp4', 'udp6', 'tcp4-original', 'udp6-original',
         'tcp4-ack-control', 'udp6-worker-control')
SCOPE = 'established TCP4 data/ACK and connected unfragmented UDP6 RX wire ownership'
LIMITS = ['Echo RX ownership', 'TCP6 RX ownership', 'all-state TCP RX ownership',
          'fragment reassembly accounting', 'multiqueue/SMP network partitioning',
          'physical NIC acceptance', 'public Internet acceptance', 'complete network subsystem']
CONTROL_NAMES = ('missing-original-identity', 'wire-accounting-difference',
                 'source-drift', 'vm-network-backend', 'missing-boot')


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def load_modules():
    global c, s
    sys.path.insert(0, str(ROOT/'tools/network'))
    import rx_combined_acceptance as combined
    c, s = combined, combined.s


def read(path):
    require(path.is_file(), 'actual evidence file exists: '+str(path))
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    require(path.is_file(), 'actual artifact exists: '+str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canon(value):
    return json.loads(json.dumps(value))


def owned(path):
    resolved = path.resolve()
    require(resolved.is_relative_to((ROOT/'target').resolve()), 'artifact below this target')
    return resolved


def relative(path):
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def options(command, option):
    return [command[index+1] for index, arg in enumerate(command[:-1]) if arg == option]


def vm_guard(run, directory):
    args = run['command']
    require(isinstance(args, list) and args and Path(args[0]).name == 'qemu-system-x86_64.exe',
            'actual recorded QEMU invocation')
    require(options(args, '-netdev') == ['hubport,id=n0,hubid=0', 'hubport,id=n1,hubid=0']
            and options(args, '-nic') == ['none'] and '-net' not in args, 'closed private hub network')
    require(options(args, '-smp') == ['2'], 'actual dual-core VM')
    uart = options(args, '-chardev')
    require(len(uart) == 1 and re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]{0,4})', uart[0])
            and 0 < int(uart[0].rsplit('=', 1)[1]) < 65536, 'UART socket is loopback only')
    expected = [args[0], '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-smp', '2', '-m', '20M',
                '-object', 'memory-backend-ram,id=mem0,size=10M',
                '-object', 'memory-backend-ram,id=mem1,size=10M',
                '-numa', 'node,nodeid=0,cpus=0,memdev=mem0',
                '-numa', 'node,nodeid=1,cpus=1,memdev=mem1', '-numa', 'dist,src=0,dst=1,val=21',
                '-drive', f'file={directory/"unified-irq.raw"},format=raw,if=none,id=asyncblock,cache=writeback',
                '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
                '-display', 'none', '-serial', 'chardev:uart', '-monitor', 'none', '-no-reboot', '-nic', 'none',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', str(directory/'kernel.bin')]
    for index in range(2):
        expected += ['-netdev', f'hubport,id=n{index},hubid=0', '-device',
                     f'virtio-net-pci,disable-legacy=on,netdev=n{index},mac=02:00:00:00:00:0{index+1},addr={index+5}']
    expected += ['-chardev', uart[0]]
    normalized = list(args)
    for option in ['-kernel', '-drive']:
        position = expected.index(option)+1
        require(normalized[position].replace(chr(92), '/') == expected[position].replace(chr(92), '/'),
                'actual executed kernel/disk path')
        normalized[position] = expected[position]
    require(normalized == expected, 'complete original VM command without additional backends')


def archive_guard(value, directory):
    disk = (directory/'unified-irq.raw').read_bytes()
    require(len(disk) == 16*1024*1024, 'original bounded disk size')
    fixture = bytearray(512)
    fixture[:4], fixture[252] = b'ELAR', 73
    require(disk[-512:] == fixture, 'original async block DMA fixture survives')
    region = disk[1024*1024:2*1024*1024]
    volumes = [region[:size] for size in range(10240, len(region)+1, 10240)
               if hashlib.sha256(region[:size]).hexdigest() == value['result']['boot_volume_sha256']]
    require(len(volumes) == 1, 'exact bounded executed boot volume SHA')
    with tarfile.open(fileobj=io.BytesIO(volumes[0]), mode='r:') as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        require(len(names) == len(set(names)), 'unique boot archive members')
        expected = {'bin/prog': (directory/'app/x86_64-unknown-none/release/elara-user-fixture').read_bytes(),
                    'home/input': b'disk-input!\n'}
        expected.update({'bin/'+name: (directory/'users'/name).read_bytes() for name in
                         ['linked', 'interpreted', 'sdk', 'kthreads', 'exec_threads', 'shell', 'completion', 'network']})
        expected.update({'lib/'+name: (directory/'users'/name).read_bytes() for name in
                         ['ld-elara.so', 'life.so', 'plugin.so', 'libsample.so', 'libsecond.so', 'libthird.so', 'libfourth.so']})
        require(set(names) == set(expected), 'original complete executable archive member set')
        for name, payload in expected.items():
            member = archive.getmember(name)
            require(member.isfile() and member.mtime == 0
                    and member.mode == (0o444 if name == 'home/input' else 0o111)
                    and archive.extractfile(member).read() == payload, 'actual boot executable bytes '+name)
        elf = expected['bin/network']
        require(elf[:7] == b'\x7fELF\x02\x01\x01' and len(elf) <= 16384
                and struct.unpack_from('<HH', elf, 16) == (3, 62), 'bounded actual Ring3 network ELF')


def mutant_guard(directory, file, old, new):
    expected_files = set()
    for folder in ['src', 'tests']:
        for path in (ROOT/folder).rglob('*'):
            rel = path.relative_to(ROOT)
            if not path.is_file() or 'target' in rel.parts or path.suffix not in ['.rs', '.S', '.c', '.h', '.ld', '.toml', '.lock']:
                continue
            expected_files.add(rel.as_posix())
            expected = path.read_bytes().replace(b'\r\n', b'\n')
            if rel.as_posix() == file:
                text = expected.decode('utf-8')
                require(text.count(old) == 1, 'unique real production mutation anchor')
                expected = text.replace(old, new, 1).encode('utf-8')
            actual = (directory/'source'/rel).read_bytes().replace(b'\r\n', b'\n')
            require(actual == expected, 'one designated production change only: '+rel.as_posix())
    actual_files = {path.relative_to(directory/'source').as_posix()
                    for path in (directory/'source').rglob('*') if path.is_file()}
    require(expected_files and actual_files == expected_files, 'complete exact designated candidate source set')


def cases():
    return [
        ('worker-charge', 'src/network_runtime/sockets/mod.rs',
         'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();',
         'let charged_owner = owner;', [(c.tcp.DATA, 'TCP RX must wait'), (c.UDP_GUARD, 'Processed'), (c.V4_GUARD, 'Processed')]),
        ('ack-worker', 'src/network/engine/ingress/mod.rs',
         'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
         'if packet.payload().is_empty() { return Ok(None); }\n        if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
         [(c.tcp.ACK, 'assertion failed')]),
        ('read-reference', 'src/user_runtime/sockets/ownership/mod.rs',
         'handle.read\n                    } else {', 'handle.read || handle.write\n                    } else {',
         [(c.READ_GUARD, 'RX ownership requires a live owned read reference')]),
    ]


def native_guard(value, original, added):
    require(value['status'] == 'combined_native_passed' and value['base'] == c.BASE
            and value['host_network_configuration_changes'] == 0, 'native status and precise baseline')
    shared = value['shared']
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', shared['listing']['output'], re.M)
    require(names == shared['identities'] and len(names) == len(set(names)) == 1017
            and set(names) == original | added and shared['original'] == sorted(original)
            and shared['added'] == sorted(added), 'exact 1002 original plus 13 TCP4 plus 2 UDP6 identities')
    for item in [value['build'], value['formatting'], value['clippy'], shared['listing'], shared['run']]:
        require(item['exit'] == 0, 'successful strict native stage')
    require('1017 passed; 0 failed; 0 ignored;' in shared['run']['output'], 'complete unfiltered native test run')
    require(set(value['no_std']) == {'network', 'runtime', 'user'}
            and all(item['exit'] == 0 for item in value['no_std'].values()), 'three actual no_std builds')
    require(shared['run']['command'][1:] == ['--test-threads=1', '--quiet'], 'whole shared harness without filters')
    clippy = value['clippy']['command']
    require(clippy[1:5] == ['clippy', '--offline', '--locked', '--all-targets']
            and clippy[-3:] == ['--', '-D', 'warnings'], 'strict offline locked all-target Clippy')


def controls_guard(value, output, source):
    require(value['source'] == source and value['status'] == 'combined_controls_passed'
            and len(value['controls']) == 3, 'three same-source compiled native controls')
    failures = 0
    for record, (name, file, old, new, expected) in zip(value['controls'], cases()):
        require(record['name'] == name and record['file'] == file and record['build']['exit'] == 0,
                'exact compiled native mutant identity')
        require([(item['guard'], item['reason']) for item in record['runs']] == expected,
                'five designated business failure identities and reasons')
        mutant_guard(output/'controls'/name, file, old, new)
        for item in record['runs']:
            run = item['run']
            require(run['exit'] == 101 and item['guard'] in run['output']
                    and item['reason'] in run['output'] and '0 passed; 1 failed' in run['output']
                    and run['command'][-3:] == [item['guard'], '--exact', '--nocapture'],
                    'actual designated native assertion failure')
            failures += 1
    require(failures == 5, 'exactly five compiled native business failures')


def build_guard(kind, build, directory, source):
    failed = kind.endswith('control')
    feature = {'tcp4': 'network-tcp-rx-probe', 'tcp4-ack-control': 'network-tcp-rx-probe',
               'tcp4-original': 'network-tcp-probe', 'udp4': 'network-rx-owner-probe',
               'udp6': 'network-udp6-rx-owner-probe', 'udp6-worker-control': 'network-udp6-rx-owner-probe',
               'udp6-original': 'network-udp6-probe'}[kind]
    if failed:
        require('source' not in build and 'features' not in build,
                'actual candidate build metadata has no invented source/features fields')
        root = directory/'source'
    else:
        require(build['source'] == source and build['features'] == [feature],
                'positive fresh build exact frozen source and feature')
        root = ROOT
    require(build['build']['exit_code'] == build['clippy']['exit_code'] == 0, 'strict fresh guest build and Clippy')
    target_dirs = []
    for stage in ['build', 'clippy']:
        command = build[stage]['command']
        manifest = options(command, '--manifest-path')
        require(len(manifest) == 1 and Path(manifest[0]).resolve()
                == (root/'src/user_runtime/baremetal/Cargo.toml').resolve(),
                'actual '+stage+' manifest binds the exact candidate/production source')
        require(options(command, '--features') == [feature], 'actual '+stage+' feature is exact for '+kind)
        targets = options(command, '--target-dir')
        require(len(targets) == 1, 'one explicit actual guest build target')
        expected = ['cargo', stage, '--offline', '--locked', '--manifest-path', manifest[0],
                    '--release', '--target', 'x86_64-unknown-none', '--target-dir', targets[0],
                    '--features', feature]
        if stage == 'clippy':
            expected += ['--', '-D', 'warnings']
        require(command == expected, 'complete strict recorded guest '+stage+' command')
        target_dirs.append(Path(targets[0]).resolve())
    require(target_dirs[0] == target_dirs[1], 'build and Clippy share the actual target artifacts')


def guest_guard(kind, value, raw, directory, source):
    require(value['source'] == source and value['kind'] == kind,
            'guest exact frozen current source and kind')
    require(value['host_network_configuration_changes'] == 0, 'guest host configuration boundary')
    build = value['build']
    build_guard(kind, build, directory, source)
    require(build['app_sha256'] == sha(directory/'app/x86_64-unknown-none/release/elara-user-fixture'),
            'build metadata binds the actual executed app ELF')
    digest = sha(directory/'kernel.bin')
    require(digest == value['result']['kernel_sha256']
            == build.get('kernel_sha256', build.get('artifact', {}).get('sha256')), 'actual compiled and executed kernel SHA')
    require(value['elf_layout'] == s.entry_layout(directory/'kernel.elf'), 'original IRQ/context linked ELF layout')
    result = value['result']
    failed = kind.endswith('control')
    failure = ('TCP4_RX_INJECTED_MUST_WAIT kind=ack' if kind.startswith('tcp4')
               else 'RING3_UDP6_RX_OWNER_WAIT_NOT_OBSERVED') if failed else None
    require(result['mode'] == 'intx' and result['cpu'] == 'max' and result['failure'] == failure,
            'original guest CPU/IRQ path and designated failure')
    require(len(raw) == len(result['runs']) == (1 if failed else 2), 'complete expected guest boot count')
    archive_guard(value, directory)
    app = c.user_builder(kind)
    expected = app.SCENARIOS.copy()
    expected.insert(expected.index('smp_ring3_preemption_migration_reclaim')+1, s.u.ASYNC)
    marker = {'tcp4': c.tcp.MARKER, 'udp4': c.tcp.rx.MARKER, 'udp6': c.udp.MARKER,
              'tcp4-original': s.TCP_EXTRA, 'udp6-original': c.udp.previous.EXTRA,
              'tcp4-ack-control': c.tcp.MARKER, 'udp6-worker-control': c.udp.MARKER}[kind]
    extras = [*s.u.EXTRA, marker]
    require(result['scenarios'] == expected and result['extra'] == extras, 'original complete guest scenario gates')
    totals = []
    for index, (recorded, parsed) in enumerate(zip(raw, result['runs'])):
        require(set(recorded) == {'command', 'exit_code', 'stdout', 'seconds', 'uart_commands', 'uart_controls'}
                and recorded == {key: parsed[key] for key in recorded}, 'raw and parsed records agree exactly')
        vm_guard(recorded, directory)
        text = recorded['stdout']
        if failed:
            require(value['status'] == 'designated_failure' and recorded['exit_code'] == 35
                    and 'USER_ACCEPTANCE_OK' not in text and failure in text and 'FAIL ' in text,
                    'specified actual hardware assertion failure')
            continue
        require(value['status'] == 'combined_guest_passed' and recorded['exit_code'] == 33
                and 'USER_ACCEPTANCE_OK' in text and not app.kernel_failed(text), 'complete successful original guest')
        require(recorded['uart_commands'] == app.UART_COMMANDS
                and recorded['uart_controls'] == list(range(len(app.UART_EVENTS))), 'all original interactive Shell commands and controls')
        passes = re.findall(r'^PASS (\S+)', text, re.M)
        require([item for item in passes if item not in extras] == expected
                and all(passes.count(item) == 1 for item in extras), 'original complete Shell/Ring3/IRQ/DMA passes')
        for marker in ['DEVICE_ASYNC_SUBMITTED 2', 'DEVICE_ASYNC_COMPLETED 2 irq=', 'CONTEXT_MODE xsave-avx',
                       'PASS interactive_user_shell_uart_cat_spawn_exec',
                       'PASS unified_nic_reset_reclaims_original_pool_preserves_block_irq',
                       'DATA_CREATED' if index == 0 else 'DATA_RETAINED']:
            require(marker in text, 'original guest runtime evidence '+marker)
        if kind == 'tcp4':
            wire = c.tcp.wire(text)
        elif kind == 'udp6':
            wire = {'udp6_rx': c.udp.wire(text), 'oracle_controls': c.udp.oracle_controls(text)}
        elif kind == 'udp4':
            wire = c.tcp.rx.wire(text)
        elif kind == 'tcp4-original':
            wire = s.tcp_wire(text)
        else:
            wire = c.udp.previous.wire(text)
        require(canon(wire) == parsed['independent_wire']['socket'], 'independent socket wire and accounting oracle')
        require(canon(s.u.wire(text, 'intx')) == parsed['independent_wire']['raw_irq'], 'independent original NIC IRQ wire oracle')
        total = wire.get('wire_bytes', wire.get('bytes', wire.get('udp6_rx', {}).get('wire_bytes')))
        require(isinstance(total, int) and total > 0, 'actual positive received wire bytes')
        totals.append(total)
    if failed:
        _, file, old, new, _ = cases()[1 if kind.startswith('tcp4') else 0]
        mutant_guard(directory, file, old, new)
    return totals


def input_paths(output):
    return {'native': output/'native/native.json', 'controls': output/'controls/controls.json',
            'tcp4_baseline': output/'tcp4-delivery.json',
            **{'guest/'+kind: output/kind/'guest.json' for kind in KINDS},
            **{'raw/'+kind: output/kind/'raw-guests.json' for kind in KINDS}}


def artifact_paths(output):
    paths = set(input_paths(output).values())
    paths.update([output/'dependency.json', output/'native/tests.exe',
                  *[output/'native'/(name+'.rlib') for name in ['network', 'runtime', 'user']]])
    dependency = read(output/'dependency.json')
    for name, digest in dependency['copied_dependencies'].items():
        path = output/'protocol-deps'/name
        require(sha(path) == digest, 'frozen actual native protocol dependency')
        paths.add(path)
    for name, *_ in cases():
        directory = output/'controls'/name
        paths.update([directory/'tests.exe', directory/'control.json'])
    for kind in KINDS:
        directory = output/kind
        paths.update([directory/name for name in ['kernel.bin', 'kernel.elf', 'kernel-build.json', 'unified-irq.raw']])
        paths.add(directory/'app/x86_64-unknown-none/release/elara-user-fixture')
        users = [path for path in (directory/'users').iterdir() if path.is_file()]
        require(users, 'actual guest users artifacts')
        paths.update(users)
    return sorted(paths)


def audit(value, output):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'formal bounded mainline RX receipt')
    current = s.u.snapshot()
    require(value['source'] == current, 'exact current frozen source; no compatibility exceptions')
    require(value['scope'] == SCOPE and value['not_verified'] == LIMITS
            and value['host_network_configuration_changes'] == 0
            and value['host_socket_operations'] == 'loopback UART control only'
            and value['recorded_guest_boots'] == 12 and value['successful_guest_boots'] == 10
            and value['designated_hardware_failures'] == 2 and value['replayed_vm_executions'] == 0, 'precise bounded execution scope')
    require(value['prior'] == {'path': PRIOR, 'sha256': sha(ROOT/PRIOR)}, 'immutable prior mainline receipt bytes')
    original = set(read(ROOT/PRIOR)['shared']['identities'])
    baseline = value['tcp4_baseline']['new_identities']
    added = set(baseline) | {c.UDP_GUARD, c.PREVIEW}
    require(len(original) == 1002 and len(baseline) == len(set(baseline)) == 13
            and len(added) == 15 and not original & added, 'exact original and new test identity sets')
    require(value['native']['source'] == current, 'native execution exact current source')
    native_guard(value['native'], original, added)
    controls_guard(value['controls'], output, current)
    require(set(value['guests']) == set(value['raw_guests']) == set(KINDS), 'seven exact guest groups')
    totals = {kind: guest_guard(kind, value['guests'][kind], value['raw_guests'][kind], output/kind, current)
              for kind in KINDS}
    require(sum(len(items) for items in totals.values()) == 10
            and totals == value['wire_totals'], 'ten independently decoded successful boot costs')
    expected_inputs = {name: {'path': relative(path), 'sha256': sha(path)} for name, path in input_paths(output).items()}
    require(value['inputs'] == expected_inputs, 'all referenced record SHAs')
    require(value['native'] == read(output/'native/native.json')
            and value['controls'] == read(output/'controls/controls.json')
            and value['tcp4_baseline'] == read(output/'tcp4-delivery.json'), 'embedded native/control/baseline records match files')
    for kind in KINDS:
        require(value['guests'][kind] == read(output/kind/'guest.json')
                and value['raw_guests'][kind] == read(output/kind/'raw-guests.json')
                and value['guests'][kind]['build'] == read(output/kind/'kernel-build.json'), 'embedded guest/raw/build records match files')
    artifacts = {relative(path): sha(owned(path)) for path in artifact_paths(output)}
    require(value['artifacts'] == artifacts, 'exact actual kernel/ELF/users/app/raw-disk artifact SHAs')
    require(value['entrypoint'] == {'path': relative(Path(__file__)), 'sha256': sha(Path(__file__))}, 'exact replay entrypoint SHA')


def receipt_controls(value, output):
    results = []
    for name in CONTROL_NAMES:
        mutated = copy.deepcopy(value)
        if name == 'missing-original-identity':
            shared = mutated['native']['shared']
            shared['identities'].remove(shared['original'][0])
        elif name == 'wire-accounting-difference':
            mutated['guests']['tcp4']['result']['runs'][0]['independent_wire']['socket']['wire_bytes'] += 1
        elif name == 'source-drift':
            mutated['source']['sha256'] = '0'*64
        elif name == 'vm-network-backend':
            for run in [mutated['raw_guests']['tcp4'][0], mutated['guests']['tcp4']['result']['runs'][0]]:
                command = run['command']
                command[command.index('-netdev')+1] = 'user,id=n0'
        else:
            mutated['raw_guests']['tcp4'].pop()
            mutated['guests']['tcp4']['result']['runs'].pop()
        try:
            audit(mutated, output)
        except AssertionError as exc:
            results.append({'name': name, 'status': 'rejected', 'reason': str(exc)})
        else:
            raise AssertionError('tampered receipt incorrectly accepted: '+name)
    return results


def collect(output):
    files = input_paths(output)
    native = read(files['native'])
    guests = {kind: read(files['guest/'+kind]) for kind in KINDS}
    raw = {kind: read(files['raw/'+kind]) for kind in KINDS}
    source = s.u.snapshot()
    totals = {kind: guest_guard(kind, guests[kind], raw[kind], output/kind, source) for kind in KINDS}
    value = {'schema': SCHEMA, 'status': 'milestone_passed', 'source': source,
             'scope': SCOPE, 'not_verified': LIMITS, 'host_network_configuration_changes': 0,
             'host_socket_operations': 'loopback UART control only',
             'recorded_guest_boots': 12, 'successful_guest_boots': 10, 'designated_hardware_failures': 2,
             'replayed_vm_executions': 0, 'prior': {'path': PRIOR, 'sha256': sha(ROOT/PRIOR)},
             'native': native, 'controls': read(files['controls']),
             'tcp4_baseline': read(files['tcp4_baseline']), 'guests': guests, 'raw_guests': raw,
             'wire_totals': totals, 'inputs': {name: {'path': relative(path), 'sha256': sha(path)}
                                            for name, path in files.items()},
             'artifacts': {relative(path): sha(owned(path)) for path in artifact_paths(output)},
             'entrypoint': {'path': relative(Path(__file__)), 'sha256': sha(Path(__file__))}}
    audit(value, output)
    value['receipt_controls'] = receipt_controls(value, output)
    return value


def verify(value, output):
    audit(value, output)
    require(value['receipt_controls'] == receipt_controls(value, output), 'five actual receipt tamper controls replayed')
    print('RX_MAINLINE_EVIDENCE_OK shared=1017 retained=1002 no_std=3 native_controls=5 '
          'recorded_boots=12 success=10 hardware_failures=2 receipt_controls=5 fresh_boots=0 windows_network_changes=0', flush=True)
    print('RX_MAINLINE_WIRE_BYTES '+json.dumps(value['wire_totals'], sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='existing current-batch root below target')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--write-receipt', type=Path)
    modes.add_argument('--verify-receipt', type=Path)
    args = parser.parse_args()
    output = owned(args.output)
    require(output.is_dir(), 'existing complete execution output directory')
    load_modules()
    if args.verify_receipt:
        verify(read(args.verify_receipt.resolve()), output)
        return
    value = collect(output)
    if args.write_receipt:
        receipt = args.write_receipt.resolve()
        require(receipt.parent == (ROOT/'docs').resolve() and not receipt.exists(), 'new formal receipt in docs only')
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
