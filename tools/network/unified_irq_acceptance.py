"""Unified userspace IRQ routing acceptance. NIC traffic stays on an internal hub."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode = True
import dma_acceptance as dma
import nic_acceptance as n
import census
ROOT = n.ROOT
OUT = ROOT/'target/network-unified-irq'
EXTRA = ['unified_raw_nic_irq_coexists_with_ring3_and_block',
         'unified_nic_reset_reclaims_original_pool_preserves_block_irq']
ASYNC = 'ring3_async_device_block_irq_wake_shared_runtime'


def snapshot():
    entries = dict(n.snapshot()['entries'])
    for name in ['src', 'tests', 'tools']:
        for path in (ROOT/name).rglob('*'):
            if path.is_file() and path.suffix in ['.rs', '.S', '.ld', '.c', '.h', '.toml', '.lock', '.py']:
                entries[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'sha256': digest, 'files': len(entries), 'entries': entries}


def histories():
    result = dma.historical()
    path = 'docs/network-dma-acceptance-2026-11-30.json'
    result[path] = hashlib.sha256((ROOT/path).read_bytes()).hexdigest()
    return result


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


boot_trust = module('elara_boot_trust', ROOT/'tools/user_runtime/boot_trust.py')


def users(qemu, zig):
    # completion.py binds this exact original userspace acceptance instance.
    previous = sys.modules.get('acceptance')
    a = module('acceptance', ROOT/'tools/user_runtime/acceptance.py')
    module('network_unified_completion', ROOT/'tools/user_runtime/completion.py')
    if previous is None:
        del sys.modules['acceptance']
    else:
        sys.modules['acceptance'] = previous
    a.QEMU, a.ZIG, a.snapshot = qemu, zig, snapshot
    def capture(args, *, env=None, expected=0, timeout=1800):
        actual = n.environment()
        if env:
            actual.update(env)
        for key in ['TEMP', 'TMP', 'TMPDIR']:
            actual[key] = n.environment()[key]
        result = n.run(args, env=actual, expected=expected, timeout=timeout)
        return {'command': result['command'], 'exit_code': result['exit'],
                'stdout': result['output'], 'seconds': result['seconds']}
    a.capture = capture
    return a


def build(a, root, output, mode):
    output.mkdir(parents=True, exist_ok=True)
    feature = 'network-msix-probe' if mode == 'msix' else 'network-irq-probe'
    binary = a.build_kernel(candidate=None if root == ROOT else root, output=output, features=[feature])
    value = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(value['build']['exit_code'] == value['clippy']['exit_code'] == 0, 'strict unified build')
    return binary, value


def disk(a, output):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        files = [('bin/prog', (output/'app/x86_64-unknown-none/release/elara-user-fixture').read_bytes(), 0o111),
                 ('home/input', b'disk-input!\n', 0o444)]
        files += [('bin/'+name, (output/'users'/name).read_bytes(), 0o111) for name in
                  ['linked', 'interpreted', 'sdk', 'kthreads', 'exec_threads', 'shell', 'completion']]
        files += [('lib/'+name, (output/'users'/name).read_bytes(), 0o111) for name in
                  ['ld-elara.so', 'life.so', 'plugin.so', 'libsample.so', 'libsecond.so', 'libthird.so', 'libfourth.so']]
        for name, payload, permissions in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(payload), permissions, 0
            archive.addfile(info, io.BytesIO(payload))
        a.boot_trust.add(archive, ROOT)
    volume = stream.getvalue()
    a.boot_trust.audit(volume)
    n.require(len(volume) <= 1024*1024, 'original one-MiB boot archive')
    path = output/'unified-irq.raw'
    fixture = bytearray(512)
    fixture[:4], fixture[252] = b'ELAR', 73
    with path.open('wb') as f:
        f.truncate(16*1024*1024)
        f.seek(1024*1024); f.write(volume)
        f.seek(-512, 2); f.write(fixture)
    return path, volume, fixture


def wire(out, mode):
    frames = re.findall(r'^UNIFIED_NIC_TX index=(\d+) hex=([0-9a-f]+)$', out, re.M)
    n.require(len(frames) == 2 and {int(i) for i, _ in frames} == {0, 1}, 'two independently traced raw frames')
    for index, hexadecimal in frames:
        i = int(index)
        expected = bytes([2, 0, 0, 0, 0, 2-i, 2, 0, 0, 0, 0, 1+i, 0x88, 0xb5])+b'ELARAIRQ'+bytes([i])+bytes(37)
        n.require(bytes.fromhex(hexadecimal) == expected and len(expected) == 60, 'independent raw Ethernet bytes')
    sources = re.findall(r'^UNIFIED_NIC_IRQ_SOURCE index=(\d+) line=(\d+)$', out, re.M)
    n.require(len(sources) == 2 and {int(i) for i, _ in sources} == {0, 1}, 'independent registered NIC sources')
    n.require(all(3 <= int(line) < 16 for _, line in sources), 'valid PIC sources')
    nic_lines = sum(1 << line for line in {int(line) for _, line in sources})
    routes = re.findall(r'^UNIFIED_IRQ_ROUTING Routing \{ lines: (\d+), messages: (\d+) \}$', out, re.M)
    n.require(len(routes) == 1, 'one routing snapshot')
    lines, messages = map(int, routes[0])
    n.require(lines & nic_lines == nic_lines, 'PIC union includes both NICs')
    if mode == 'intx':
        n.require(lines & ~nic_lines != 0 and messages == 0, 'distinct block INTx line plus shared NIC line')
    else:
        n.require(messages != 0, 'live block message source alongside NIC INTx')
    epochs = re.findall(r'^UNIFIED_NIC_IRQ_EVENTS index=(\d+) count=(\d+)$', out, re.M)
    n.require(len(epochs) == 2 and {int(i) for i, _ in epochs} == {0, 1}
              and all(0 < int(count) < 2**64-1 for _, count in epochs), 'each original completion epoch')
    ticks = re.findall(r'^UNIFIED_NIC_IRQ_COMPLETE ticks=(\d+)$', out, re.M)
    n.require(len(ticks) == 1 and int(ticks[0]) < 300, 'raw roundtrip before original ring deadline')
    return {'frames': 2, 'bytes': 120, 'sources': [list(x) for x in sources], 'epochs': [list(x) for x in epochs],
            'routing': {'lines': lines, 'messages': messages}, 'completed_tick': int(ticks[0]),
            'scope': 'raw EtherType 0x88b5 only, not Ring3 network Socket or protocol traffic'}


def guests(a, binary, output, mode, *, cpu='max', failure=None):
    original = snapshot()
    image_digest = a.digest(binary)
    path, volume, fixture = disk(a, output)
    args = [a.QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', cpu, '-smp', '2', '-m', '20M',
            '-object', 'memory-backend-ram,id=mem0,size=10M', '-object', 'memory-backend-ram,id=mem1,size=10M',
            '-numa', 'node,nodeid=0,cpus=0,memdev=mem0', '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
            '-numa', 'dist,src=0,dst=1,val=21',
            '-drive', f'file={path},format=raw,if=none,id=asyncblock,cache=writeback',
            '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-nic', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary]
    for i in range(2):
        args += ['-netdev', f'hubport,id=n{i},hubid=0', '-device',
                 f'virtio-net-pci,disable-legacy=on,netdev=n{i},mac=02:00:00:00:00:0{i+1},addr={i+5}']
    scenarios = a.SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1, ASYNC)
    results = []
    for boot in range(1 if failure else 2):
        result = a.capture_vm(args, 35 if failure else 33)
        out = result['stdout']
        if failure:
            n.require('FAIL ' in out and failure in out and 'USER_ACCEPTANCE_OK' not in out,
                      'designated unified IRQ assertion; a timeout or compiler error is insufficient')
        else:
            passes = re.findall(r'^PASS (\S+)', out, re.M)
            n.require([p for p in passes if p not in EXTRA] == scenarios
                      and all(passes.count(p) == 1 for p in EXTRA), 'complete original Ring3 plus raw IRQ scenarios')
            n.require('USER_ACCEPTANCE_OK' in out and not a.kernel_failed(out), 'unified guest incomplete')
            n.require('DEVICE_ASYNC_SUBMITTED 2' in out and 'DEVICE_ASYNC_COMPLETED 2 irq=' in out, 'original asynchronous Ring3 block completion')
            n.require(('DATA_CREATED' if boot == 0 else 'DATA_RETAINED') in out, 'original fresh/reboot persistence')
            context = 'xsave-avx' if cpu == 'max' else 'fxsave-sse'
            n.require('CONTEXT_MODE '+context in out, 'actual CPU context path')
            result['independent_wire'] = wire(out, mode)
        with path.open('rb') as f:
            f.seek(1024*1024); n.require(f.read(len(volume)) == volume, 'original read-only boot archive unchanged')
            f.seek(-512, 2); n.require(f.read(512) == fixture, 'original async block fixture unchanged')
        n.require(snapshot() == original and a.digest(binary) == image_digest, 'source or binary drift during VM')
        results.append(result)
    return {'mode': mode, 'cpu': cpu, 'kernel_sha256': image_digest, 'scenarios': scenarios,
            'extra': EXTRA, 'failure': failure, 'runs': results,
            'boot_volume_sha256': hashlib.sha256(volume).hexdigest()}


def policy_controls():
    source = (ROOT/'src/device/interrupt/routes.rs').read_text(encoding='utf-8')
    library = OUT/'libdevice.rlib'
    compile_library = n.run(['rustc', '--edition=2021', '--crate-type', 'lib', '-D', 'warnings',
                             ROOT/'src/device/harness.rs', '-o', library], env=n.environment())
    cases = [
        ('line-union', 'self.lines |= 1u16 << line;', 'self.lines = 1u16 << line;', 'multiple_intx_lines_and_shared_lines_preserve_both_pic_masks'),
        ('message-slot', 'return Dispatch::Message { slot };', 'return Dispatch::Message { slot: 0 };', 'each_message_vector_selects_its_exact_slot_while_intx_is_live'),
        ('cascade', 'if enabled & 0xff00 != 0 {', 'if enabled & 0xff00 != 0 && false {', 'multiple_intx_lines_and_shared_lines_preserve_both_pic_masks'),
        ('timer', 'if timer {', 'if timer && false {', 'empty_snapshot_masks_all_devices_and_separates_timer_ownership'),
        ('exclusive-message', 'if self.messages & bit != 0 {', 'if self.messages & bit != 0 && false {', 'invalid_or_duplicate_message_sources_leave_the_snapshot_unchanged'),
        ('owned-line', 'if self.lines & (1u16 << line) != 0 {', 'if true {', 'empty_snapshot_masks_all_devices_and_separates_timer_ownership'),
        ('reserved-line', '(3..16).contains(&line)', '(2..16).contains(&line)', 'invalid_or_duplicate_message_sources_leave_the_snapshot_unchanged'),
    ]
    results = []
    for name, old, new, guard in cases:
        n.require(source.count(old) == 1, 'unique routing authority anchor: '+name)
        changed = '#![forbid(unsafe_code)]\npub use device_policy::device::Error;\nmod routing_candidate {\n'+source.replace(old, new, 1)+'\n}'
        binary = OUT/('control-'+name+'.exe')
        compiled = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', '--extern',
                          'device_policy='+str(library), '-', '-o', binary], source=changed, env=n.environment())
        test = 'routing_candidate::tests::'+guard
        result = n.run([binary, test, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require('assertion' in result['output'] and '0 passed; 1 failed' in result['output'], 'designated routing assertion: '+name)
        results.append({'name': name, 'guard': test, 'compile_exit': compiled['exit'], 'test': result})
    return {'no_std': compile_library, 'controls': results}


def hardware_controls(a):
    cases = [
        ('pic-first', 'intx', 'src/user_runtime/baremetal/main.rs',
         'let masks = device_hardware::irq::routing().pic_masks(true);',
         'let masks = if let Some(line) = device_hardware::irq::line() { [0xfa, !(1u8 << (line - 8))] } else { [0xfe, 0xff] };'),
        ('first-ack', 'msix', 'src/user_runtime/baremetal/main.rs',
         'let _ = device_hardware::irq::acknowledge_vector(vector as u8);', 'device_hardware::irq::acknowledge();'),
        ('second-epoch', 'intx', 'src/device/baremetal/irq.rs',
         'if status & 1 != 0 {', 'if status & 1 != 0 && !core::ptr::eq(r, &ROUTES[2]) {'),
    ]
    results = []
    for name, mode, file, old, new in cases:
        output = OUT/'controls'/name
        root = output/'source'
        for path in (ROOT/'src').rglob('*'):
            if path.is_file() and path.suffix in ['.rs', '.S', '.c', '.h', '.ld', '.toml', '.lock']:
                destination = root/path.relative_to(ROOT)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, destination)
        path = root/file
        source = path.read_text(encoding='utf-8')
        n.require(source.count(old) == 1, 'unique hardware IRQ authority anchor: '+name)
        path.write_text(source.replace(old, new, 1), encoding='utf-8')
        binary, compiled = build(a, root, output, mode)
        result = guests(a, binary, output, mode, failure='UNIFIED_NIC_IRQ_ROUNDTRIP')
        results.append({'name': name, 'file': file, 'build': compiled, 'result': result})
    return results


def verify_receipt(path):
    """Verify completed evidence after a serializer-only repair, without replay.

    Keep the execution snapshot and every nested result intact. Only this
    verifier and the explanatory ledger may differ from the executed snapshot;
    any source, fixture, build script or other test change requires a new run.
    """
    n.require(path.is_relative_to(ROOT.resolve()), 'receipt inside this worktree')
    value = json.loads(path.read_text(encoding='utf-8'))
    n.require(value['schema'] == 'elara.network-unified-irq.v1'
              and value['status'] == 'milestone_passed', 'completed unified evidence')
    current, compatible = snapshot(), n.snapshot()
    old = value['source']['entries']
    n.require(old.keys() == current['entries'].keys(), 'identical executed file inventory')
    changed = sorted(p for p in old if old[p] != current['entries'][p])
    n.require(set(changed) <= {'tools/network/unified_irq_acceptance.py', 'docs/network.md'},
              'production code or any other executed input changed')
    n.require(value['historical_receipts'] == histories(), 'historical evidence unchanged')
    e = value['evidence']
    n.require(e['formatting']['exit'] == e['dma_command']['exit'] == 0, 'completed original commands')
    shared = e['dma_base']['evidence']['runtime_base']['evidence']
    n.require(len(set(shared['test_identities'])) == 521 and '521 passed; 0 failed' in shared['tests']['output'], 'executed shared census')
    n.require(e['root_routes']['exit'] == 0 and '6 passed; 0 failed' in e['root_routes']['output'], 'executed root routes')
    n.require(len(e['routing_policy']['controls']) == 7, 'seven executed routing controls')
    for control in e['routing_policy']['controls']:
        test = control['test']
        n.require(control['compile_exit'] == 0 and test['exit'] == 101 and control['guard'] in test['output']
                  and 'assertion' in test['output'] and '0 passed; 1 failed' in test['output'], 'designated routing assertion')
    n.require(len(e['boots']) == 4 and len(e['hardware_controls']) == 3, 'complete IRQ guest matrix')
    for batch in e['boots']:
        n.require(len(batch['runs']) == 2 and len(batch['scenarios']) == 20, 'original scenarios and reboot')
        for run in batch['runs']:
            out = run['stdout']
            passes = re.findall(r'^PASS (\S+)', out, re.M)
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out and not re.search(r'^FAIL ', out, re.M), 'positive guest')
            n.require([p for p in passes if p not in EXTRA] == batch['scenarios']
                      and all(passes.count(p) == 1 for p in EXTRA), 'original scenarios retained')
            n.require(run['independent_wire'] == wire(out, batch['mode']), 'JSON-native wire evidence')
    for control in e['hardware_controls']:
        n.require(control['build']['build']['exit_code'] == control['build']['clippy']['exit_code'] == 0, 'strict negative guest build')
        run = control['result']['runs'][0]
        n.require(run['exit_code'] == 35 and 'FAIL ' in run['stdout'] and 'UNIFIED_NIC_IRQ_ROUNDTRIP' in run['stdout']
                  and 'USER_ACCEPTANCE_OK' not in run['stdout'], 'designated negative guest assertion')
    boots = []
    def visit(obj):
        if isinstance(obj, dict):
            command = obj.get('command', [])
            if command and Path(command[0]).name == 'qemu-system-x86_64.exe':
                boots.append(obj)
            for item in obj.values(): visit(item)
        elif isinstance(obj, list):
            for item in obj: visit(item)
    visit(value['evidence'])
    n.require(len(boots) == 48, '48 recorded QEMU executions')
    codes = [b.get('exit', b.get('exit_code')) for b in boots]
    n.require(codes.count(33) == 33 and codes.count(35) == 15, 'exact positive/negative exits')
    for b in boots:
        command = b['command']
        for i, arg in enumerate(command):
            if arg == '-netdev': n.require(command[i+1].startswith('hubport,'), 'internal network only')
            if arg in ['-net', '-nic']: n.require(command[i+1] == 'none', 'no implicit host networking')
    value['verification'] = {'kind': 'completed_evidence_serializer_repair', 'source': current,
                             'compat_source': compatible, 'changed_files': changed,
                             'production_and_all_other_execution_inputs_identical': True,
                             'replayed_commands': 0, 'qemu_executions': len(boots)}
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'repaired receipt roundtrip')
    print('NETWORK_UNIFIED_IRQ_EVIDENCE_VERIFIED shared=521 qemu=48 replayed=0 source='+current['sha256'], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--zig', type=Path)
    parser.add_argument('--verify-receipt', type=Path)
    parser.add_argument('--development-probe', action='store_true')
    parser.add_argument('--receipt', type=Path, default=Path('target/network-unified-irq/acceptance.json'))
    args = parser.parse_args()
    if args.verify_receipt:
        verify_receipt((ROOT/args.verify_receipt).resolve())
        return
    n.require(args.qemu is not None and args.zig is not None, 'QEMU/Zig required for execution')
    n.require(args.qemu.is_file() and args.zig.is_file(), 'existing QEMU/Zig executables')
    OUT.mkdir(parents=True, exist_ok=True)
    before, compatible, old_receipts = snapshot(), n.snapshot(), histories()
    a = users(args.qemu, args.zig)
    if args.development_probe:
        runs = []
        for mode in ['intx', 'msix']:
            output = OUT/('development-'+mode)
            binary, _ = build(a, ROOT, output, mode)
            runs.append(guests(a, binary, output, mode))
        n.require(snapshot() == before and histories() == old_receipts, 'development source drift')
        print('UNIFIED_IRQ_DEVELOPMENT_OK boots=4 raw_frames=8 ring3_socket_network=false', flush=True)
        return
    formatting = n.run(['rustfmt', '--check', '--edition=2021', '--config',
                        'reorder_modules=false,skip_children=true',
                        ROOT/'src/device/interrupt.rs', ROOT/'src/device/baremetal/irq.rs',
                        ROOT/'src/user_runtime/baremetal/main.rs'], env=n.environment())
    command = n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/dma_acceptance.py',
                     '--qemu', args.qemu, '--zig', args.zig, '--receipt', 'target/network-unified-irq/dma-acceptance.json'],
                    silence_timeout=300, env=n.environment())
    base = json.loads((OUT/'dma-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status'] == 'milestone_passed' and base['source'] == compatible, 'same-run DMA regression')
    shared = base['evidence']['runtime_base']['evidence']
    n.require(shared['test_groups'] == census.validate(shared['test_identities']),
              'exact current shared identities including original routing and socket guards')
    root_tests = n.run(['cargo', 'test', '--offline', '--locked', '--lib', 'device::interrupt::routes::',
                        '--target-dir', 'target/network-cargo', '--', '--test-threads=1'], env=n.environment())
    names = re.findall(r'^test (\S+) \.\.\. ok$', root_tests['output'], re.M)
    n.require(len(names) == 6 and sorted(names) == sorted(x for x in shared['test_identities']
              if x.startswith('device::interrupt::routes::')), 'same six original routing identities in root library')
    policy = policy_controls()
    boots, builds = [], []
    for mode in ['intx', 'msix']:
        output = OUT/mode
        binary, compiled = build(a, ROOT, output, mode)
        builds.append({'mode': mode, 'result': compiled})
        for cpu in ['max', 'qemu64']:
            boots.append(guests(a, binary, output, mode, cpu=cpu))
    hardware = hardware_controls(a)
    n.require(snapshot() == before and n.snapshot() == compatible and histories() == old_receipts
              and len(old_receipts) == 10, 'full source or historical receipt drift')
    receipt = {'schema': 'elara.network-unified-irq.v1', 'date': '2026-11-30', 'status': 'milestone_passed',
               'source': before, 'compat_source': compatible,
               'scope': 'actual per-vector unified Ring3 context/IRQ routing plus raw NIC/block coexistence; full network in_progress',
               'evidence': {'formatting': formatting, 'dma_command': command, 'dma_base': base, 'root_routes': root_tests,
                            'routing_policy': policy, 'builds': builds, 'boots': boots, 'hardware_controls': hardware},
               'historical_receipts': old_receipts, 'host_network_configuration_changes': 0,
               'host_network_backend': 'two QEMU internal hubport NICs; UART loopback socket is console only',
               'host_network_evidence': 'reviewed closed command construction, not OS-wide activity monitoring',
               'not_verified': ['this IRQ-only guest stage does not run the separate Ring3 UDP Socket milestone',
                                'raw EtherType 0x88b5 probe alone does not verify the separate Socket service',
                                'one block message slot physically exercised; all eight exact slots have policy coverage only',
                                'no NIC MSI-X/multiqueue/IOMMU extension or remaining full-network coverage matrix']}
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in old_receipts}, 'new receipt inside worktree')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == receipt, 'unified receipt roundtrip')
    print('NETWORK_UNIFIED_IRQ_ACCEPTANCE_OK shared='+str(census.TOTAL)+' routing=6 root_adapter='+str(census.GROUPS['network_runtime'])+' policy_controls=7 hardware_controls=3 qemu=48 ring3_socket_network=false source='+before['sha256'], flush=True)


if __name__ == '__main__':
    main()
