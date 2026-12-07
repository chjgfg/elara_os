"""Original Runtime memory and I/O through the real NIC; QEMU internal hub only."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import acceptance as core
import irq_acceptance as irq
import nic_acceptance as n
import census
import runtime_acceptance as runtime

ROOT = n.ROOT
OUT = ROOT/'target/network-dma'
PREFIX = 'network_runtime::tests::dma_tests::'


def historical():
    result = runtime.historical()
    path = 'docs/network-runtime-acceptance-2026-11-30.json'
    result[path] = hashlib.sha256((ROOT/path).read_bytes()).hexdigest()
    return result


def mutated_source(file, old, new):
    target = (ROOT/file).resolve()
    original = target.read_text(encoding='utf-8')
    prefix, scoped = '', original
    if file == 'src/memory/virtual_memory.rs':
        marker = 'impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize> super::DmaMemory'
        n.require(original.count(marker) == 1, 'unique MemoryManager DMA delegation')
        start = original.index(marker)
        prefix, scoped = original[:start], original[start:]
    n.require(scoped.count(old) == 1, 'unique scoped DMA authority anchor: '+file)
    changed = prefix+scoped.replace(old, new, 1)
    pattern = r'^(?:#\[path\s*=\s*"([^"]+)"\]\s*\n)?(pub )?mod (\w+);$'

    def module(path):
        source = changed if path.resolve() == target else path.read_text(encoding='utf-8')

        def replace(match):
            explicit, public, name = match.groups()
            public = public or ''
            candidate = path.parent/(explicit or name+'.rs')
            if not candidate.is_file() and not explicit:
                candidate = path.parent/name/'mod.rs'
            n.require(candidate.is_file(), 'production module: '+str(candidate))
            if candidate.resolve() == target or (candidate.name == 'mod.rs' and target.is_relative_to(candidate.parent.resolve())):
                return public+'mod '+name+' {\n'+module(candidate)+'\n}'
            return '#[path='+json.dumps(candidate.as_posix())+']\n'+public+'mod '+name+';'

        return re.sub(pattern, replace, source, flags=re.M)

    result = '#![cfg_attr(not(test),no_std)]\n#![forbid(unsafe_code)]\n'
    for name, file in [('memory', 'src/memory/mod.rs'), ('device', 'src/device/mod.rs'),
                       ('timekeeping', 'src/timekeeping/mod.rs'),
                       ('runtime_policy', 'src/task_runtime/policy/mod.rs'),
                       ('network', 'src/network/mod.rs'), ('user_runtime', 'src/user_runtime/mod.rs'),
                       ('network_runtime', 'src/network_runtime/mod.rs')]:
        path = ROOT/file
        if target.is_relative_to(path.parent.resolve()):
            result += 'pub mod '+name+' {\n'+module(path)+'\n}\n'
        else:
            result += '#[path='+json.dumps(path.as_posix())+'] pub mod '+name+';\n'
    return result+'pub mod task_runtime {pub use crate::runtime_policy as policy;}\n'


def policy_controls(flags):
    memory = 'src/memory/virtual_memory.rs'
    dma = 'src/device/dma.rs'
    facade = 'facade_retains_failed_pin_and_page_tokens_for_the_original_runtime'
    cases = [
        ('same-pool-cost', memory, 'self.pool.allocate_run(pages, alignment, pinned)',
         'self.pool.allocate_run(pages + 1, alignment, pinned)', 'dma_and_process_pages_share_the_original_runtime_authority'),
        ('foreign-run-address', memory, 'self.pool.run_address(run)', '{ let _ = run; Ok(0) }', facade),
        ('foreign-run-release', memory, 'self.pool.release_run(run)', '{ let _ = run; Ok(()) }', facade),
        ('foreign-page-address', memory, 'self.pool.address(page)', '{ let _ = page; Ok(0) }', facade),
        ('foreign-unpin', memory, 'self.pool.unpin(pin)', '{ let _ = pin; Ok(()) }', facade),
        ('foreign-page-release', memory, 'self.pool.release(page)', '{ let _ = page; Ok(()) }', facade),
        ('publication-retention', dma, 'published = true;', 'published = false;',
         'publication_and_partial_stop_keep_runtime_dma_until_acknowledged'),
    ]
    results = []
    for name, file, old, new, guard in cases:
        executable = OUT/('control-'+name+'.exe')
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags, '-', '-o', executable],
                      source=mutated_source(file, old, new), env=n.environment())
        result = n.run([executable, PREFIX+guard, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require('assertion' in result['output'] and '0 passed; 1 failed' in result['output'],
                  'DMA control must fail its designated assertion: '+name)
        results.append({'name': name, 'file': file, 'guard': PREFIX+guard,
                        'compile_exit': build['exit'], 'test_exit': result['exit'], 'output': result['output']})
    return results


def sealed_boundary(flags):
    library = OUT/'libnetwork_dma_authority.rlib'
    build = n.run(['rustc', '--edition=2021', '--crate-name', 'network_dma_authority', '--crate-type', 'lib',
                   '-D', 'warnings', *flags, ROOT/'src/network_runtime/harness.rs', '-o', library], env=n.environment())
    source = '''#![no_std]
use authority::memory::{DmaMemory, PageRun, PageError, RunPages, Page, PagePin};
use core::unimplemented;
pub struct Fake;
impl DmaMemory for Fake {
    fn allocate_run(&mut self, _:usize, _:usize, _:bool)->Result<PageRun,PageError>{unimplemented!()}
    fn run_address(&self, _:&PageRun)->Result<u64,PageError>{unimplemented!()}
    fn release_run(&mut self, _:PageRun)->Result<(),(PageError,PageRun)>{unimplemented!()}
    fn split_run(&self, _:PageRun)->Result<RunPages,(PageError,PageRun)>{unimplemented!()}
    fn address(&self, _:&Page)->Result<u64,PageError>{unimplemented!()}
    fn pin(&mut self, _:&Page)->Result<PagePin,PageError>{unimplemented!()}
    fn unpin(&mut self, _:PagePin)->Result<(),(PageError,PagePin)>{unimplemented!()}
    fn release(&mut self, _:Page)->Result<(),(PageError,Page)>{unimplemented!()}
}
'''
    result = n.run(['rustc', '--edition=2021', '--crate-type', 'lib', '-D', 'warnings', *flags,
                    '--extern', 'authority='+str(library), '-', '-o', OUT/'libfake_dma.rlib'],
                   expected=1, source=source, env=n.environment())
    n.require('E0277' in result['output'] and 'Sealed' in result['output'] and 'Fake' in result['output'],
              'external fake allocator must fail specifically at the sealed authority boundary')
    return {'build': build, 'rejected_external_impl': result,
            'scope': 'compile-time authority rejection, not a runtime necessity counterexample'}


def wire(output):
    frames = re.findall(r'^NIC_TX index=([01]) hex=([0-9a-f]+)$', output, re.M)
    n.require(len(frames) == 5, 'four roundtrip frames plus one cancelled published frame')
    counts = {'arp': 0, 'udp': 0}
    datagrams = set()
    for side_text, encoded in frames:
        side, frame = int(side_text), bytes.fromhex(encoded)
        own, peer = side+1, 2-side
        mac, other = bytes([2, 0, 0, 0, 0, own]), bytes([2, 0, 0, 0, 0, peer])
        n.require(len(frame) == 60 and frame[6:12] == mac, 'Runtime Ethernet source/size')
        kind = int.from_bytes(frame[12:14], 'big')
        if kind == 0x806:
            op = int.from_bytes(frame[20:22], 'big')
            n.require(frame[14:20] == b'\0\1\x08\0\6\4', 'Runtime ARP shape')
            n.require(frame[22:28] == mac and frame[28:32] == bytes([10, 0, 0, own])
                      and frame[38:42] == bytes([10, 0, 0, peer]), 'Runtime ARP identities')
            n.require((side == 0 and op == 1 and frame[:6] == b'\xff'*6 and frame[32:38] == bytes(6))
                      or (side == 1 and op == 2 and frame[:6] == other and frame[32:38] == other), 'Runtime ARP request/reply')
            n.require(frame[42:] == bytes(18), 'Runtime ARP zero padding')
            counts['arp'] += 1
            continue
        n.require(kind == 0x800 and frame[:6] == other, 'Runtime IP Ethernet destination')
        ip = frame[14:]
        size = int.from_bytes(ip[2:4], 'big')
        n.require(ip[0] == 0x45 and ip[6:10] == b'\x40\0\x40\x11'
                  and n.checksum(ip[:20]) == 0 and 28 <= size <= len(ip), 'Runtime IPv4 header/checksum')
        n.require(ip[12:20] == bytes([10, 0, 0, own, 10, 0, 0, peer]), 'Runtime IPv4 addresses')
        data = ip[20:size]
        ports = (int.from_bytes(data[:2], 'big'), int.from_bytes(data[2:4], 'big'))
        expected = {b'runtime-nic', b'retire'} if side == 0 else {b'runtime-reply'}
        n.require(ports == ((1000, 2000) if side == 0 else (2000, 1000))
                  and data[8:] in expected and int.from_bytes(data[4:6], 'big') == len(data), 'Runtime UDP identity/payload')
        pseudo = ip[12:20]+bytes([0, 17])+len(data).to_bytes(2, 'big')
        n.require(data[6:8] != bytes(2) and n.checksum(pseudo+data) == 0, 'Runtime UDP checksum')
        n.require(ip[size:] == bytes(len(ip)-size), 'Runtime Ethernet zero padding')
        n.require((side, data[8:]) not in datagrams, 'no duplicate Runtime datagram')
        datagrams.add((side, data[8:]))
        counts['udp'] += 1
    n.require(counts == {'arp': 2, 'udp': 3} and datagrams == {
        (0, b'runtime-nic'), (1, b'runtime-reply'), (0, b'retire')}, 'roundtrip and cancelled Runtime publication')
    totals = re.findall(r'^NETWORK_RUNTIME_DMA_OK charged=(\d+) completed=(\d+) ring3=false$', output, re.M)
    costs = re.findall(r'^NETWORK_RUNTIME_DMA_COST tx_attempted=(\d+) rx=(\d+) reserved=120$', output, re.M)
    n.require(len(totals) == len(costs) == 1, 'unique final Runtime counters')
    charged, completed = map(int, totals[0])
    attempted, received = map(int, costs[0])
    n.require(attempted >= 300 and attempted % 60 == 0 and received == 240
              and completed == 540 and charged == attempted+received+120, 'five TX plus four RX; every failed attempt charged')
    return {'frames': 5, 'frame_bytes': 300, 'protocols': counts, 'charged': charged, 'completed': completed,
            'tx_attempted_bytes': attempted, 'rx_bytes': received, 'initial_reservation': 120,
            'checks': 'independent Ethernet/ARP/IPv4/UDP bytes, checksums, padding and original Runtime accounting'}


def guests(qemu, binary):
    results = []
    for mode in ['runtime', 'irq-runtime']:
        result = n.vm(qemu, binary, mode)
        for marker in ['nic_dma_uses_original_runtime_memory_manager',
                       'runtime_original_task_budget_prevents_real_nic_publication',
                       'runtime_original_shaper_real_arp_udp_roundtrip',
                       'runtime_owner_exit_and_cancel_keep_published_dma',
                       'runtime_reset_before_returning_dma_to_original_pool']:
            n.require(result['output'].splitlines().count('PASS '+marker) == 1, 'Runtime DMA guard: '+marker)
        if mode == 'irq-runtime':
            n.require('PASS runtime_nic_consumes_original_irq_epochs' in result['output'], 'both original IRQ epochs required')
        n.require('FAIL ' not in result['output'], 'Runtime guest failure')
        result['independent_wire'] = wire(result['output'])
        results.append({'mode': mode, **result})
    return results


def hardware_controls(qemu, zig):
    guest = 'src/device/baremetal/network/runtime_dma.rs'
    cases = [
        ('cpu-mask', guest, 'io::restore(true);', 'io::restore(false);', 'irq-runtime', 'RUNTIME_NIC_ROUNDTRIP'),
        ('source-dispatch', 'src/device/baremetal/irq.rs', 'if status & 1 != 0 {',
         'if status & 1 != 0 && !core::ptr::eq(r, &ROUTES[1]) {', 'irq-runtime', 'RUNTIME_NIC_ROUNDTRIP'),
        ('original-completed-cost', 'src/user_runtime/io_service.rs', '.complete(permit, completed)',
         '.complete(permit, 0)', 'runtime', 'RUNTIME_NIC_SHARED_COST'),
        ('original-memory-cost', 'src/memory/virtual_memory.rs', 'self.pool.allocate_run(pages, alignment, pinned)',
         'self.pool.allocate_run(pages + 1, alignment, pinned)', 'runtime', 'RUNTIME_NIC_DMA_ORIGINAL_POOL'),
    ]
    results = []
    for name, file, old, new, mode, marker in cases:
        output = OUT/'controls'/name
        root = output/'source'
        irq.copy_source(root)
        path = root/file
        original = path.read_text(encoding='utf-8')
        n.require(original.count(old) == 1, 'unique Runtime hardware gate: '+name)
        path.write_text(original.replace(old, new, 1), encoding='utf-8')
        binary, build = n.kernel(zig, root, output)
        result = n.vm(qemu, binary, mode, expected=35)
        n.require('FAIL ' in result['output'] and marker in result['output']
                  and 'NETWORK_RUNTIME_DMA_OK' not in result['output'], 'designated Runtime hardware assertion: '+name)
        results.append({'name': name, 'file': file, 'guard': marker, 'build': build, 'result': result})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--zig', type=Path, required=True)
    parser.add_argument('--development-probe', action='store_true')
    parser.add_argument('--controls-only', action='store_true')
    parser.add_argument('--receipt', type=Path, default=Path('target/network-dma/acceptance.json'))
    args = parser.parse_args()
    n.require(args.qemu.is_file() and args.zig.is_file(), 'existing QEMU/Zig executables required')
    OUT.mkdir(parents=True, exist_ok=True)
    before, histories = n.snapshot(), historical()
    if args.controls_only:
        _, flags = core.protocol_dependency()
        controls, boundary = policy_controls(flags), sealed_boundary(flags)
        hardware = hardware_controls(args.qemu, args.zig)
        print('NETWORK_DMA_CONTROLS_OK policy='+str(len(controls))+' hardware='+str(len(hardware))+' external_rejection=1', flush=True)
        return
    if args.development_probe:
        binary, _ = n.kernel(args.zig, ROOT, OUT/'development')
        guests(args.qemu, binary)
        print('NETWORK_DMA_DEVELOPMENT_OK guests=2 ring3=false', flush=True)
        return
    formatting = n.run(['rustfmt', '--check', '--edition', '2021', '--config',
                        'reorder_modules=false,skip_children=true',
                        ROOT/'src/memory/mod.rs', ROOT/'src/device/dma.rs', ROOT/'src/device/baremetal/net.rs',
                        ROOT/'src/device/baremetal/network/main.rs'], env=n.environment())
    command = n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/runtime_acceptance.py',
                     '--qemu', args.qemu, '--zig', args.zig, '--receipt', 'target/network-dma/runtime-acceptance.json'],
                    silence_timeout=300, env=n.environment())
    base = json.loads((OUT/'runtime-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['source'] == before and base['status'] == 'milestone_passed', 'same-run Runtime regression')
    n.require(base['evidence']['test_groups'] == census.validate(base['evidence']['test_identities']),
              'every current shared-source adapter identity')
    binary = n.OUT/'kernel.bin'
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    boots = guests(args.qemu, binary)
    _, flags = core.protocol_dependency()
    controls, boundary = policy_controls(flags), sealed_boundary(flags)
    hardware = hardware_controls(args.qemu, args.zig)
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest() == digest, 'base binary drift')
    n.require(n.snapshot() == before and historical() == histories and len(histories) == 9, 'source or nine historical receipts drifted')
    receipt = {'schema': 'elara.network-dma.v1', 'date': '2026-11-30', 'status': 'milestone_passed', 'source': before,
               'scope': 'original Runtime MemoryManager/IoShaper plus real supervisor NIC/DMA in standalone BSP image; full network in_progress',
               'evidence': {'formatting': formatting, 'runtime_command': command, 'runtime_base': base, 'boots': boots,
                            'policy_controls': controls, 'sealed_boundary': boundary, 'hardware_controls': hardware},
               'binary_sha256': digest, 'historical_receipts': histories, 'host_network_configuration_changes': 0,
               'host_network_backend': 'QEMU internal hub only; inherited block guests explicitly disable networking',
               'host_network_evidence': 'reviewed closed command construction and source boundary, not OS-wide activity monitoring',
               'not_verified': ['no Ring3 network syscall, socket rights or per-socket task attribution',
                                'no integration with unified userspace kernel service sleep/wakeup/IRQ routing or AP heap',
                                'owner exit rejects new service but does not purge protocol queues; DMA remains device owned until reset',
                                'no SMP/multiqueue/IOMMU extension or remaining full network coverage matrix']}
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and path.as_posix() not in {(ROOT/p).resolve().as_posix() for p in histories},
              'receipt must stay in worktree and preserve historical receipts')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == receipt, 'DMA receipt roundtrip')
    print('NETWORK_DMA_ACCEPTANCE_OK shared_tests='+str(census.TOTAL)+' adapter=12 dma=5 socket_policy='+str(base['evidence']['socket_adapter_tests'])+' policy_controls=7 hardware_controls=4 qemu=37 ring3=false source='+before['sha256'], flush=True)


if __name__ == '__main__':
    main()
