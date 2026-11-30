"""Shared VirtIO net INTx evidence; all guests use the QEMU-internal hub only."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys

sys.dont_write_bytecode = True
import nic_acceptance as n

ROOT = n.ROOT
OUT = ROOT / 'target/network-irq'


def copy_source(root):
    for p in (ROOT/'src').rglob('*'):
        if p.is_file() and p.suffix in ['.rs', '.S', '.ld', '.toml', '.lock']:
            destination = root/p.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, destination)


def policy_controls():
    path = 'src/device/net/mod.rs'
    original = (ROOT/path).read_text(encoding='utf-8')
    cases = [
        ('fresh-event', 'let changed = current != self.0;', 'let changed = true;', 'irq_epochs_require_a_fresh_event_and_never_wrap_or_consume_peer_credit'),
        ('monotonic-event', '|| current < self.0', '|| false', 'irq_epochs_require_a_fresh_event_and_never_wrap_or_consume_peer_credit'),
        ('saturated-event', 'current == u64::MAX || current < self.0', 'current < self.0', 'irq_epochs_require_a_fresh_event_and_never_wrap_or_consume_peer_credit'),
        ('negotiated-mtu', '14..=mtu + 14', '14..=FRAME_BYTES', 'owner_namespace_generation_wrap_and_header_gates_hold'),
    ]
    results = []
    for name, old, new, test_name in cases:
        test = 'device::net::tests::'+test_name
        n.require(original.count(old) == 1, 'IRQ policy anchor drift: '+name)
        binary = OUT/('control-'+name+'.exe')
        build = n.run(['rustc', '--edition', '2021', '--test', '-D', 'warnings', '-', '-o', binary],
                      source=n.inline_policy({path: original.replace(old, new, 1)}), env=n.environment())
        result = n.run([binary, test, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require('assertion' in result['output'] and '0 passed; 1 failed' in result['output'],
                  'IRQ policy must fail the designated assertion: '+name)
        results.append({'name': name, 'build': build, 'result': result})
    return results


def hardware_controls(qemu, zig):
    flags = 'io::write16(base + 128, u16::from(self.mode == CompletionMode::Polled));'
    cases = [
        ('cpu-mask', 'network/main.rs', 'io::restore(true);', 'io::restore(false);', 'NIC_TX_EVENT_'),
        ('source-dispatch', 'irq.rs', 'if status & 1 != 0 {',
         'if status & 1 != 0 && !core::ptr::eq(r, &ROUTES[1]) {', 'NIC_RX_EVENT_DEADLINE'),
        ('rx-notification', 'net.rs', flags,
         'io::write16(base + 128, u16::from(self.mode == CompletionMode::Polled || q == 0));',
         'NIC_RX_EVENT_DEADLINE'),
        ('tx-notification', 'net.rs', flags,
         'io::write16(base + 128, u16::from(self.mode == CompletionMode::Polled || q == 1));',
         'NIC_TX_EVENT_'),
        ('retired-source', 'net.rs', 'irq::mask();', 'core::hint::spin_loop();',
         'NIC_IRQ_SOURCE_MASKED_BEFORE_RECLAIM'),
    ]
    results = []
    for name, file, old, new, marker in cases:
        output = OUT/'controls'/name
        root = output/'source'
        copy_source(root)
        path = root/'src/device/baremetal'/file
        original = path.read_text(encoding='utf-8')
        n.require(original.count(old) == 1, 'IRQ hardware anchor drift: '+name)
        path.write_text(original.replace(old, new, 1), encoding='utf-8')
        binary, build = n.kernel(zig, root, output)
        result = n.vm(qemu, binary, 'irq', expected=35)
        n.require(marker in result['output'] and 'FAIL ' in result['output']
                  and 'NETWORK_NIC_ACCEPTANCE_OK' not in result['output'],
                  'IRQ hardware control failed outside its guard: '+name)
        results.append({'name': name, 'build': build, 'result': result})
    return results


def guests(qemu, binary):
    results = []
    for mode in ['irq', 'irq-missing', 'irq-timeout', 'irq-poison']:
        result = n.vm(qemu, binary, mode)
        output = result['output']
        n.require('NETWORK_NIC_ACCEPTANCE_OK' in output and 'FAIL ' not in output,
                  'incomplete IRQ guest: '+mode)
        if mode == 'irq':
            routing = re.search(r'NIC_IRQ_ROUTING first=(\d+) second=(\d+) shared=true', output)
            events = re.findall(r'NIC_IRQ index=([01]) events=(\d+)', output)
            n.require(routing and routing[1] == routing[2], 'real shared IRQ line required')
            n.require(len(events) == 2 and {i for i, _ in events} == {'0', '1'}
                      and all(0 < int(count) < 2**64-1 for _, count in events), 'both real IRQ sources required')
            n.require('PASS nic_irq_gates_both_receive_and_transmit_completions' in output,
                      'completion event gate not reached')
            result['independent_wire'] = n.independent_wire(output)
        elif mode == 'irq-missing':
            n.require('PASS missing_nic_no_fallback' in output, 'missing IRQ NIC fallback')
        elif mode == 'irq-timeout':
            n.require('PASS tx_timeout_retains_dma' in output, 'IRQ deadline must retain DMA')
        else:
            n.require('NIC_FAULT_USED_AFTER_REAL_IRQ' in output and
                      'PASS malformed_used_quarantines_dma' in output, 'real IRQ before synthetic used fault required')
        results.append({'mode': mode, **result})
    return results


def block_regression(qemu, zig):
    # Reuse the existing block build and nine-boot runner after changing their
    # common PIC dispatcher. These guests have networking explicitly disabled.
    path = ROOT/'tools/device/acceptance.py'
    spec = importlib.util.spec_from_file_location('network_irq_device_regression', path)
    device = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(device)
    device.base.QEMU, device.base.ZIG = qemu, zig
    device.kernel()
    device.baremetal()
    build = json.loads((device.OUT/'kernel-build.json').read_text(encoding='utf-8'))
    result = json.loads((device.OUT/'baremetal.json').read_text(encoding='utf-8'))
    n.require(build['source'] == result['source'], 'block regression source drift')
    return {'scope': 'existing standalone VirtIO Block INTx and ATA nine-boot regression only; not the old 17-stage suite',
            'build': build, 'result': result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path, default=ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=ROOT/'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--development-probe', action='store_true', help='IRQ guests only; no formal receipt')
    parser.add_argument('--controls-only', action='store_true', help='new policy/hardware controls only; no receipt')
    parser.add_argument('--receipt', type=Path, default=Path('target/network-irq/acceptance.json'))
    args = parser.parse_args()
    n.require(args.qemu.is_file() and args.zig.is_file(), 'provide existing --qemu and --zig executables')
    OUT.mkdir(parents=True, exist_ok=True)
    os.environ.update(n.environment())  # Child compiler scratch stays under target, never system TEMP.
    if args.controls_only:
        policy, hardware = policy_controls(), hardware_controls(args.qemu, args.zig)
        print('NETWORK_IRQ_CONTROLS_OK', len(policy), len(hardware), flush=True)
        return
    before = n.snapshot()
    if args.development_probe:
        binary, _ = n.kernel(args.zig, ROOT, OUT/'development')
        guests(args.qemu, binary)
        print('NETWORK_IRQ_DEVELOPMENT_OK', flush=True)
        return
    command = n.run_chain([sys.executable, '-X', 'utf8', '-u', ROOT/'tools/network/nic_acceptance.py',
                     '--qemu', args.qemu, '--zig', args.zig, '--receipt', 'target/network-irq/nic-acceptance.json'],
                    env=n.environment(), silence_timeout=300)
    base = json.loads((OUT/'nic-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status'] == 'milestone_passed' and base['source'] == before, 'stale NIC base receipt')
    binary = n.OUT/'kernel.bin'
    digest = base['evidence']['build']['binary_sha256']
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest() == digest, 'NIC binary drift')
    evidence = {'nic_base_command': command, 'nic_base': base, 'boots': guests(args.qemu, binary),
                'policy_controls': policy_controls(), 'hardware_controls': hardware_controls(args.qemu, args.zig),
                'block_compatibility': block_regression(args.qemu, args.zig)}
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest() == digest, 'NIC binary changed')
    after = n.snapshot()
    n.require(before == after, 'source changed during IRQ acceptance')
    receipt = {'schema': 'elara.network-irq.v1', 'date': '2026-11-30', 'status': 'milestone_passed',
               'scope': 'standalone BSP-owned shared PIC INTx; per-source RX/TX event gates with no implicit polling fallback; full network remains in_progress',
               'source': after, 'evidence': evidence, 'host_network_configuration_changes': 0,
               'host_network_backend': 'QEMU hubport only; block regression explicitly disables networking',
               'host_network_evidence': 'reviewed closed command construction and source boundary, not OS-wide activity monitoring',
               'not_verified': ['unified Runtime IRQ controller and sleep/wakeup service', 'SMP and NIC multiqueue',
                                'Runtime TaskKey/IoShaper and Ring3 socket ABI', 'physical NIC families and IOMMU',
                                'remaining IPv6, forwarding, IPv4 options/large datagrams, DHCP, TLS and full network coverage matrix']}
    path = ROOT/args.receipt
    n.require(path.resolve().is_relative_to(ROOT.resolve()), 'receipt must stay in this worktree')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == receipt, 'IRQ JSON roundtrip')
    print('NETWORK_IRQ_ACCEPTANCE_OK', 'device_tests='+str(base['evidence']['device_unit_tests']),
          'network_tests='+str(base['evidence']['network_core']['unit_tests']), 'irq_guests=4',
          'new_policy_controls=4', 'new_hardware_controls=5', 'block_guests=9', 'source='+after['sha256'], flush=True)


if __name__ == '__main__':
    main()
