"""Established TCP4 RX bytes on original Runtime/IoShaper and private QEMU NICs.

No Windows adapter, route, DNS, firewall, proxy, service or driver is changed.
The guest network uses two QEMU hubport NICs; host sockets are UART loopback only.
This is not public Internet acceptance, TCP CPU attribution, or all-state TCP RX.
"""
from __future__ import annotations
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import socket_acceptance as s
import rx_owner_acceptance as rx

ROOT = s.ROOT
BASE = ROOT / 'target/network-tcp-rx-owner'
MARKER = 'ring3_tcp4_established_rx_data_ack_wait_and_wire_charge'
PREFIX = s.NET + 'tcp_rx_tests::'
DATA = PREFIX + 'established_tcp4_data_owner_wait_keeps_original_frame_and_charges_exactly_once'
ACK = PREFIX + 'established_tcp4_pure_ack_wait_preserves_full_protocol_state_and_retransmit_cost'


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(value, ensure_ascii=False, indent=2)+'\n'
    path.write_text(encoded, encoding='utf-8')
    s.n.require(path.read_text(encoding='utf-8') == encoded, 'JSON round trip '+str(path))


def dependency_flags():
    path = BASE / 'before/dependency.json'
    value = json.loads(path.read_text(encoding='utf-8'))
    for index, argument in enumerate(value['flags']):
        if argument == '--extern':
            library = Path(value['flags'][index+1].split('=', 1)[1])
            s.n.require(library.is_file(), 'actual pinned protocol library')
            s.n.require(hashlib.sha256(library.read_bytes()).hexdigest() ==
                        value['dependency']['protocol']['library_sha256'], 'same protocol dependency')
    return value['flags']


def native(output):
    flags = dependency_flags()
    source = s.u.snapshot()
    files = [
        'src/network/mod.rs', 'src/network/engine.rs', 'src/network/ingress/mod.rs',
        'src/network/engine/ingress/mod.rs', 'src/network/tcp/channels/mod.rs',
        'src/network/tcp/channels/ingress/mod.rs', 'src/network/tcp/channels/ingress/tests.rs',
        'src/network_runtime/sockets/mod.rs', 'src/network_runtime/sockets/tests.rs',
        'src/network_runtime/sockets/tcp_rx/mod.rs', 'src/network_runtime/sockets/tcp_rx/tests.rs',
        'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/socket_probe.rs',
        'src/user_runtime/baremetal/socket_probe/tcp_rx/mod.rs']
    value = {'source': source, 'host_network_configuration_changes': 0}
    value['formatting'] = s.n.run(['rustfmt', '--check', '--edition=2021', '--config',
                                   'reorder_modules=false,skip_children=true', *[ROOT/p for p in files]], env=s.n.environment())
    common = ['rustc', '--edition=2021', '-D', 'warnings', *flags]
    value['network_no_std'] = s.n.run([*common, '--crate-type', 'lib', ROOT/'src/network/standalone.rs',
                                      '-o', output/'network.rlib'], env=s.n.environment())
    value['runtime_no_std'] = s.n.run([*common, '--crate-type', 'lib', ROOT/'src/network_runtime/harness.rs',
                                      '-o', output/'runtime.rlib'], env=s.n.environment())
    value['user_no_std'] = s.n.run(['rustc', '--edition=2021', '-D', 'warnings', '--crate-type', 'lib',
                                   ROOT/'src/user_runtime/harness.rs', '-o', output/'user.rlib'], env=s.n.environment())
    value['build'] = s.n.run([*common, '--test', ROOT/'src/network_runtime/harness.rs',
                             '-o', output/'tests.exe'], env=s.n.environment())
    value['listing'] = s.n.run([output/'tests.exe', '--list'], env=s.n.environment())
    identities = re.findall(r'^([A-Za-z0-9_:]+): test$', value['listing']['output'], re.M)
    value['identities'] = identities
    s.n.require(len(identities) == len(set(identities)) == 929, 'exact shared 929 identities')
    s.n.require(sum(name.startswith(PREFIX) for name in identities) == 10 and
                sum(name.startswith('network::tcp::channels::ingress::tests::') for name in identities) == 3,
                '13 exact new TCP RX identities')
    value['run'] = s.n.run([output/'tests.exe', '--test-threads=1'], env=s.n.environment())
    s.n.require('test result: ok. 929 passed; 0 failed; 0 ignored;' in value['run']['output'], 'all 929 run')
    value['clippy'] = s.n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                               '--target-dir', 'target/network-cargo', '--', '-D', 'warnings'], env=s.n.environment(), timeout=1800)
    s.n.require(source == s.u.snapshot(), 'same source through strict native acceptance')
    value['status'] = 'native_development_passed'
    save(output/'native.json', value)
    print('TCP_RX_NATIVE_OK shared=929 new=13 no_std=3 strict_clippy=1', flush=True)


def wire(out):
    require = s.n.require
    tx = [(int(i), bytes.fromhex(data)) for i, data in
          re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M)]
    incoming = [(int(i), bytes.fromhex(data)) for i, data in
                re.findall(r'^TCP4_RX_WIRE index=([01]) hex=([0-9a-f]+)$', out, re.M)]
    records = re.findall(r'^TCP4_RX_FRAME index=([01]) bytes=(\d+) charged=(\d+) '
                         r'kind=(data|ack|control) class=(socket|control) task=(\d+) creator=(\d+)$', out, re.M)
    require(len(tx) == len(incoming) == len(records) and len(tx) >= 10, 'all actual wire/RX charge records')
    require(collections.Counter((1-i, b) for i, b in tx) == collections.Counter(incoming),
            'every accepted TX frame appears once on the original other NIC')
    totals = collections.Counter()
    frames = collections.Counter()
    payloads = [[], []]
    syn, fins = [{}, {}], [{}, {}]
    segments = []
    for (index, frame), record in zip(incoming, records):
        at, length, charged, kind, category, task, creator = record
        require((int(at), int(length), int(charged)) == (index, len(frame), len(frame)), 'exact actual padded wire cost')
        source = 1-index
        require(frame[6:12] == bytes([2, 0, 0, 0, 0, source+1]), 'actual Ethernet source')
        if frame[12:14] == b'\x08\x06':
            require(category == kind == 'control' and len(frame) == 60, 'ARP stays worker-owned')
            totals['control'] += len(frame)
            continue
        require(frame[12:14] == b'\x08\x00', 'IPv4 only isolated probe')
        ip = frame[14:]
        size = int.from_bytes(ip[2:4], 'big')
        require(ip[0] == 0x45 and size >= 40 and size <= len(ip) and ip[9] == 6
                and int.from_bytes(ip[6:8], 'big') & 0x3fff == 0
                and s.n.checksum(ip[:20]) == 0, 'IPv4 bounds and checksum')
        require(len(frame) == max(60, 14+size) and not any(ip[size:]), 'exact Ethernet padding')
        require(ip[12:16] == bytes([10, 0, 0, source+1]) and
                ip[16:20] == bytes([10, 0, 0, index+1]), 'exact peer addresses')
        tcp = ip[20:size]
        pseudo = ip[12:20]+bytes([0, 6])+len(tcp).to_bytes(2, 'big')
        require(s.n.checksum(pseudo+tcp) == 0, 'independent TCP checksum')
        local, remote = int.from_bytes(tcp[:2], 'big'), int.from_bytes(tcp[2:4], 'big')
        require((local, remote) == (21000+source, 21000+index), 'exact TCP four tuple')
        header = (tcp[12] >> 4)*4
        require(20 <= header <= len(tcp), 'bounded TCP header')
        flags = tcp[13] & 0x3f
        seq, ack = int.from_bytes(tcp[4:8], 'big'), int.from_bytes(tcp[8:12], 'big')
        data = tcp[header:]
        if flags & 2:
            require(not data and category == kind == 'control', 'SYN stages stay worker-owned')
            syn[source][seq] = True
        if flags & 1:
            require(not data and category == kind == 'control', 'FIN stages stay worker-owned')
            fins[source][seq] = True
        if category == 'socket':
            require(task == creator and flags in [0x10, 0x18], 'readable socket task, established flags')
            require(kind == ('data' if data else 'ack'), 'standalone ACK versus data')
            totals[kind] += len(frame)
            frames[kind] += 1
        else:
            require(task != creator, 'explicit separate worker task')
            totals['control'] += len(frame)
        if data:
            expected = bytes((0xa5 if source == 0 else 0x5a)^n for n in range(96))
            require(data == expected and category == 'socket', 'all real Ring3 payload bytes use socket path')
            payloads[source].append((seq, data.hex()))
        segments.append((source, flags, seq, ack, len(data)))
    require(all(len(v) == 1 for v in syn) and all(len(v) == 1 for v in fins), 'one original SYN and FIN per direction')
    initial = [next(iter(v)) for v in syn]
    for side in range(2):
        require(payloads[side] and all(seq == (initial[side]+1) % (1<<32) for seq, _ in payloads[side]),
                'original data sequence, including genuine retransmissions')
        require(next(iter(fins[side])) == (initial[side]+97) % (1<<32), 'FIN follows all 96 payload bytes')
    for source, flags, seq, ack, length in segments:
        if flags & 0x10:
            require((ack-initial[1-source]) % (1<<32) in [1, 97, 98], 'ACK acknowledges only actual peer sequence')
    require(frames['data'] >= 2 and frames['ack'] >= 1, 'both real data and valid standalone ACK billed')
    for kind in ['data', 'ack']:
        require(len(re.findall(r'^TCP4_RX_WAIT kind='+kind+r' index=[01] bytes=\d+ preserved=1$', out, re.M)) == 1
                and len(re.findall(r'^TCP4_RX_RETRY kind='+kind+r' index=[01] bytes=\d+ preserved=1$', out, re.M)) == 1,
                'one actual budget wait and retained-frame retry for '+kind)
    total = sum(len(frame) for _, frame in incoming)
    require(sum(totals.values()) == total, 'all RX costs counted exactly once')
    result = re.findall(r'^TCP4_RX_RESULT data_frames=(\d+) data_bytes=(\d+) ack_frames=(\d+) ack_bytes=(\d+) '
                        r'control_bytes=(\d+) data_wait=1 ack_wait=1$', out, re.M)
    require(result == [(str(frames['data']), str(totals['data']), str(frames['ack']), str(totals['ack']),
                        str(totals['control']))], 'kernel counters agree with independent actual wire')
    require(f'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx={total} rx={total}' in out,
            'all original descriptions/tasks reclaimed')
    require(out.count('RING3_TCP_CLIENT_OK') == out.count('RING3_TCP_SERVER_OK') == 1, 'two successful real Ring3 programs')
    return {'frames': len(incoming), 'wire_bytes': total, 'totals': dict(totals),
            'socket_frames': dict(frames), 'payloads': payloads, 'wait_retry': ['data', 'ack']}


def guest(output, qemu, zig, control=False):
    source = s.u.snapshot()
    a = s.users(qemu, zig)
    original_capture = a.capture
    def capture(command, *args, **kwargs):
        if any(str(arg).replace('\\', '/').endswith('/apps/network.c') for arg in command):
            command = [*command, '-DELARA_TCP_RX_PROBE']
        return original_capture(command, *args, **kwargs)
    a.capture = capture
    original_vm = a.capture_vm
    raw = []
    def capture_vm(command, expected):
        value = original_vm(command, expected)
        raw.append(value)
        save(output/'raw-guests.json', raw)
        return value
    a.capture_vm = capture_vm
    candidate = None
    if control:
        candidate = output/'source'
        rx.source_copy(candidate)
        path = candidate/'src/network/engine/ingress/mod.rs'
        text = path.read_text(encoding='utf-8')
        old = 'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {'
        s.n.require(text.count(old) == 1, 'one exact ACK attribution control anchor')
        path.write_text(text.replace(old, 'if packet.payload().is_empty() { return Ok(None); }\n        '+old, 1), encoding='utf-8')
    binary = a.build_kernel(candidate=candidate, output=output, features=['network-tcp-rx-probe'])
    old_wire, old_extra = s.wire, s.EXTRA
    s.wire, s.EXTRA = wire, MARKER
    try:
        value = s.guests(a, binary, output, 'intx', failure='TCP4_RX_INJECTED_MUST_WAIT kind=ack' if control else None)
    finally:
        s.wire, s.EXTRA = old_wire, old_extra
    s.n.require(source == s.u.snapshot(), 'unchanged execution source through guest acceptance')
    result = {'status': 'designated_ack_failure' if control else 'development_guest_passed',
              'source': source, 'result': value, 'host_network_configuration_changes': 0,
              'scope': 'Established connected TCP4 data/ACK wire cost only; no public Internet'}
    save(output/'guest.json', result)
    print('TCP_RX_GUEST_OK boots='+str(len(raw))+' status='+result['status'], flush=True)


def controls(output):
    flags = dependency_flags()
    cases = [
        ('worker-charge', 'src/network_runtime/sockets/mod.rs',
         'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();',
         'let charged_owner = owner;', DATA, 'TCP RX must wait'),
        ('ack-worker-fallback', 'src/network/engine/ingress/mod.rs',
         'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
         'if packet.payload().is_empty() { return Ok(None); }\n        if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
         ACK, 'assertion failed'),
        ('tuple-peer', 'src/network/tcp/channels/ingress/mod.rs',
         '|| socket.remote_endpoint().map(Peer::from) != Some(peer)',
         '|| (socket.remote_endpoint().map(Peer::from) != Some(peer) && false)',
         'network::tcp::channels::ingress::tests::tcp4_ingress_candidate_rejects_foreign_instance_epoch_and_stale_transport',
         'TCP RX peer four-tuple'),
        ('established-stage', 'src/network/tcp/channels/ingress/mod.rs',
         'socket.state() == State::Established', 'socket.state() != State::Closed',
         PREFIX+'tcp4_fin_wait_stage_remains_worker_owned_even_for_an_exact_readable_tuple', 'assertion failed'),
        ('read-holder', 'src/user_runtime/sockets/ownership/mod.rs',
         'handle.read\n                    } else {', 'handle.read || handle.write\n                    } else {',
         s.USER+'ownership_tests::only_owned_authorized_network_references_can_supply_a_task',
         'RX ownership requires a live owned read reference'),
        ('ambiguity', 'src/network/tcp/channels/ingress/mod.rs',
         'if found.is_some() {', 'if found.is_some() && false {',
         'network::tcp::channels::ingress::tests::tcp4_ingress_duplicate_metadata_is_explicit_ambiguous_not_first_match',
         'assertion'),
    ]
    results = []
    for name, file, old, new, guard, reason in cases:
        destination = output/name
        root = destination/'source'
        rx.source_copy(root)
        path = root/file
        source = path.read_text(encoding='utf-8')
        s.n.require(source.count(old) == 1, 'one necessary authority anchor '+name)
        path.write_text(source.replace(old, new, 1), encoding='utf-8')
        binary = destination/'tests.exe'
        build = s.n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                         root/'src/network_runtime/harness.rs', '-o', binary], env=s.n.environment())
        run = s.n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=s.n.environment())
        s.n.require(guard in run['output'] and reason in run['output'] and '0 passed; 1 failed' in run['output'],
                    'designated compiled business failure '+name)
        results.append({'name': name, 'file': file, 'guard': guard, 'build': build, 'run': run})
        save(output/'controls.json', results)
    print('TCP_RX_CONTROLS_OK controls='+str(len(results)), flush=True)


def main():
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--stage', choices=['native', 'guest', 'guest-control', 'controls'], required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    args = p.parse_args()
    output = args.output.resolve()
    s.n.require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(), 'fresh output below this worktree target')
    output.mkdir(parents=True)
    if args.stage == 'native': native(output)
    elif args.stage == 'controls': controls(output)
    else:
        s.n.require(args.qemu.is_file() and args.zig.is_file(), 'actual local QEMU and Zig')
        guest(output, args.qemu, args.zig, args.stage == 'guest-control')


if __name__ == '__main__':
    main()
