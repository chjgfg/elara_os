"""Shared TCP4 listeners in the original Runtime and Ring3; internal hub only."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
import census
import dma_acceptance as dma
import socket_acceptance as s
import stream_acceptance as stream

ROOT = s.ROOT
OUT = ROOT/'target/network-listener'
EXTRA = 'ring3_tcp_backlog_accept_and_independent_stream_lifetimes'


def controls(flags):
    core_prefix = 'network::tcp::channels::tests::'
    user = s.USER
    provider = s.NET+'listener_tests::'
    listen = 'src/network/tcp/channels/listeners/mod.rs'
    accept = 'src/user_runtime/sockets/listeners/mod.rs'
    service = 'src/network_runtime/sockets/listeners/mod.rs'
    quiescence = core_prefix+'tcp_quiescence_requires_fin_confirmation_and_drained_flow_queues_without_blocking_siblings'
    cases = [
        ('backlog-bound', listen, 'if !(1..=CONNECTIONS).contains(&backlog) {',
         'if !(1..=CONNECTIONS).contains(&backlog) && false {',
         core_prefix+'listener_preflight_is_atomic_and_foreign_tokens_cannot_consume_backlog'),
        ('completion-fifo', listen, '.min_by_key(|(sequence, _, _)| *sequence)',
         '.max_by_key(|(sequence, _, _)| *sequence)',
         core_prefix+'shared_listener_fifo_follows_handshake_completion_instead_of_socket_slot'),
        ('exact-tuple-first', 'src/network/tcp/mod.rs', 'for listening in [false, true] {',
         'for listening in [true, false] {',
         core_prefix+'shared_listener_exact_connection_precedes_rearmed_wildcard_for_retransmitted_syn'),
        ('shared-port-owner', 'src/network/tcp/mod.rs',
         'if !entry.passive || entry.port != port || entry.shared {',
         'if !entry.passive || entry.port != port {',
         core_prefix+'shared_reservation_cannot_bypass_listener_port_ownership_through_legacy_listen'),
        ('shared-flow-purge', 'src/network/tcp/mod.rs', 'if entry.shared {',
         'if entry.shared && false {',
         core_prefix+'shared_channel_retirement_isolates_sibling_staged_core_receive_and_sent_history'),
        ('reset-peer-history', 'src/network/tcp/mod.rs',
         'self.purge_owned(network, reset)?;',
         'if false { self.purge_owned(network, reset)?; }',
         core_prefix+'shared_listener_half_open_reset_revokes_old_peer_before_same_poll_rebind'),
        ('reset-peer-staging', 'src/network/tcp/mod.rs',
         'self.purge_owned(network, reset)?;',
         'if let Some(peer) = reset.peer { network.tcp_purge_flow(self.lease, reset.port, peer)?; }',
         core_prefix+'shared_listener_half_open_reset_revokes_old_peer_before_same_poll_rebind'),
        ('flow-icmp-isolation', 'src/network/engine/history.rs', 'ambiguous(&notice.error.quote)',
         'ambiguous(&notice.error.quote) || true',
         'network::tests::sent_history::tcp_flow_revocation_preserves_sibling_and_udp_ambiguous_notifications'),
        ('identity-exhaustion-isolation', listen,
         'Slot::Free(id) if id.generation != u64::MAX => Some((at, *id)),',
         'Slot::Free(id) => Some((at, *id)),',
         core_prefix+'shared_listener_buffer_exhaustion_is_explicit_and_release_rearms_with_fresh_identity'),
        ('accepted-ownership', listen, 'self.slots[id.slot] = Slot::Active(id);',
         'self.slots[id.slot] = Slot::Pending { id, owner: listener, queued: true };',
         core_prefix+'shared_listener_accepts_distinct_streams_and_close_preserves_accepted_data_and_history'),
        ('accepted-peer-policy', service, 'if !description.policy.allows_endpoint(accepted.peer) {',
         'if !description.policy.allows_endpoint(accepted.peer) && false {',
         provider+'tcp4_backlog_provider_filters_peer_without_exposing_stream_and_enforces_accepted_rights'),
        ('listener-duplicate-reference', service, 'if description.references > 1 {',
         'if description.references > 1 && false {',
         provider+'tcp4_backlog_provider_accepts_real_streams_and_final_listener_close_preserves_accepted_references'),
        ('accept-rights', accept, 'if (read && !handle.read) || (write && !handle.write) {',
         'if ((read && !handle.read) || (write && !handle.write)) && false {',
         user+'tcp4_backlog_accept_checks_rights_peer_copy_and_distinct_listener_kind_before_dequeue'),
        ('accept-write-authority', accept, 'Access::Write', 'Access::Read',
         user+'tcp4_backlog_accept_checks_rights_peer_copy_and_distinct_listener_kind_before_dequeue'),
        ('accept-unpin', accept, 'for page in pages.into_iter().take(pinned) {',
         'for page in pages.into_iter().take(0) {',
         user+'tcp4_backlog_accept_budget_wait_is_free_and_blocking_wait_drops_pins_before_retry'),
        ('accept-budget', accept, 'r.io.admit(task, 1, r.now())',
         'r.io.admit(task, 1, r.now().saturating_add(1))',
         user+'tcp4_backlog_accept_budget_wait_is_free_and_blocking_wait_drops_pins_before_retry'),
        ('accept-restart-service', 'src/user_runtime/program.rs', '.is_some_and(|key| Some(key) != network_key)',
         '.is_some_and(|key| Some(key) != network_key && false)',
         user+'tcp4_backlog_accept_interruption_restarts_and_revalidates_original_service_identity'),
        ('accept-handle-preflight', accept, 'if let Err(e) = r.handle_capacity(pid) {',
         'if let Err(e) = r.handle_capacity(pid).or(Ok::<(), Errno>(())) {',
         user+'tcp4_backlog_malformed_requests_and_full_handle_table_do_not_consume_pending_peer'),
        ('quiescence-staged', 'src/network/tcp/quiescence/mod.rs',
         'if staged || network.tcp_flow_pending', 'if (staged && false) || network.tcp_flow_pending', quiescence),
        ('quiescence-core-tx', 'src/network/engine.rs',
         'Ok(tx || rx)', 'Ok((tx && false) || rx)', quiescence),
        ('quiescence-core-rx', 'src/network/engine.rs',
         'Ok(tx || rx)', 'Ok(tx || (rx && false))', quiescence),
        ('quiescence-protocol-ack', 'src/network/tcp/quiescence/mod.rs',
         'state != State::Closed && self.protocol_close_pending(id)?',
         'state != State::Closed && self.protocol_close_pending(id)? && false', quiescence),
        ('quiescence-ack-horizon', 'src/network/tcp/quiescence/mod.rs',
         'self.now.saturating_add(ack_delay)', 'self.now.saturating_add(ack_delay.saturating_mul(0))', quiescence),
        ('quiescence-provider-write', 'src/network_runtime/sockets/mod.rs',
         'fn quiescence(&mut self, object: u64) -> Result<TcpQuiescence, Errno> {\n        let at = self.tcp_index(object)?;\n        let description = self.tcp_ready(at, true)?;\n        if !description.write {',
         'fn quiescence(&mut self, object: u64) -> Result<TcpQuiescence, Errno> {\n        let at = self.tcp_index(object)?;\n        let description = self.tcp_ready(at, true)?;\n        if !description.write && false {',
         provider+'tcp4_backlog_provider_filters_peer_without_exposing_stream_and_enforces_accepted_rights'),
    ]
    results = []
    for name, file, old, new, guard in cases:
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        if file.startswith('src/network/'):
            sources = {p.relative_to(s.core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
                       for p in s.core.SOURCE.rglob('*.rs')}
            relative = str(Path(file).relative_to('src/network')).replace(chr(92), '/')
            s.n.require(sources[relative].count(old) == 1, 'unique listener authority: '+name)
            sources[relative] = sources[relative].replace(old, new, 1)
            source = s.core.inline_source(sources)
        else:
            if name == 'accept-write-authority':
                text = (ROOT/file).read_text(encoding='utf-8')
                s.n.require(text.count(old) == 2, 'both access precheck and pin must require write permission')
                source = dma.mutated_source(file, text, text.replace(old, new))
            else:
                source = dma.mutated_source(file, old, new)
        binary = output/'tests.exe'
        compiled = s.n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags, '-', '-o', binary],
                           source=source, env=s.n.environment())
        result = s.n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=s.n.environment())
        s.n.require(guard in result['output'] and 'assertion' in result['output']
                    and '0 passed; 1 failed' in result['output'], 'designated listener assertion: '+name)
        results.append({'name': name, 'file': file, 'guard': guard, 'build': compiled, 'test': result})
    return results


def wire(out):
    startup = s.tcp_startup(out)
    frames = re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M)
    flows = {port: {'payloads': [bytearray(), bytearray()], 'syns': [0, 0],
                    'fins': [0, 0], 'next': [None, None], 'base': [None, None],
                    'acknowledged': [None, None]} for port in [21000, 20998]}
    total, tcp_frames, arp = 0, 0, []
    for index, encoded in frames:
        side, frame = int(index), bytes.fromhex(encoded)
        own, peer = side+1, 2-side
        mac, other = bytes([2, 0, 0, 0, 0, own]), bytes([2, 0, 0, 0, 0, peer])
        total += len(frame)
        s.n.require(60 <= len(frame) <= 1514 and frame[6:12] == mac, 'listener Ethernet source and size')
        kind = struct.unpack_from('!H', frame, 12)[0]
        if kind == 0x806:
            fields = struct.unpack_from('!HHBBH', frame, 14)
            s.n.require(fields[:4] == (1, 0x800, 6, 4) and fields[4] in [1, 2], 'listener ARP format')
            s.n.require(frame[22:28] == mac and frame[28:32] == bytes([10, 0, 0, own])
                        and frame[38:42] == bytes([10, 0, 0, peer]), 'listener ARP identities')
            s.n.require((fields[4] == 1 and frame[:6] == bytes([255])*6 and frame[32:38] == bytes(6))
                        or (fields[4] == 2 and frame[:6] == other and frame[32:38] == other), 'listener ARP target')
            s.n.require(len(frame) == 60 and frame[42:] == bytes(18), 'listener ARP padding')
            arp.append(fields[4])
            continue
        s.n.require(kind == 0x800 and frame[:6] == other, 'listener Ethernet destination and protocol')
        ip = frame[14:]
        length = struct.unpack_from('!H', ip, 2)[0]
        s.n.require(ip[0] == 0x45 and 40 <= length <= len(ip) and ip[9] == 6 and ip[8] == 64
                    and struct.unpack_from('!H', ip, 6)[0] & 0x3fff == 0
                    and s.n.checksum(ip[:20]) == 0, 'listener IPv4 bounds and checksum')
        s.n.require(ip[12:16] == bytes([10, 0, 0, own]) and ip[16:20] == bytes([10, 0, 0, peer]),
                    'listener exact IPv4 pair')
        tcp = ip[20:length]
        source, destination, sequence, acknowledgement, offset_flags, window, _, urgent = struct.unpack_from('!HHIIHHHH', tcp)
        port = source if side == 0 else destination
        s.n.require(port in flows and (destination if side == 0 else source) == 21001, 'two exact shared-port tuples')
        flow, flags, header = flows[port], offset_flags & 0x1ff, (offset_flags >> 12)*4
        s.n.require(20 <= header <= len(tcp) and not flags & 4 and window > 0 and urgent == 0, 'TCP header, no RST')
        s.n.require(s.n.checksum(ip[12:20]+struct.pack('!BBH', 0, 6, len(tcp))+tcp) == 0, 'independent TCP checksum')
        s.n.require(len(frame) == max(60, 14+length) and ip[length:] == bytes(len(ip)-length), 'TCP frame padding')
        payload = tcp[header:]
        if flags & 2:
            s.n.require(flow['syns'][side] == 0 and not payload and flow['next'][side] is None, 'one initial SYN per direction')
            s.n.require(bool(flags & 16) == bool(side), 'active SYN and passive SYN-ACK')
            s.n.require(acknowledgement == (flow['next'][0] if side else 0),
                        'passive SYN-ACK acknowledges its own active tuple')
            flow['syns'][side] += 1
            flow['next'][side] = (sequence+1) & 0xffffffff
            flow['base'][side] = flow['next'][side]
            if side:
                flow['acknowledged'][side] = acknowledgement
        else:
            s.n.require(flow['next'][side] is not None and sequence == flow['next'][side], 'per-flow contiguous sequence')
            remote = 1-side
            s.n.require(flags & 16 and flow['base'][remote] is not None, 'established cumulative ACK')
            # TX logging precedes delivery. A cumulative ACK may cover less than
            # the peer has already emitted, but cannot regress or acknowledge
            # bytes that have not been emitted. Use serial arithmetic at wrap.
            progress = (acknowledgement-flow['base'][remote]) & 0xffffffff
            sent = (flow['next'][remote]-flow['base'][remote]) & 0xffffffff
            previous = flow['acknowledged'][side]
            s.n.require(progress <= sent, 'cumulative ACK cannot acknowledge unsent bytes')
            s.n.require(previous is None or progress >= ((previous-flow['base'][remote]) & 0xffffffff),
                        'cumulative ACK cannot regress')
            flow['acknowledged'][side] = acknowledgement
            s.n.require(not flow['fins'][side] or not payload, 'no data after FIN')
            flow['payloads'][side].extend(payload)
            flow['next'][side] = (sequence+len(payload)+bool(flags & 1)) & 0xffffffff
        if flags & 1:
            flow['fins'][side] += 1
        tcp_frames += 1
    s.n.require(sorted(arp) == [1, 2], 'one actual neighbor resolution')
    for number, port in enumerate([21000, 20998]):
        flow = flows[port]
        expected = bytes((0xa5+17*number) ^ i for i in range(96))
        s.n.require(flow['payloads'] == [expected, bytes(b ^ 0x3c for b in expected)]
                    and flow['syns'] == [1, 1] and flow['fins'] == [1, 1]
                    and flow['acknowledged'] == [flow['next'][1], flow['next'][0]],
                    'distinct bidirectional stream data, both handshakes and acknowledged FINs: '+str(port))
    for marker in ['RING3_BACKLOG_LISTENER_CLOSED accepted=2',
                   'RING3_BACKLOG_CLIENT_OK streams=2', 'RING3_BACKLOG_SERVER_OK streams=2']:
        s.n.require(out.count(marker) == 1, 'unique actual Ring3 marker: '+marker)
    lifecycle = re.findall(r'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+)', out)
    s.n.require(len(lifecycle) == 1 and tuple(map(int, lifecycle[0])) == (total, total), 'all wire bytes and final references')
    return {'tcp_frames': tcp_frames, 'raw_frames': len(frames), 'bytes': total, 'arp': arp,
            'flows': {str(port): {'payload_hex': [bytes(p).hex() for p in f['payloads']],
                                  'syns': f['syns'], 'fins': f['fins']} for port, f in flows.items()},
            'startup': startup, 'final_actors': 0, 'final_sockets': 0, 'final_references': 0}


def wire_controls(out):
    """Independently corrupt the successful bytes, never the production stack."""
    frames = list(re.finditer(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M))
    target = next(m for m in reversed(frames)
                  if (b := bytes.fromhex(m[2]))[12:14] == b'\x08\x00'
                  and b[47] == 16 and struct.unpack_from('!H', b, 16)[0] == 40)
    packet = bytearray.fromhex(target[2])
    side = int(target[1])
    source, destination = struct.unpack_from('!HH', packet, 34)
    peer_next = 0
    for match in frames:
        frame = bytes.fromhex(match[2])
        if int(match[1]) != 1-side or frame[12:14] != b'\x08\x00':
            continue
        if struct.unpack_from('!HH', frame, 34) != (destination, source):
            continue
        length = struct.unpack_from('!H', frame, 16)[0]
        header, flags = (frame[46] >> 4)*4, frame[47]
        peer_next = (struct.unpack_from('!I', frame, 38)[0]+length-20-header+bool(flags & 3)) & 0xffffffff
    changed = bytearray(packet)
    struct.pack_into('!I', changed, 42, (peer_next+1) & 0xffffffff)
    changed[50:52] = bytes(2)
    tcp_length = struct.unpack_from('!H', changed, 16)[0]-20
    check = s.n.checksum(changed[26:34]+struct.pack('!BBH', 0, 6, tcp_length)+changed[34:34+tcp_length])
    struct.pack_into('!H', changed, 50, check)
    broken_checksum = bytearray(packet)
    broken_checksum[50] ^= 1
    cases = [('future-ack', changed, 'cumulative ACK cannot acknowledge unsent bytes'),
             ('tcp-checksum', broken_checksum, 'independent TCP checksum')]
    results = []
    for name, frame, reason in cases:
        candidate = out[:target.start(2)]+frame.hex()+out[target.end(2):]
        try:
            wire(candidate)
        except AssertionError as error:
            s.n.require(str(error) == reason, 'designated independent wire rejection: '+name)
            results.append({'name': name, 'rejected': reason})
        else:
            raise AssertionError('independent listener wire guard missing: '+name)
    return results


def guests(a, binary, output, mode, *, cpu='max', failure=None):
    original_disk, original_wire, extra = s.u.disk, s.u.wire, s.u.EXTRA
    def disk(a, output):
        s.u.disk = original_disk
        try:
            return s.socket_disk(a, output)
        finally:
            s.u.disk = disk
    def combined_wire(out, current_mode):
        return {'raw_irq': original_wire(out, current_mode), 'listener': wire(out),
                'oracle_controls': wire_controls(out),
                'startup_oracle_controls': s.tcp_startup_controls(out)}
    s.u.disk, s.u.wire, s.u.EXTRA = disk, combined_wire, [*extra, EXTRA]
    try:
        return s.u.guests(a, binary, output, mode, cpu=cpu, failure=failure)
    finally:
        s.u.disk, s.u.wire, s.u.EXTRA = original_disk, original_wire, extra


def run_guests(args):
    a = s.users(args.qemu, args.zig)
    builds, boots = [], []
    for mode in ['intx', 'msix']:
        output = OUT/mode
        binary, compiled = s.build(a, ROOT, output, mode, listener=True)
        builds.append({'mode': mode, 'result': compiled})
        for cpu in ['max', 'qemu64']:
            boots.append(guests(a, binary, output, mode, cpu=cpu))
    value = {'builds': builds, 'boots': boots}
    runs = s.qemu_runs(value)
    s.n.require(len(runs) == 8 and all(run.get('exit_code') == 33 for run in runs), 'eight original Ring3 regression boots')
    for run in runs:
        for i, arg in enumerate(run['command']):
            if arg == '-netdev':
                s.n.require(run['command'][i+1].startswith('hubport,'), 'internal QEMU hub only')
            if arg in ['-nic', '-net']:
                s.n.require(run['command'][i+1] == 'none', 'no implicit host NIC backend')
    return value


def hardware_controls(args):
    a = s.users(args.qemu, args.zig)
    return [hardware_control(a, 'accept-syscall'), hardware_control(a, 'quiescence-syscall')]


def hardware_control(a, name):
    output = OUT/'hardware-controls'/name
    root = output/'source'
    s.source_copy(root)
    file = 'src/user_runtime/sockets/mod.rs'
    path = root/file
    text = path.read_text(encoding='utf-8')
    operation, route, code = (4, 'listeners::accept(r, pid, &header, io)', 213) if name == 'accept-syscall' else (5, 'shutdown_write(r, pid, &header, io, true)', 225)
    old = str(operation)+' => '+route+','
    new = str(operation)+' => { if false { '+route+' } else { SysResult::Error(Errno::NotImplemented) } },'
    s.n.require(text.count(old) == 1, 'unique actual syscall route: '+name)
    path.write_text(text.replace(old, new, 1), encoding='utf-8')
    binary, compiled = s.build(a, root, output, 'msix', listener=True)
    result = guests(a, binary, output, 'msix', failure='RING3_SOCKET_PROGRAM')
    runs = s.qemu_runs(result)
    s.n.require(len(runs) == 1 and ('RING3_SOCKET_EXIT index=1 result=Code('+str(code)+')' in runs[0]['stdout']
                                  or (name == 'quiescence-syscall' and 'RING3_SOCKET_EXIT index=0 result=Code(225)' in runs[0]['stdout']))
                and 'PASS ring3_physical_exhaustion_oom_stop_offcpu_retry' in runs[0]['stdout']
                and (name != 'accept-syscall' or 'RING3_BACKLOG_LISTENER_CLOSED' not in runs[0]['stdout']),
                'designated actual syscall failure after the original IRQ, block, Ring3 and OOM regression: '+name)
    return {'name': name, 'file': file, 'build': compiled, 'result': result}


def tcp_guests(args):
    a = s.users(args.qemu, args.zig)
    builds, boots = [], []
    for mode in ['intx', 'msix']:
        output = OUT/('tcp-'+mode)
        binary, compiled = s.build(a, ROOT, output, mode, tcp=True)
        builds.append({'mode': mode, 'result': compiled})
        for cpu in ['max', 'qemu64']:
            boots.append(s.tcp_guests(a, binary, output, mode, cpu=cpu))
    return {'builds': builds, 'boots': boots}


def full(args, before):
    device_format = s.n.device_format()
    history = stream.historical()
    _, flags = s.core.protocol_dependency()
    negative = controls(flags)
    s.n.require(len(negative) == 24, 'twenty-four strictly compiled designated listener controls')
    tcp = tcp_guests(args)
    listener = run_guests(args)
    hardware = hardware_controls(args)
    command = s.n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/stream_acceptance.py',
                            '--qemu', args.qemu, '--zig', args.zig,
                            '--receipt', 'target/network-listener/stream-acceptance.json'],
                           silence_timeout=300, env=s.n.environment())
    base = json.loads((OUT/'stream-acceptance.json').read_text(encoding='utf-8'))
    s.n.require(base['status'] == 'milestone_passed' and base['source'] == before,
                'same-source complete original stream, socket, IRQ, DMA, protocol and block regression')
    evidence = {'device_format_preflight': device_format,
                'stream_command': command, 'stream_base': base, 'controls': negative,
                'tcp_ring3': tcp, 'listener_ring3': listener, 'hardware_control': hardware}
    runs = s.qemu_runs(evidence)
    codes = [run.get('exit_code', run.get('exit')) for run in runs]
    s.n.require(len(runs) == 77 and codes.count(33) == 57 and codes.count(35) == 20,
                'exact original 59 boots plus eight TCP, eight backlog, two actual syscall controls')
    for run in runs:
        for i, arg in enumerate(run['command']):
            if arg == '-netdev':
                s.n.require(run['command'][i+1].startswith('hubport,'), 'internal QEMU hub only')
            if arg in ['-nic', '-net']:
                s.n.require(run['command'][i+1] == 'none', 'no implicit host network backend')
    s.n.require(s.u.snapshot() == before and stream.historical() == history,
                'same final source and unchanged historical receipts')
    value = {'schema': 'elara.network-listener.v1', 'date': '2026-12-01', 'status': 'milestone_passed',
             'source': before, 'shared_tests': census.TOTAL, 'test_groups': census.GROUPS,
             'scope': 'bounded shared TCP4 listener, accept FIFO and independently owned Ring3 streams',
             'evidence': evidence, 'historical_receipts': history,
             'host_network_configuration_changes': 0,
             'host_network_backend': 'in-process bytes or QEMU internal hubport only; UART socket is console',
             'host_network_evidence': 'closed command construction reviewed, not OS-wide activity monitoring',
             'not_verified': ['external connectivity', 'TCP6/UDP6',
                              'per-socket wire attribution, fair multiqueue and SMP network partitioning',
                              'shared-flow partial IPv4 reassembly isolation; purge conservatively clears interface TCP fragments',
                              'listener close/rebind in the same service epoch; old-port protection remains',
                              'full remaining network coverage matrix and userspace NET suite']}
    path = (ROOT/args.receipt).resolve()
    s.n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in history},
                'new listener receipt inside this worktree')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    s.n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'full listener receipt roundtrip')
    print('NETWORK_LISTENER_ACCEPTANCE_OK shared='+str(census.TOTAL)+' controls=24 qemu=77 source='+before['sha256'], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--zig', type=Path)
    parser.add_argument('--stage', choices=['guests', 'controls', 'policy', 'hardware', 'full'], default='guests')
    parser.add_argument('--receipt', type=Path, default=Path('target/network-listener/acceptance.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    before = s.u.snapshot()
    if args.stage in ['guests', 'hardware', 'full']:
        s.n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig')
        if args.stage == 'full':
            full(args, before)
            return
        evidence = run_guests(args) if args.stage == 'guests' else hardware_controls(args)
    else:
        _, flags = s.core.protocol_dependency()
        evidence = controls(flags) if args.stage == 'controls' else s.policy(flags)
    s.n.require(s.u.snapshot() == before, 'same final source for all listener guests')
    value = {'schema': 'elara.network-listener.development.v1', 'status': 'development_passed',
             'source': before, 'evidence': evidence, 'host_network_configuration_changes': 0,
             'host_network_backend': 'QEMU internal hubport only',
             'not_verified': ['full formal regression and necessary controls', 'external connectivity',
                              'TCP6/UDP6 and remaining network coverage matrix']}
    path = OUT/(args.stage+'.json')
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    s.n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'listener guest receipt roundtrip')
    print('NETWORK_LISTENER_STAGE_OK stage='+args.stage+' host_network_configuration_changes=0', flush=True)


if __name__ == '__main__':
    main()
