"""Connected UDP6 RX ownership on the existing Runtime and private QEMU hub.

Raw VM results are fsynced before any oracle. No host network configuration
or public network backend is used. TCP6, fragments and CPU division excluded.
"""
from __future__ import annotations
import argparse
import collections
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
import udp6_ring3_acceptance as previous

s, n, ROOT = previous.s, previous.n, previous.ROOT
MARKER = 'ring3_udp6_rx_owner_exact_peer_wait_fallback_inherited'


def save(path, value):
    with path.open('w', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'UDP6 RX JSON roundtrip')


def users(qemu, zig):
    app = previous.users(qemu, zig)
    capture = app.capture
    def compile_user(args, *positional, **keywords):
        if any(Path(str(arg)).name == 'network6.c' for arg in args):
            args = [*args, '-DELARA_UDP6_RX_OWNER_PROBE']
        return capture(args, *positional, **keywords)
    app.capture = compile_user
    return app


def wire(out):
    require = n.require
    tx = [(int(i), bytes.fromhex(data)) for i, data in
          re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M)]
    rx = [(int(i), bytes.fromhex(data)) for i, data in
          re.findall(r'^RING3_UDP6_RX_OWNER_WIRE index=([01]) hex=([0-9a-f]+)$', out, re.M)]
    records = re.findall(r'^RING3_UDP6_RX_OWNER_FRAME index=([01]) bytes=([0-9]+) charged=([0-9]+) '
                         r'class=(creator|inherited|control) task=([0-9]+) creator=([0-9]+)$', out, re.M)
    require(len(tx) == len(rx) == len(records) and len(rx) >= 10, 'complete actual UDP6 TX RX and charges')
    require(collections.Counter((1-i, frame) for i, frame in tx) == collections.Counter(rx),
            'every actual UDP6 frame delivered exactly once on the other NIC')
    addresses = [bytes.fromhex('20010db8000000000000000000000001'),
                 bytes.fromhex('20010db8000000000000000000000002')]
    messages, dad, ns, na = [[], []], [0, 0], [0, 0], [0, 0]
    classes, foreign, total = collections.Counter(), [], 0
    for (index, frame), record in zip(rx, records):
        recorded_index, size, charged, kind, task, creator = record
        require((int(recorded_index), int(size), int(charged)) == (index, len(frame), len(frame)),
                'UDP6 RX charges the independently decoded full wire length')
        total += len(frame); classes[kind] += len(frame)
        side = 1-index
        mac, other = bytes([2, 0, 0, 0, 0, side+1]), bytes([2, 0, 0, 0, 0, index+1])
        own, peer = addresses[side], addresses[index]
        require(62 <= len(frame) <= 1514 and frame[6:12] == mac and frame[12:14] == b'\x86\xdd',
                'UDP6 RX Ethernet source and protocol')
        ip = frame[14:]
        first, length, protocol, hop, source, destination = struct.unpack_from('!IHBB16s16s', ip)
        require(first == 0x60000000 and len(ip) == 40+length, 'exact unfragmented IPv6 header length')
        segment = ip[40:]
        require(n.checksum(source+destination+struct.pack('!I3xB', length, protocol)+segment) == 0,
                'independent UDP6 RX IPv6 transport checksum')
        if protocol == 17:
            local, remote, size, checksum = struct.unpack_from('!HHHH', segment)
            require(source == own and destination == peer and hop == 64 and frame[:6] == other
                    and size == length and checksum != 0, 'exact connected UDP6 wire identities')
            if local == 22002:
                require(index == 1 and remote == 22001 and segment[8:] == b'F' and kind == 'control'
                        and task != creator, 'foreign UDP6 peer charged only to explicit worker')
                foreign.append(frame.hex())
            else:
                require((local, remote) == (22001-index, 22000+index), 'exact connected UDP6 ports')
                require((index == 1 and kind == 'creator' and task == creator)
                        or (index == 0 and kind == 'inherited' and task != creator),
                        'UDP6 exact creator or live readable inheritor')
                messages[side].append(segment[8:])
        else:
            require(protocol == 58 and hop == 255 and len(segment) >= 24 and segment[1] == 0
                    and kind == 'control' and task != creator, 'ND remains explicitly worker owned')
            target = segment[8:24]
            if segment[0] == 135:
                require(segment[4:8] == bytes(4), 'NS exact reserved fields')
                if source == bytes(16):
                    require(target == own and len(segment) == 24, 'DAD target and absent source option')
                    dad[side] += 1
                else:
                    require(source == own and target == peer and segment[24:] == bytes([1, 1])+mac,
                            'exact neighbor solicitation and source option')
                    ns[side] += 1
                multicast = bytes.fromhex('ff0200000000000000000001ff')+target[-3:]
                require(destination == multicast and frame[:6] == bytes([0x33, 0x33, 0xff])+target[-3:],
                        'exact IPv6 solicited node L2 and L3 mapping')
            else:
                require(segment[0] == 136 and source == own and destination == peer and target == own
                        and segment[4:8] == bytes([0x60, 0, 0, 0])
                        and segment[24:] == bytes([2, 1])+mac and frame[:6] == other,
                        'exact solicited neighbor advertisement')
                na[side] += 1
    payload = bytes(i ^ 0x5a for i in range(96))
    require(messages == [[payload, b'', b'!'], [payload, b'']] and len(foreign) == 1,
            'original five UDP6 messages and one rejected foreign datagram')
    require(dad == [1, 1] and ns == na == [1, 1], 'both real DAD and bidirectional neighbor discovery')
    require(classes['creator'] == 283 and classes['inherited'] == 220 and total == 1066,
            'independent UDP6 RX byte totals')
    require('RING3_UDP6_RX_OWNER_RESULT creator=283 inherited=220 foreign_fallback=63 wait_retry=1' in out,
            'UDP6 kernel totals agree with independently decoded wire')
    require('RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=1066 rx=1066' in out,
            'UDP6 final actors sockets references and wire totals')
    require(re.search(r'RING3_UDP6_RX_OWNER_WAIT index=1 bytes=158 preserved=1', out) is not None
            and out.count('RING3_UDP6_RX_OWNER_RETRY index=1 bytes=158 preserved=1') == 1,
            'UDP6 real owner Wait then exactly one original-frame retry')
    first_udp = min(m.start() for m in re.finditer(r'^SOCKET_NIC_TX.*$', out, re.M)
                    if bytes.fromhex(m[0].split('hex=')[1])[20] == 17)
    for side in [0, 1]:
        queued = re.findall(r'RING3_UDP6_DAD index='+str(side)+r' state=ProbeQueued now_ms=([0-9]+)', out)
        waiting = list(re.finditer(r'RING3_UDP6_DAD index='+str(side)+r' state=Waiting [{] until: ([0-9]+) [}] now_ms=([0-9]+)', out))
        ready = list(re.finditer(r'RING3_UDP6_DAD index='+str(side)+r' state=Preferred now_ms=([0-9]+)', out))
        require(len(queued) == len(waiting) == len(ready) == 1, 'one real UDP6 DAD lifecycle')
        until, anchored = map(int, waiting[0].groups())
        require(until == anchored+1000 and int(queued[0]) <= anchored
                and int(ready[0][1]) >= until and waiting[0].start() < ready[0].start() < first_udp,
                'UDP6 DAD waits one second after actual handoff')
    for token in ['EXEC_CLOEXEC_OK', 'FORK_EXEC_OK', 'CLIENT_OK', 'SERVER_OK', 'RX_FOREIGN_SENT']:
        require(out.count('RING3_UDP6_'+token) == 1, 'one real UDP6 user marker '+token)
    return {'frames': len(rx), 'wire_bytes': total, 'classes': dict(classes),
            'foreign_frames': foreign, 'wait_retry': True, 'final_actors': 0, 'final_sockets': 0,
            'final_references': 0, 'dad': dad, 'ns': ns, 'na': na}


def oracle_controls(out):
    match = next(m for m in re.finditer(r'^RING3_UDP6_RX_OWNER_WIRE index=([01]) hex=([0-9a-f]+)$', out, re.M)
                 if bytes.fromhex(m[2])[20] == 17)
    broken = bytearray.fromhex(match[2]); broken[-1] ^= 1
    candidates = [(out[:match.start(2)]+broken.hex()+out[match.end(2):],
                   'every actual UDP6 frame delivered exactly once on the other NIC')]
    record = next(re.finditer(r'(class=creator task=)([0-9]+)( creator=[0-9]+)', out))
    candidates.append((out[:record.start(2)]+'999'+out[record.end(2):],
                       'UDP6 exact creator or live readable inheritor'))
    results = []
    for changed, reason in candidates:
        try:
            wire(changed)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated independent UDP6 RX oracle control')
            results.append({'rejected': reason})
        else:
            raise AssertionError('missing UDP6 RX oracle authority')
    return results


def guests(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=True)
    n.require(output.is_relative_to((ROOT/'target').resolve())
              and args.qemu.is_file() and args.zig.is_file(), 'target output and actual build tools')
    app = users(args.qemu, args.zig)
    original_vm, raw = app.capture_vm, []
    def capture_vm(command, expected):
        result = original_vm(command, expected)
        raw.append(copy.deepcopy(result)); save(output/'raw-guests.json', raw)
        return result
    app.capture_vm = capture_vm
    binary = output/'kernel.bin'
    if not args.reuse_kernel:
        binary = app.build_kernel(output=output, features=['network-udp6-rx-owner-probe']
                                  + (['network-msix-probe'] if args.mode == 'msix' else []))
    before = s.u.snapshot()
    old_wire, old_marker = s.wire, s.EXTRA
    s.wire = lambda out: {'udp6_rx': wire(out), 'oracle_controls': oracle_controls(out)}
    s.EXTRA = MARKER
    try:
        result = s.guests(app, binary, output, args.mode, failure=args.failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_marker
    n.require(before == s.u.snapshot(), 'same source throughout UDP6 RX guest execution')
    value = {'status': 'designated_failure' if args.failure else 'development_guest_passed',
             'source': before, 'result': result, 'scope': 'connected unfragmented UDP6 RX only',
             'host_network_configuration_changes': 0}
    save(output/'acceptance.json', value)
    print('UDP6_RX_OWNER_ACCEPTANCE_OK boots='+str(len(result['runs']))+' status='+value['status'], flush=True)


def main():
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'target/network-udp6-rx-owner-guest-r1')
    parser.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--mode', choices=['intx', 'msix'], default='intx')
    parser.add_argument('--reuse-kernel', action='store_true')
    parser.add_argument('--failure')
    guests(parser.parse_args())


if __name__ == '__main__':
    main()
