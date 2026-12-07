"""Real Ring3 two-socket byte fairness on the original private-hub NIC path."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
import fair_service_acceptance as prior

n, s, u, ROOT = prior.n, prior.s, prior.u, prior.ROOT
OUT = ROOT/'target/network-fair-nic'
PREVIOUS = ROOT/'docs/network-fair-service-acceptance-2026-12-02.json'
EXTRA = 'ring3_byte_fair_two_socket_continuous_backlog'
BOUND = 1514+1242
PACKETS = 256
MEASURED = PACKETS-3
FAIRNESS_FAILURE = 'continuous original-queue backlog must be fair by actual Ethernet bytes'


def history():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    values = dict(old['historical_receipts'])
    values[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(len(values) == 31 and all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h
                                      for p,h in values.items()), '31 immutable historical receipts')
    return values


def protected():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'src/network_runtime/sockets/fair/mod.rs', 'src/user_runtime/apps/network.c',
               'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/main.rs',
               'src/user_runtime/baremetal/socket_probe.rs', 'tools/network/socket_acceptance.py',
               'README.md', 'docs/network.md'}
    kept = {p:h for p,h in old['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in kept.items()),
              'all prior Network, DRR, Runtime, ABI, SDK, DMA, IRQ and tests unchanged')
    path = 'src/network_runtime/sockets/fair/mod.rs'
    addition = '''    /// Privileged observation of the original queue; not an admission permit.
    pub fn egress_candidates(
        &self,
        interface: InterfaceId,
    ) -> Result<[Option<crate::network::egress::EgressCandidate>; QUEUE_DEPTH], Error> {
        self.network.egress_candidates(interface)
    }
    /// Explicit privileged retirement gives up later ICMP association. Never
    /// inferred automatically from an untrusted incoming acknowledgement.
    pub fn forget_sent_packet(
        &mut self,
        packet: crate::network::SentPacketId,
    ) -> Result<(), Error> {
        self.network.forget_sent_packet(packet)
    }
'''
    text = (ROOT/path).read_text(encoding='utf-8')
    n.require(text.count(addition) == 1 and hashlib.sha256(text.replace(addition,'',1).encode()).hexdigest()
              == old['source']['entries'][path], 'original paid Service and all DRR gates unchanged')
    return dict(files=len(kept),entries=kept)


def payload(flow, sequence):
    data = bytearray((0xa5^(i*17)^(flow*63)) & 255 for i in range(1200 if flow else 20))
    data[:3] = bytes([flow, sequence & 255, sequence >> 8])
    return bytes(data)


def wire(out, *, check_fairness=True, ownership=None):
    accounting = prior.wire.wire_account(out)
    charge = re.findall(r'^RING3_SOCKET_WIRE_ACCOUNT socket_charged=([0-9]+) socket_completed=([0-9]+) control_charged=([0-9]+) control_completed=([0-9]+)$',out,re.M)
    n.require(len(charge) == 1 and charge[0][0] == charge[0][1] and charge[0][2] == charge[0][3],
              'idle-device contention window has no failed attempts hidden from accepted-byte comparison')
    seen, acked, totals, measured = [0,0], [0,0], [0,0], [0,0]
    events = re.finditer(r'^(?:SOCKET_FAIR_WINDOW sent=([0-9]+) small=2 large=2|'
                         r'SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+))$',out,re.M)
    window = None
    windows = set()
    maximum = 0
    packets = 0
    arp = []
    startup = [0,0]
    finished = 0
    for event in events:
        if event[1] is not None:
            window = int(event[1]); windows.add(window)
            n.require(window == packets and window < MEASURED, 'window observes current original queue before publication')
            continue
        side, frame = int(event[2]), bytes.fromhex(event[3])
        own, other = side+1, 2-side
        mac, peer = bytes([2,0,0,0,0,own]), bytes([2,0,0,0,0,other])
        n.require(60 <= len(frame) <= 1514 and frame[6:12] == mac, 'bounded real Ethernet source')
        if frame[12:14] == bytes([8,6]):
            op = int.from_bytes(frame[20:22],'big')
            n.require(len(frame) == 60 and frame[14:20] == bytes([0,1,8,0,6,4])
                      and frame[22:28] == mac and frame[28:32] == bytes([10,0,0,own])
                      and frame[38:42] == bytes([10,0,0,other]) and frame[42:] == bytes(18), 'original ARP identities')
            n.require((op == 1 and frame[:6] == bytes([255])*6 and frame[32:38] == bytes(6))
                      or (op == 2 and frame[:6] == peer and frame[32:38] == peer), 'valid ARP operation and target')
            arp.append(op); continue
        n.require(frame[:6] == peer and frame[12:14] == bytes([8,0]), 'unicast original IPv4 link')
        ip = frame[14:]; length = int.from_bytes(ip[2:4],'big')
        n.require(ip[0] == 0x45 and ip[9] == 17 and ip[8] == 64 and 28 <= length <= len(ip)
                  and int.from_bytes(ip[6:8],'big') & 0x3fff == 0 and n.checksum(ip[:20]) == 0
                  and ip[12:20] == bytes([10,0,0,own,10,0,0,other]), 'IPv4 bounds tuple checksum and no fragmentation')
        n.require(len(frame) == max(60,14+length) and ip[length:] == bytes(len(ip)-length), 'exact wire cost and padding')
        udp = ip[20:length]; source, target, size, checksum = struct.unpack_from('!HHHH',udp)
        flow = source-(22000 if side == 0 else 23000)
        n.require(flow in [0,1] and target == (23000 if side == 0 else 22000)+flow
                  and size == len(udp) and checksum != 0
                  and n.checksum(ip[12:20]+struct.pack('!BBH',0,17,size)+udp) == 0, 'UDP full tuple size checksum')
        data = udp[8:]
        if data == b'S':
            n.require(flow == 0 and packets == 0 and startup[side] == 0, 'one causal neighbour bootstrap per endpoint')
            startup[side] += 1; continue
        if side == 0 and data == b'F':
            n.require(flow == 0 and packets == PACKETS and acked == seen and not finished,
                      'terminal confirmation follows every real receiver ACK')
            finished += 1; continue
        n.require(startup == [1,1] and finished == 0, 'data after real bootstrap and before finish')
        if side == 1:
            n.require(data == bytes([flow,acked[flow] & 255,acked[flow] >> 8]) and acked[flow] < seen[flow],
                      'receiver ACK follows exact actually transmitted per-flow sequence')
            acked[flow] += 1; continue
        n.require(data == payload(flow,seen[flow]) and seen[flow] < 2+acked[flow],
                  'Ring3 payload FIFO and refill only after original real ACK')
        if packets < MEASURED:
            n.require(window == packets, 'every measured handoff observes two queued datagrams per independent socket')
            measured[flow] += len(frame)
            maximum = max(maximum,abs(measured[0]-measured[1]))
            if check_fairness: n.require(maximum <= BOUND, FAIRNESS_FAILURE)
        window = None
        packets += 1; seen[flow] += 1; totals[flow] += len(frame)
    n.require(sorted(arp) == [1,2] and startup == [1,1] and packets == PACKETS
              and set(windows) == set(range(MEASURED)) and acked == seen and min(seen) > 1 and finished == 1,
              'complete continuously backlogged window, bounded tail and actual receiver ACKs')
    for token in ['RING3_FAIR_CLIENT_OK packets=256 sockets=2','RING3_FAIR_SERVER_OK packets=256 sockets=2']:
        n.require(out.count(token) == 1, 'both real Ring3 payload and ACK loops complete')
    n.require(out.count('SOCKET_FAIR_HISTORY acknowledged=256 forgotten=512 capacity=32 lifetime_ms=30000') == 1,
              'original history capacity lifetime and explicit ACK-bound receipt retirement')
    if ownership is not None:
        return dict(packets=packets,measured_prefixes=MEASURED,per_flow_packets=seen,per_flow_wire_bytes=totals,
                    measured_wire_bytes=measured,max_prefix_difference=maximum,bound=BOUND,ack_packets=sum(acked),
                    accounting=accounting,**ownership(out))
    pairs = re.findall(r'^SOCKET_NIC_TX index=0 hex=([0-9a-f]+)\n'
                       r'SOCKET_WIRE_CHARGE index=0 class=creator task=([0-9]+) charged=([0-9]+) detail=Creator \{ object: ([0-9]+), kind: Datagram,',out,re.M)
    objects = [set(),set()]; tasks = set()
    for encoded,task,amount,obj in pairs:
        frame = bytes.fromhex(encoded)
        if frame[12:14] == bytes([8,0]) and frame[23] == 17:
            port = int.from_bytes(frame[34:36],'big')
            n.require(port in [22000,22001] and int(amount) == len(frame), 'real socket attribution for every client frame')
            objects[port-22000].add(obj); tasks.add(task)
    n.require(all(len(x) == 1 for x in objects) and objects[0].isdisjoint(objects[1]) and len(tasks) == 1,
              'two different live socket objects in one original process task')
    return dict(packets=packets,measured_prefixes=MEASURED,per_flow_packets=seen,per_flow_wire_bytes=totals,
                measured_wire_bytes=measured,max_prefix_difference=maximum,bound=BOUND,ack_packets=sum(acked),
                accounting=accounting,same_process_two_socket_objects=[sorted(x) for x in objects],
                different_process_contention_verified=False)


def build(qemu, zig, mode, fifo):
    output = OUT/(('fifo-' if fifo else 'fair-')+mode)
    output.mkdir(parents=True,exist_ok=True)
    a = s.users(qemu,zig)
    features = ['network-fifo-control' if fifo else 'network-fair-probe']
    if mode == 'msix': features.append('network-msix-probe')
    binary = a.build_kernel(output=output,features=features)
    built = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(built['build']['exit_code'] == built['clippy']['exit_code'] == 0, 'strict real-NIC image build and Clippy')
    built['entry_layout'] = s.entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel')
    old_disk, old_wire, old_extra = u.disk,u.wire,u.EXTRA
    def disk(a,output):
        u.disk = old_disk
        try: return s.socket_disk(a,output)
        finally: u.disk = disk
    def checked(out,current):
        result = dict(raw_irq=old_wire(out,current),socket=wire(out,check_fairness=not fifo))
        if fifo:
            try: wire(out)
            except AssertionError as error:
                n.require(str(error) == FAIRNESS_FAILURE, 'FIFO fails designated actual-wire fairness assertion')
                result['fifo_rejected'] = str(error)
            else: raise AssertionError('old FIFO unexpectedly passed original byte-fairness oracle')
        return result
    u.disk,u.wire,u.EXTRA = disk,checked,[*old_extra,EXTRA]
    try: guests = u.guests(a,binary,output,mode)
    finally: u.disk,u.wire,u.EXTRA = old_disk,old_wire,old_extra
    return dict(kind='fifo' if fifo else 'fair',mode=mode,build=built,guests=guests)


def validate_guests(groups):
    n.require({(g['kind'],g['mode']) for g in groups} == {('fair','intx'),('fair','msix'),('fifo','intx')}
              and len(groups) == 3, 'two real fair IRQ modes plus necessary FIFO contrast')
    for group in groups:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0, 'strict guest compilation')
        features = ['network-fifo-control' if group['kind'] == 'fifo' else 'network-fair-probe']
        if group['mode'] == 'msix': features.append('network-msix-probe')
        n.require(group['build']['features'] == features
                  and group['guests']['kernel_sha256'] == group['build']['artifact']['sha256'],
                  'exact fair/FIFO feature and executed linked image')
        runs = s.qemu_runs(group['guests']); n.require(len(runs) == 2,'fresh and retained volume')
        for run in runs:
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in run['stdout'], 'full original guest suite completes')
            command = run['command']
            for at,arg in enumerate(command):
                if arg == '-netdev': n.require(command[at+1].startswith('hubport,'),'private QEMU hub only')
                if arg in ['-nic','-net']: n.require(command[at+1] == 'none','no host networking backend')
            actual = wire(run['stdout'],check_fairness=group['kind'] != 'fifo')
            n.require(run['independent_wire']['socket'] == actual, 'decoded real same-run wire evidence')
            if group['kind'] == 'fifo':
                try: wire(run['stdout'])
                except AssertionError as error: n.require(str(error) == FAIRNESS_FAILURE,'exact FIFO failure')
                else: raise AssertionError('FIFO must fail actual fairness assertion')


def validate(value):
    n.require(value['schema'] == 'elara.network-fair-nic.v1' and value['status'] == 'milestone_passed','formal NIC milestone')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == history()
              and value['protected'] == protected(),'same frozen source and original gates')
    evidence = value['evidence']; validate_guests(evidence['contention'])
    for group in evidence['contention']+evidence['regressions']:
        n.require(group['build']['source'] == value['source'],'each real guest compiled from frozen current source')
    n.require(evidence['wire_accounting'] == prior.wire.check_guests(evidence['regressions']),'twelve original protocol boots')
    shared = evidence['shared']; prior.census.validate(shared['test_identities'])
    n.require(re.findall(r'^test (\S+) [.][.][.] ok$',shared['tests']['output'],re.M) == shared['test_identities']
              and shared['test_groups'] == prior.census.GROUPS,'actual complete original shared identity census')
    prior.census.validate_network(re.findall(r'^test (\S+) [.][.][.] ok$',evidence['root_network']['output'],re.M))
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0,'successful original shared '+key)
    for run in shared['roots']+[evidence['root_network']]:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'],'complete production root tests')
    n.require(value['nic_uses_fair_service'] is True and value['ring3_same_process_contention_verified'] is True
              and value['different_process_contention_verified'] is False and value['rx_owned_per_socket'] is False
              and value['multiqueue_smp_verified'] is False and value['host_network_configuration_changes'] is False
              and value['new_public_connections'] == 0 and value['full_guest_boots'] == 18
              and value['contention_history_policy'] == 'private_hub_explicit_ack_retirement','precise actual scope')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe',choices=['intx','msix','fifo'])
    parser.add_argument('--full',action='store_true')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--qemu',type=Path); parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print('FAIR_NIC_RECEIPT_OK shared=782 boots=18 fairness=real_wire fifo=rejected',flush=True); return
    n.require(bool(args.probe) != args.full,'one execution mode')
    n.require(args.qemu and args.qemu.is_file() and args.zig and args.zig.is_file(),'existing QEMU and Zig')
    target = (ROOT/args.receipt).resolve()
    n.require(target.is_relative_to(ROOT.resolve()) and not target.exists(),'new worktree receipt only')
    n.require(args.full or target.is_relative_to((ROOT/'target').resolve()),'development receipt under target')
    before,historical,preserved = u.snapshot(),history(),protected()
    evidence = {}
    if args.probe: evidence['contention'] = [build(args.qemu,args.zig,'intx' if args.probe == 'fifo' else args.probe,args.probe == 'fifo')]
    else:
        _,flags = s.core.protocol_dependency()
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                                          '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        evidence['contention'] = [build(args.qemu,args.zig,mode,fifo) for mode,fifo in [('intx',False),('msix',False),('intx',True)]]
        evidence['regressions'] = prior.wire.prior.prior.tcp6.regressions(args.qemu,args.zig)+prior.wire.prior.extra_guests(args.qemu,args.zig)
        evidence['wire_accounting'] = prior.wire.check_guests(evidence['regressions'])
    n.require(u.snapshot() == before and history() == historical and protected() == preserved,'frozen source throughout')
    value = dict(schema='elara.network-fair-nic.v1',status='milestone_passed' if args.full else 'development_passed',
                 source=before,historical_receipts=historical,protected=preserved,evidence=evidence,
                 nic_uses_fair_service=args.probe != 'fifo',ring3_same_process_contention_verified=args.probe != 'fifo',different_process_contention_verified=False,
                 rx_owned_per_socket=False,multiqueue_smp_verified=False,host_network_configuration_changes=False,
                 new_public_connections=0,full_guest_boots=18 if args.full else 2,
                 contention_history_policy='private_hub_explicit_ack_retirement')
    if args.full: validate(value)
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open('x',encoding='utf-8',newline='\n') as handle:
        json.dump(value,handle,ensure_ascii=False,indent=2); handle.write('\n'); handle.flush(); os.fsync(handle.fileno())
    n.require(json.loads(target.read_text(encoding='utf-8')) == value,'lossless JSON roundtrip')
    print('FAIR_NIC_ACCEPTANCE_OK',value['status'],target,flush=True)


if __name__ == '__main__': main()
