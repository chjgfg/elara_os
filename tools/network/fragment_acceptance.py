"""Bounded IPv4 fragmentation, original core gates and real VirtIO DMA.

All guests are confined to QEMU's internal hub; no host network configuration.
"""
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
import acceptance as core
import irq_acceptance as irq
import nic_acceptance as n

ROOT = n.ROOT
OUT = ROOT/'target/network-fragments'


def independent_guest(output):
    groups, arp, raw = {}, [], []
    for sender, text in re.findall(r'NIC_TX index=([01]) hex=([0-9a-f]+)', output):
        frame = bytes.fromhex(text)
        sender = int(sender)
        protocol = frame[12:14]
        if protocol == b'\x88\xb5':
            raw.append(frame)
            continue
        if protocol == b'\x08\x06':
            arp.append(frame)
            continue
        n.require(frame[:12] == bytes([2,0,0,0,0,2-sender,2,0,0,0,0,1+sender]), 'fragment NIC MAC/direction')
        n.require(protocol == b'\x08\x00', 'fragment guest link protocol')
        ip = frame[14:]
        n.require(60 <= len(frame) <= 82 and ip[0] == 0x45 and ip[8] == 64, 'minimum-MTU fragment header')
        length, identification, flags = struct.unpack_from('!HHH', ip, 2)
        n.require(20 < length <= 68 and n.checksum(ip[:20]) == 0, 'fragment IP length/checksum')
        n.require(flags & 0xc000 == 0 and (flags & 0x2000 or flags & 0x1fff), 'fragment DF/reserved/offset flags')
        source, destination = bytes([10,0,0,1+sender]), bytes([10,0,0,2-sender])
        n.require(ip[12:20] == source+destination, 'fragment IP endpoints')
        groups.setdefault((sender,ip[9],identification), []).append(frame)
    data = bytes(k % 256 for k in range(1472))
    reply = bytes(k ^ 0xa5 for k in data)
    n.require(len(groups)==4 and {(s,p) for s,p,_ in groups}=={(0,17),(1,17),(0,1),(1,1)}, 'both UDP and ICMP directions')
    n.require(len({i for _,_,i in groups})==4, 'non-atomic guest IDs cannot be reused')
    details = []
    for (sender, protocol, identification), frames in groups.items():
        source, destination = bytes([10,0,0,1+sender]), bytes([10,0,0,2-sender])
        if protocol == 17:
            ports = (1100,2200) if sender == 0 else (2200,1100)
            payload = data if sender == 0 else reply
            packet = core.udp_frame(source,destination,*ports,payload)[34:]
        else:
            packet = struct.pack('!BBHHH',8 if sender == 0 else 0,0,0,123,456)+data
            packet = packet[:2]+struct.pack('!H',core.checksum(packet))+packet[4:]
        expected = core.ipv4_fragments(source,destination,protocol,packet,identification)
        n.require(len(frames)==31 and frames==expected, 'independent exact fragment stream, padding, checksums and binary payload')
        details.append({'sender':sender,'protocol':protocol,'identification':identification,'frames':31,
                        'transport_sha256':hashlib.sha256(packet).hexdigest(),
                        'wire_sha256':hashlib.sha256(b''.join(frames)).hexdigest()})
    am,bm = bytes([2,0,0,0,0,1]), bytes([2,0,0,0,0,2])
    a,b = bytes([10,0,0,1]),bytes([10,0,0,2])
    request = b'\xff'*6+am+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,1)+am+a+b'\0'*6+b
    response = am+bm+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,2)+bm+b+am+a
    n.require(arp==[request.ljust(60,b'\0'),response.ljust(60,b'\0')]
              and raw==[(bm+am+b'\x88\xb5').ljust(60,b'\0')], 'separate ARP and initial credit probe')
    return {'total_frames':127,'fragment_frames':124,'groups':details,'arp_frames':2,'credit_probe_frames':1}


def guests(qemu,binary):
    results = []
    for mode in ['fragments','irq-fragments']:
        result = n.vm(qemu,binary,mode)
        output = result['output']
        n.require('NETWORK_NIC_ACCEPTANCE_OK' in output and 'FAIL ' not in output, 'incomplete fragmentation guest')
        for marker in ['PASS virtio_fragmented_udp_1472_roundtrip','PASS virtio_fragmented_icmp_1472_roundtrip',
                       'PASS reset_ack_busmaster_off_before_dma_reclaim','PASS reprobe_old_generation_rejected']:
            n.require(marker in output, 'missing fragment guest guard: '+marker)
        if mode=='irq-fragments':
            n.require('PASS nic_irq_gates_both_receive_and_transmit_completions' in output,'fragment IRQ completion gate')
            events = re.findall(r'NIC_IRQ index=([01]) events=(\d+)',output)
            n.require(len(events)==2 and all(int(v)>0 for _,v in events),'both IRQ sources required')
        result['independent_wire'] = independent_guest(output)
        results.append({'mode':mode,**result})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu',type=Path,default=ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig',type=Path,default=ROOT/'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--development-probe',action='store_true',help='two fragment guests only; no formal receipt')
    parser.add_argument('--controls-only',action='store_true',help='fragment controls only; no formal receipt')
    parser.add_argument('--receipt',type=Path,default=Path('docs/network-fragment-acceptance-2026-11-30.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    os.environ.update(n.environment())
    if args.controls_only:
        _,flags=core.protocol_dependency()
        results=core.controls(flags,prefix='fragment-')
        print('NETWORK_FRAGMENT_CONTROLS_OK',len(results),flush=True)
        return
    n.require(args.qemu.is_file() and args.zig.is_file(),'provide existing --qemu and --zig executables')
    if args.development_probe:
        binary,_=n.kernel(args.zig,ROOT,OUT/'development')
        results=guests(args.qemu,binary)
        print('NETWORK_FRAGMENT_DEVELOPMENT_OK',json.dumps([r['independent_wire'] for r in results],sort_keys=True),flush=True)
        return
    before=n.snapshot()
    command=n.run_chain([sys.executable,'-X','utf8','-u',ROOT/'tools/network/irq_acceptance.py',
                   '--qemu',args.qemu,'--zig',args.zig,'--receipt','target/network-fragments/irq-acceptance.json'],
                  env=n.environment(),silence_timeout=300)
    base=json.loads((OUT/'irq-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status']=='milestone_passed' and base['source']==before,'stale IRQ regression receipt')
    binary=n.OUT/'kernel.bin'
    digest=base['evidence']['nic_base']['evidence']['build']['binary_sha256']
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'fragment binary drift')
    evidence={'irq_base_command':command,'irq_base':base,'boots':guests(args.qemu,binary)}
    after=n.snapshot()
    n.require(before==after and hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'fragment source/binary changed')
    receipt={'schema':'elara.network-fragment.v1','date':'2026-11-30','status':'milestone_passed',
             'scope':'bounded local IPv4 datagrams <=1500; explicit UDP/Echo send, original UDP/TCP/ICMP receive/filter/budget and real VirtIO polled/shared INTx; full network in_progress',
             'source':after,'evidence':evidence,'host_network_configuration_changes':0,
             'host_network_backend':'QEMU internal hub only; inherited block regressions explicitly disable networking',
             'host_network_evidence':'reviewed closed command construction and source boundary; not OS-wide activity monitoring',
             'not_verified':['IPv4 options, datagrams above 1500 and timed ID recycling; ICMP hardware guests belong to icmp_acceptance.py',
                             'unified Runtime TaskKey/IoShaper, Ring3, SMP and physical NIC families',
                             'remaining IPv6, forwarding, DHCP, DNS extensions, TLS and full network coverage matrix']}
    path=ROOT/args.receipt
    n.require(path.resolve().is_relative_to(ROOT.resolve()),'receipt must stay in this worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==receipt,'fragment JSON roundtrip')
    network=base['evidence']['nic_base']['evidence']['network_core']
    print('NETWORK_FRAGMENT_ACCEPTANCE_OK','network_tests='+str(network['unit_tests']),
          'core_controls='+str(len(network['negative_controls'])),'new_guests=2','new_frames=254',
          'source='+after['sha256'],flush=True)


if __name__=='__main__':
    main()
