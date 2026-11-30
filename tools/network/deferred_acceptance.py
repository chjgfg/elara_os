"""Bounded caller-polled ICMP ownership on QEMU internal hub only."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode=True
import acceptance as core
import nic_acceptance as n

ROOT=n.ROOT
OUT=ROOT/'target/network-deferred'


def independent_guest(output):
    frames=[(int(side),bytes.fromhex(raw)) for side,raw in re.findall(r'NIC_TX index=([01]) hex=([0-9a-f]+)',output)]
    n.require(len(frames)==9,'exact deferred guest frame count')
    a,b=bytes([10,0,0,1]),bytes([10,0,0,2])
    am,bm=bytes([2,0,0,0,0,1]),bytes([2,0,0,0,0,2])
    def arp(source,target,source_mac,target_mac,op):
        destination=b'\xff'*6 if op==1 else target_mac
        target_field=bytes(6) if op==1 else target_mac
        return (destination+source_mac+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,op)
                +source_mac+source+target_field+target).ljust(60,b'\0')
    closed=core.udp_frame(a,b,1100,9999,b'nic\0closed')
    data=bytes(k%256 for k in range(1472))
    identification=struct.unpack_from('!H',frames[5][1],18)[0]
    first=core.ipv4_fragments(a,b,17,core.udp_frame(a,b,1100,9999,data)[34:],identification)[0]
    expected=[(0,(bm+am+b'\x88\xb5').ljust(60,b'\0')),
              (0,arp(a,b,am,bm,1)),(1,arp(b,a,bm,am,2)),(0,closed),
              (1,core.icmp_frame(b,a,3,3,closed[14:42])),(0,first),
              (1,arp(b,a,bm,am,1)),(0,arp(a,b,am,bm,2)),
              (1,core.icmp_frame(b,a,11,1,first[14:42]))]
    n.require(frames==expected,'independent deferred Ethernet/ARP/IP/UDP/error checksums and retained original quote exactly once')
    return {'total_frames':9,'arp_frames':4,'error_frames':2,'fragment_frames':1,'udp_frames':1,
            'credit_probe_frames':1,'fragment_identification':identification,
            'expiry_clock':'caller logical milliseconds; not 60 seconds real PIT',
            'wire_sha256':hashlib.sha256(b''.join(f for _,f in frames)).hexdigest()}


def guests(qemu,binary):
    results=[]
    for mode in ('deferred-errors','irq-deferred-errors'):
        result=n.vm(qemu,binary,mode)
        output=result['output']
        for marker in ('NETWORK_NIC_ACCEPTANCE_OK','PASS virtio_icmp_port_error_original_quote',
                       'PASS virtio_icmp_reassembly_timeout_original_quote_logical_clock',
                       'PASS virtio_icmp_deferred_quote_after_real_arp_exactly_once',
                       'PASS reset_ack_busmaster_off_before_dma_reclaim','PASS reprobe_old_generation_rejected'):
            n.require(marker in output,'missing deferred guest guard: '+marker)
        n.require('FAIL ' not in output,'failed deferred guest')
        if mode=='irq-deferred-errors':
            events=re.findall(r'NIC_IRQ index=([01]) events=(\d+)',output)
            n.require(len(events)==2 and {int(i) for i,_ in events}=={0,1}
                      and all(int(v)==9 for _,v in events),'both real deferred IRQ sources require nine completion events')
            n.require('PASS nic_irq_gates_both_receive_and_transmit_completions' in output,'deferred IRQ gate')
        result['independent_wire']=independent_guest(output)
        results.append({'mode':mode,**result})
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu',type=Path,required=True)
    parser.add_argument('--zig',type=Path,required=True)
    parser.add_argument('--development-probe',action='store_true')
    parser.add_argument('--controls-only',action='store_true')
    parser.add_argument('--receipt',type=Path,default=Path('docs/network-deferred-acceptance-2026-11-30.json'))
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    os.environ.update(n.environment())
    if args.controls_only:
        _,flags=core.protocol_dependency()
        results=core.controls(flags,prefix='deferred-')
        n.require(len(results)==11,'eleven deferred necessity controls')
        print('NETWORK_DEFERRED_CONTROLS_OK',len(results),flush=True)
        return
    n.require(args.qemu.is_file() and args.zig.is_file(),'existing QEMU and Zig executables required')
    if args.development_probe:
        binary,_=n.kernel(args.zig,ROOT,OUT/'development')
        results=guests(args.qemu,binary)
        print('NETWORK_DEFERRED_DEVELOPMENT_OK',json.dumps([x['independent_wire'] for x in results],sort_keys=True),flush=True)
        return
    before=n.snapshot()
    command=n.run_chain([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/icmp_acceptance.py',
                   '--qemu',args.qemu,'--zig',args.zig,'--receipt','target/network-deferred/icmp-acceptance.json'],
                  env=n.environment(),silence_timeout=300)
    base=json.loads((OUT/'icmp-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status']=='milestone_passed' and base['source']==before,'stale ICMP regression receipt')
    nic=base['evidence']['fragment_base']['evidence']['irq_base']['evidence']['nic_base']['evidence']
    digest=nic['build']['binary_sha256']
    binary=n.OUT/'kernel.bin'
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'deferred binary drift')
    evidence={'icmp_base_command':command,'icmp_base':base,'boots':guests(args.qemu,binary)}
    n.require(n.snapshot()==before and hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'deferred source/binary drift')
    receipt={'schema':'elara.network-deferred.v1','date':'2026-11-30','status':'milestone_passed','source':before,
             'scope':'bounded ICMP quote ownership, caller-polled ARP/TX retries, cancellation, deadlines and revocation; full network in_progress',
             'evidence':evidence,'host_network_configuration_changes':0,
             'host_network_backend':'QEMU internal hub only; inherited block regressions explicitly disable networking',
             'host_network_evidence':'reviewed closed commands and source; not OS-wide monitoring',
             'not_verified':['unified Runtime TaskKey/IoShaper, Ring3, SMP and full network coverage matrix',
                             'route/PMTU/TCP notification application, socket/user-ABI error delivery and ICMPv6',
                             'no hidden worker: caller must poll and take bounded results; initial rate rejection retains no payload',
                             'cancel cannot retract shared ARP or ownership already transferred to original TX/backend']}
    path=(ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()),'receipt must stay in worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==receipt,'deferred receipt roundtrip')
    core_result=nic['network_core']
    print('NETWORK_DEFERRED_ACCEPTANCE_OK','network_tests='+str(core_result['unit_tests']),
          'core_controls='+str(len(core_result['negative_controls'])),'new_guests=2','new_frames=18','source='+before['sha256'],flush=True)


if __name__=='__main__':
    main()
