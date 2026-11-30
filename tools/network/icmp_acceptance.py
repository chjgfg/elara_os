"""ICMP control/expiry evidence on QEMU internal hub only; no Windows NIC APIs."""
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
OUT=ROOT/'target/network-icmp'


def independent_guest(output):
    frames=[(int(sender),bytes.fromhex(frame)) for sender,frame in re.findall(r'NIC_TX index=([01]) hex=([0-9a-f]+)',output)]
    n.require(len(frames)==11,'exact ICMP guest frame count')
    a,b=bytes([10,0,0,1]),bytes([10,0,0,2])
    am,bm=bytes([2,0,0,0,0,1]),bytes([2,0,0,0,0,2])
    arp_request=(b'\xff'*6+am+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,1)+am+a+b'\0'*6+b).ljust(60,b'\0')
    arp_reply=(am+bm+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,2)+bm+b+am+a).ljust(60,b'\0')
    closed=core.udp_frame(a,b,1100,9999,b'nic\0closed')
    data=bytes(k%256 for k in range(1472))
    first=frames[5][1]
    identification=struct.unpack_from('!H',first,18)[0]
    expected_first=core.ipv4_fragments(a,b,17,core.udp_frame(a,b,1100,9999,data)[34:],identification)[0]
    def echo(source,destination,kind):
        body=struct.pack('!BBHHH',kind,0,0,77,88)+b'refresh'
        body=body[:2]+struct.pack('!H',core.checksum(body))+body[4:]
        header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(body),0,0x4000,64,1,0,source,destination)
        header=header[:10]+struct.pack('!H',core.checksum(header))+header[12:]
        ethernet=bytes([2,0,0,0,0,destination[-1],2,0,0,0,0,source[-1]])+b'\x08\x00'
        return (ethernet+header+body).ljust(60,b'\0')
    expected=[(0,(bm+am+b'\x88\xb5').ljust(60,b'\0')),(0,arp_request),(1,arp_reply),
              (0,closed),(1,core.icmp_frame(b,a,3,3,closed[14:42])),(0,expected_first),
              (0,arp_request),(1,arp_reply),(0,echo(a,b,8)),(1,echo(b,a,0)),
              (1,core.icmp_frame(b,a,11,1,expected_first[14:42]))]
    n.require(frames==expected,'independent exact ICMP guest Ethernet/padding/IP/UDP/Echo/error/checksum/original fragment quote')
    return {'total_frames':11,'error_frames':2,'arp_frames':4,'fragment_frames':1,'echo_frames':2,
            'credit_probe_frames':1,'fragment_identification':identification,'expiry_clock':'caller logical milliseconds; not 60 seconds real PIT',
            'wire_sha256':hashlib.sha256(b''.join(f for _,f in frames)).hexdigest()}


def guests(qemu,binary):
    results=[]
    for mode in ('errors','irq-errors'):
        result=n.vm(qemu,binary,mode)
        for marker in ('NETWORK_NIC_ACCEPTANCE_OK','PASS virtio_icmp_port_error_original_quote',
                       'PASS virtio_icmp_reassembly_timeout_original_quote_logical_clock',
                       'PASS reset_ack_busmaster_off_before_dma_reclaim','PASS reprobe_old_generation_rejected'):
            n.require(marker in result['output'],'missing ICMP guest guard: '+marker)
        n.require('FAIL ' not in result['output'],'failed ICMP guest')
        if mode=='irq-errors':
            events=re.findall(r'NIC_IRQ index=([01]) events=(\d+)',result['output'])
            n.require(len(events)==2 and {int(i) for i,_ in events}=={0,1} and all(int(v)>0 for _,v in events),'both ICMP IRQ sources')
            n.require('PASS nic_irq_gates_both_receive_and_transmit_completions' in result['output'],'ICMP IRQ completion gate')
        result['independent_wire']=independent_guest(result['output'])
        results.append({'mode':mode,**result})
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu',type=Path,required=True)
    parser.add_argument('--zig',type=Path,required=True)
    parser.add_argument('--development-probe',action='store_true')
    parser.add_argument('--controls-only',action='store_true')
    parser.add_argument('--receipt',type=Path,default=Path('docs/network-icmp-acceptance-2026-11-30.json'))
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    os.environ.update(n.environment())
    if args.controls_only:
        _,flags=core.protocol_dependency()
        controls=core.controls(flags,prefix='icmp-')
        print('NETWORK_ICMP_CONTROLS_OK',len(controls),flush=True)
        return
    n.require(args.qemu.is_file() and args.zig.is_file(),'existing QEMU and Zig executables required')
    if args.development_probe:
        binary,_=n.kernel(args.zig,ROOT,OUT/'development')
        results=guests(args.qemu,binary)
        print('NETWORK_ICMP_DEVELOPMENT_OK',json.dumps([r['independent_wire'] for r in results],sort_keys=True),flush=True)
        return
    before=n.snapshot()
    command=n.run_chain([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/fragment_acceptance.py',
                   '--qemu',args.qemu,'--zig',args.zig,'--receipt','target/network-icmp/fragment-acceptance.json'],
                  env=n.environment(),silence_timeout=300)
    base=json.loads((OUT/'fragment-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status']=='milestone_passed' and base['source']==before,'stale fragment regression receipt')
    binary=n.OUT/'kernel.bin'
    digest=base['evidence']['irq_base']['evidence']['nic_base']['evidence']['build']['binary_sha256']
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'ICMP binary drift')
    evidence={'fragment_base_command':command,'fragment_base':base,'boots':guests(args.qemu,binary)}
    n.require(n.snapshot()==before and hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'ICMP source/binary drift')
    receipt={'schema':'elara.network-icmp.v1','date':'2026-11-30','status':'milestone_passed','source':before,
             'scope':'bounded local IPv4 ICMP errors, unverified notifications, global rate limit and reassembly expiry; full network in_progress',
             'evidence':evidence,'host_network_configuration_changes':0,
             'host_network_backend':'QEMU internal hub only; inherited block regressions explicitly disable networking',
             'host_network_evidence':'reviewed closed commands and source; not OS-wide monitoring',
             'not_verified':['ICMP sent-packet association, route/PMTU/TCP notification application, ICMPv6 and redirects',
                             'ICMP extensions and options quotes; deferred retry lifecycle is verified by the outer deferred acceptance',
                             'unified Runtime TaskKey/IoShaper, Ring3, SMP, remaining full network coverage matrix']}
    path=(ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()),'receipt must stay in worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==receipt,'ICMP receipt roundtrip')
    network=base['evidence']['irq_base']['evidence']['nic_base']['evidence']['network_core']
    print('NETWORK_ICMP_ACCEPTANCE_OK','network_tests='+str(network['unit_tests']),
          'core_controls='+str(len(network['negative_controls'])),'new_guests=2','new_frames=22','source='+before['sha256'],flush=True)


if __name__=='__main__':
    main()
