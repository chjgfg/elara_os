"""Recorded TX and advisory ICMP candidates; QEMU internal hub only."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode=True
import acceptance as core
import nic_acceptance as n
import icmp_acceptance as icmp
import deferred_acceptance as deferred

ROOT=n.ROOT
OUT=ROOT/'target/network-history'


def association_guards(boots):
    expected={'errors','irq-errors','deferred-errors','irq-deferred-errors'}
    n.require({b['mode'] for b in boots}==expected and len(boots)==4,'four distinct real error guests')
    for boot in boots:
        n.require(boot['exit']==33,'recorded handoff guest failed')
        for marker in ('PASS virtio_icmp_sent_candidate_original_udp_generation',
                       'PASS virtio_icmp_expired_sent_history_not_reassociated'):
            n.require(boot['output'].splitlines().count(marker)==1,'missing/duplicate sent-history guard: '+marker)
    return {'guest_modes':sorted(expected),'candidate_assertions':4,'expired_unmatched_assertions':4,
            'new_boots':0,'note':'guards verified in same-run ICMP/deferred guests, not extra repeated boots'}


def historical_receipts():
    names = ('network-acceptance', 'network-dns-tcp-acceptance', 'network-nic-acceptance',
             'network-irq-acceptance', 'network-fragment-acceptance', 'network-icmp-acceptance',
             'network-deferred-acceptance')
    return {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(ROOT/'docs'/(name+'-2026-11-30.json') for name in names)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu',type=Path,required=True)
    parser.add_argument('--zig',type=Path,required=True)
    parser.add_argument('--development-probe',action='store_true')
    parser.add_argument('--controls-only',action='store_true')
    parser.add_argument('--receipt',type=Path,default=Path('docs/network-history-acceptance-2026-11-30.json'))
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    os.environ.update(n.environment())
    if args.controls_only:
        _,flags=core.protocol_dependency()
        results=core.controls(flags,prefix='sent-')
        n.require(len(results)==17,'seventeen sent-history necessity controls')
        print('NETWORK_HISTORY_CONTROLS_OK',len(results),flush=True)
        return
    n.require(args.qemu.is_file() and args.zig.is_file(),'existing QEMU and Zig executables required')
    if args.development_probe:
        binary,_=n.kernel(args.zig,ROOT,OUT/'development')
        boots=icmp.guests(args.qemu,binary)+deferred.guests(args.qemu,binary)
        print('NETWORK_HISTORY_DEVELOPMENT_OK',json.dumps(association_guards(boots),sort_keys=True),flush=True)
        return
    before=n.snapshot()
    historical=historical_receipts()
    n.require(len(historical)==7,'seven preserved historical milestone receipts')
    command=n.run([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/deferred_acceptance.py',
                   '--qemu',args.qemu,'--zig',args.zig,'--receipt','target/network-history/deferred-acceptance.json'],
                  env=n.environment(),timeout=3600)
    base=json.loads((OUT/'deferred-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status']=='milestone_passed' and base['source']==before,'stale deferred regression receipt')
    icmp_base=base['evidence']['icmp_base']
    nic=icmp_base['evidence']['fragment_base']['evidence']['irq_base']['evidence']['nic_base']['evidence']
    network=nic['network_core']
    binary=n.OUT/'kernel.bin'
    digest=nic['build']['binary_sha256']
    n.require(hashlib.sha256(binary.read_bytes()).hexdigest()==digest,'history binary drift')
    guards=association_guards(icmp_base['evidence']['boots']+base['evidence']['boots'])
    n.require(network['unit_tests']==184 and len(network['negative_controls'])==105,'current core test/control census')
    n.require(len([x for x in network['negative_controls'] if x['name'].startswith('sent-')])==17,'new sent controls')
    n.require(network['independent_sent_history']['exit']==0,'independent sent-history byte vectors')
    n.require(n.snapshot()==before and historical_receipts()==historical,'history source or historical receipt drift')
    receipt={'schema':'elara.network-history.v1','date':'2026-11-30','status':'milestone_passed','source':before,
             'scope':'bounded backend-accepted TX history and ingest-time advisory ICMP candidates; full network in_progress',
             'evidence':{'deferred_base_command':command,'deferred_base':base,'association_guards':guards},
             'binary_sha256':digest,'historical_receipts':historical,'host_network_configuration_changes':0,
             'host_network_backend':'QEMU internal hub only; inherited block regressions explicitly disable networking',
             'host_network_evidence':'reviewed closed commands and source; not OS-wide monitoring',
             'not_verified':['candidate is not reporter authentication or uniqueness outside retained history',
                             'no automatic route, PMTU or TCP state mutation; no socket/user-ABI error delivery',
                             'unified Runtime TaskKey/IoShaper, Ring3, SMP and remaining full coverage matrix']}
    path=(ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()),'receipt must stay in worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==receipt,'history receipt roundtrip')
    print('NETWORK_HISTORY_ACCEPTANCE_OK','network_tests='+str(network['unit_tests']),
          'core_controls='+str(len(network['negative_controls'])),'association_guests=4','new_guests=0',
          'source='+before['sha256'],flush=True)


if __name__=='__main__':
    main()
