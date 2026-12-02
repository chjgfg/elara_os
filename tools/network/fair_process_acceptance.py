"""Real parent/child Ring3 socket contention with exact Creator/Inherited owners."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import fair_nic_acceptance as prior

n, s, u, ROOT = prior.n, prior.s, prior.u, prior.ROOT
OUT = ROOT/'target/network-fair-process'
PREVIOUS = ROOT/'docs/network-fair-nic-acceptance-2026-12-02.json'
EXTRA = 'ring3_byte_fair_parent_child_continuous_backlog'
OWNER_FAILURE = 'large flow must charge the actual inherited child task'


def history():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    values = dict(old['historical_receipts'])
    values[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(old['status'] == 'milestone_passed' and len(values) == 32
              and all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in values.items()),
              '32 immutable historical receipts')
    return values


def protected():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'src/user_runtime/baremetal/Cargo.toml',
               'src/user_runtime/baremetal/main.rs','tools/network/fair_nic_acceptance.py',
               'README.md','docs/network.md'}
    entries = {p:h for p,h in old['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'all original Network Service DRR Runtime ABI SDK DMA IRQ tests and same-process fixture bytes')
    # The prior wire oracle only gains an ownership callback after all unchanged
    # payload/backlog/checksum/history/fairness gates. Its default stays exact.
    path = 'tools/network/fair_nic_acceptance.py'
    raw = (ROOT/path).read_bytes(); nl = b'\r\n' if b'\r\n' in raw else b'\n'
    addition = (
        '    if ownership is not None:\n'
        '        return dict(packets=packets,measured_prefixes=MEASURED,per_flow_packets=seen,per_flow_wire_bytes=totals,\n'
        '                    measured_wire_bytes=measured,max_prefix_difference=maximum,bound=BOUND,ack_packets=sum(acked),\n'
        '                    accounting=accounting,**ownership(out))\n').encode().replace(b'\n',nl)
    signature = b'def wire(out, *, check_fairness=True, ownership=None):'
    n.require(raw.count(addition) == raw.count(signature) == 1,'one additive ownership callback')
    restored = raw.replace(addition,b'',1).replace(signature,b'def wire(out, *, check_fairness=True):',1)
    n.require(hashlib.sha256(restored).hexdigest() == old['source']['entries'][path],
              'prior independent wire oracle has no other changed byte or relaxed gate')
    return dict(files=len(entries),entries=entries)


def ownership(out, *, require_inherited=True):
    identities = re.findall(r'^RING3_FAIR_PROCESS role=(parent|child) pid=([0-9]+)$',out,re.M)
    n.require(len(identities) == 2 and {x[0] for x in identities} == {'parent','child'},
              'one actually executing parent and forked child identity')
    pids = dict(identities)
    n.require(pids['parent'] != pids['child'],'two distinct real process IDs')
    frames = re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M)
    charges = re.findall(r'^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) task=([0-9]+) charged=([0-9]+) detail=(.*)$',out,re.M)
    n.require(len(frames) == len(charges) > 0,'actual per-frame original service accounting')
    owner_pattern = r'^(Creator|Inherited) \{ object: ([0-9]+), kind: Datagram, owner: IoOwner \{ pid: Pid\(([0-9]+)\), task: TaskKey \{ namespace: ([0-9]+), slot: ([0-9]+), generation: ([0-9]+) \} \} \}$'
    objects, tasks, counts, totals = [set(),set()], [set(),set()], [0,0], [0,0]
    classes = [set(),set()]
    for (side,encoded),(charged_side,kind,slot,amount,detail) in zip(frames,charges):
        frame = bytes.fromhex(encoded)
        if side != '0' or frame[12:14] != bytes([8,0]) or frame[23] != 17: continue
        flow = int.from_bytes(frame[34:36],'big')-22000
        n.require(flow in [0,1] and side == charged_side and int(amount) == len(frame),
                  'actual client socket tuple and exact cost')
        match = re.fullmatch(owner_pattern,detail)
        n.require(match is not None,'returned exact original Datagram IoOwner')
        category,obj,pid,namespace,task_slot,generation = match.groups()
        n.require(kind == category.lower() and slot == task_slot and int(generation) > 0,
                  'complete typed owner including namespace slot and generation')
        expected = 'parent' if flow == 0 or not require_inherited else 'child'
        if flow == 1 and require_inherited:
            n.require(category == 'Inherited' and pid == pids[expected],OWNER_FAILURE)
        else:
            n.require(category == 'Creator' and pid == pids[expected],'live creator retains its exact socket task')
        objects[flow].add(int(obj)); tasks[flow].add((int(namespace),int(task_slot),int(generation)))
        counts[flow] += 1; totals[flow] += len(frame); classes[flow].add(kind)
    n.require(all(len(x) == 1 for x in objects+tasks) and objects[0].isdisjoint(objects[1]),
              'two exact different socket descriptions and stable original TaskKeys')
    n.require((tasks[0].isdisjoint(tasks[1]) if require_inherited else tasks[0] == tasks[1]),
              'distinct actual process buckets, or intentional retained-creator control')
    for token in ['RING3_FAIR_CHILD_OK socket_closed=1 acked_all=1',
                  'RING3_FAIR_PROCESS_REAP_OK status=81 references_closed=1']:
        n.require(out.count(token) == 1,'real child exit wait and original reference reclamation')
    n.require(counts[0] > 3 and counts[1] > 1,'both processes actually publish data through the NIC')
    return dict(process_pids=pids,per_flow_objects=[sorted(x) for x in objects],
                per_flow_task_keys=[[list(key) for key in sorted(x)] for x in tasks],per_flow_classes=[sorted(x) for x in classes],
                per_flow_attributed_frames=counts,per_flow_attributed_bytes=totals,
                different_process_contention_verified=require_inherited)


def decoded(out, kind):
    def owner(text): return ownership(text,require_inherited=kind != 'retained')
    actual = prior.wire(out,check_fairness=kind != 'fifo',ownership=owner)
    if kind == 'fifo':
        try: prior.wire(out,ownership=owner)
        except AssertionError as error:
            n.require(str(error) == prior.FAIRNESS_FAILURE,'FIFO fails exact original real-wire fairness gate')
            actual['designated_rejection'] = str(error)
        else: raise AssertionError('FIFO unexpectedly passed same process-contention byte fairness')
    if kind == 'retained':
        try: ownership(out)
        except AssertionError as error:
            n.require(str(error) == OWNER_FAILURE,'retained creator fails exact child-ownership gate')
            actual['designated_rejection'] = str(error)
        else: raise AssertionError('retained creator unexpectedly charged child task')
    return actual


def oracle_controls(out):
    mutations = {
        'missing-child':re.sub(r'^RING3_FAIR_PROCESS role=child.*$','',out,flags=re.M),
        'wrong-inherited-class':out.replace('class=inherited','class=creator').replace('detail=Inherited {','detail=Creator {'),
        'wrong-task-key':re.sub(r'(class=inherited task=)([0-9]+)',lambda m:m[1]+str((int(m[2])+1)%16),out),
        'no-child-reap':out.replace('RING3_FAIR_PROCESS_REAP_OK','OMITTED_REAP'),
    }
    result = []
    for name,changed in mutations.items():
        n.require(changed != out,'actual process evidence mutation '+name)
        try: ownership(changed)
        except AssertionError: result.append(name)
        else: raise AssertionError('process ownership oracle accepted '+name)
    return result


def features(kind, mode):
    value = ['network-process-retain-control' if kind == 'retained' else 'network-process-fair-probe']
    if kind == 'fifo': value.append('network-fifo-control')
    if mode == 'msix': value.append('network-msix-probe')
    return value


def build(qemu, zig, mode, kind):
    output = OUT/(kind+'-'+mode); output.mkdir(parents=True,exist_ok=True)
    a = s.users(qemu,zig)
    original_users = a.build_users
    def build_users(root,current):
        original_users(root,current)
        sdk = root/'src/user_runtime/sdk'
        flags = [zig,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding',
                 '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
                 '-mno-red-zone','-Oz','-g0','-Werror','-Wall','-Wextra','-fPIC',
                 '-ffunction-sections','-fdata-sections','-fvisibility=hidden','-shared',
                 '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        a.capture([*flags,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                   root/'src/user_runtime/apps/network/fair_process.c','-o',current/'users/network'])
        n.require((current/'users/network').stat().st_size <= 16*1024,'unchanged bounded real Ring3 network ELF')
    a.build_users = build_users
    binary = a.build_kernel(output=output,features=features(kind,mode))
    built = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(built['build']['exit_code'] == built['clippy']['exit_code'] == 0,'strict original parent-child guest image')
    built['entry_layout'] = s.entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel')
    old_disk,old_wire,old_extra = u.disk,u.wire,u.EXTRA
    def disk(a,current):
        u.disk = old_disk
        try: return s.socket_disk(a,current)
        finally: u.disk = disk
    def checked(out,current):
        result = dict(raw_irq=old_wire(out,current),socket=decoded(out,kind))
        if kind != 'retained': result['ownership_oracle_controls'] = oracle_controls(out)
        return result
    u.disk,u.wire,u.EXTRA = disk,checked,[*old_extra,EXTRA]
    try: guests = u.guests(a,binary,output,mode)
    finally: u.disk,u.wire,u.EXTRA = old_disk,old_wire,old_extra
    return dict(kind=kind,mode=mode,build=built,guests=guests)


def validate_guests(groups):
    n.require(len(groups) == 4 and {(g['kind'],g['mode']) for g in groups}
              == {('fair','intx'),('fair','msix'),('fifo','intx'),('retained','intx')},
              'two real fair modes plus FIFO and retained-creator necessary controls')
    for group in groups:
        built = group['build']; kind,mode = group['kind'],group['mode']
        n.require(built['features'] == features(kind,mode) and built['build']['exit_code'] == built['clippy']['exit_code'] == 0
                  and group['guests']['kernel_sha256'] == built['artifact']['sha256'],'exact compiled and executed process image')
        runs = s.qemu_runs(group['guests']); n.require(len(runs) == 2,'fresh and retained volume boots')
        for run in runs:
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out,'entire original user-runtime suite completes')
            for at,arg in enumerate(run['command']):
                if arg == '-netdev': n.require(run['command'][at+1].startswith('hubport,'),'private QEMU hub only')
                if arg in ['-nic','-net']: n.require(run['command'][at+1] == 'none','no host network backend')
            n.require(run['independent_wire']['socket'] == decoded(out,kind),'independently decode exact same boot frames and owners')
            if kind != 'retained':
                n.require(run['independent_wire']['ownership_oracle_controls'] == oracle_controls(out),'all four process oracle negatives')


def validate(value):
    n.require(value['schema'] == 'elara.network-fair-process.v1' and value['status'] == 'milestone_passed','formal parent-child fairness milestone')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == history()
              and value['protected'] == protected(),'frozen current sources and unchanged original gates')
    evidence = value['evidence']; validate_guests(evidence['contention'])
    prior.validate_guests(evidence['same_process'])
    n.require(evidence['wire_accounting'] == prior.prior.wire.check_guests(evidence['regressions']),'all six original protocol regressions')
    for group in evidence['contention']+evidence['same_process']+evidence['regressions']:
        n.require(group['build']['source'] == value['source'],'every guest built from frozen current source')
    shared = evidence['shared']; census = prior.prior.census
    census.validate(shared['test_identities'])
    n.require(re.findall(r'^test (\S+) [.][.][.] ok$',shared['tests']['output'],re.M) == shared['test_identities']
              and shared['test_groups'] == census.GROUPS,'complete actual unchanged shared test identities')
    census.validate_network(re.findall(r'^test (\S+) [.][.][.] ok$',evidence['root_network']['output'],re.M))
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0,'original shared '+key)
    for run in shared['roots']+[evidence['root_network']]:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'],'complete original root tests')
    n.require(value['shared_tests'] == 782 and value['full_guest_boots'] == 26
              and value['different_process_contention_verified'] is True
              and value['rx_owned_per_socket'] is False and value['multiqueue_smp_verified'] is False
              and value['host_network_configuration_changes'] is False and value['new_public_connections'] == 0,
              'precise parent-child contention scope')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe',choices=['intx','msix','fifo','retained'])
    parser.add_argument('--full',action='store_true'); parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--qemu',type=Path); parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print('FAIR_PROCESS_RECEIPT_OK shared=782 boots=26 inherited=real_child fifo=rejected retained=rejected',flush=True); return
    n.require(bool(args.probe) != args.full,'one actual execution mode')
    n.require(args.qemu and args.qemu.is_file() and args.zig and args.zig.is_file(),'existing QEMU and Zig')
    target = (ROOT/args.receipt).resolve()
    n.require(target.is_relative_to(ROOT.resolve()) and not target.exists(),'new receipt only')
    n.require(args.full or target.is_relative_to((ROOT/'target').resolve()),'development stays under target')
    before,historical,preserved = u.snapshot(),history(),protected(); evidence = {}
    if args.probe:
        kind = args.probe if args.probe in ['fifo','retained'] else 'fair'
        evidence['contention'] = [build(args.qemu,args.zig,'msix' if args.probe == 'msix' else 'intx',kind)]
    else:
        _,flags = s.core.protocol_dependency(); evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                                          '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        evidence['contention'] = [build(args.qemu,args.zig,mode,kind) for mode,kind
                                  in [('intx','fair'),('msix','fair'),('intx','fifo'),('intx','retained')]]
        evidence['same_process'] = [prior.build(args.qemu,args.zig,mode,fifo) for mode,fifo
                                    in [('intx',False),('msix',False),('intx',True)]]
        evidence['regressions'] = prior.prior.wire.prior.prior.tcp6.regressions(args.qemu,args.zig)+prior.prior.wire.prior.extra_guests(args.qemu,args.zig)
        evidence['wire_accounting'] = prior.prior.wire.check_guests(evidence['regressions'])
    n.require(before == u.snapshot() and historical == history() and preserved == protected(),'unchanged source throughout all actual tests')
    value = dict(schema='elara.network-fair-process.v1',status='milestone_passed' if args.full else 'development_passed',
                 source=before,historical_receipts=historical,protected=preserved,evidence=evidence,shared_tests=782 if args.full else None,
                 full_guest_boots=26 if args.full else 2,different_process_contention_verified=args.probe != 'retained',
                 rx_owned_per_socket=False,multiqueue_smp_verified=False,host_network_configuration_changes=False,new_public_connections=0)
    if args.full: validate(value)
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open('x',encoding='utf-8',newline='\n') as handle:
        json.dump(value,handle,ensure_ascii=False,indent=2); handle.write('\n'); handle.flush(); os.fsync(handle.fileno())
    n.require(json.loads(target.read_text(encoding='utf-8')) == value,'lossless complete JSON roundtrip')
    print('FAIR_PROCESS_ACCEPTANCE_OK',value['status'],target,flush=True)


if __name__ == '__main__': main()
