"""Actual socket-owned FIFO TX on the original Runtime and VirtIO path."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import socket_owner_acceptance as prior

n, s, u, ROOT = prior.n, prior.s, prior.u, prior.ROOT
census = prior.census
OUT = ROOT/'target/network-wire-charge'
PREVIOUS = ROOT/'docs/network-socket-owner-acceptance-2026-12-02.json'
TEST = 'network_runtime::tests::socket_tests::wire_tests::'
TCP_TEST = 'network::tcp::channels::tests::wire_tests::'
WIRE = 'src/network_runtime/sockets/wire/mod.rs'
TCP = 'src/network/tcp/channels/wire/mod.rs'


def historical():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result = dict(old['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(old['status'] == 'milestone_passed' and len(result) == 28, 'twenty-eight original receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in result.items()), 'immutable historical evidence')
    return result


def protected():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md','docs/network.md','tools/network/census.py','tools/network/socket_acceptance.py',
               'src/network/tcp/channels/mod.rs','src/network/tcp/channels/tests.rs',
               'src/network_runtime/sockets/mod.rs','src/network_runtime/sockets/tests.rs',
               'src/network_runtime/sockets/listeners/mod.rs','src/network_runtime/sockets/tcp6/mod.rs',
               'src/network_runtime/sockets/udp6/mod.rs','src/user_runtime/sockets/mod.rs',
               'src/user_runtime/sockets/listeners/mod.rs','src/user_runtime/baremetal/socket_probe.rs'}
    entries = {p:h for p,h in old['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'original FIFO/fragmentation/Budget/history/Session/Runtime owner/lifecycle/ABI encoding/SDK/NIC/DMA bytes')
    return dict(files=len(entries),entries=entries)


def cases():
    actual = 'udp4_actual_abi_wait_preserves_queue_and_charges_socket_not_worker'
    binding = 'wire_binding_requires_full_tuple_epoch_and_exact_interface'
    accept = 'src/user_runtime/sockets/listeners/mod.rs'
    return [
        ('actual-task',WIRE,'Session::open(runtime, &mut self.network, attribution.owner(), interface)',
         'Session::open(runtime, &mut self.network, control, interface)',TEST+actual),
        ('udp-socket-identity',WIRE,'if d.socket != socket {','if d.socket != socket && false {',
         TEST+'same_peer_datagrams_from_distinct_local_ports_keep_separate_objects'),
        ('tcp-interface',TCP,'origin.interface() != self.transport.lease.interface',
         '(origin.interface() != self.transport.lease.interface && false)',TCP_TEST+binding),
        ('tcp-epoch',TCP,'origin.transport_epoch() != self.transport.lease.epoch',
         '(origin.transport_epoch() != self.transport.lease.epoch && false)',TCP_TEST+binding),
        ('tcp-local-tuple',TCP,'socket.local_endpoint().map(Peer::from) != Some(local)',
         '(socket.local_endpoint().map(Peer::from) != Some(local) && false)',TCP_TEST+binding),
        ('tcp-peer-tuple',TCP,'socket.remote_endpoint().map(Peer::from) != Some(peer)',
         '(socket.remote_endpoint().map(Peer::from) != Some(peer) && false)',TCP_TEST+binding),
        ('actual-accept4',accept,'.accept_for(pid, object, read, write)',
         '.accept(object, read, write)',TEST+'tcp4_pending_listener_and_actual_accepting_child_are_charged'),
        ('actual-accept6',accept,'.accept6_for(pid, object, read, write)',
         '.accept6(object, read, write)',TEST+'tcp6_pending_listener_and_actual_accepting_child_are_charged'),
        ('pending-listener',TCP,'Slot::Pending { owner, .. } => WireBinding::Listener(owner),',
         'Slot::Pending { owner, .. } => { let _ = owner; WireBinding::TransportControl },',
         TCP_TEST+'shared_port_pending_binding_becomes_exact_accepted_channel'),
        ('heir-task', 'src/network_runtime/sockets/wire/mod.rs', 'SocketIoOwner::Inherited(owner) => WireCharge::Inherited {\n                        object,\n                        kind,\n                        owner,', 'SocketIoOwner::Inherited(owner) => WireCharge::Inherited {\n                        object,\n                        kind,\n                        owner: { let _ = owner; control },', 'network_runtime::tests::socket_tests::wire_tests::forked_holder_inherits_actual_wire_after_last_creator_reference_closes'),
    ]


def designated_failure(name, guard, run):
    messages = {
        'actual-task': 'wire socket budget cannot borrow the control worker',
        'udp-socket-identity': 'same peer must not merge different original sockets',
        'tcp-interface': 'wire interface must identify the original transport',
        'tcp-epoch': 'wire epoch must identify the original transport',
        'tcp-local-tuple': 'wire full tuple must distinguish both endpoints',
        'tcp-peer-tuple': 'wire full tuple must distinguish both endpoints',
        'actual-accept4': 'actual accepting child must create the independent stream',
        'actual-accept6': 'actual accepting child must create the independent stream',
        'pending-listener': 'wire pending stream belongs to the original listener',
        'heir-task': 'wire inherited reference must charge the actual heir task',
    }
    out = run['output']
    return (run['exit'] == 101 and messages[name] in out and 'panicked at ' in out
            and f'test {guard} ... FAILED' in out and '0 passed; 1 failed' in out)


def controls(flags, only):
    selected = [c for c in cases() if not only or c[0] in only]
    n.require(not only or set(only) == {c[0] for c in selected}, 'exact selected controls')
    result = []
    for name,file,old,new,guard in selected:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        p = root/file
        text = p.read_text(encoding='utf-8')
        n.require(text.count(old) == 1, 'one original wire gate '+name)
        text = text.replace(old,new,1)
        p.write_text(text,encoding='utf-8',newline=chr(10))
        binary = output/'tests.exe'
        built = n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,root/'src/network_runtime/harness.rs','-o',binary],env=n.environment(),timeout=300)
        ran = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        n.require(designated_failure(name,guard,ran), 'designated business assertion '+name)
        result.append(dict(name=name,file=file,guard=guard,build=built,test=ran))
    return result


def wire_account(out):
    frames = re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M)
    charges = re.findall(r'^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) task=([0-9]+) charged=([0-9]+) detail=(.*)$',out,re.M)
    summary = re.findall(r'^RING3_SOCKET_WIRE_ACCOUNT socket_charged=([0-9]+) socket_completed=([0-9]+) control_charged=([0-9]+) control_completed=([0-9]+)$',out,re.M)
    n.require(frames and len(frames) == len(charges) and len(summary) == 1, 'each accepted wire frame has one actual attribution')
    socket = control = inherited = 0
    for (side,hex_frame),(charged_side,kind,task,amount,detail) in zip(frames,charges):
        data = bytes.fromhex(hex_frame)
        n.require(side == charged_side and int(amount) == len(data), 'exact NIC/interface and real frame cost')
        n.require(detail.startswith(kind.title()+' {') and int(task) < 16, 'typed returned attribution and bounded task')
        ether = int.from_bytes(data[12:14],'big')
        protocol = data[23] if ether == 0x0800 else data[20] if ether == 0x86dd else None
        if protocol == 17:
            n.require(kind != 'control', 'actual live UDP frame uses socket reference owner')
        if ether == 0x0806 or protocol in [1,58]:
            n.require(kind == 'control', 'ARP/ICMP/ND explicitly use control accounting')
        if protocol == 6:
            offset = 14 + ((data[14] & 15)*4 if ether == 0x0800 else 40)
            if data[offset+13] & 2:
                n.require(kind != 'control', 'TCP SYN and pending SYN-ACK have exact stream/listener owners')
        if kind == 'control': control += len(data)
        else: socket += len(data)
        inherited += kind == 'inherited'
    sc,sd,cc,cd = map(int,summary[0])
    n.require(socket == sd > 0 and control == cd and sc >= sd and cc >= cd, 'separate charged/completed totals equal all actual frames')
    return dict(frames=len(frames),socket_completed=sd,control_completed=cd,inherited_frames=inherited)


def oracle_controls(out):
    mutations = {
        'missing-charge':re.sub(r'^SOCKET_WIRE_CHARGE.*$', '', out,count=1,flags=re.M),
        'wrong-wire-cost':re.sub(r'(SOCKET_WIRE_CHARGE.* charged=)[0-9]+',lambda m:m.group(1)+'0',out,count=1),
        'no-socket-charge':out.replace('class=creator','class=control').replace('class=inherited','class=control').replace('detail=Creator {','detail=Control {').replace('detail=Inherited {','detail=Control {'),
        'missing-total':re.sub(r'^RING3_SOCKET_WIRE_ACCOUNT.*$','',out,flags=re.M),
    }
    result = []
    for name,changed in mutations.items():
        n.require(changed != out,'actual oracle mutation '+name)
        try: wire_account(changed)
        except AssertionError: result.append(name)
        else: raise AssertionError('oracle accepted '+name)
    return result


def check_guests(groups):
    n.require(len(groups) == 6 and {g['kind'] for g in groups} == {'udp4','tcp4','listener4','udp6','tcp6','listener6'}, 'all six protocols')
    prior.prior.tcp6.validate_guests([g for g in groups if g['kind'] in {'udp4','tcp4','listener4','udp6'}])
    evidence = []
    for group in groups:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0,'strict same-source guest build')
        runs = s.qemu_runs(group['guests'])
        n.require(len(runs) == 2,'fresh and retained volume')
        for index,run in enumerate(runs):
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in out,'complete unchanged guest suite')
            for at,arg in enumerate(run['command']):
                if arg == '-netdev': n.require(run['command'][at+1].startswith('hubport,'),'private QEMU hub only')
                if arg in ['-net','-nic']: n.require(run['command'][at+1] == 'none','no implicit host network')
            if group['kind'] in ['tcp6','listener6']:
                module = prior.prior.tcp6_ring3 if group['kind'] == 'tcp6' else prior.prior.listener6
                module.oracle.wire(out); module.oracle.controls(out)
            evidence.append(dict(kind=group['kind'],boot=index,wire=wire_account(out),controls=oracle_controls(out)))
    return evidence


def validate(value):
    n.require(value['schema'] == 'elara.wire-charge.v1' and value['status'] == 'milestone_passed','formal wire charging receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical() and value['protected'] == protected(),'frozen current sources and original protected bytes')
    evidence = value['evidence']; shared = evidence['shared']
    census.validate(shared['test_identities'])
    actual = re.findall(r'^test ([^ ]+) [.][.][.] ok$',shared['tests']['output'],re.M)
    n.require(actual == shared['test_identities'] and shared['test_groups'] == census.GROUPS,'actual exact shared identity census')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0,'strict shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'],'all production Runtime identities')
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test ([^ ]+) [.][.][.] ok$',root['output'],re.M))
    n.require(root['exit'] == 0,'complete root Network regression')
    controls = evidence['controls']
    wanted = {(name,file,guard) for name,file,old,new,guard in cases()}
    n.require(len(controls) == len(wanted) and {(i['name'],i['file'],i['guard']) for i in controls} == wanted,'all exact new necessary gates')
    for item in controls:
        run = item['test']
        n.require(item['build']['exit'] == 0 and designated_failure(item['name'],item['guard'],run),'strict compile then designated assertion')
    prior.validate_controls(evidence['owner_controls'])
    prior.prior.validate_controls(evidence['egress_controls'])
    n.require(evidence['wire_accounting'] == check_guests(evidence['guests']),'independent per-frame wire accounting and negative oracle checks')
    n.require(value['shared_tests'] == census.TOTAL and value['fresh_qemu_boots'] == 12 and value['fair_queuing'] is False and value['host_network_configuration_changes'] is False and value['new_public_connections'] == 0,'precise FIFO accounting scope')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true'); parser.add_argument('--controls',action='store_true')
    parser.add_argument('--probe',choices=['udp4','tcp4','listener4','udp6','tcp6','listener6'])
    parser.add_argument('--only',action='append',default=[])
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--qemu',type=Path); parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'WIRE_CHARGE_RECEIPT_OK shared={census.TOTAL} controls={len(cases())}+21 boots=12 fair_queuing=false',flush=True); return
    n.require(not args.full or (not args.controls and not args.only and not args.probe),'full cannot select subset')
    n.require(args.full or args.controls or args.probe,'choose one concrete execution mode')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and not path.exists(),'new receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()),'development stays under target')
    if args.full or args.probe: n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(),'existing QEMU/Zig')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,preserved = u.snapshot(),historical(),protected()
    dep,flags = prior.prior.tcp6.p.dependency(False)
    evidence = dict(dependency=dep)
    if args.full or args.controls: evidence['controls'] = controls(flags,args.only)
    if args.full:
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::','--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        evidence['owner_controls'] = prior.controls([])
        evidence['egress_controls'] = prior.prior.controls(flags,[])
        evidence['guests'] = prior.prior.tcp6.regressions(args.qemu,args.zig)+prior.extra_guests(args.qemu,args.zig)
        evidence['wire_accounting'] = check_guests(evidence['guests'])
    if args.probe:
        import listener_acceptance as listener
        kind = args.probe; output = OUT/('probe-'+kind)
        if kind in ['tcp6','listener6','udp6']:
            module = {'tcp6':prior.prior.tcp6_ring3,'listener6':prior.prior.listener6,'udp6':prior.prior.tcp6.udp6}[kind]
            a = module.users(args.qemu,args.zig); binary,built = module.build(a,ROOT,output,'intx'); guests = module.guests(a,binary,output,'intx')
        else:
            a = s.users(args.qemu,args.zig); binary,built = s.build(a,ROOT,output,'intx',tcp=kind=='tcp4',listener=kind=='listener4')
            runner = s.guests if kind == 'udp4' else s.tcp_guests if kind == 'tcp4' else listener.guests
            guests = runner(a,binary,output,'intx')
        runs = s.qemu_runs(guests)
        n.require(len(runs) == 2,'two actual development boots')
        evidence['probe'] = dict(kind=kind,build=built,guests=guests,wire=[wire_account(r['stdout']) for r in runs],oracle_controls=[oracle_controls(r['stdout']) for r in runs])
    n.require(u.snapshot() == before and historical() == history and protected() == preserved,'frozen inputs throughout run')
    value = dict(schema='elara.wire-charge.v1',status='milestone_passed' if args.full else 'development_passed',source=before,historical_receipts=history,protected=preserved,evidence=evidence,shared_tests=census.TOTAL if args.full else None,fresh_qemu_boots=12 if args.full else 2 if args.probe else 0,fair_queuing=False,host_network_configuration_changes=False,new_public_connections=0)
    if args.full: validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline=chr(10)) as f:
        json.dump(value,f,ensure_ascii=False,indent=2); f.write(chr(10)); f.flush(); os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value,'complete lossless evidence roundtrip')
    if args.full: validate(json.loads(path.read_text(encoding='utf-8')))
    print('WIRE_CHARGE_ACCEPTANCE_OK',value['status'],str(path),flush=True)


if __name__ == '__main__': main()
