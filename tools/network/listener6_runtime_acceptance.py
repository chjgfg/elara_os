"""IPv6 listener integration into the original Runtime, syscall49 and SDK."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import dns_pipeline_acceptance as p
import tcp6_runtime_acceptance as tcp6
import listener6_acceptance as core
import listener6_sdk as sdk
import census

n, s, u, ROOT = p.n, p.s, p.u, p.ROOT
OUT = ROOT/'target/network-listener6-runtime'
PREVIOUS = ROOT/'docs/network-listener6-core-acceptance-2026-12-02.json'
NET = 'network_runtime::tests::socket_tests::listener6_tests::'
USER = 'user_runtime::tests::service_tests::socket_tests::listener6_tests::'


def cases():
    listener='src/network_runtime/sockets/listeners/mod.rs'
    abi='src/user_runtime/sockets/mod.rs'
    accept='src/user_runtime/sockets/listeners/mod.rs'
    copy=USER+'listener6_open_and_accept_copy_exact_twenty_bytes_across_pages_and_keep_stream_kind'
    budget=USER+'listener6_blocking_accept_reuses_task_budget_and_releases_pins_before_wake'
    malformed=USER+'listener6_malformed_backlog_and_accept_frames_fail_before_backend_or_charge'
    return [
        ('separate-tcp6-grant','src/network_runtime/sockets/mod.rs','fn open_listener6(',
         'self.listen_tcp_for(caller, request, Protocol::Tcp6)', 'self.listen_tcp_for(caller, request, Protocol::Tcp)',
         NET+'listener6_requires_own_protocol_grant_without_borrowing_tcp4_or_udp6'),
        ('listener-policy',listener,'pub(super) fn listen_tcp_for(', 'if !allowed {','if !allowed && false {',
         NET+'listener6_local_port_and_read_write_grants_fail_before_reserving_buffers'),
        ('accepted-direction',listener,'pub(super) fn accept_listener_for(',
         'if !(read || write) || (read && !description.read) || (write && !description.write) {',
         'if (!(read || write) || (read && !description.read) || (write && !description.write)) && false {',
         NET+'listener6_accept_cannot_expand_listener_rights_before_removing_ready_peer'),
        ('accepted-peer',listener,'pub(super) fn accept_listener_for(', 'if !allowed {','if !allowed && false {',
         NET+'listener6_peer_rejection_releases_only_denied_flow_and_keeps_accepted_rights'),
        ('denied-peer-buffer',listener,'pub(super) fn accept_listener_for(',
         'pool.release(&mut self.network, channel, TcpRemove::AbortUnconfirmed)\n                .map_err(tcp_errno)?;',
         'let _ = channel;', NET+'listener6_denied_peer_returns_original_buffer_before_new_full_backlog'),
        ('new-protocol-admission',abi,'', '!(1..=8).contains(&protocol)','!(1..=7).contains(&protocol)',copy),
        ('backlog-bound',abi,'', 'matches!(protocol, 4 | 8) && !(1..=4).contains(&word(header, 6))',
         'protocol == 4 && !(1..=4).contains(&word(header, 6))',malformed),
        ('listener-word6-admission',abi,'','matches!(word(&header, 0), 4..=6 | 8)',
         'matches!(word(&header, 0), 4..=6)',copy),
        ('listener-handle-kind',abi,'', 'else if matches!(protocol, 4 | 8) {','else if protocol == 4 {',copy),
        ('accept6-operation',abi,'', '6 => listeners::accept(r, pid, &header, io, listeners::PeerFormat::V6),',
         '6 => { let _ = listeners::PeerFormat::V6; listeners::accept(r, pid, &header, io, listeners::PeerFormat::V4) },',copy),
        ('twenty-byte-preflight',accept,'','PeerFormat::V6 => 20,','PeerFormat::V6 => 8,',
         USER+'listener6_twenty_byte_write_preflight_rejects_readonly_second_page_without_dequeue'),
        ('peer-address-order',accept,'','peer[..16].copy_from_slice(&accepted.peer.ipv6);',
         'peer[..16].copy_from_slice(&accepted.peer.ipv6); peer[..16].reverse();',copy),
        ('peer-port-order',accept,'','peer[16..18].copy_from_slice(&accepted.peer.port.to_le_bytes());',
         'peer[16..18].copy_from_slice(&accepted.peer.port.to_be_bytes());',copy),
        ('peer-reserved-zero',accept,'','let mut peer = [0; 20];','let mut peer = [0xa5; 20];',copy),
        ('user-pins-released',accept,'','for page in pages.into_iter().take(pinned) {',
         'for page in pages.into_iter().take(0) {',copy),
        ('handle-capacity-before-dequeue',accept,'','if let Err(e) = r.handle_capacity(pid) {',
         'if let Err(e) = Ok::<(), Errno>(()) {',
         USER+'listener6_handle_capacity_and_provider_identity_fail_before_pending_peer_is_removed'),
        ('original-task-budget',accept,'','r.io.admit(task, 1, r.now())','r.io.admit(task, 0, r.now())',budget),
        ('blocking-accept6',abi,'','4 | 6 => word(&header, 4) == 1,','4 => word(&header, 4) == 1,',budget),
    ]


def controls(flags, only):
    selected=[item for item in cases() if not only or item[0] in only]
    n.require(not only or set(only)=={c[0] for c in selected},'all selected controls exist')
    result=[]
    for name,file,scope,old,new,guard in selected:
        output=OUT/'controls'/name
        root=output/'source'
        s.source_copy(root)
        path=root/file
        mutated=tcp6.core.mutation(path.read_text(encoding='utf-8'),scope,old,new)
        path.write_text(mutated,encoding='utf-8',newline='\n')
        binary=output/'tests.exe'
        build=n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,
                     root/'src/network_runtime/harness.rs','-o',binary],env=n.environment(),timeout=300)
        run=n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'strictly compiled designated listener6 assertion: '+name)
        result.append(dict(name=name,file=file,guard=guard,build=build,test=run,
                           mutated_file_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    return result


def historical():
    previous=json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result=dict(previous['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()]=hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status']=='milestone_passed' and len(result)==24,'twenty-four immutable historical receipts')
    n.require(all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest for name,digest in result.items()),'history bytes')
    return result


def protected():
    previous=json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed={'README.md','docs/network.md','src/network_runtime/sockets/listeners/mod.rs',
             'src/network_runtime/sockets/mod.rs','src/network_runtime/sockets/tcp6/mod.rs',
             'src/network_runtime/sockets/tcp6/tests.rs','src/network_runtime/sockets/tests.rs',
             'src/user_runtime/mod.rs','src/user_runtime/sdk/elara.h','src/user_runtime/sockets/listeners/mod.rs',
             'src/user_runtime/sockets/mod.rs','src/user_runtime/sockets/runtime_tests.rs',
             'src/user_runtime/sockets/tcp6/tests.rs','tools/network/census.py',
             'tools/network/socket_acceptance.py','tools/network/tcp6_runtime_acceptance.py'}
    entries={name:digest for name,digest in previous['source']['entries'].items() if name not in allowed}
    n.require(all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest for name,digest in entries.items()),
              'unrelated source, original core and Ring3 remain accepted bytes')
    return dict(files=len(entries),entries=entries)


def validate_controls(items, expected):
    n.require(len(items)==len(expected) and {(i['name'],i['file'],i['guard']) for i in items}==expected,'exact control identities')
    for item in items:
        run=item['test']
        n.require(item['build']['exit']==0 and run['exit']==101 and item['guard'] in run['output'] and
                  'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],'compiled designated assertion')


def validate(value):
    n.require(value['schema']=='elara.listener6-runtime.v1' and value['status']=='milestone_passed','formal listener6 Runtime receipt')
    n.require(value['source']==u.snapshot() and value['historical_receipts']==historical() and value['protected']==protected(),
              'exact source freeze and protected original bytes')
    evidence=value['evidence'];shared=evidence['shared']
    names=re.findall(r'^test (\S+) \.\.\. ok$',shared['tests']['output'],re.M)
    census.validate(names)
    previous=json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names==shared['test_identities'] and set(names)==set(previous)|census.LISTENER6_RUNTIME_TESTS,'702 original plus 17 additions')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit']==0,'successful shared '+key)
    frozen=json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
    host_names={'user_runtime::tests::service_tests::host_tests::'+name for name in
                re.findall(r'#\[test\]\s+fn (\w+)\(', (ROOT/'src/user_runtime/host_tests.rs').read_text(encoding='utf-8'))}
    n.require(len(shared['roots'])==2 and len(host_names)==6 and
              hashlib.sha256((ROOT/'src/user_runtime/host_tests.rs').read_bytes()).hexdigest()==frozen['source']['entries']['src/user_runtime/host_tests.rs'],
              'unchanged six host-only tests')
    for run,prefix in zip(shared['roots'],['network_runtime::','user_runtime::'],strict=True):
        actual=re.findall(r'^test (\S+) \.\.\. ok$',run['output'],re.M)
        wanted={name for name in names if name.startswith(prefix)}|(host_names if prefix=='user_runtime::' else set())
        n.require(run['exit']==0 and len(actual)==len(set(actual)) and set(actual)==wanted,'same root-library identities')
    root=evidence['root_network']
    census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$',root['output'],re.M))
    n.require(root['exit']==0,'original root Network regression')
    validate_controls(evidence['controls'],{(name,file,guard) for name,file,_,_,_,guard in cases()})
    validate_controls(evidence['tcp6_controls'],{(name,file,guard) for name,file,_,_,_,guard in tcp6.cases()})
    core.validate_controls(evidence['core_controls'])
    c=evidence['sdk']
    n.require(c['freestanding']['exit']==0 and c['native']['build']['exit']==c['native']['test']['exit']==0 and c['cases']==50 and
              c['transport']=='none' and c['syscall']=='intercepted' and 'LISTENER6_SDK_MODEL_OK cases=50' in c['native']['test']['output'],
              'unaltered freestanding SDK and fifty native wrapper cases')
    n.require(len(c['controls'])==2 and {i['name'] for i in c['controls']}=={'sdk-listener-protocol','sdk-accept-operation'},'two SDK controls')
    for item in c['controls']:
        n.require(item['build']['exit']==0 and item['test']['exit']==1 and item['guard'] in item['test']['output'],'compiled SDK assertion')
    n.require(value['shared_tests']==census.TOTAL and value['new_tests']==17 and value['fresh_qemu_boots']==value['host_socket_operations']==0
              and value['listener6_ring3'] is False and value['host_network_configuration_changes'] is False,'precise Runtime-only boundary')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true')
    parser.add_argument('--controls',action='store_true')
    parser.add_argument('--only',action='append',default=[])
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--zig',type=Path)
    args=parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'LISTENER6_RUNTIME_RECEIPT_OK shared={census.TOTAL} new_controls={len(cases())}+2 old_controls=34 sdk_cases=50 listener6_ring3=false',flush=True)
        return
    n.require(not args.full or (not args.controls and not args.only),'full cannot select subset')
    n.require(args.controls or not args.only,'--only requires --controls')
    path=(ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and (not args.full or not path.exists()),'new local formal receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()),'development output under target')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,original=u.snapshot(),historical(),protected()
    dependency,flags=p.dependency(not args.full)
    evidence={'dependency':dependency}
    if args.controls:
        evidence['controls']=controls(flags,args.only)
    else:
        n.require(args.zig is not None,'existing Zig required')
        evidence['sdk']=sdk.verify(args.zig,args.full)
        evidence['shared']=s.policy(flags)
        evidence['root_network']=n.run(['cargo','test','--offline','--locked','--lib','network::',
                                      '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        if args.full:
            evidence['controls']=controls(flags,[])
            evidence['tcp6_controls']=tcp6.controls(flags,[])
            evidence['core_controls']=core.controls(flags,[])
    n.require(u.snapshot()==before and historical()==history and protected()==original,'frozen source and history throughout run')
    value=dict(schema='elara.listener6-runtime.v1',status='milestone_passed' if args.full else 'development_passed',
               source=before,historical_receipts=history,protected=original,evidence=evidence,
               shared_tests=census.TOTAL if 'shared' in evidence else None,new_tests=17,fresh_qemu_boots=0,
               host_socket_operations=0,listener6_ring3=False,host_network_configuration_changes=False,
               scope='IPv6 backlog through original Runtime, TCP6 policy, syscall49 protocol8/op6, twenty-byte peer and original C SDK',
               not_verified=['actual IPv6 backlog Ring3','IPv6 public Internet/RA/full NUD','per-socket wire scheduling/multiqueue/SMP',
                             'remaining coverage matrix and complete userspace NET'])
    if args.full:validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if args.full else 'w',encoding='utf-8',newline='\n') as f:
        f.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete JSON roundtrip')
    print(f'LISTENER6_RUNTIME_OK status={value["status"]} shared={value["shared_tests"]} new_controls={len(evidence.get("controls",[]))} listener6_ring3=false',flush=True)


if __name__=='__main__':main()
