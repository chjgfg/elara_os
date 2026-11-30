"""Original Runtime I/O attribution for trusted interface workers; no host networking."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode=True
import acceptance as core
import nic_acceptance as n

ROOT=n.ROOT
OUT=ROOT/'target/network-runtime'
HISTORY=('network-acceptance','network-dns-tcp-acceptance','network-nic-acceptance',
         'network-irq-acceptance','network-fragment-acceptance','network-icmp-acceptance',
         'network-deferred-acceptance','network-history-acceptance')


def historical():
    return {(Path('docs')/(name+'-2026-11-30.json')).as_posix():hashlib.sha256(
            (ROOT/'docs'/(name+'-2026-11-30.json')).read_bytes()).hexdigest() for name in HISTORY}


def inline_module(path, overrides=None):
    overrides=overrides or {}
    source=path.read_text(encoding='utf-8')
    def replace(match):
        public,name=match.groups()
        public=public or ''
        if name in overrides:
            return public+'mod '+name+' {\n'+overrides[name]+'\n}'
        file=path.parent/(name+'.rs')
        if not file.is_file(): file=path.parent/name/'mod.rs'
        n.require(file.is_file(),'real module source: '+str(file))
        return '#[path='+json.dumps(file.as_posix())+']\n'+public+'mod '+name+';'
    return re.sub(r'^(pub )?mod (\w+);$',replace,source,flags=re.M)


def control_source(file,old,new):
    io=ROOT/'src/user_runtime/io_service.rs'
    adapter=ROOT/'src/network_runtime/mod.rs'
    text=(ROOT/file).read_text(encoding='utf-8')
    n.require(text.count(old)==1,'unique control anchor: '+file)
    changed=text.replace(old,new,1)
    user=inline_module(ROOT/'src/user_runtime/mod.rs',{'io_service':changed if file.endswith('io_service.rs') else io.read_text(encoding='utf-8')})
    runtime=inline_module(adapter)
    if file.endswith('network_runtime/mod.rs'):
        runtime=runtime.replace(old,new,1)
    sources={'memory':ROOT/'src/memory/mod.rs','runtime_policy':ROOT/'src/task_runtime/policy/mod.rs',
             'network':ROOT/'src/network/mod.rs','device':ROOT/'src/device/mod.rs'}
    result='#![cfg_attr(not(test),no_std)]\n#![forbid(unsafe_code)]\n'
    for name,path in sources.items():
        result+='#[path='+json.dumps(path.as_posix())+'] pub mod '+name+';\n'
    return result+'pub mod task_runtime {pub use crate::runtime_policy as policy;}\npub mod user_runtime {\n'+user+'\n}\npub mod network_runtime {\n'+runtime+'\n}\n'


def controls(flags):
    io='src/user_runtime/io_service.rs'
    adapter='src/network_runtime/mod.rs'
    cases=[
        ('owner',io,'self.io_owner(owner.pid).ok() != Some(owner)','self.io_owner(owner.pid).ok() != Some(owner) && false','foreign_and_exited_owners_never_enter_another_runtime_or_reused_slot'),
        ('zombie',io,'ProcessState::Zombie { .. } | ProcessState::Executing\n        ) {','ProcessState::Zombie { .. } | ProcessState::Executing\n        ) && false {','foreign_and_exited_owners_never_enter_another_runtime_or_reused_slot'),
        ('reservation',io,'self.io.admit(owner.task, reservation, self.scheduler.now())','self.io.admit(owner.task, reservation.min(1), self.scheduler.now())','rejected_and_backpressured_attempts_retain_full_charge_and_original_frame'),
        ('clock',io,'self.scheduler.now()','0','original_task_and_syscall_share_one_bucket_both_directions'),
        ('completion',io,'.complete(permit, completed)','.complete(permit, 0)','rejected_and_backpressured_attempts_retain_full_charge_and_original_frame'),
        ('rx-completion',adapter,'(result, bytes.len() as u64)','(result, 0)','valid_and_malformed_ingress_charge_received_bytes_before_parse'),
        ('rx-minimum',adapter,'bytes.len().max(1) as u64','bytes.len() as u64','empty_input_has_typed_nonzero_failure_cost_and_admission_denial_is_free'),
        ('tx-frame-cost',adapter,'runtime.service_io(owner, bytes.len() as u64, || {','runtime.service_io(owner, 1, || {','rejected_and_backpressured_attempts_retain_full_charge_and_original_frame'),
        ('rx-preflight',adapter,'self.network\n            .preflight_ingest(self.interface, bytes.len(), now_ms, budget)?;','self.network.config(self.interface)?;','ingress_preflight_and_foreign_interface_do_not_consume_shared_tokens'),
    ]
    results=[]
    for name,file,old,new,guard in cases:
        executable=OUT/('control-'+name+'.exe')
        compiled=n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,'-','-o',executable],
                       source=control_source(file,old,new),env=n.environment())
        test='network_runtime::tests::'+guard
        result=n.run([executable,test,'--exact','--nocapture'],expected=101,env=n.environment())
        n.require('assertion' in result['output'] and '0 passed; 1 failed' in result['output'],'designated assertion: '+name)
        results.append({'name':name,'file':file,'guard':test,'compile_exit':compiled['exit'],'test_exit':result['exit'],'output':result['output']})
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu',type=Path)
    parser.add_argument('--zig',type=Path)
    parser.add_argument('--development-probe',action='store_true')
    parser.add_argument('--controls-only',action='store_true')
    parser.add_argument('--receipt',type=Path,default=Path('target/network-runtime/acceptance.json'))
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    before=n.snapshot()
    histories=historical()
    _,flags=core.protocol_dependency()
    if args.controls_only:
        print('NETWORK_RUNTIME_CONTROLS_OK',len(controls(flags)),flush=True)
        return
    formatting=n.run(['rustfmt','--check','--edition','2021','--config','reorder_modules=false',ROOT/'src/network_runtime/mod.rs',
                      ROOT/'src/network_runtime/harness.rs',ROOT/'src/user_runtime/mod.rs',ROOT/'src/network/mod.rs'],env=n.environment())
    library=n.run(['rustc','--edition=2021','--crate-type','lib','-D','warnings',*flags,
                   ROOT/'src/network_runtime/harness.rs','-o',OUT/'runtime.rlib'],env=n.environment())
    compile_tests=n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,
                         ROOT/'src/network_runtime/harness.rs','-o',OUT/'runtime-tests.exe'],env=n.environment())
    tests=n.run([OUT/'runtime-tests.exe','--test-threads=1','--nocapture'],env=n.environment())
    n.require('535 passed; 0 failed' in tests['output'],'complete shared-source standalone census')
    identities=re.findall(r'^test (\S+) \.\.\. ok$',tests['output'],re.M)
    groups=dict(Counter(name.split('::',1)[0] for name in identities))
    n.require(len(identities)==len(set(identities))==535,'unique standalone identities')
    n.require(groups=={'memory':53,'network':184,'network_runtime':22,'device':81,'runtime_policy':42,'user_runtime':153},'shared source groups')
    frozen=json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
    prior=set(frozen['evidence']['dma_base']['evidence']['runtime_base']['evidence']['test_identities'])
    extra=set(identities)-prior
    prefixes=('network_runtime::tests::socket_tests::','user_runtime::tests::service_tests::socket_tests::')
    n.require(prior <= set(identities) and len(prior)==521 and len(extra)==14
              and all(x.startswith(prefixes) for x in extra),'all 521 frozen identities plus fourteen socket guards')
    negative=controls(flags)
    n.require(len(negative)==9,'nine new necessity controls')
    cargo=n.run(['cargo','test','--offline','--lib','network_runtime::','--target-dir','target/network-cargo',
                 '--','--test-threads=1'],env=n.environment())
    n.require('22 passed; 0 failed' in cargo['output'],'root library integration')
    root_names=re.findall(r'^test (\S+) \.\.\. ok$',cargo['output'],re.M)
    n.require(sorted(root_names)==sorted(name for name in identities if name.startswith('network_runtime::')),'same adapter identities in root library')
    if args.development_probe:
        print('NETWORK_RUNTIME_DEVELOPMENT_OK tests=22 standalone_total=535 controls='+str(len(negative)),flush=True)
        return
    n.require(args.qemu is not None and args.zig is not None and args.qemu.is_file() and args.zig.is_file(),'existing QEMU/Zig required')
    command=n.run([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/history_acceptance.py',
                   '--qemu',args.qemu,'--zig',args.zig,'--receipt','target/network-runtime/history-acceptance.json'],
                  timeout=3600,env=n.environment())
    base=json.loads((OUT/'history-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status']=='milestone_passed' and base['source']==before,'same-run history regression')
    n.require(n.snapshot()==before and historical()==histories,'source or historical receipts drifted')
    receipt={'schema':'elara.network-runtime.v1','date':'2026-11-30','status':'milestone_passed','source':before,
             'scope':'original Runtime/TaskKey/IoShaper admission for trusted interface workers; full network in_progress',
             'evidence':{'formatting':formatting,'no_std':library,'compile_tests':compile_tests,'tests':tests,
                         'standalone_total_including_core_memory_runtime_policy':535,'adapter_total':22,'original_adapter_tests':12,'runtime_dma_tests':5,'socket_adapter_tests':5,
                         'test_identities':identities,'test_groups':groups,
                         'controls':negative,'root_library':cargo,'history_command':command,'history_base':base},
             'historical_receipts':histories,'host_network_configuration_changes':0,
             'not_verified':['this standalone stage does not execute Ring3 UDP Socket hardware; socket_acceptance.py owns it; per-wire socket task attribution/fairness remain open',
                             'this runner adds DMA unit coverage but no Runtime NIC guests; dma_acceptance.py owns that supervisor hardware milestone',
                             'owner retirement denies new service calls but does not purge core queues or stop/reclaim DMA',
                             'no new blocking/cancel/IRQ/SMP wiring or remaining full coverage matrix']}
    path=(ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()),'receipt must remain in worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==receipt,'runtime receipt roundtrip')
    print('NETWORK_RUNTIME_ACCEPTANCE_OK tests=22 standalone_total=535 controls='+str(len(negative))+' source='+before['sha256'],flush=True)


if __name__=='__main__':
    main()
