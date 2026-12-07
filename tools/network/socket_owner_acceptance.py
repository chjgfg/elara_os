"""Current Runtime socket owner selection, not per-socket wire charging."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import egress_acceptance as prior

n, s, u, ROOT = prior.n, prior.s, prior.u, prior.ROOT
census = prior.census
OUT = ROOT/'target/network-socket-owner'
PREVIOUS = ROOT/'docs/network-egress-acceptance-2026-12-02.json'
TEST = s.USER+'ownership_tests::'
OWNER = 'src/user_runtime/sockets/ownership/mod.rs'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result = dict(previous['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(result) == 27, 'twenty-seven accepted historical receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in result.items()), 'immutable historical bytes')
    return result


def protected():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    declarations = {
        'src/user_runtime/sockets/mod.rs':['mod ownership;\n', 'pub use ownership::{SocketIoKind, SocketIoOwner, SocketOwnerError};\n'],
        'src/user_runtime/sockets/runtime_tests.rs':['#[path = "ownership/tests.rs"]\nmod ownership_tests;\n'],
    }
    allowed = {'README.md', 'docs/network.md', 'tools/network/census.py', 'tools/network/socket_acceptance.py', *declarations}
    entries = {p:h for p,h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'all original core, queues, wire, Runtime, lifecycle, budget, ABI, SDK and hardware bytes')
    for path,lines in declarations.items():
        raw = (ROOT/path).read_bytes()
        for line in lines:
            addition = line.encode()
            n.require(raw.count(addition) == 1, 'one added ownership declaration '+path)
            raw = raw.replace(addition,b'',1)
        n.require(hashlib.sha256(raw).hexdigest() == previous['source']['entries'][path], 'existing entrypoint byte identity '+path)
    return dict(files=len(entries), entries=entries, declarations=declarations)


def cases():
    provider = 'socket_owner_requires_bound_exact_provider_even_for_matching_object'
    refs = 'only_owned_authorized_network_references_can_supply_a_task'
    kinds = 'datagram_stream_and_listener_require_exact_network_kind_and_object'
    io = 'src/user_runtime/io_service.rs'
    return [
        ('provider',OWNER,'if self.network_service != Some(key.raw()) {','if self.network_service != Some(key.raw()) && false {',provider),
        ('owned-reference',OWNER,'handle.owned','(handle.owned || true)',refs),
        ('reference-rights',OWNER,'(handle.read || handle.write)','(handle.read || handle.write || true)',refs),
        ('network-kind',OWNER,'handle.kind == expected','(handle.kind == expected || true)',kinds),
        ('exact-object',OWNER,'handle.object == object','(handle.object == object || true)',kinds),
        ('nonexecuting-owner',io,'ProcessState::Zombie { .. } | ProcessState::Executing','ProcessState::Zombie { .. }',
         'exec_cloexec_and_nonlive_states_revalidate_current_network_references'),
        ('creator-preference',OWNER,'if process.pid == creator {','if process.pid == creator && false {',
         'dup_and_fork_keep_creator_until_its_last_reference_then_select_heir'),
        ('smallest-live-pid',OWNER,'process.pid.raw() < pid.raw()','process.pid.raw() > pid.raw()',
         'inherited_owner_uses_smallest_pid_after_earlier_task_slot_is_reused'),
        ('explicit-unreferenced',OWNER,'None => SocketIoOwner::Unreferenced,',
         'None => SocketIoOwner::Creator(self.io_owner(creator).expect("live control creator")),',kinds),
        ('original-credit',io,'self.io.admit(owner.task, reservation, self.scheduler.now())',
         'self.io.admit(owner.task, 0, self.scheduler.now())','selected_owner_uses_original_task_credit_and_failure_reservation'),
        ('stale-task',io,'if self.io_owner(owner.pid).ok() != Some(owner) {',
         'if self.io_owner(owner.pid).ok() != Some(owner) && false {',
         'exit_reassignment_never_reuses_retired_task_or_foreign_runtime_owner'),
    ]


def controls(only):
    chosen = [case for case in cases() if not only or case[0] in only]
    n.require(not only or set(only) == {c[0] for c in chosen}, 'all selected control names')
    result = []
    for name,file,old,new,suffix in chosen:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        path = root/file
        original = path.read_text(encoding='utf-8')
        n.require(original.count(old) == 1, 'one exact original gate '+name)
        path.write_text(original.replace(old,new,1),encoding='utf-8',newline='\n')
        binary = output/'tests.exe'
        built = n.run(['rustc','--edition=2021','--test','-D','warnings',root/'src/user_runtime/harness.rs','-o',binary],
                      env=n.environment(),timeout=300)
        guard = TEST+suffix
        ran = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        n.require(guard in ran['output'] and 'assertion' in ran['output'] and '0 passed; 1 failed' in ran['output'],
                  'strict compilation followed by designated business assertion '+name)
        result.append(dict(name=name,file=file,guard=guard,build=built,test=ran,
                           mutated_file_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    return result


def validate_controls(items):
    expected = {(name,file,TEST+suffix) for name,file,old,new,suffix in cases()}
    n.require(len(items) == len(expected) and {(i['name'],i['file'],i['guard']) for i in items} == expected, 'all eleven exact ownership controls')
    for item in items:
        run = item['test']
        n.require(item['build']['exit'] == 0 and run['exit'] == 101 and item['guard'] in run['output']
                  and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'], 'compiled designated assertion')


def extra_guests(qemu,zig):
    result = []
    for kind,module in [('tcp6',prior.tcp6_ring3),('listener6',prior.listener6)]:
        output = OUT/('regression-'+kind)
        a = module.users(qemu,zig)
        binary,built = module.build(a,ROOT,output,'intx')
        result.append(dict(kind=kind,build=built,guests=module.guests(a,binary,output,'intx')))
    return result


def validate(value):
    n.require(value['schema'] == 'elara.socket-owner.v1' and value['status'] == 'milestone_passed', 'formal owner-selection receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical()
              and value['protected'] == protected(), 'same frozen source and original protected bytes')
    evidence = value['evidence']; shared = evidence['shared']
    census.validate(shared['test_identities'])
    names = re.findall(r'^test (\S+) \.\.\. ok$',shared['tests']['output'],re.M)
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names == shared['test_identities'] and set(names) == set(previous) | census.SOCKET_OWNER_TESTS,
              'all original 729 plus ten current reference-selection identities')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'], 'original root Runtime/user regression')
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$',root['output'],re.M))
    n.require(root['exit'] == 0, 'root Network regression')
    validate_controls(evidence['controls'])
    prior.validate_controls(evidence['egress_controls'])
    n.require(prior.tcp6.validate_guests(evidence['regressions']) == 8, 'eight original regression boots')
    groups = evidence['extra_regressions']
    n.require(len(groups) == 2 and {g['kind'] for g in groups} == {'tcp6','listener6'}, 'both remaining original scenarios')
    for group in groups:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0, 'strict original kernel build')
        runs = s.qemu_runs(group['guests'])
        n.require(len(runs) == 2, 'fresh volume and retained-volume reboot')
        module = prior.tcp6_ring3 if group['kind'] == 'tcp6' else prior.listener6
        for index,run in enumerate(runs):
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out
                      and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in out, 'complete original Ring3 regression')
            module.oracle.wire(out); module.oracle.controls(out)
            for at,arg in enumerate(run['command']):
                if arg == '-netdev': n.require(run['command'][at+1].startswith('hubport,'), 'private QEMU hub only')
                if arg in ['-net','-nic']: n.require(run['command'][at+1] == 'none', 'no implicit host network')
    n.require(value['shared_tests'] == census.TOTAL and value['fresh_qemu_boots'] == 12
              and value['per_socket_wire_charging'] is False and value['fair_queuing'] is False
              and value['host_network_configuration_changes'] is False and value['new_public_connections'] == 0, 'precise selection-only scope')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true')
    parser.add_argument('--controls',action='store_true')
    parser.add_argument('--only',action='append',default=[])
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--qemu',type=Path); parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'SOCKET_OWNER_RECEIPT_OK shared={census.TOTAL} new_controls=11 old_controls=10 boots=12 per_socket_wire_charging=false',flush=True)
        return
    n.require(not args.full or (not args.controls and not args.only), 'full cannot select subset')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new local receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development stays under target')
    if args.full: n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU/Zig required')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,preserved = u.snapshot(),historical(),protected()
    evidence = dict(controls=controls(args.only))
    if args.full:
        dep,flags = prior.tcp6.p.dependency(False)
        evidence['dependency'] = dep
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                                         '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        evidence['egress_controls'] = prior.controls(flags,[])
        evidence['regressions'] = prior.tcp6.regressions(args.qemu,args.zig)
        evidence['extra_regressions'] = extra_guests(args.qemu,args.zig)
    n.require(u.snapshot() == before and historical() == history and protected() == preserved, 'frozen inputs throughout acceptance')
    value = dict(schema='elara.socket-owner.v1',status='milestone_passed' if args.full else 'development_passed',
                 source=before,historical_receipts=history,protected=preserved,evidence=evidence,
                 shared_tests=census.TOTAL if args.full else None,fresh_qemu_boots=12 if args.full else 0,
                 per_socket_wire_charging=False,fair_queuing=False,host_network_configuration_changes=False,new_public_connections=0)
    if args.full: validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(value,f,ensure_ascii=False,indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'lossless JSON evidence roundtrip')
    if args.full: validate(json.loads(path.read_text(encoding='utf-8')))
    print('SOCKET_OWNER_ACCEPTANCE_OK',value['status'],str(path),flush=True)


if __name__ == '__main__':
    main()
