"""Bounded byte-fair Service handoff; guest contention is a separate boundary."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import selection_acceptance as prior

n, s, u, census, ROOT = prior.n, prior.s, prior.u, prior.census, prior.ROOT
wire = prior.prior
OUT = ROOT/'target/network-fair-service'
PREVIOUS = ROOT/'docs/network-selection-acceptance-2026-12-02.json'
SERVICE = 'src/network_runtime/sockets/fair/mod.rs'
DRR = 'src/network_runtime/sockets/fair/scheduler/mod.rs'
TEST = 'network_runtime::tests::socket_tests::fair_tests::'
SCHEDULER_TEST = 'network_runtime::sockets::fair::scheduler::tests::'


def historical():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    entries = dict(old['historical_receipts'])
    entries[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(old['status'] == 'milestone_passed' and len(entries) == 30, 'thirty immutable historical receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()), 'historical receipt bytes')
    return entries


def protected():
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md','docs/network.md','tools/network/census.py','tools/network/socket_acceptance.py',
               'src/network/engine/selection/mod.rs','src/network_runtime/mod.rs',
               'src/network_runtime/sockets/mod.rs','src/network_runtime/sockets/tests.rs',
               'src/network_runtime/sockets/wire/mod.rs'}
    entries = {p:h for p,h in old['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'unchanged original queue, core gates, Runtime, ABI, SDK, NIC and DMA bytes')
    for path,addition in {
        'src/network_runtime/mod.rs': 'mod selection;',
        'src/network_runtime/sockets/tests.rs': '#[path = "fair/tests.rs"]\nmod fair_tests;',
    }.items():
        raw = (ROOT/path).read_bytes()
        newline = b'\r\n' if b'\r\n' in raw else b'\n'
        added = addition.replace('\n',newline.decode()).encode()+newline
        n.require(raw.count(added) == 1, 'one precise module addition '+path)
        n.require(hashlib.sha256(raw.replace(added,b'',1)).hexdigest() == old['source']['entries'][path],
                  'all original entrypoint bytes retained '+path)
    return dict(files=len(entries),entries=entries)


def cases():
    continuous = TEST+'continuous_small_and_large_flows_are_fair_by_real_wire_bytes_and_keep_fifo'
    failure = TEST+'rejection_and_backpressure_debit_deficit_once_and_preserve_original_packet'
    return [
        ('packet-round-robin',DRR,'flow.deficit -= cost;','flow.deficit -= cost; self.advance();',
         continuous,'continuous byte fairness must bound every service prefix'),
        ('attempted-byte-debit',DRR,'flow.deficit -= cost;','let _ = cost;',
         failure,'failed attempt must consume original flow deficit'),
        ('selected-task',SERVICE,'selected.attribution.owner(),','control,',
         TEST+'exhausted_head_is_skipped_without_borrowing_worker_or_overtaking_same_socket',
         'only an independently admitted owner may pass the waiting head'),
        ('selected-reservation','src/network_runtime/selection/mod.rs',
         'runtime.service_io(owner, bytes.len() as u64, || {','runtime.service_io(owner, (bytes.len() as u64 / 2).max(1), || {',
         failure,'assertion'),
        ('queue-continuity',DRR,'previous.key == old.key && previous.candidate.same_datagram(new.candidate)',
         'previous.key == old.key',
         SCHEDULER_TEST+'continuous_datagram_preserves_credit_but_fifo_drain_and_refill_cannot_reuse_it',
         'replacement datagram must not inherit drained queue credit'),
        ('owner-continuity',DRR,'new.key == old.key','true',
         SCHEDULER_TEST+'changed_owner_key_cannot_inherit_credit_even_for_identical_live_datagram','assertion'),
        ('wait-credit',DRR,'self.flows[slot].as_mut().expect("selected flow").deficit = 0;',
         'let _ = slot;',SCHEDULER_TEST+'blocked_flow_cannot_bank_quanta_across_repeated_waits',
         'unadmitted flow must discard unused quantum'),
        # Restore the original closed turn on the same cursor. Merely removing
        # advance also leaves turn_open=true, which forces a zero-credit refill
        # past this slot and accidentally masks the old starvation defect.
        ('retired-turn',DRR,'''if retired_turn {
            self.advance();
        }''','''if retired_turn {
            self.turn_open = false;
        }''',
         TEST+'single_packet_refill_cannot_starve_a_continuously_backlogged_socket',
         'single-packet refill must not monopolize the cursor ahead of backlog'),
    ]


def inline_runtime(file, changed):
    # Inline the exact adapter tree, resolving path attributes in their original
    # source locations. Other production trees stay at verified absolute paths.
    pattern = re.compile(
        r'(?m)^(?P<indent>[ \t]*)(?:#\[path\s*=\s*"(?P<path>[^"]+)"\][ \t]*\n[ \t]*)?'
        r'(?P<visibility>pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+(?P<name>[A-Za-z_][A-Za-z_0-9]*)[ \t]*;[ \t]*$')
    def expand(path, stack):
        n.require(path not in stack, 'acyclic real adapter modules')
        source = changed if path == ROOT/file else path.read_text(encoding='utf-8')
        base = path.parent if path.name == 'mod.rs' else path.with_suffix('')
        def replace(match):
            choices = [path.parent/match['path']] if match['path'] else [base/(match['name']+'.rs'),base/match['name']/'mod.rs']
            found = [p.resolve() for p in choices if p.is_file()]
            n.require(len(found) == 1, 'one real module '+str(path)+'::'+match['name'])
            return (match['indent']+(match['visibility'] or '')+'mod '+match['name']+' {\n'
                    +expand(found[0],(*stack,path))+'\n}')
        return pattern.sub(replace,source)
    source = '#![cfg_attr(not(test),no_std)]\n#![forbid(unsafe_code)]\n'
    modules = {'memory':'memory','runtime_policy':'task_runtime/policy','device':'device',
               'timekeeping':'timekeeping','network':'network','user_runtime':'user_runtime'}
    for name,path in modules.items():
        source += '#[path='+json.dumps((ROOT/'src'/path/'mod.rs').as_posix())+'] pub mod '+name+';\n'
    source += 'pub mod task_runtime {pub use crate::runtime_policy as policy;}\n'
    return source+'pub mod network_runtime {\n'+expand(ROOT/'src/network_runtime/mod.rs',())+'\n}\n'


def control_cases():
    # Wire helper extraction changes these three old attribution anchors. Other
    # old TCP/ABI/owner gates are byte-protected and keep their historical proof.
    messages = {
        'actual-task': 'wire socket budget cannot borrow the control worker',
        'udp-socket-identity': 'same peer must not merge different original sockets',
        'heir-task': 'wire inherited reference must charge the actual heir task',
    }
    old = [(name,file,old,new,guard,messages[name]) for name,file,old,new,guard in wire.cases()
           if name in messages]
    return cases()+old


def controls(flags, only):
    chosen = [case for case in control_cases() if not only or case[0] in only]
    n.require(not only or set(only) == {c[0] for c in chosen}, 'exact requested controls')
    result = []
    for name,file,old,new,guard,message in chosen:
        original = (ROOT/file).read_text(encoding='utf-8')
        n.require(original.count(old) == 1, 'one exact gate '+name)
        changed = original.replace(old,new,1)
        source = inline_runtime(file,changed)
        binary = OUT/'controls'/(name+'.exe')
        binary.parent.mkdir(parents=True,exist_ok=True)
        built = n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,'-','-o',binary],
                      source=source,env=n.environment(),timeout=300)
        ran = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        item = dict(name=name,file=file,guard=guard,build=built,test=ran,
                    mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest())
        check_control(item,message)
        result.append(item)
    return result


def check_control(item,message):
    out = item['test']['output']
    n.require(item['build']['exit'] == 0 and item['test']['exit'] == 101 and message in out
              and 'panicked at ' in out and f'test {item["guard"]} ... FAILED' in out
              and '0 passed; 1 failed' in out, 'strict compile then designated business failure '+item['name'])


def validate_controls(items):
    expected = {(name,file,guard):(old,new,message) for name,file,old,new,guard,message in control_cases()}
    n.require(len(items) == len(expected) and {(i['name'],i['file'],i['guard']) for i in items} == set(expected),
              'all eight new and three extracted wire gates')
    for item in items:
        old,new,message = expected[(item['name'],item['file'],item['guard'])]
        check_control(item,message)
        original = (ROOT/item['file']).read_text(encoding='utf-8')
        n.require(original.count(old) == 1, 'same exact control anchor')
        source = inline_runtime(item['file'],original.replace(old,new,1))
        n.require(item['mutated_source_sha256'] == hashlib.sha256(source.encode()).hexdigest(), 'exact current mutated compiler input')


def validate(value):
    n.require(value['schema'] == 'elara.network-fair-service.v1' and value['status'] == 'milestone_passed', 'formal Service milestone')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical()
              and value['protected'] == protected(), 'same frozen inputs and protected bytes')
    evidence = value['evidence']; shared = evidence['shared']
    census.validate(shared['test_identities'])
    names = re.findall(r'^test (\S+) [.][.][.] ok$',shared['tests']['output'],re.M)
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names == shared['test_identities'] and set(names) == set(old) | census.FAIR_TESTS, 'all 767 originals plus fifteen Service tests')
    n.require(shared['test_groups'] == census.GROUPS, 'exact shared groups')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'], 'complete production root regressions')
    census.validate_network(re.findall(r'^test (\S+) [.][.][.] ok$',evidence['root_network']['output'],re.M))
    n.require(evidence['root_network']['exit'] == 0, 'root Network regression')
    validate_controls(evidence['controls'])
    n.require(evidence['wire_accounting'] == wire.check_guests(evidence['guests']), 'twelve complete old guest boots and independent wire checks')
    n.require(value['shared_tests'] == census.TOTAL and value['fresh_qemu_boots'] == 12
              and value['service_byte_fairness'] is True and value['service_uses_selection'] is True
              and value['nic_uses_fair_service'] is False and value['ring3_contention_verified'] is False
              and value['host_network_configuration_changes'] is False and value['new_public_connections'] == 0, 'precise Service-only boundary')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true'); parser.add_argument('--shared',action='store_true')
    parser.add_argument('--controls',action='store_true'); parser.add_argument('--only',action='append',default=[])
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--controls-receipt',type=Path,help='reuse only a complete exactly same-source control receipt')
    parser.add_argument('--qemu',type=Path); parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'FAIR_SERVICE_RECEIPT_OK shared={census.TOTAL} controls=8+3 boots=12 nic_fair=false',flush=True); return
    n.require(sum([args.full,args.shared,args.controls]) == 1, 'one concrete execution mode')
    n.require(not args.only or args.controls, 'subsets only for development controls')
    n.require(not args.controls_receipt or args.full, 'control receipt reuse only in full mode')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new worktree receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development under target')
    if args.full: n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,preserved = u.snapshot(),historical(),protected()
    dependency,flags = s.core.protocol_dependency()
    evidence = dict(dependency=dependency)
    if args.controls_receipt:
        original_bytes = args.controls_receipt.read_bytes()
        saved = json.loads(original_bytes)
        n.require(saved['schema'] == 'elara.network-fair-service.v1' and saved['status'] == 'development_passed'
                  and saved['source'] == before and saved['historical_receipts'] == history and saved['protected'] == preserved
                  and saved['evidence']['dependency']['protocol'] == dependency['protocol'], 'exact same-source compiled control receipt and dependency')
        validate_controls(saved['evidence']['controls'])
        evidence['controls'] = saved['evidence']['controls']
        evidence['controls_reused_from'] = dict(path=str(args.controls_receipt),sha256=hashlib.sha256(original_bytes).hexdigest())
        print('REUSED_EXACT_SOURCE_CONTROLS',len(evidence['controls']),str(args.controls_receipt),flush=True)
    elif args.full or args.controls: evidence['controls'] = controls(flags,args.only)
    if args.full or args.shared:
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::','--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
    if args.full:
        evidence['guests'] = wire.prior.prior.tcp6.regressions(args.qemu,args.zig)+wire.prior.extra_guests(args.qemu,args.zig)
        evidence['wire_accounting'] = wire.check_guests(evidence['guests'])
    n.require(u.snapshot() == before and historical() == history and protected() == preserved, 'frozen sources throughout execution')
    value = dict(schema='elara.network-fair-service.v1',status='milestone_passed' if args.full else 'development_passed',
                 source=before,historical_receipts=history,protected=preserved,evidence=evidence,
                 shared_tests=census.TOTAL if args.full or args.shared else None,fresh_qemu_boots=12 if args.full else 0,
                 service_byte_fairness=True,service_uses_selection=True,nic_uses_fair_service=False,ring3_contention_verified=False,
                 host_network_configuration_changes=False,new_public_connections=0)
    if args.full: validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline='\n') as handle:
        json.dump(value,handle,ensure_ascii=False,indent=2); handle.write('\n'); handle.flush(); os.fsync(handle.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'lossless JSON roundtrip')
    if args.full: validate(json.loads(path.read_text(encoding='utf-8')))
    print('FAIR_SERVICE_ACCEPTANCE_OK',value['status'],str(path),flush=True)


if __name__ == '__main__': main()
