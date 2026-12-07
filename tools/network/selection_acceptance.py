"""Exact original-queue handoff foundation; no fair-scheduler completion claim."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import wire_charge_acceptance as prior

n, s, u, ROOT = prior.n, prior.s, prior.u, prior.ROOT
census = prior.census
OUT = ROOT/'target/network-selection'
PREVIOUS = ROOT/'docs/network-wire-charge-acceptance-2026-12-02.json'
SELECT = 'src/network/engine/selection/mod.rs'
TEST = 'network::engine::selection::tests::'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    entries = dict(previous['historical_receipts'])
    entries[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(entries) == 29, 'twenty-nine immutable previous receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()), 'historical receipt bytes')
    return entries


def protected():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md','docs/network.md','src/network/queue.rs','src/network/fragment.rs',
               'src/network/egress/mod.rs','src/network/engine.rs','src/network/engine/history.rs',
               'src/network/engine/egress/mod.rs','tools/network/census.py','tools/network/socket_acceptance.py'}
    entries = {p:h for p,h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'unchanged Runtime/Service/Session/ABI/SDK/IPv6/TCP/NIC/DMA and original test bytes')
    return dict(files=len(entries), entries=entries)


def cases():
    history = 'src/network/engine/history.rs'
    engine = 'src/network/engine.rs'
    fragment = 'src/network/fragment.rs'
    middle = TEST+'selected_middle_entry_keeps_unselected_order_and_tracks_exact_bytes'
    fragments = TEST+'selected_fragment_cursor_rejects_replay_and_keeps_original_origin_after_interleaving'
    admission = TEST+'non_head_budget_clock_and_full_history_fail_before_any_backend_attempt'
    return [
        ('logical-ring','src/network/queue.rs',
         'self.entries[(self.head + index) % N].as_ref()', 'self.entries[index].as_ref()',
         'network::queue::tests::wrapped_middle_removal_and_refill_keep_logical_fifo', 'assertion'),
        ('exact-dequeue',engine,'interface.transmit.remove(position);','interface.transmit.remove(0);',middle,'assertion'),
        ('exact-fragment-cursor',engine,'.get_mut(position)','.get_mut(0)',fragments,'invalid selection cannot reach backend'),
        ('exact-handoff',history,'self.transmit_at(interface, position, budget)?','self.transmit_at(interface, { let _ = position; 0 }, budget)?',middle,'assertion'),
        ('packet-ticket',SELECT,'.position(|c| *c == Some(candidate))',
         '.position(|c| c.is_some_and(|c| c.egress == candidate.egress))',
         TEST+'identical_replacement_and_replayed_tokens_never_alias_the_new_packet','invalid selection cannot reach backend'),
        ('fragment-ticket',SELECT,'.position(|c| *c == Some(candidate))',
         '.position(|c| c.is_some_and(|c| c.egress == candidate.egress && c.identity.0 == candidate.identity.0))',
         fragments,'invalid selection cannot reach backend'),
        ('same-flow-order',SELECT,'if current[..position]','if false && current[..position]',
         TEST+'same_udp_socket_keeps_fifo_even_across_different_remote_peers','invalid selection cannot reach backend'),
        ('tcp-flow-order',SELECT,'(Origin::Tcp(a), Origin::Tcp(b)) => a == b,',
         '(Origin::Tcp(a), Origin::Tcp(b)) => { let _ = (a,b); false },',
         TEST+'tcp_distinct_tuples_may_interleave_but_same_stream_never_overtakes','invalid selection cannot reach backend'),
        ('control-flow-order',SELECT,'(Origin::Control(_), Origin::Control(_)) => true,',
         '(Origin::Control(_), Origin::Control(_)) => false,',
         TEST+'control_flow_stays_fifo_while_an_independent_socket_can_pass','invalid selection cannot reach backend'),
        ('original-wire-budget',engine,'budget.check(false, frame.len)?;','let _ = budget;',admission,
         'original budget admission before selected backend'),
        ('recorded-clock',history,'self.time(now)?;'+chr(10)+'        let frame = self.transmit_at',
         'let frame = self.transmit_at',admission,'original clock admission before selected backend'),
        ('dad-commit',engine,'ipv6_nd::committed(interface, frame.as_bytes());',
         'if false { ipv6_nd::committed(interface, frame.as_bytes()); }',
         TEST+'candidate_reads_are_pure_and_selected_dad_probe_commits_only_on_accept','assertion'),
        ('nonwrapping-ticket',fragment,'|n| n.checked_add(1)','|n| Some(n.wrapping_add(1))',
         'network::fragment::tests::outbound_ticket_exhaustion_never_wraps_or_consumes_ipv4_identifiers',
         'outbound packet tickets must never wrap on exhaustion'),
    ]


def designated(item):
    run = item['test']; out = run['output']
    message = next(c[-1] for c in cases() if c[0] == item['name'])
    return (item['build']['exit'] == 0 and run['exit'] == 101 and message in out
            and 'panicked at ' in out and f'test {item["guard"]} ... FAILED' in out
            and '0 passed; 1 failed' in out)


def controls(flags, only):
    selected = [c for c in cases() if not only or c[0] in only]
    n.require(not only or set(only) == {c[0] for c in selected}, 'exact selected controls')
    originals = {p.relative_to(s.core.SOURCE).as_posix():p.read_text(encoding='utf-8')
                 for p in s.core.SOURCE.rglob('*.rs')}
    result = []
    for name,file,old,new,guard,message in selected:
        output = OUT/'controls'/name
        output.mkdir(parents=True,exist_ok=True)
        sources = dict(originals)
        relative = Path(file).relative_to('src/network').as_posix()
        text = sources[relative]
        n.require(text.count(old) == 1, 'one exact selection gate '+name)
        mutated = text.replace(old,new,1)
        sources[relative] = mutated
        source = s.core.inline_source(sources)
        binary = output/'tests.exe'
        built = n.run(['rustc','--edition=2021','--test','--crate-name','elara_network','-D','warnings',*flags,'-','-o',binary],source=source,env=n.environment(),timeout=300)
        ran = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        item = dict(name=name,file=file,guard=guard,build=built,test=ran,
                    mutated_file_sha256=hashlib.sha256(mutated.encode()).hexdigest(),
                    mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest())
        n.require(designated(item), 'strict compile then designated business failure '+name)
        result.append(item)
    return result


def validate_controls(items):
    wanted = {(name,file,guard) for name,file,old,new,guard,message in cases()}
    n.require(len(items) == len(wanted) and {(i['name'],i['file'],i['guard']) for i in items} == wanted, 'all thirteen exact selection gates')
    n.require(all(designated(item) for item in items),'every selection mutant compiled and hit designated business failure')


def validate(value):
    n.require(value['schema'] == 'elara.network-selection.v1' and value['status'] == 'milestone_passed','formal exact selection receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical() and value['protected'] == protected(), 'frozen sources and protected bytes')
    evidence = value['evidence']; shared = evidence['shared']
    census.validate(shared['test_identities'])
    names = re.findall(r'^test ([^ ]+) [.][.][.] ok$',shared['tests']['output'],re.M)
    old = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names == shared['test_identities'] and set(names) == set(old) | census.SELECTION_TESTS, 'all original 751 identities plus sixteen exact selection tests')
    n.require(shared['test_groups'] == census.GROUPS,'actual exact group counts')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0,'successful shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'],'production root Runtime regressions')
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test ([^ ]+) [.][.][.] ok$',root['output'],re.M))
    n.require(root['exit'] == 0,'complete production root Network regression')
    validate_controls(evidence['controls'])
    charge = evidence['charge_controls']
    wanted = {(name,file,guard) for name,file,old,new,guard in prior.cases()}
    n.require(len(charge) == len(wanted) and {(i['name'],i['file'],i['guard']) for i in charge} == wanted,'all original wire gates')
    for item in charge:
        n.require(item['build']['exit'] == 0 and prior.designated_failure(item['name'],item['guard'],item['test']),'original wire control business assertion')
    prior.prior.validate_controls(evidence['owner_controls'])
    prior.prior.prior.validate_controls(evidence['egress_controls'])
    n.require(evidence['wire_accounting'] == prior.check_guests(evidence['guests']), 'all twelve complete guest boots plus independent accounting and oracle mutations')
    n.require(value['shared_tests'] == census.TOTAL and value['fresh_qemu_boots'] == 12 and value['selection_core'] is True
              and value['fair_queuing'] is False and value['service_uses_selection'] is False
              and value['host_network_configuration_changes'] is False and value['new_public_connections'] == 0, 'precise core-only boundary')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true'); parser.add_argument('--controls',action='store_true')
    parser.add_argument('--shared',action='store_true')
    parser.add_argument('--only',action='append',default=[])
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--qemu',type=Path); parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'SELECTION_RECEIPT_OK shared={census.TOTAL} controls={len(cases())}+31 boots=12 fair_queuing=false',flush=True); return
    n.require(sum([args.full,args.controls,args.shared]) == 1,'choose one concrete execution mode')
    n.require(not args.only or args.controls,'subsets only for development controls')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and not path.exists(),'new receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()),'development stays under target')
    if args.full: n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(),'existing QEMU/Zig')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,preserved = u.snapshot(),historical(),protected()
    dep,flags = prior.prior.prior.tcp6.p.dependency(False)
    evidence = dict(dependency=dep)
    if args.full or args.controls: evidence['controls'] = controls(flags,args.only)
    if args.full or args.shared:
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::','--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
    if args.full:
        evidence['charge_controls'] = prior.controls(flags,[])
        evidence['owner_controls'] = prior.prior.controls([])
        evidence['egress_controls'] = prior.prior.prior.controls(flags,[])
        evidence['guests'] = prior.prior.prior.tcp6.regressions(args.qemu,args.zig)+prior.prior.extra_guests(args.qemu,args.zig)
        evidence['wire_accounting'] = prior.check_guests(evidence['guests'])
    n.require(u.snapshot() == before and historical() == history and protected() == preserved,'frozen inputs throughout execution')
    value = dict(schema='elara.network-selection.v1',status='milestone_passed' if args.full else 'development_passed',
                 source=before,historical_receipts=history,protected=preserved,evidence=evidence,
                 shared_tests=census.TOTAL if args.full or args.shared else None,fresh_qemu_boots=12 if args.full else 0,
                 selection_core=True,fair_queuing=False,service_uses_selection=False,
                 host_network_configuration_changes=False,new_public_connections=0)
    if args.full: validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline=chr(10)) as f:
        json.dump(value,f,ensure_ascii=False,indent=2); f.write(chr(10)); f.flush(); os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value,'complete lossless JSON roundtrip')
    if args.full: validate(json.loads(path.read_text(encoding='utf-8')))
    print('SELECTION_ACCEPTANCE_OK',value['status'],str(path),flush=True)


if __name__ == '__main__': main()
