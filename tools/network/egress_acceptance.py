"""Read-only original-queue egress provenance; no per-socket charging claim."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import tcp6_acceptance as tcp6
import tcp6_ring3_acceptance as tcp6_ring3
import listener6_ring3_acceptance as listener6
import census

n, s, u, ROOT = tcp6.n, tcp6.s, tcp6.u, tcp6.ROOT
OUT = ROOT/'target/network-wire-attribution'
PREVIOUS = ROOT/'docs/network-listener6-ring3-acceptance-2026-12-02.json'
TEST = 'network::engine::egress::tests::'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result = dict(previous['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(result) == 26, 'twenty-six original receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in result.items()),
              'immutable historical receipt bytes')
    return result


def protected():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md','docs/network.md','src/network/engine.rs','src/network/mod.rs',
               'tools/network/census.py','tools/network/socket_acceptance.py'}
    entries = {p:h for p,h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'all original wire, queues, budgets, history, Runtime, ABI, SDK and hardware unchanged')
    # Even the two original module entrypoints may change only by one declaration.
    declarations = {'src/network/engine.rs':'mod egress;', 'src/network/mod.rs':'pub mod egress;'}
    for p,line in declarations.items():
        raw = (ROOT/p).read_bytes()
        addition = (line+'\n').encode()
        n.require(raw.count(addition) == 1, 'one explicit added module declaration')
        n.require(hashlib.sha256(raw.replace(addition,b'',1)).hexdigest() == previous['source']['entries'][p],
                  'existing production entrypoint preserved byte for byte: '+p)
    return dict(files=len(entries), entries=entries, declarations=declarations)


def cases():
    dual = 'dual_family_udp_same_port_has_exact_socket_generation_and_full_tuple'
    tcp = 'tcp_origin_includes_family_complete_tuple_and_fresh_transport_epoch'
    bypass = '''{ let _ = now; self.transmit_with(id, budget, |bytes| submit(egress, bytes)).map(|status| match status {
        TransmitStatus::Accepted => RecordedTransmit::Accepted(crate::network::TransmitTracking::Exempt(crate::network::TrackingExemption::NotIpv4)),
        TransmitStatus::Backpressured => RecordedTransmit::Backpressured,
        TransmitStatus::Rejected(error) => RecordedTransmit::Rejected(error),
    }) }'''
    return [
        ('udp-family','', 's.family == family','(s.family == family || true)',dual),
        ('udp-local-port','', 's.port == port','(s.port == port || true)',
         'control_and_unbound_transport_have_explicit_cost_paths_without_socket_guessing'),
        ('udp-generation','', 'generation: self.socket_generations[slot],',
         'generation: self.socket_generations[slot].saturating_sub(1),',dual),
        ('ipv6-peer-port','wire::NetworkPayload::Ipv6(bytes)', 'port: peer,','port: { let _ = peer; local },',dual),
        ('tcp-epoch','', 'epoch: i.tcp_epoch,','epoch: i.tcp_epoch.saturating_add(1),',tcp),
        ('active-tcp','', 'if i.tcp_active {','if i.tcp_active || true {',tcp),
        ('original-fragment','', 'wire::network_payload(i.config.link, original.as_bytes())?',
         'wire::network_payload(i.config.link, frame.as_bytes())?',
         'fragmented_udp_uses_original_tuple_even_when_last_piece_has_no_ports'),
        ('actual-wire-cost','', 'wire_bytes: frame.len,','wire_bytes: frame.len.saturating_sub(1),',dual),
        ('budget-before-peek','', 'let frame = self.transmit_head(id, budget)?;',
         'let frame = self.transmit_head(id, budget).or_else(|_| self.transmit_head(id, &Budget::new(100_000, 100_000, 1000)))?;',
         'exhausted_packet_or_wire_credit_prevents_metadata_handoff_and_charge'),
        ('original-recorded-history','',
         'self.transmit_recorded_with(id, budget, now, |bytes| submit(egress, bytes))',bypass,
         'full_recorded_history_prevents_origin_callback_without_consuming_queued_packet'),
    ]


def controls(flags, only):
    originals = {p.relative_to(s.core.SOURCE).as_posix():p.read_text(encoding='utf-8')
                 for p in s.core.SOURCE.rglob('*.rs')}
    chosen = [c for c in cases() if not only or c[0] in only]
    n.require(not only or set(only) == {c[0] for c in chosen}, 'exact selected controls')
    result = []
    file = 'engine/egress/mod.rs'
    for name,scope,old,new,suffix in chosen:
        sources = dict(originals)
        text = sources[file]
        at = text.index(scope) if scope else 0
        n.require(text[at:].count(old) == 1, 'unique provenance gate '+name)
        sources[file] = text[:at]+text[at:].replace(old,new,1)
        source = s.core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True,exist_ok=True)
        binary = output/'tests.exe'
        built = n.run(['rustc','--edition=2021','--test','--crate-name','elara_network',
                       '-D','warnings',*flags,'-','-o',binary],source=source,env=n.environment(),timeout=300)
        guard = TEST+suffix
        ran = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        n.require(guard in ran['output'] and 'assertion' in ran['output'] and '0 passed; 1 failed' in ran['output'],
                  'strict compilation then designated business assertion '+name)
        result.append(dict(name=name,file='src/network/'+file,guard=guard,build=built,test=ran,
                           mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    return result


def extra_guests(qemu, zig):
    result = []
    for kind,module in [('tcp6',tcp6_ring3),('listener6',listener6)]:
        output = OUT/('regression-'+kind)
        a = module.users(qemu,zig)
        binary,built = module.build(a,ROOT,output,'intx')
        guests = module.guests(a,binary,output,'intx')
        result.append(dict(kind=kind,build=built,guests=guests))
    return result


def validate_controls(items):
    wanted = {(name,'src/network/engine/egress/mod.rs',TEST+suffix) for name,scope,old,new,suffix in cases()}
    n.require(len(items) == len(wanted) and {(i['name'],i['file'],i['guard']) for i in items} == wanted,
              'all exact new provenance controls')
    for item in items:
        run = item['test']
        n.require(item['build']['exit'] == 0 and run['exit'] == 101 and item['guard'] in run['output']
                  and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'], 'designated compiled assertion')


def validate(value):
    n.require(value['schema'] == 'elara.egress-provenance.v1' and value['status'] == 'milestone_passed', 'formal core receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical()
              and value['protected'] == protected(), 'complete current freeze and original sources')
    evidence = value['evidence']
    shared = evidence['shared']
    census.validate(shared['test_identities'])
    names = re.findall(r'^test (\S+) \.\.\. ok$',shared['tests']['output'],re.M)
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names == shared['test_identities'] and set(names) == set(previous) | census.EGRESS_TESTS,
              'all original 719 identities plus exact ten provenance guards executed')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'], 'root Runtime/user regression')
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$',root['output'],re.M))
    n.require(root['exit'] == 0, 'root Network tests')
    validate_controls(evidence['controls'])
    prior = evidence['tcp6_controls']
    n.require(len(prior) == len(tcp6.cases()) and {i['name'] for i in prior} == {c[0] for c in tcp6.cases()}, 'original TCP6 guards rerun')
    for item in prior:
        n.require(item['build']['exit'] == 0 and item['test']['exit'] == 101 and 'assertion' in item['test']['output'], 'original designated assertions')
    n.require(tcp6.validate_guests(evidence['regressions']) == 8, 'eight prior protocol boots')
    groups = evidence['extra_regressions']
    n.require(len(groups) == 2 and {g['kind'] for g in groups} == {'tcp6','listener6'}, 'both original TCP6 scenarios')
    for group in groups:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0, 'strict original kernel builds')
        runs = s.qemu_runs(group['guests'])
        n.require(len(runs) == 2, 'new volume and retained-volume reboot')
        for index,run in enumerate(runs):
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out
                      and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in out, 'complete actual Ring3 regression')
            module = tcp6_ring3 if group['kind'] == 'tcp6' else listener6
            module.oracle.wire(out)
            module.oracle.controls(out)
            for at,arg in enumerate(run['command']):
                if arg == '-netdev': n.require(run['command'][at+1].startswith('hubport,'), 'private QEMU hub only')
                if arg in ['-net','-nic']: n.require(run['command'][at+1] == 'none', 'no implicit host networking')
    n.require(value['shared_tests'] == census.TOTAL and value['fresh_qemu_boots'] == 12
              and value['per_socket_charging'] is False and value['fair_queuing'] is False
              and value['host_network_configuration_changes'] is False and value['host_socket_operations'] == 0, 'precise core-only scope')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true')
    parser.add_argument('--controls',action='store_true')
    parser.add_argument('--only',action='append',default=[])
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--qemu',type=Path)
    parser.add_argument('--zig',type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'EGRESS_RECEIPT_OK shared={census.TOTAL} new_controls=10 old_controls=15 boots=12 per_socket_charging=false',flush=True)
        return
    n.require(not args.full or (not args.controls and not args.only), 'full cannot select subset')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new local receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development stays under target')
    if args.full: n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU/Zig required')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,preserved = u.snapshot(),historical(),protected()
    dep,flags = tcp6.p.dependency(False)
    evidence = dict(dependency=dep,controls=controls(flags,args.only))
    if args.full:
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                                         '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        evidence['tcp6_controls'] = tcp6.controls(flags,[])
        evidence['regressions'] = tcp6.regressions(args.qemu,args.zig)
        evidence['extra_regressions'] = extra_guests(args.qemu,args.zig)
    n.require(u.snapshot() == before and historical() == history and protected() == preserved, 'frozen inputs throughout execution')
    value = dict(schema='elara.egress-provenance.v1',status='milestone_passed' if args.full else 'development_passed',
                 source=before,historical_receipts=history,protected=preserved,evidence=evidence,
                 shared_tests=census.TOTAL if args.full else None,fresh_qemu_boots=12 if args.full else 0,
                 per_socket_charging=False,fair_queuing=False,host_network_configuration_changes=False,host_socket_operations=0)
    if args.full: validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(value,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'lossless JSON roundtrip')
    if args.full: validate(json.loads(path.read_text(encoding='utf-8')))
    print('EGRESS_ACCEPTANCE_OK',value['status'],str(path),flush=True)


if __name__ == '__main__':
    main()
