"""IPv6 shared listener core on original buffers; no host network operations."""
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
import tcp6_ring3_acceptance as ring3
import census

n, s, u, ROOT = tcp6.n, tcp6.s, tcp6.u, tcp6.ROOT
OUT = ROOT/'target/network-listener6'
PREVIOUS = ROOT/'docs/network-tcp6-ring3-acceptance-2026-12-02.json'
TEST = 'network::tcp::channels::listeners::ipv6_tests::'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    history = dict(previous['historical_receipts'])
    history[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(history) == 23, 'twenty-three previous receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in history.items()), 'immutable history bytes')
    return history


def protected():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md', 'docs/network.md', 'src/network/tcp/mod.rs',
               'src/network/tcp/ipv6/mod.rs', 'src/network/tcp/channels/mod.rs',
               'src/network/tcp/channels/listeners/mod.rs',
               'tools/network/census.py', 'tools/network/socket_acceptance.py'}
    entries = {p:h for p,h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p,h in entries.items()),
              'all unrelated production source, Runtime, user ABI, SDK and Ring3 unchanged')
    return {'unchanged_files':len(entries), 'entries':entries}


def cases():
    listener = 'tcp/channels/listeners/mod.rs'
    atomic = 'tcp6_listener_preflight_stale_tokens_and_shared_port_history_are_atomic'
    fifo = 'tcp6_listener_fifo_follows_wire_completion_and_close_preserves_binary_streams'
    return [
        ('family-before-dequeue', listener, '', 'if description.family != family {',
         'if description.family != family && false {',
         'tcp6_listener_wrong_family_keeps_pending_and_ready_connections_untouched'),
        ('completion-fifo', listener, '', '.min_by_key(|(sequence, _, _)| *sequence)',
         '.max_by_key(|(sequence, _, _)| *sequence)', fifo),
        ('backlog-bound', listener, '', 'if !(1..=CONNECTIONS).contains(&backlog) {',
         'if !(1..=CONNECTIONS).contains(&backlog) && false {', atomic),
        ('capacity-preflight', listener, '', 'if free < backlog {', 'if free < backlog && false {', atomic),
        ('accepted-ownership', listener, '', 'self.slots[channel.0.slot] = Slot::Active(channel.0);',
         'let owner = self.listeners[at].as_ref().expect("listener").id; self.slots[channel.0.slot] = Slot::Pending { id: channel.0, owner, queued: true };', fifo),
        ('reset-prunes-only-peer', listener, '', 'if item.0 != id {', 'if item.0 == id {',
         'tcp6_listener_reset_prunes_only_aborted_peer_and_rearms_original_buffers'),
        ('shared-port-history', 'tcp/ipv6/mod.rs', 'pub fn listen6_reserved(',
         '|| entry.shared', '|| (entry.shared && false)', atomic),
        ('listener-generation', listener, '', '.filter(|l| l.id == id)',
         '.filter(|l| l.id == id || true)', atomic),
    ]


def controls(flags, only):
    originals = {p.relative_to(s.core.SOURCE).as_posix():p.read_text(encoding='utf-8')
                 for p in s.core.SOURCE.rglob('*.rs')}
    selected = [case for case in cases() if not only or case[0] in only]
    n.require(not only or set(only) == {case[0] for case in selected}, 'exact selected controls')
    result = []
    for name, file, scope, old, new, suffix in selected:
        sources = dict(originals)
        sources[file] = tcp6.mutation(sources[file], scope, old, new)
        source = s.core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        binary = output/'tests.exe'
        built = n.run(['rustc','--edition=2021','--test','--crate-name','elara_network',
                       '-D','warnings',*flags,'-','-o',binary], source=source, env=n.environment(), timeout=300)
        guard = TEST+suffix
        run = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'strictly compiled designated listener assertion: '+name)
        result.append({'name':name,'file':'src/network/'+file,'guard':guard,'build':built,'test':run,
                       'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    return result


def regression(qemu, zig):
    # Existing real TCP6 Ring3 is regression evidence, not a new listener6 ABI.
    a = ring3.users(qemu, zig)
    output = OUT/'tcp6-ring3-regression'
    binary, built = ring3.build(a, ROOT, output, 'intx')
    guests = ring3.guests(a, binary, output, 'intx')
    return {'build':built,'guests':guests}


def validate_controls(items):
    expected = {(name,'src/network/'+file,TEST+suffix) for name,file,scope,old,new,suffix in cases()}
    n.require(len(items) == len(cases()) and {(i['name'],i['file'],i['guard']) for i in items} == expected,
              'all exact new authority controls')
    for item in items:
        run = item['test']
        n.require(item['build']['exit'] == 0 and run['exit'] == 101 and item['guard'] in run['output']
                  and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'], 'designated compiled assertion')


def validate(value):
    n.require(value['schema'] == 'elara.listener6-core.v1' and value['status'] == 'milestone_passed', 'formal IPv6 listener core receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical()
              and value['protected'] == protected(), 'complete current freeze and unchanged unrelated files')
    evidence = value['evidence']
    shared = evidence['shared']
    census.validate(shared['test_identities'])
    names = re.findall(r'^test (\S+) \.\.\. ok$',shared['tests']['output'],re.M)
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names == shared['test_identities'] and set(names) == set(previous) | census.LISTENER6_CORE_TESTS,
              'every previous identity plus exact new listener tests passed once')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests','tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'], 'root-library Runtime regression')
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$',root['output'],re.M))
    n.require(root['exit'] == 0, 'production root Network tests')
    validate_controls(evidence['controls'])
    old = evidence['tcp6_controls']
    n.require(len(old) == len(tcp6.cases()) and {i['name'] for i in old} == {c[0] for c in tcp6.cases()},
              'all prior TCP6 core controls rerun')
    for item in old:
        n.require(item['build']['exit'] == 0 and item['test']['exit'] == 101 and 'assertion' in item['test']['output'],
                  'prior TCP6 control strictly compiled and failed at assertion')
    wire = evidence['tcp6_wire']
    n.require(all(wire[key]['exit'] == 0 for key in ['library','build','run']) and
              wire['wire'] == tcp6.tcp6_wire.oracle(wire['run']['output']) and
              wire['oracle_controls'] == tcp6.tcp6_wire.controls(wire['run']['output']), 'independent original TCP6 wire regression')
    n.require(tcp6.validate_guests(evidence['regressions']) == 8, 'eight existing UDP4/TCP4/listener4/UDP6 regression boots')
    guest = evidence['tcp6_ring3']
    n.require(guest['build']['build']['exit_code'] == guest['build']['clippy']['exit_code'] == 0, 'strict TCP6 Ring3 regression build')
    runs = s.qemu_runs(guest['guests'])
    n.require(len(runs) == 2, 'fresh and retained-volume TCP6 Ring3 boots')
    for at, run in enumerate(runs):
        n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in run['stdout'] and
                  ('DATA_CREATED' if at == 0 else 'DATA_RETAINED') in run['stdout'], 'complete TCP6 Ring3 regression')
        ring3.oracle.wire(run['stdout'])
        ring3.oracle.controls(run['stdout'])
        for i,arg in enumerate(run['command']):
            if arg == '-netdev':
                n.require(run['command'][i+1].startswith('hubport,'), 'private QEMU hub only')
            if arg in ['-net','-nic']:
                n.require(run['command'][i+1] == 'none', 'no implicit host networking')
    n.require(value['shared_tests'] == census.TOTAL and value['fresh_qemu_boots'] == 10 and
              value['listener6_ring3'] is False and value['host_network_configuration_changes'] is False and
              value['host_socket_operations'] == 0, 'precise core-only and host-network boundary')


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
        print(f'LISTENER6_CORE_RECEIPT_OK shared={census.TOTAL} new_controls={len(cases())} old_controls={len(tcp6.cases())} boots=10 listener6_ring3=false',flush=True)
        return
    n.require(not args.full or (not args.controls and not args.only), 'full cannot select subset')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and (not args.full or not path.exists()), 'new local formal receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development only under target')
    if args.full:
        n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig required')
    OUT.mkdir(parents=True,exist_ok=True)
    before, history, preserved = u.snapshot(), historical(), protected()
    dep, flags = tcp6.p.dependency(False)
    evidence = {'dependency':dep,'controls':controls(flags,args.only)}
    if args.full:
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
            '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        evidence['tcp6_controls'] = tcp6.controls(flags,[])
        evidence['tcp6_wire'] = tcp6.wire(flags)
        evidence['regressions'] = tcp6.regressions(args.qemu,args.zig)
        evidence['tcp6_ring3'] = regression(args.qemu,args.zig)
    n.require(u.snapshot() == before and historical() == history and protected() == preserved, 'source freeze throughout acceptance')
    value = {'schema':'elara.listener6-core.v1','status':'milestone_passed' if args.full else 'development_passed',
             'source':before,'historical_receipts':history,'protected':preserved,'evidence':evidence,
             'shared_tests':census.TOTAL if args.full else None,'fresh_qemu_boots':10 if args.full else 0,
             'listener6_ring3':False,'host_network_configuration_changes':False,'host_socket_operations':0,
             'scope':'IPv6 shared listener core reusing original four buffers, port history, completion FIFO and stream generations',
             'not_verified':['IPv6 listener Runtime/user ABI/SDK/Ring3','IPv6 public Internet/RA/full NUD',
                             'per-socket wire scheduling/multiqueue/SMP','remaining coverage matrix and complete userspace NET']}
    if args.full:
        validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if args.full else 'w',encoding='utf-8',newline='\n') as f:
        f.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n'); f.flush(); os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value,'JSON roundtrip')
    print(f'LISTENER6_CORE_OK status={value["status"]} new_controls={len(evidence["controls"])} shared={value["shared_tests"]} boots={value["fresh_qemu_boots"]}',flush=True)


if __name__ == '__main__':
    main()
