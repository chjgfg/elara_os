"""Static TCP6 original-core acceptance; QEMU regression uses private hubport only."""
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
import tcp6_wire
import udp6_ring3_acceptance as udp6
import census

n, s, u, ROOT = p.n, p.s, p.u, p.ROOT
OUT = ROOT/'target/network-tcp6'
PREVIOUS = ROOT/'docs/network-udp6-ring3-acceptance-2026-12-02.json'
TEST = 'network::tcp::ipv6::tests::'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result = dict(previous['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(result) == 20, 'twenty immutable historical receipts')
    n.require(all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest() == h for f, h in result.items()), 'historical original bytes')
    return result


def cases():
    malformed = 'tcp6_corrupt_checksum_header_ports_and_source_never_enter_receive_queue'
    pooled = 'tcp6_original_pool_dual_family_streams_release_rearm_and_preserve_buffers'
    quiet = 'tcp6_ethernet_nd_real_stream_half_close_quiescence_and_reclaim'
    purge = 'tcp6_retirement_purges_staged_core_tx_and_rx_but_keeps_ipv4_sibling'
    return [
        ('tcp6-checksum', 'ipv6/wire.rs', '', 'if transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 {', 'if transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 && false {', malformed),
        ('tcp6-zero-port', 'ipv6/wire.rs', '', 'if packet.src_port() == 0 || packet.dst_port() == 0 {', 'if (packet.src_port() == 0 || packet.dst_port() == 0) && false {', malformed),
        ('tcp6-local-source', 'engine/ipv6_tcp/mod.rs', '', 'ip.source != self.ipv6_source(at)?', '(ip.source != self.ipv6_source(at)? && false)', 'tcp6_forged_source_mtu_and_stale_lease_fail_before_nd_or_queue_commit'),
        ('tcp6-ingress-full', 'engine/ipv6.rs', '', '.map_err(|_| Error::ReceiveFull)?;\n            return Ok(Receive::Tcp);', '.or(Ok::<(), Error>(()))?;\n            return Ok(Receive::Tcp);', 'tcp6_and_tcp4_compete_for_same_four_ingress_slots_in_fifo_order'),
        ('tcp6-passive-family', 'tcp/ipv6/mod.rs', 'pub fn listen6_reserved(', '|| entry.family != AddressFamily::Ipv6', '|| (entry.family != AddressFamily::Ipv6 && false)', pooled),
        ('tcp4-passive-family', 'tcp/mod.rs', 'pub fn listen_reserved(', '|| entry.family != AddressFamily::Ipv4', '|| (entry.family != AddressFamily::Ipv4 && false)', 'tcp6_reserved_failure_keeps_buffers_identity_port_and_passive_family'),
        ('tcp6-connect-family', 'tcp/ipv6/mod.rs', 'pub fn reconnect6(', 'port, false, AddressFamily::Ipv6', 'port, false, AddressFamily::Ipv4', pooled),
        ('tcp6-listen-family', 'tcp/ipv6/mod.rs', 'pub fn listen6_reserved(', 'port, true, AddressFamily::Ipv6', 'port, true, AddressFamily::Ipv4', pooled),
        ('tcp6-address-rollback', 'tcp/ipv6/mod.rs', '', 'addresses.retain(|cidr| cidr.address() != address);', 'addresses.retain(|cidr| cidr.address() != address || true);', 'tcp6_route_capacity_failure_rolls_back_address_port_identity_and_buffers'),
        ('tcp6-staged-quiescence', 'tcp/quiescence/mod.rs', '', 'if staged || network.tcp_flow_pending', 'if (staged && false) || network.tcp_flow_pending', quiet),
        ('tcp6-core-tx-quiescence', 'engine.rs', 'pub(crate) fn tcp_flow_pending(', 'let tx = i.transmit.iter().any(', 'let tx = false && i.transmit.iter().any(', quiet),
        ('tcp6-core-rx-quiescence', 'engine.rs', 'pub(crate) fn tcp_flow_pending(', 'let rx = i.tcp_receive.iter().any(', 'let rx = false && i.tcp_receive.iter().any(', quiet),
        ('tcp6-staged-retirement', 'tcp/mod.rs', 'fn purge_staged(', 'if !remove {', 'if !remove || true {', purge),
        ('tcp6-core-tx-retirement', 'engine.rs', 'pub(crate) fn tcp_purge(', 'if remove {', 'if remove && false {', purge),
        ('tcp6-core-rx-retirement', 'engine.rs', 'pub(crate) fn tcp_purge(', 'if !remove {', 'if !remove || true {', purge),
    ]


def mutation(text, scope, old, new):
    start, end = 0, len(text)
    if scope:
        n.require(text.count(scope) == 1, 'exact method scope')
        start = text.index(scope)
        following = re.search(r'\n    (?:pub(?:\([^)]*\))? )?fn ', text[start+len(scope):])
        if following:
            end = start+len(scope)+following.start()
    span = text[start:end]
    n.require(span.count(old) == 1, 'unique scoped authority: '+old)
    return text[:start]+span.replace(old, new, 1)+text[end:]


def controls(flags, only):
    originals = {file.relative_to(s.core.SOURCE).as_posix():file.read_text(encoding='utf-8')
                 for file in s.core.SOURCE.rglob('*.rs')}
    chosen = [case for case in cases() if not only or case[0] in only]
    n.require(not only or set(only) == {c[0] for c in chosen}, 'all requested controls exist')
    result = []
    for name, file, scope, old, new, suffix in chosen:
        sources = dict(originals)
        sources[file] = mutation(sources[file], scope, old, new)
        source = s.core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        binary = output/'tests.exe'
        build = n.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_network', '-D', 'warnings',
                       *flags, '-', '-o', binary], source=source, env=n.environment(), timeout=300)
        guard = TEST+suffix
        run = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment(), timeout=30)
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'strictly compiled designated TCP6 business assertion: '+name)
        result.append({'name':name, 'file':'src/network/'+file, 'guard':guard, 'build':build, 'test':run,
                       'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    return result


def wire(flags):
    library, binary = OUT/'libelara_network.rlib', OUT/'tcp6-stream.exe'
    compiled = n.run(['rustc', '--edition=2021', '--crate-name', 'elara_network', '--crate-type', 'lib',
                      '-D', 'warnings', *flags, ROOT/'src/network/standalone.rs', '-o', library], env=n.environment(), timeout=300)
    built = n.run(['rustc', '--edition=2021', '-D', 'warnings', *flags, '--extern', 'elara_network='+str(library),
                   ROOT/'src/network/tcp/ipv6/harness.rs', '-o', binary], env=n.environment(), timeout=300)
    run = n.run([binary], env=n.environment(), timeout=30)
    return {'library':compiled, 'build':built, 'run':run, 'wire':tcp6_wire.oracle(run['output']),
            'oracle_controls':tcp6_wire.controls(run['output'])}


def regressions(qemu, zig):
    import listener_acceptance as listener
    result = []
    for kind, mode in [('udp4','intx'), ('tcp4','msix'), ('listener4','intx'), ('udp6','msix')]:
        output = OUT/('regression-'+kind)
        if kind == 'udp6':
            a = udp6.users(qemu,zig)
            binary, build = udp6.build(a,ROOT,output,mode)
            guests = udp6.guests(a,binary,output,mode)
        else:
            a = s.users(qemu,zig)
            binary, build = s.build(a,ROOT,output,mode,tcp=kind=='tcp4',listener=kind=='listener4')
            run = s.guests if kind=='udp4' else s.tcp_guests if kind=='tcp4' else listener.guests
            guests = run(a,binary,output,mode)
        result.append({'kind':kind, 'build':build, 'guests':guests})
    return result


def validate_guests(groups):
    import listener_acceptance as listener
    n.require(len(groups) == 4 and {g['kind'] for g in groups} == {'udp4','tcp4','listener4','udp6'}, 'four exact regression scenarios')
    total = 0
    for group in groups:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0, 'strict same-source kernel build and Clippy')
        runs = s.qemu_runs(group['guests'])
        n.require(len(runs) == 2, 'each regression has a fresh and retained-volume reboot')
        for index, run in enumerate(runs):
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in run['stdout'] and
                      ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in run['stdout'], 'complete actual regression boot')
            command = run['command']
            for at, arg in enumerate(command):
                if arg == '-netdev':
                    n.require(command[at+1].startswith('hubport,'), 'private QEMU hub only')
                if arg in ['-nic','-net']:
                    n.require(command[at+1] == 'none', 'no implicit host network')
            out = run['stdout']
            if group['kind'] == 'udp6':
                udp6.wire(out)
                udp6.wire_controls(out)
            elif group['kind'] == 'udp4':
                s.wire(out)
            elif group['kind'] == 'tcp4':
                s.tcp_wire(out)
            else:
                listener.wire(out)
            total += 1
    return total


def validate(value, *, current=True):
    n.require(value['schema'] == 'elara.tcp6-core.v1' and value['status'] == 'milestone_passed', 'formal original-core TCP6 receipt')
    if current:
        n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical(), 'complete current source and twenty unchanged historical receipts')
    evidence = value['evidence']
    shared = evidence['shared']
    census.validate(shared['test_identities'])
    names = re.findall(r'^test (\S+) \.\.\. ok$', shared['tests']['output'], re.M)
    n.require(names == shared['test_identities'] and shared['tests']['exit'] == 0, 'every exact shared identity actually passed once')
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(set(names) == set(previous) | census.TCP6_TESTS, 'all original 660 identities retained with fifteen explicit additions')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    for run in shared['roots']:
        n.require(run['exit'] == 0 and '0 failed; 0 ignored' in run['output'], 'complete root-library Runtime regression')
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$', root['output'], re.M))
    n.require(root['exit'] == 0, 'complete production root-library Network regression')
    items = evidence['controls']
    n.require(len(items) == len(cases()) and {(c['name'],c['file'],c['guard']) for c in items} ==
              {(name,'src/network/'+file,TEST+suffix) for name,file,scope,old,new,suffix in cases()}, 'all exact designated authority controls')
    for item in items:
        run = item['test']
        n.require(item['build']['exit'] == 0 and run['exit'] == 101 and item['guard'] in run['output'] and
                  'assertion' in run['output'] and '0 passed; 1 failed' in run['output'], 'control must compile strictly and hit its named assertion')
    wire_result = evidence['wire']
    n.require(all(wire_result[key]['exit'] == 0 for key in ['library','build','run']), 'public-API executable actually ran')
    n.require(wire_result['wire'] == tcp6_wire.oracle(wire_result['run']['output']) and
              wire_result['oracle_controls'] == tcp6_wire.controls(wire_result['run']['output']), 'independent checksum, stream sequence, FIN ACK and oracle controls')
    n.require(validate_guests(evidence['regressions']) == value['fresh_qemu_boots'] == 8, 'eight fresh same-source regression boots')
    n.require(value['shared_tests'] == census.TOTAL and shared['test_groups'] == census.GROUPS and
              value['host_network_configuration_changes'] is False and value['host_socket_operations'] == 0, 'current summary and host-network boundary')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--only', action='append', default=[])
    parser.add_argument('--receipt', type=Path, default=OUT/'development.json')
    parser.add_argument('--verify-receipt', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--zig', type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'TCP6_RECEIPT_OK shared={census.TOTAL} controls={len(cases())} new_tests=15 regression_boots=8 tcp6_ring3=false', flush=True)
        return
    n.require(not args.full or (not args.controls and not args.only), 'full never selects a subset')
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and (not args.full or not path.exists()), 'new local formal receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development evidence only in target')
    if args.full:
        n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig required')
    OUT.mkdir(parents=True, exist_ok=True)
    before, history = u.snapshot(), historical()
    dependency, flags = p.dependency(False)
    n.require('proto-ipv6' in dependency['protocol']['features'], 'same pinned dual-family no-allocation protocol dependency')
    evidence = {'dependency':dependency}
    if args.controls:
        evidence['controls'] = controls(flags,args.only)
    else:
        evidence['wire'] = wire(flags)
        if args.full:
            evidence['shared'] = s.policy(flags)
            evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                '--target-dir','target/network-cargo','--','--test-threads=1'], env=n.environment(), timeout=300)
            evidence['controls'] = controls(flags,[])
            evidence['regressions'] = regressions(args.qemu,args.zig)
    n.require(u.snapshot() == before and historical() == history, 'frozen complete source during acceptance')
    value = {'schema':'elara.tcp6-core.v1','status':'milestone_passed' if args.full else 'development_passed',
             'source':before,'historical_receipts':history,'evidence':evidence,
             'shared_tests':census.TOTAL if args.full else None,'fresh_qemu_boots':8 if args.full else 0,
             'host_network_configuration_changes':False,'host_socket_operations':0,
             'scope':'static TCP6 through original dual-family TCP Service, original four pooled byte buffers and shared Ethernet ND/filter/queue gates',
             'not_verified':['TCP6 Runtime grants/syscall49/SDK/Ring3','IPv6 shared listener backlog',
                             'IPv6 public Internet/RA/SLAAC/full NUD/extensions','TLS/DNSSEC/NSS',
                             'remaining network coverage matrix and full userspace NET']}
    if args.full:
        validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if args.full else 'w',encoding='utf-8',newline='\n') as output:
        output.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value,'complete evidence JSON roundtrip')
    print(f'TCP6_ACCEPTANCE_OK status={value["status"]} shared={value["shared_tests"]} controls={len(evidence.get("controls",[]))} regression_boots={value["fresh_qemu_boots"]} tcp6_ring3=false',flush=True)


if __name__ == '__main__':
    main()
