"""TCP6 original Runtime/syscall49/SDK acceptance; no host network operations."""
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
import tcp6_acceptance as core
import census

n, s, u, ROOT = p.n, p.s, p.u, p.ROOT
OUT = ROOT/'target/network-tcp6-runtime'
PREVIOUS = ROOT/'docs/network-tcp6-core-acceptance-2026-12-02.json'
NET = 'network_runtime::tests::socket_tests::tcp6_tests::'
USER = 'user_runtime::tests::service_tests::socket_tests::tcp6_tests::'


def cases():
    backend = 'src/network_runtime/sockets/tcp6/mod.rs'
    abi = 'src/user_runtime/sockets/mod.rs'
    decoder = 'src/user_runtime/sockets/udp6/mod.rs'
    policy = NET+'tcp6_policy_validates_canonical_prefix_ports_rights_and_default_deny'
    direction = NET+'tcp6_grants_reject_unicast_prefix_and_direction_violations_independently'
    address = USER+'tcp6_open_decodes_all_address_bits_passive_tuple_rights_cloexec_and_stream_kind'
    malformed = USER+'tcp6_malformed_connect_passive_and_reserved_words_fail_before_backend_or_charge'
    # scope limits a mutation to one method when two original gates look alike.
    return [
        ('canonical-prefix', 'src/network_runtime/sockets/udp6/mod.rs', '', 'network.bits() & !Ipv6::mask(prefix) != 0', 'network.bits() & !Ipv6::mask(prefix) != 0 && false', policy),
        ('local-port', backend, '', '(self.local[0]..=self.local[1]).contains(&request.local_port)', '((self.local[0]..=self.local[1]).contains(&request.local_port) || true)', policy),
        ('remote-port', backend, '', '(self.remote[0]..=self.remote[1]).contains(&peer.port)', '((self.remote[0]..=self.remote[1]).contains(&peer.port) || true)', policy),
        ('ipv6-prefix', backend, '', '(network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0', '((network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0 || true)', direction),
        ('unicast-peer', backend, '', '(address == Ipv6::LOOPBACK || address.unicast())', '(address == Ipv6::LOOPBACK || address.unicast() || true)', direction),
        ('read-grant', backend, '', '&& (!request.read || self.read)', '&& (!request.read || self.read || true)', direction),
        ('write-grant', backend, '', '&& (!request.write || self.write)', '&& (!request.write || self.write || true)', direction),
        ('separate-family-slot', 'src/network_runtime/sockets/policy_set/mod.rs', '', 'Protocol::Tcp6 => 3,', 'Protocol::Tcp6 => 2,', NET+'tcp6_four_protocol_grants_keep_every_order_and_bound_without_extra_pools'),
        ('quadruple-duplicate', 'src/network_runtime/sockets/policy_set/mod.rs', '', 'if fourth.protocol == first.protocol\n            || fourth.protocol == second.protocol\n            || fourth.protocol == third.protocol', 'if (fourth.protocol == first.protocol\n            || fourth.protocol == second.protocol\n            || fourth.protocol == third.protocol) && false', NET+'tcp6_four_protocol_grants_keep_every_order_and_bound_without_extra_pools'),
        ('background-peer-gate', 'src/network_runtime/sockets/mod.rs', 'pub fn poll_tcp(', 'match self.stream_peer_access(description)? {', 'match TcpAccess::Allowed {', NET+'tcp6_poll_rejects_unauthorized_passive_peer_and_keeps_reference_tombstone'),
        ('synchronous-peer-gate', 'src/network_runtime/sockets/mod.rs', 'fn tcp_ready(', 'match self.stream_peer_access(description)? {', 'match TcpAccess::Allowed {', NET+'tcp6_synchronous_io_checks_passive_peer_before_background_authorization'),
        ('address-high-order', decoder, '', 'word(header, 2).to_be_bytes()', 'word(header, 2).to_le_bytes()', address),
        ('address-low-order', decoder, '', 'word(header, 3).to_be_bytes()', 'word(header, 3).to_le_bytes()', address),
        ('peer-port-word', decoder, '', 'port: word(header, 6) as u16,', 'port: word(header, 1) as u16,', address),
        ('active-passive-mode', 'src/user_runtime/sockets/tcp6/mod.rs', '', 'word(header, 0) == 6', 'word(header, 0) == 7', address),
        ('reserved-word7', abi, '', '|| word(&header, 7) != 0', '|| (word(&header, 7) != 0 && false)', malformed),
        ('legacy-reserved-word6', abi, '', 'matches!(word(&header, 0), 4..=6 | 8)', 'matches!(word(&header, 0), 1..=6 | 8)', malformed),
        ('active-peer-range', abi, '', '6 if (1..=65535).contains(&word(header, 6)) => None,', '6 => None,', malformed),
        ('passive-zero-address', abi, '', '7 if word(header, 2) == 0 && word(header, 3) == 0 => None,', '7 => None,', malformed),
        ('stream-handle-kind', abi, '', 'if matches!(protocol, 1 | 5) {', 'if matches!(protocol, 1 | 5 | 6) {', address),
        ('original-clock', abi, '', 'r.io.admit(p.task, count.max(1) as u64, r.now())', 'r.io.admit(p.task, count.max(1) as u64, r.now().saturating_add(1))', USER+'tcp6_original_task_budget_wait_is_free_and_failure_retains_full_reservation'),
        ('user-write-permission', abi, '', 'let access = if input { Access::Write } else { Access::Read };', 'let access = Access::Read;', USER+'tcp6_direction_usercopy_and_half_close_rights_reuse_original_stream_gates'),
        ('release-user-pins', abi, '', 'for page in [first, last].into_iter().take(pinned) {', 'for page in [first, last].into_iter().take(0) {', USER+'tcp6_blocking_network_wait_revalidates_on_wake_without_retaining_user_pins'),
        ('exact-provider', 'src/user_runtime/program.rs', '', '.is_some_and(|key| Some(key) != network_key)', '.is_some_and(|key| Some(key) != network_key && false)', USER+'tcp6_wrong_provider_cannot_transfer_or_partially_release_file_and_socket'),
        ('network-retain', 'src/user_runtime/program.rs', '', 'io.sockets().ok_or(Errno::Permission)?.retain(handle.object)', 'io.sockets().ok_or(Errno::Permission).map(|_| ())', USER+'tcp6_fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects'),
        ('exec-cloexec', 'src/user_runtime/exec.rs', '', 'if h.is_some_and(|h| h.cloexec) {', 'if h.is_some_and(|h| h.cloexec) && false {', USER+'tcp6_exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references'),
    ]


def controls(flags, only):
    selected = [item for item in cases() if not only or item[0] in only]
    n.require(not only or set(only) == {c[0] for c in selected}, 'all selected controls exist')
    result = []
    for name, file, scope, old, new, guard in selected:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        path = root/file
        mutated = core.mutation(path.read_text(encoding='utf-8'), scope, old, new)
        path.write_text(mutated, encoding='utf-8')
        binary = output/'tests.exe'
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                       root/'src/network_runtime/harness.rs', '-o', binary], env=n.environment(), timeout=300)
        run = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment(), timeout=30)
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'strictly compiled designated TCP6 Runtime business assertion: '+name)
        result.append({'name':name, 'file':file, 'guard':guard, 'build':build, 'test':run,
                       'mutated_file_sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    return result


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result = dict(previous['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(result) == 21, 'twenty-one immutable historical receipts')
    n.require(all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest for name,digest in result.items()), 'historical receipts retain exact bytes')
    return result


def unchanged_core():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    expected = {name:digest for name,digest in previous['source']['entries'].items() if name.startswith('src/network/')}
    actual = {path.relative_to(ROOT).as_posix():hashlib.sha256(path.read_bytes()).hexdigest()
              for path in (ROOT/'src/network').rglob('*') if path.is_file() and path.suffix in ['.rs','.S','.ld','.toml','.lock']}
    n.require(actual == expected, 'all original TCP6 core files retain accepted bytes')
    return {'files':len(actual), 'entries':actual, 'historical_controls':15, 'historical_controls_rerun':False}


def sdk(zig):
    n.require(zig.is_file(), 'provide an existing Zig compiler')
    source = OUT/'sdk-probe.c'
    source.write_text('''#include "elara.h"
el_i64 tcp6_sdk_probe(const unsigned char address[16],void *out,const void *in) {
    el_i64 h=el_tcp6_connect(53000,address,80,EL_READ|EL_WRITE,1);
    el_i64 listener=el_tcp6_listen(80,EL_READ,0);
    if(h<0)return h;
    if(listener<0)return listener;
    el_i64 sent=el_tcp_send((el_u64)h,in,32,0);
    el_i64 received=el_tcp_receive((el_u64)h,out,32,1);
    el_i64 shutdown=el_tcp_shutdown_write((el_u64)h);
    el_i64 quiet=el_tcp_quiescence((el_u64)h);
    el_i64 closed=el_close((el_u64)h);
    el_i64 passive_closed=el_close((el_u64)listener);
    return sent<0?sent:received<0?received:shutdown<0?shutdown:quiet<0?quiet:closed<0?closed:passive_closed;
}
''', encoding='utf-8')
    binary = OUT/'sdk-probe.o'
    environment = n.environment()
    environment.update(ZIG_LOCAL_CACHE_DIR=str(OUT/'zig-local'), ZIG_GLOBAL_CACHE_DIR=str(OUT/'zig-global'))
    build = n.run([zig, 'cc', '-std=c11', '-target', 'x86_64-linux-musl', '-ffreestanding', '-nostdlib',
                   '-Wall', '-Wextra', '-Werror', '-mno-red-zone', '-fno-stack-protector',
                   '-I', ROOT/'src/user_runtime/sdk', '-c', source, '-o', binary], env=environment, timeout=180)
    n.require(binary.read_bytes()[:7] == b'\x7fELF\x02\x01\x01', 'real freestanding ELF64 SDK object')
    return {'build':build, 'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
            'object_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
            'compiler_sha256':hashlib.sha256(zig.read_bytes()).hexdigest(), 'execution':'compile_only'}


def validate(value):
    n.require(value['schema']=='elara.tcp6-runtime.v1' and value['status']=='milestone_passed', 'formal TCP6 Runtime milestone')
    n.require(value['source']==u.snapshot() and value['historical_receipts']==historical(), 'exact current source and immutable receipts')
    n.require(value['unchanged_core']==unchanged_core(), 'accepted original TCP6 core bytes')
    evidence = value['evidence']
    shared = evidence['shared']
    actual = re.findall(r'^test (\S+) \.\.\. ok$', shared['tests']['output'], re.M)
    census.validate(actual)
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(actual==shared['test_identities'] and shared['tests']['exit']==0 and
              set(actual)==set(previous)|census.TCP6_RUNTIME_TESTS, '675 old identities retained and twenty explicit additions actually pass once')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests']:
        n.require(shared[key]['exit']==0, 'successful shared '+key)
    n.require(len(shared['roots'])==2, 'two original root-library Runtime suites')
    for result,prefix in zip(shared['roots'], ['network_runtime::','user_runtime::'], strict=True):
        names = re.findall(r'^test (\S+) \.\.\. ok$',result['output'],re.M)
        wanted = {name for name in actual if name.startswith(prefix)}
        if prefix=='user_runtime::':
            host = ROOT/'src/user_runtime/host_tests.rs'
            frozen = json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
            n.require(hashlib.sha256(host.read_bytes()).hexdigest()==frozen['source']['entries'][host.relative_to(ROOT).as_posix()], 'unchanged host-only fixture')
            wanted |= {'user_runtime::tests::service_tests::host_tests::'+name for name in re.findall(r'#\[test\]\s+fn (\w+)\(',host.read_text(encoding='utf-8'))}
        n.require(result['exit']==0 and len(names)==len(set(names)) and set(names)==wanted, 'exact production root identities: '+prefix)
    root = evidence['root_network']
    census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$',root['output'],re.M))
    n.require(root['exit']==0, 'successful original root-library Network suite')
    expected = {(name,file,guard) for name,file,_,_,_,guard in cases()}
    items = evidence['controls']
    n.require(len(items)==len(expected) and {(i['name'],i['file'],i['guard']) for i in items}==expected, 'all exact authority controls')
    for item in items:
        run = item['test']
        n.require(item['build']['exit']==0 and run['exit']==101 and item['guard'] in run['output'] and
                  'assertion' in run['output'] and '0 passed; 1 failed' in run['output'], 'compiled designated business assertion')
    n.require(evidence['sdk']['build']['exit']==0 and evidence['sdk']['execution']=='compile_only', 'strict freestanding SDK build')
    n.require(value['shared_tests']==census.TOTAL and shared['test_groups']==census.GROUPS, 'declared exact census')
    n.require(value['fresh_qemu_boots']==value['host_socket_operations']==0 and value['host_network_configuration_changes'] is False, 'no Ring3/public or host configuration claims')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--only', action='append', default=[])
    parser.add_argument('--receipt', type=Path, default=OUT/'development.json')
    parser.add_argument('--verify-receipt', type=Path)
    parser.add_argument('--zig', type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print(f'TCP6_RUNTIME_RECEIPT_OK shared={census.TOTAL} controls={len(cases())} new_tests=20 tcp6_ring3=false',flush=True)
        return
    n.require(not args.full or (not args.controls and not args.only and not args.receipt.exists()), 'full never selects controls or overwrites receipts')
    n.require(args.controls or not args.only, '--only requires --controls')
    path = (ROOT/args.receipt).resolve()
    history = historical()
    n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/name).resolve() for name in history}, 'new local receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development output stays in target')
    OUT.mkdir(parents=True,exist_ok=True)
    before, accepted = u.snapshot(), unchanged_core()
    dependency, flags = p.dependency(not args.full)
    evidence = {'dependency':dependency}
    if args.controls:
        evidence['controls'] = controls(flags,args.only)
    else:
        n.require(args.zig is not None, 'supply --zig for strict SDK build')
        evidence['sdk'] = sdk(args.zig)
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                                          '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$',evidence['root_network']['output'],re.M))
        if args.full:
            evidence['controls'] = controls(flags,[])
    n.require(u.snapshot()==before and historical()==history and unchanged_core()==accepted, 'frozen source/core/history during acceptance')
    value = {'schema':'elara.tcp6-runtime.v1', 'status':'milestone_passed' if args.full else 'development_passed',
             'source':before, 'historical_receipts':history, 'unchanged_core':accepted, 'evidence':evidence,
             'shared_tests':census.TOTAL if 'shared' in evidence else None,
             'scope':'static TCP6 through original Runtime/syscall49 protocol6/7 and C SDK, independent grants, original stream handles/pools/budgets',
             'fresh_qemu_boots':0, 'host_socket_operations':0, 'host_network_configuration_changes':False,
             'not_verified':['TCP6 Ring3/QEMU/physical NIC/public Internet','IPv6 shared listener backlog',
                             'full IPv6 NUD/RA/SLAAC/multiple addresses','TLS/DNSSEC/NSS',
                             'remaining network matrix and full userspace NET']}
    if args.full:
        validate(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if args.full else 'w',encoding='utf-8',newline='\n') as output:
        output.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8'))==value, 'complete JSON roundtrip')
    print(f'TCP6_RUNTIME_OK status={value["status"]} shared={value["shared_tests"]} controls={len(evidence.get("controls",[]))} new_tests=20 tcp6_ring3=false',flush=True)


if __name__=='__main__':
    main()
