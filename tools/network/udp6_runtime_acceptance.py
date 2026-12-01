"""Connected UDP6 original Service/syscall49 acceptance; no host networking."""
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
import census
n, s, u, ROOT = p.n, p.s, p.u, p.ROOT
OUT = ROOT/'target/network-udp6'
NET = 'network_runtime::tests::socket_tests::udp6_tests::'
USER = 'user_runtime::tests::service_tests::socket_tests::udp6_tests::'
PREVIOUS = ROOT/'docs/network-ipv6-nd-acceptance-2026-12-02.json'


def cases():
    backend = 'src/network_runtime/sockets/udp6/mod.rs'
    abi = 'src/user_runtime/sockets/mod.rs'
    decoder = 'src/user_runtime/sockets/udp6/mod.rs'
    policy = NET+'udp6_policy_rejects_invalid_bounds_and_every_unauthorized_tuple'
    malformed = USER+'udp6_malformed_words_and_request_faults_fail_before_backend_or_budget'
    address = USER+'udp6_open_preserves_network_order_all_address_bits_rights_and_cloexec'
    return [
        ('canonical-prefix', backend, 'network.bits() & !Ipv6::mask(prefix) != 0', 'network.bits() & !Ipv6::mask(prefix) != 0 && false', policy),
        ('local-port-grant', backend, '(self.local[0]..=self.local[1]).contains(&request.local_port)', '((self.local[0]..=self.local[1]).contains(&request.local_port) || true)', policy),
        ('remote-port-grant', backend, '(self.remote[0]..=self.remote[1]).contains(&request.peer.port)', '((self.remote[0]..=self.remote[1]).contains(&request.peer.port) || true)', policy),
        ('ipv6-prefix-grant', backend, '(network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0', '((network.bits() ^ address.bits()) & Ipv6::mask(self.prefix) == 0 || true)', policy),
        ('unicast-peer', backend, '(address == Ipv6::LOOPBACK || address.unicast())', '(address == Ipv6::LOOPBACK || address.unicast() || true)', policy),
        ('read-grant', backend, '&& (!request.read || self.read)', '&& (!request.read || self.read || true)', policy),
        ('write-grant', backend, '&& (!request.write || self.write)', '&& (!request.write || self.write || true)', policy),
        ('family-slot', 'src/network_runtime/sockets/policy_set/mod.rs', 'Protocol::Udp6 => 2,', 'Protocol::Udp6 => 0,', NET+'udp6_requires_separate_family_grants_and_triples_never_merge_bounds'),
        ('triple-duplicate', 'src/network_runtime/sockets/policy_set/mod.rs', 'if third.protocol == first.protocol || third.protocol == second.protocol {', 'if (third.protocol == first.protocol || third.protocol == second.protocol) && false {', NET+'udp6_requires_separate_family_grants_and_triples_never_merge_bounds'),
        ('connected-peer', backend, 'if data.source == peer {', 'if data.source == peer || true {', NET+'udp6_real_connected_receive_filters_peer_keeps_short_buffer_and_zero_message'),
        ('address-high-byte-order', decoder, 'word(header, 2).to_be_bytes()', 'word(header, 2).to_le_bytes()', address),
        ('address-low-byte-order', decoder, 'word(header, 3).to_be_bytes()', 'word(header, 3).to_le_bytes()', address),
        ('peer-port-word', decoder, 'port: word(header, 6) as u16,', 'port: word(header, 1) as u16,', address),
        ('abi-reserved-word', abi, '|| word(&header, 7) != 0', '|| (word(&header, 7) != 0 && false)', malformed),
        ('old-protocol-word6', abi, 'matches!(word(&header, 0), 4 | 5)', 'matches!(word(&header, 0), 1..=5)', malformed),
        ('peer-port-range', abi, '5 if (1..=65535).contains(&word(header, 6)) => None,', '5 => None,', malformed),
        ('datagram-handle-kind', abi, 'if matches!(protocol, 1 | 5) {', 'if matches!(protocol, 1) {', address),
        ('original-clock', abi, 'r.io.admit(p.task, count.max(1) as u64, r.now())', 'r.io.admit(p.task, count.max(1) as u64, r.now().saturating_add(1))', USER+'udp6_original_task_budget_wait_is_free_and_failure_retains_full_reservation'),
        ('user-write-permission', abi, 'let access = if input { Access::Write } else { Access::Read };', 'let access = Access::Read;', USER+'udp6_usercopy_rights_short_buffer_and_empty_datagrams_reuse_original_gates'),
        ('unpin', abi, 'for page in [first, last].into_iter().take(pinned) {', 'for page in [first, last].into_iter().take(0) {', USER+'udp6_blocking_network_wait_revalidates_on_wake_without_retaining_user_pins'),
        ('exact-provider', 'src/user_runtime/program.rs', '.is_some_and(|key| Some(key) != network_key)', '.is_some_and(|key| Some(key) != network_key && false)', USER+'udp6_wrong_provider_cannot_transfer_or_partially_release_file_and_socket'),
        ('network-retain', 'src/user_runtime/program.rs', 'io.sockets().ok_or(Errno::Permission)?.retain(handle.object)', 'io.sockets().ok_or(Errno::Permission).map(|_| ())', USER+'udp6_fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects'),
        ('cloexec', 'src/user_runtime/exec.rs', 'if h.is_some_and(|h| h.cloexec) {', 'if h.is_some_and(|h| h.cloexec) && false {', USER+'udp6_exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references'),
    ]


def controls(flags, only):
    result = []
    selected = [case for case in cases() if not only or case[0] in only]
    n.require(not only or {c[0] for c in selected} == set(only), 'all selected controls exist')
    for name, file, old, new, guard in selected:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        path = root/file
        text = path.read_text(encoding='utf-8')
        n.require(text.count(old) == 1, 'unique UDP6 authority anchor: '+name)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        binary = output/'tests.exe'
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                       root/'src/network_runtime/harness.rs', '-o', binary], env=n.environment(), timeout=300)
        run = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment(), timeout=30)
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'compiled designated UDP6 business assertion: '+name)
        result.append({'name':name, 'file':file, 'guard':guard, 'build':build, 'test':run,
                       'mutated_file_sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    return result


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    result = dict(previous['historical_receipts'])
    result[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(result) == 18,
              'one previous accepted ND milestone and eighteen historical receipts')
    n.require(all(hashlib.sha256((ROOT/path).read_bytes()).hexdigest() == digest for path,digest in result.items()),
              'all historical receipts remain byte-identical')
    return result


def unchanged_core():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    expected = {name:digest for name,digest in previous['source']['entries'].items() if name.startswith('src/network/')}
    actual = {path.relative_to(ROOT).as_posix():hashlib.sha256(path.read_bytes()).hexdigest()
              for path in (ROOT/'src/network').rglob('*') if path.is_file() and path.suffix in ['.rs','.S','.ld','.toml','.lock']}
    n.require(actual == expected, 'every original Network core file remains exactly the accepted ND bytes')
    return {'files':len(actual), 'entries':actual, 'historical_controls':70, 'historical_controls_rerun':False}


def sdk(zig):
    n.require(zig.is_file(), 'provide an existing Zig compiler')
    source = OUT/'sdk-probe.c'
    source.write_text('''#include "elara.h"
el_i64 udp6_sdk_probe(const unsigned char address[16],void *out,const void *in) {
    el_i64 h=el_udp6_open(1234,address,4321,EL_READ|EL_WRITE,1);
    if(h<0)return h;
    el_i64 sent=el_udp_send((el_u64)h,in,0,0);
    el_i64 received=el_udp_receive((el_u64)h,out,0,1);
    el_i64 closed=el_close((el_u64)h);
    return sent<0?sent:received<0?received:closed;
}
''', encoding='utf-8')
    binary = OUT/'sdk-probe.o'
    environment = n.environment()
    environment.update(ZIG_LOCAL_CACHE_DIR=str(OUT/'zig-local'),
                       ZIG_GLOBAL_CACHE_DIR=str(OUT/'zig-global'))
    build = n.run([zig, 'cc', '-std=c11', '-target', 'x86_64-linux-musl', '-ffreestanding', '-nostdlib',
                   '-Wall', '-Wextra', '-Werror', '-mno-red-zone', '-fno-stack-protector',
                   '-I', ROOT/'src/user_runtime/sdk', '-c', source, '-o', binary], env=environment, timeout=180)
    n.require(binary.read_bytes()[:7] == b'\x7fELF\x02\x01\x01', 'real freestanding ELF64 SDK object')
    return {'build':build, 'object_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
            'compiler_sha256':hashlib.sha256(zig.read_bytes()).hexdigest(), 'execution':'compile_only'}


def verify(path):
    value = json.loads(path.read_text(encoding='utf-8'))
    n.require(value['schema']=='elara.udp6-runtime.v1' and value['status']=='milestone_passed', 'formal UDP6 milestone')
    n.require(value['source']==u.snapshot() and value['historical_receipts']==historical(), 'exact current source and historical receipts')
    n.require(value['unchanged_core']==unchanged_core(), 'accepted core byte identity')
    evidence = value['evidence']
    shared = evidence['shared']
    census.validate(shared['test_identities'])
    actual = re.findall(r'^test (\S+) \.\.\. ok$', shared['tests']['output'], re.M)
    n.require(actual == shared['test_identities'] and shared['tests']['exit']==0, 'all identities actually executed once')
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(set(actual)==set(previous)|census.UDP6_RUNTIME_TESTS, 'all 643 original tests and seventeen explicit new tests')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests']:
        n.require(shared[key]['exit']==0, 'successful shared '+key)
    for result,prefix in zip(shared['roots'], ['network_runtime::','user_runtime::'], strict=True):
        names = re.findall(r'^test (\S+) \.\.\. ok$',result['output'],re.M)
        wanted = {x for x in actual if x.startswith(prefix)}
        if prefix=='user_runtime::':
            host = ROOT/'src/user_runtime/host_tests.rs'
            frozen = json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
            n.require(hashlib.sha256(host.read_bytes()).hexdigest()==frozen['source']['entries'][host.relative_to(ROOT).as_posix()], 'unchanged host-only tests')
            wanted |= {'user_runtime::tests::service_tests::host_tests::'+name for name in re.findall(r'#\[test\]\s+fn (\w+)\(',host.read_text(encoding='utf-8'))}
        n.require(result['exit']==0 and len(names)==len(set(names)) and set(names)==wanted, 'exact root-library '+prefix)
    core = evidence['root_network']
    names = re.findall(r'^test (\S+) \.\.\. ok$',core['output'],re.M)
    n.require(core['exit']==0, 'successful root network')
    census.validate_network(names)
    wanted = {(name,file,guard) for name,file,_,_,guard in cases()}
    items = evidence['controls']
    n.require(len(items)==len(wanted) and {(i['name'],i['file'],i['guard']) for i in items}==wanted, 'all exact named UDP6 controls')
    for item in items:
        run = item['test']
        n.require(item['build']['exit']==0 and run['exit']==101 and item['guard'] in run['output'] and
                  'assertion' in run['output'] and '0 passed; 1 failed' in run['output'], 'compiled designated assertion')
    n.require(evidence['sdk']['build']['exit']==0 and evidence['sdk']['execution']=='compile_only', 'strict SDK compile scope')
    n.require(value['shared_tests']==census.TOTAL and shared['test_groups']==census.GROUPS, 'current census')
    n.require(value['fresh_qemu_boots']==value['host_socket_operations']==0 and value['host_network_configuration_changes'] is False, 'no new hardware/public Internet claims')
    print(f'UDP6_RUNTIME_RECEIPT_OK shared={census.TOTAL} controls={len(cases())} new_tests=17 fresh_boots=0',flush=True)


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
        verify(args.verify_receipt)
        return
    n.require(not args.full or (not args.controls and not args.only and not args.receipt.exists()), 'full never selects controls or overwrites a receipt')
    OUT.mkdir(parents=True, exist_ok=True)
    before, history, core = u.snapshot(), historical(), unchanged_core()
    dependency, flags = p.dependency(not args.full)
    evidence = {'dependency':dependency}
    if args.controls:
        evidence['controls'] = controls(flags,args.only)
    else:
        n.require(args.zig is not None, 'supply --zig for strict SDK compile')
        evidence['sdk'] = sdk(args.zig)
        evidence['shared'] = s.policy(flags)
        evidence['root_network'] = n.run(['cargo','test','--offline','--locked','--lib','network::',
                                           '--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        names = re.findall(r'^test (\S+) \.\.\. ok$', evidence['root_network']['output'], re.M)
        census.validate_network(names)
        if args.full:
            evidence['controls'] = controls(flags,[])
    n.require(u.snapshot()==before and historical()==history and unchanged_core()==core, 'unchanged source/core/receipts during acceptance')
    value = {'schema':'elara.udp6-runtime.v1', 'status':'milestone_passed' if args.full else 'development_passed',
             'source':before, 'historical_receipts':history, 'unchanged_core':core, 'evidence':evidence,
             'shared_tests':census.TOTAL if 'shared' in evidence else None,
             'scope':'connected UDP6 through original Service and syscall49 protocol5, shared original datagram descriptions, independent IPv6 grants',
             'fresh_qemu_boots':0, 'host_socket_operations':0, 'host_network_configuration_changes':False,
             'not_verified':['real UDP6 Ring3/QEMU/physical NIC/public Internet','TCP6','full IPv6 NUD/RA/SLAAC/multiple addresses','remaining network matrix and full userspace NET']}
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in history}, 'new local receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()), 'development evidence stays in target')
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if args.full else 'w',encoding='utf-8',newline='\n') as output:
        output.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8'))==value, 'complete JSON roundtrip')
    print(f'UDP6_RUNTIME_OK status={value["status"]} shared={value["shared_tests"]} controls={len(evidence.get("controls",[]))} new_tests=17 fresh_boots=0',flush=True)


if __name__=='__main__':
    main()
