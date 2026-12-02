"""Real TCP6 Ring3 on original Runtime/VirtIO; private QEMU hub only."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import tcp6_runtime_acceptance as runtime
import tcp6_ring3_wire as oracle
import udp6_ring3_acceptance as udp6

n, s, u, ROOT = runtime.n, runtime.s, runtime.u, runtime.ROOT
OUT = ROOT/'target/network-tcp6-ring3'
PREVIOUS = ROOT/'docs/network-tcp6-runtime-acceptance-2026-12-02.json'
EXTRA = 'ring3_tcp6_ethernet_dad_nd_stream_fork_exec_reclaim'
ISOLATION_GUARD = 'user_runtime::tests::service_tests::socket_tests::isolation_tests::network_stream_never_aliases_local_ipc_or_charges_generic_read_write'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    history = dict(previous['historical_receipts'])
    history[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(history) == 22, 'twenty-two immutable network receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p, h in history.items()), 'unchanged history bytes')
    return history


def unchanged_runtime():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md', 'docs/network.md', 'src/user_runtime/baremetal/main.rs',
               'src/user_runtime/baremetal/socket_probe.rs', 'src/user_runtime/baremetal/Cargo.toml',
               'src/user_runtime/baremetal/socket_probe/udp6/mod.rs',
               'src/user_runtime/syscall.rs', 'src/user_runtime/sockets/runtime_tests.rs',
               'tools/network/census.py', 'tools/network/socket_acceptance.py'}
    entries = {p: h for p, h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p, h in entries.items()),
              'original core, Service, socket ABI, SDK and all prior library guards retain accepted bytes except named isolation fixture')
    return {'receipt_sha256':hashlib.sha256(PREVIOUS.read_bytes()).hexdigest(),
            'source_sha256':previous['source']['sha256'], 'unchanged_files':len(entries),
            'historical_shared_tests':695, 'historical_controls':26, 'historical_controls_rerun':False}


def users(qemu, zig):
    a = s.users(qemu, zig)
    original = a.build_users
    def build_users(root, output):
        original(root, output)
        sdk = root/'src/user_runtime/sdk'
        flags = [zig, 'cc', '-std=c11', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                 '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                 '-mno-red-zone', '-Oz', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
                 '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                 '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        a.capture([*flags, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
                   root/'src/user_runtime/apps/network_tcp6.c', '-o', output/'users/network'])
        n.require((output/'users/network').stat().st_size <= 16*1024, 'bounded real TCP6 Ring3 ELF')
    a.build_users = build_users
    return a


def build(a, root, output, mode):
    output.mkdir(parents=True, exist_ok=True)
    features = ['network-tcp6-probe']+(['network-msix-probe'] if mode == 'msix' else [])
    binary = a.build_kernel(candidate=None if root == ROOT else root, output=output, features=features)
    result = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(result['build']['exit_code'] == result['clippy']['exit_code'] == 0, 'strict TCP6 guest build')
    result['entry_layout'] = s.entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel')
    return binary, result


def guests(a, binary, output, mode, *, cpu='max', failure=None):
    old_wire, old_extra = s.wire, s.EXTRA
    s.wire = lambda out: {'tcp6':oracle.wire(out), 'oracle_controls':oracle.controls(out)}
    s.EXTRA = EXTRA
    try:
        return s.guests(a, binary, output, mode, cpu=cpu, failure=failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_extra


def hardware_controls(args):
    cases = [('sdk-address-order', 'src/user_runtime/sdk/elara.h',
              'el_u64 r[8]={6,port,high,low,rights,', 'el_u64 r[8]={6,port,low,high,rights,'),
             ('actual-open-dispatch', 'src/user_runtime/sockets/mod.rs',
              '6 | 7 => sockets.open_tcp6(pid, tcp6::request(header)),',
              '6 | 7 => if false { sockets.open_tcp6(pid, tcp6::request(header)) } else { Err(Errno::NotImplemented) },')]
    results = []
    for name, file, old, new in cases:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        path = root/file
        text = path.read_text(encoding='utf-8')
        n.require(text.count(old) == 1, 'unique actual TCP6 Ring3 authority: '+name)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        a = users(args.qemu, args.zig)
        binary, compiled = build(a, root, output, 'intx')
        result = guests(a, binary, output, 'intx', failure='RING3_SOCKET_PROGRAM')
        results.append({'name':name, 'file':file, 'build':compiled, 'guest':result})
    return results


def isolation_control(flags):
    output = OUT/'controls/ipc-namespace-gate'
    root = output/'source'
    s.source_copy(root)
    path = root/'src/user_runtime/syscall.rs'
    text = path.read_text(encoding='utf-8')
    gate = '            | super::ipc::Kind::NetworkStream\n'
    n.require(text.count(gate) == 1, 'unique generic read/write network-stream isolation gate')
    path.write_text(text.replace(gate, '', 1), encoding='utf-8')
    binary = output/'tests.exe'
    compiled = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                      root/'src/network_runtime/harness.rs', '-o', binary], env=n.environment(), timeout=300)
    result = n.run([binary, ISOLATION_GUARD, '--exact', '--nocapture'], expected=101, env=n.environment())
    n.require(ISOLATION_GUARD in result['output'] and 'left: Return(1)' in result['output']
              and 'right: Error(Invalid)' in result['output'], 'actual IPC byte read when stream type gate removed')
    return {'guard':ISOLATION_GUARD, 'build':compiled, 'test':result,
            'mutated_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}


def assert_runs(value):
    runs = s.qemu_runs(value['evidence'])
    n.require(len(runs) == 18 and Counter(r.get('exit_code', r.get('exit')) for r in runs) == {33:16, 35:2},
              'sixteen positive and two designated negative boots')
    for run in runs:
        for at, arg in enumerate(run['command']):
            if arg == '-netdev':
                n.require(run['command'][at+1].startswith('hubport,'), 'only internal QEMU hub networking')
            if arg in ['-nic', '-net']:
                n.require(run['command'][at+1] == 'none', 'no implicit host network')
    positives = value['evidence']['tcp6']
    n.require(len(positives) == 4 and {(x['guests']['mode'], x['guests']['cpu']) for x in positives}
              == {(m, c) for m in ['intx', 'msix'] for c in ['max', 'core2duo']}, 'four distinct TCP6 CPU and IRQ paths')
    for group in positives:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0
                  and len(group['guests']['runs']) == 2, 'strict build and TCP6 fresh/reboot pair')
        for index, run in enumerate(group['guests']['runs']):
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out
                      and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in out, 'complete real TCP6 fresh/reboot guest')
            n.require(run['independent_wire']['socket'] == {'tcp6':oracle.wire(out), 'oracle_controls':oracle.controls(out)},
                      'independent recheck of exact real TCP6 UART bytes')
    controls = value['evidence']['controls']
    n.require(len(controls) == 2 and {c['name'] for c in controls} == {'sdk-address-order', 'actual-open-dispatch'},
              'both named actual TCP6 Ring3 controls')
    for control in controls:
        n.require(control['build']['build']['exit_code'] == control['build']['clippy']['exit_code'] == 0,
                  'control compile failure never counts')
        n.require(len(control['guest']['runs']) == 1, 'one designated negative TCP6 boot')
        run = control['guest']['runs'][0]
        n.require(run['exit_code'] == 35 and 'FAIL ' in run['stdout'] and 'RING3_SOCKET_PROGRAM' in run['stdout']
                  and 'USER_ACCEPTANCE_OK' not in run['stdout'], 'actual TCP6 assertion instead of timeout')
    regressions = value['evidence']['regressions']
    n.require(len(regressions) == 4 and {r['kind'] for r in regressions} == {'udp', 'tcp', 'listener', 'udp6'},
              'same-source UDP4 TCP4 shared listener and UDP6 regressions')
    for regression in regressions:
        n.require(regression['build']['build']['exit_code'] == regression['build']['clippy']['exit_code'] == 0
                  and len(regression['guests']['runs']) == 2, 'strict existing protocol build and fresh/reboot')
        for index, run in enumerate(regression['guests']['runs']):
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in run['stdout']
                      and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in run['stdout'], 'original complete protocol regression')


def verify(path):
    value = json.loads(path.read_text(encoding='utf-8'))
    n.require(value['schema'] == 'elara.tcp6-ring3.v1' and value['status'] == 'milestone_passed', 'formal real TCP6 Ring3 receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical()
              and value['unchanged_runtime'] == unchanged_runtime(), 'exact current source and history')
    shared = value['evidence']['shared']
    identities = re.findall(r'^test (\S+) \.\.\. ok$', shared['tests']['output'], re.M)
    runtime.census.validate(identities)
    n.require(identities == shared['test_identities'] and shared['tests']['exit'] == 0, 'all original exact shared test identities')
    for key in ['formatting', 'no_std', 'user_no_std', 'clippy', 'compile_tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    n.require(all(r['exit'] == 0 for r in shared['roots']), 'root-library regressions')
    isolation = value['evidence']['isolation_control']
    n.require(isolation['guard'] == ISOLATION_GUARD and isolation['build']['exit'] == 0
              and isolation['test']['exit'] == 101 and 'left: Return(1)' in isolation['test']['output']
              and 'right: Error(Invalid)' in isolation['test']['output'], 'strictly compiled namespace isolation necessity control')
    assert_runs(value)
    n.require(value['public_network_connections'] == 0 and value['host_network_configuration_changes'] is False, 'private hardware scope')
    print('TCP6_RING3_RECEIPT_OK shared=696 boots=18 tcp6_boots=8 regressions=8 hardware_controls=2 isolation_controls=1', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['probe', 'controls', 'full'], default='probe')
    parser.add_argument('--mode', choices=['intx', 'msix'], default='intx')
    parser.add_argument('--cpu', choices=['max', 'core2duo'], default='max')
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--zig', type=Path)
    parser.add_argument('--receipt', type=Path, default=OUT/'development.json')
    parser.add_argument('--verify-receipt', type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt)
        return
    formal = args.stage == 'full'
    path = (ROOT/args.receipt).resolve()
    n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig required')
    n.require(path.is_relative_to(ROOT.resolve()) and not (formal and path.exists()), 'new local formal receipt only')
    n.require(formal or path.is_relative_to((ROOT/'target').resolve()), 'development stays in target')
    OUT.mkdir(parents=True, exist_ok=True)
    before, history, unchanged = u.snapshot(), historical(), unchanged_runtime()
    evidence = {'formatting':n.run(['rustfmt', '--check', '--edition=2021', '--config',
        'reorder_modules=false,skip_children=true', ROOT/'src/user_runtime/baremetal/socket_probe.rs',
        ROOT/'src/user_runtime/baremetal/socket_probe/udp6/mod.rs',
        ROOT/'src/user_runtime/baremetal/socket_probe/tcp6/mod.rs', ROOT/'src/user_runtime/baremetal/main.rs'], env=n.environment())}
    if formal:
        dependency, flags = runtime.p.dependency(False)
        evidence['dependency'], evidence['shared'] = dependency, s.policy(flags)
    if args.stage != 'controls':
        matrix = [(m, c) for m in ['intx', 'msix'] for c in ['max', 'core2duo']] if formal else [(args.mode, args.cpu)]
        evidence['tcp6'] = []
        for mode, cpu in matrix:
            output = OUT/(mode+'-'+cpu)
            a = users(args.qemu, args.zig)
            binary, compiled = build(a, ROOT, output, mode)
            evidence['tcp6'].append({'build':compiled, 'guests':guests(a, binary, output, mode, cpu=cpu)})
    if args.stage in ['controls', 'full']:
        evidence['controls'] = hardware_controls(args)
        if not formal:
            dependency, flags = runtime.p.dependency(False)
            evidence['dependency'] = dependency
        evidence['isolation_control'] = isolation_control(flags)
    if formal:
        import listener_acceptance as listener
        evidence['regressions'] = []
        for kind, mode in [('udp', 'intx'), ('tcp', 'msix'), ('listener', 'intx'), ('udp6', 'msix')]:
            output = OUT/('regression-'+kind)
            if kind == 'udp6':
                a = udp6.users(args.qemu, args.zig)
                binary, compiled = udp6.build(a, ROOT, output, mode)
                result = udp6.guests(a, binary, output, mode)
            else:
                a = s.users(args.qemu, args.zig)
                binary, compiled = s.build(a, ROOT, output, mode, tcp=kind == 'tcp', listener=kind == 'listener')
                run = s.guests if kind == 'udp' else s.tcp_guests if kind == 'tcp' else listener.guests
                result = run(a, binary, output, mode)
            evidence['regressions'].append({'kind':kind, 'build':compiled, 'guests':result})
    n.require(u.snapshot() == before and historical() == history and unchanged_runtime() == unchanged, 'unchanged source during full acceptance')
    value = {'schema':'elara.tcp6-ring3.v1', 'status':'milestone_passed' if formal else 'development_passed',
             'source':before, 'historical_receipts':history, 'unchanged_runtime':unchanged, 'evidence':evidence,
             'shared_tests':696 if formal else None, 'scope':'real Ring3 TCP6, IPC object namespace isolation, Ethernet DAD/ND, original Runtime/VirtIO/DMA/IRQ',
             'public_network_connections':0, 'host_network_configuration_changes':False,
             'not_verified':['IPv6 public Internet or physical NIC', 'TCP6 shared backlog, RA/SLAAC/full NUD',
                             'per-socket wire attribution/fair/SMP queues', 'TLS and remaining network matrix']}
    if formal:
        assert_runs(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x' if formal else 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2)+'\n')
        f.flush()
        os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'full JSON roundtrip')
    print('TCP6_RING3_OK status='+value['status']+' boots='+str(len(s.qemu_runs(evidence)))+' public_network_connections=0', flush=True)


if __name__ == '__main__':
    main()
