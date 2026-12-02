"""Real IPv6 backlog Ring3, two streams, original resources and private QEMU hub."""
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
import listener6_runtime_acceptance as runtime
import listener6_ring3_wire as oracle
import tcp6_ring3_acceptance as tcp6
import udp6_ring3_acceptance as udp6
import listener_acceptance as listener4

n, s, u, ROOT = runtime.n, runtime.s, runtime.u, runtime.ROOT
OUT = ROOT/'target/network-listener6-ring3'
PREVIOUS = ROOT/'docs/network-listener6-runtime-acceptance-2026-12-02.json'
EXTRA = 'ring3_tcp6_backlog_accept_and_independent_stream_lifetimes'
ORACLE_CONTROLS = frozenset([
    'checksum', 'valid-payload', 'valid-port', 'early-dad',
    'missing-RING3_LISTENER6_LISTEN_READY', 'missing-RING3_LISTENER6_LISTENER_CLOSED',
    'missing-second-fin', 'missing-second-fin-ack', 'missing-pressure-capacity',
    'insufficient-low-capacity', 'third-working-set-fits', 'missing-actual-oom',
])


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    history = dict(previous['historical_receipts'])
    history[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status'] == 'milestone_passed' and len(history) == 25,
              'twenty-five immutable historical receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p, h in history.items()),
              'unchanged historical receipt bytes')
    return history


def protected():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md', 'docs/network.md', 'src/user_runtime/baremetal/main.rs',
               'src/user_runtime/baremetal/Cargo.toml',
               'src/user_runtime/baremetal/socket_probe/tcp6/mod.rs'}
    entries = {p: h for p, h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == h for p, h in entries.items()),
              'original protocol core, Runtime, socket ABI/SDK and all prior guards unchanged')
    program = (ROOT/'src/user_runtime/apps/program.S').read_text(encoding='utf-8')
    n.require('mov esi, 256\nint 0x80' in program and 'mov esi, 250\nint 0x80' in program
              and program.count('cmp rbx, 0x407fa000') == 2,
              'unchanged pressure ELF maps fills and verifies all 506 pages')
    return dict(files=len(entries), entries=entries)


def users(qemu, zig):
    a = s.users(qemu, zig)
    original = a.build_users
    def build_users(root, output):
        original(root, output)
        sdk = root/'src/user_runtime/sdk'
        a.capture([zig, 'cc', '-std=c11', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                   '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                   '-mno-red-zone', '-Oz', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
                   '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                   '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096',
                   sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
                   root/'src/user_runtime/apps/network_listener6/mod.c', '-o', output/'users/network'])
        n.require((output/'users/network').stat().st_size <= 16*1024, 'bounded actual listener6 ELF')
    a.build_users = build_users
    return a


def build(a, root, output, mode):
    output.mkdir(parents=True, exist_ok=True)
    features = ['network-listener6-probe'] + (['network-msix-probe'] if mode == 'msix' else [])
    binary = a.build_kernel(candidate=None if root == ROOT else root, output=output, features=features)
    value = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(value['build']['exit_code'] == value['clippy']['exit_code'] == 0, 'strict actual listener6 build')
    value['entry_layout'] = s.entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel')
    return binary, value


def guests(a, binary, output, mode, *, cpu='max', failure=None):
    old_wire, old_extra = s.wire, s.EXTRA
    s.wire = lambda out: dict(listener6=oracle.wire(out), oracle_controls=oracle.controls(out))
    s.EXTRA = EXTRA
    try:
        return s.guests(a, binary, output, mode, cpu=cpu, failure=failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_extra


def hardware_controls(args):
    cases = [
        ('sdk-listener-protocol', 'src/user_runtime/sdk/elara.h',
         'el_u64 r[8]={8,port,0,0,rights,', 'el_u64 r[8]={4,port,0,0,rights,', 211),
        ('actual-accept6-dispatch', 'src/user_runtime/sockets/mod.rs',
         '6 => listeners::accept(r, pid, &header, io, listeners::PeerFormat::V6),',
         '6 => { let _ = listeners::PeerFormat::V6; SysResult::Error(Errno::NotImplemented) },', 213),
    ]
    result = []
    for name, file, old, new, code in cases:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        path = root/file
        source = path.read_text(encoding='utf-8')
        n.require(source.count(old) == 1, 'unique real Ring3 gate '+name)
        path.write_text(source.replace(old, new, 1), encoding='utf-8', newline='\n')
        a = users(args.qemu, args.zig)
        binary, compiled = build(a, root, output, 'intx')
        actual = guests(a, binary, output, 'intx', failure='RING3_SOCKET_PROGRAM')
        out = actual['runs'][0]['stdout']
        n.require(f'RING3_SOCKET_EXIT index=1 result=Code({code})' in out,
                  'designated actual listener6 server assertion '+name)
        result.append(dict(name=name, file=file, code=code, build=compiled, guests=actual,
                           mutated_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    return result


def regression(args, kind, mode):
    output = OUT/('regression-'+kind)
    if kind in ['udp6', 'tcp6']:
        module = udp6 if kind == 'udp6' else tcp6
        a = module.users(args.qemu, args.zig)
        binary, compiled = module.build(a, ROOT, output, mode)
        result = module.guests(a, binary, output, mode)
    else:
        a = s.users(args.qemu, args.zig)
        binary, compiled = s.build(a, ROOT, output, mode, tcp=kind == 'tcp', listener=kind == 'listener')
        run = s.guests if kind == 'udp' else s.tcp_guests if kind == 'tcp' else listener4.guests
        result = run(a, binary, output, mode)
    for run in result['runs']:
        run['pressure_capacity'] = oracle.capacity(run['stdout'])
    return dict(kind=kind, build=compiled, guests=result)


def validate_shared(shared, root):
    names = re.findall(r'^test (\S+) \.\.\. ok$', shared['tests']['output'], re.M)
    runtime.census.validate(names)
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))['evidence']['shared']['test_identities']
    n.require(names == shared['test_identities'] == previous and shared['tests']['exit'] == 0,
              'all 719 original shared identities unchanged')
    for key in ['formatting', 'no_std', 'user_no_std', 'clippy', 'compile_tests']:
        n.require(shared[key]['exit'] == 0, 'successful shared '+key)
    host = {'user_runtime::tests::service_tests::host_tests::'+name for name in re.findall(
        r'#\[test\]\s+fn (\w+)\(', (ROOT/'src/user_runtime/host_tests.rs').read_text(encoding='utf-8'))}
    n.require(len(host) == 6 and len(shared['roots']) == 2, 'unchanged original six host tests')
    for run, prefix in zip(shared['roots'], ['network_runtime::', 'user_runtime::'], strict=True):
        actual = re.findall(r'^test (\S+) \.\.\. ok$', run['output'], re.M)
        wanted = {name for name in names if name.startswith(prefix)} | (host if prefix == 'user_runtime::' else set())
        n.require(run['exit'] == 0 and len(actual) == len(set(actual)) and set(actual) == wanted,
                  'exact root library test identities '+prefix)
    runtime.census.validate_network(re.findall(r'^test (\S+) \.\.\. ok$', root['output'], re.M))
    n.require(root['exit'] == 0, 'original root Network tests')


def validate_runs(evidence):
    runs = s.qemu_runs(evidence)
    n.require(len(runs) == 20 and Counter(run['exit_code'] for run in runs) == {33:18, 35:2},
              'eighteen complete positives and two designated actual failure boots')
    for run in runs:
        command = run['command']
        n.require(command.count('-m') == 1 and command[command.index('-m')+1] == '20M'
                  and command.count('-netdev') == 2, 'original 20MiB and two virtual NICs')
        for at, arg in enumerate(command):
            if arg == '-netdev':
                n.require(command[at+1].startswith('hubport,'), 'private QEMU hub only')
            if arg in ['-net', '-nic']:
                n.require(command[at+1] == 'none', 'no implicit host networking')
    positives = evidence['listener6']
    n.require(len(positives) == 4 and {(v['guests']['mode'], v['guests']['cpu']) for v in positives}
              == {(m, c) for m in ['intx', 'msix'] for c in ['max', 'core2duo']},
              'all four actual IRQ coexistence and CPU context combinations')
    for group in positives:
        n.require(group['build']['build']['exit_code'] == group['build']['clippy']['exit_code'] == 0,
                  'strict original kernel build and Clippy')
        n.require(len(group['guests']['runs']) == 2, 'listener6 fresh disk and reboot')
        for index, run in enumerate(group['guests']['runs']):
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out
                      and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in out,
                      'complete actual listener6 with original Shell block and persistence gates')
            independent = dict(listener6=oracle.wire(out), oracle_controls=oracle.controls(out))
            n.require(run['independent_wire']['socket'] == independent
                      and {item['name'] for item in independent['oracle_controls']} == ORACLE_CONTROLS,
                      'independent exact wire pressure evidence and all twelve mutations')
    controls = evidence['controls']
    n.require({(c['name'], c['code']) for c in controls}
              == {('sdk-listener-protocol', 211), ('actual-accept6-dispatch', 213)} and len(controls) == 2,
              'both designated actual Ring3 necessity controls')
    for item in controls:
        n.require(item['build']['build']['exit_code'] == item['build']['clippy']['exit_code'] == 0
                  and len(item['guests']['runs']) == 1, 'negative must compile and execute')
        run = item['guests']['runs'][0]
        n.require(run['exit_code'] == 35 and 'RING3_SOCKET_PROGRAM' in run['stdout']
                  and f"RING3_SOCKET_EXIT index=1 result=Code({item['code']})" in run['stdout']
                  and 'USER_ACCEPTANCE_OK' not in run['stdout'], 'designated server failure instead of timeout')
        oracle.capacity(run['stdout'])
    regressions = evidence['regressions']
    n.require(len(regressions) == 5 and {r['kind'] for r in regressions}
              == {'udp', 'tcp', 'listener', 'udp6', 'tcp6'}, 'five original protocol regressions')
    for item in regressions:
        n.require(item['build']['build']['exit_code'] == item['build']['clippy']['exit_code'] == 0
                  and len(item['guests']['runs']) == 2, 'strict original protocol fresh/reboot pair')
        for index, run in enumerate(item['guests']['runs']):
            out = run['stdout']
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out
                      and ('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in out
                      and run['pressure_capacity'] == oracle.capacity(out), 'unchanged original protocol and actual OOM')


def validate(value):
    n.require(value['schema'] == 'elara.listener6-ring3.v1' and value['status'] == 'milestone_passed',
              'formal listener6 Ring3 receipt')
    n.require(value['source'] == u.snapshot() and value['historical_receipts'] == historical()
              and value['protected'] == protected(), 'exact frozen source and immutable previous evidence')
    validate_shared(value['evidence']['shared'], value['evidence']['root_network'])
    n.require(value['evidence']['formatting']['exit'] == 0, 'new baremetal formatting')
    validate_runs(value['evidence'])
    n.require(value['shared_tests'] == 719 and value['fresh_qemu_boots'] == 20 and value['listener6_ring3'] is True
              and value['public_network_connections'] == 0 and value['host_network_configuration_changes'] is False,
              'precise private Ring3 capability boundary')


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
        validate(json.loads(args.verify_receipt.read_text(encoding='utf-8')))
        print('LISTENER6_RING3_RECEIPT_OK shared=719 boots=20 listener6_boots=8 regressions=10 hardware_controls=2 oracle_controls=12', flush=True)
        return
    formal = args.stage == 'full'
    path = (ROOT/args.receipt).resolve()
    n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig')
    n.require(path.is_relative_to(ROOT.resolve()) and not (formal and path.exists()), 'new formal receipt only')
    n.require(formal or path.is_relative_to((ROOT/'target').resolve()), 'development artifacts only in target')
    OUT.mkdir(parents=True, exist_ok=True)
    before, history, unchanged = u.snapshot(), historical(), protected()
    evidence = {'formatting':n.run(['rustfmt', '--check', '--edition=2021', '--config',
        'reorder_modules=false,skip_children=true', ROOT/'src/user_runtime/baremetal/main.rs',
        ROOT/'src/user_runtime/baremetal/socket_probe/tcp6/mod.rs'], env=n.environment())}
    if formal:
        dependency, flags = runtime.p.dependency(False)
        evidence['dependency'], evidence['shared'] = dependency, s.policy(flags)
        evidence['root_network'] = n.run(['cargo', 'test', '--offline', '--locked', '--lib', 'network::',
            '--target-dir', 'target/network-cargo', '--', '--test-threads=1'], env=n.environment(), timeout=300)
    if args.stage != 'controls':
        matrix = [(m, c) for m in ['intx', 'msix'] for c in ['max', 'core2duo']] if formal else [(args.mode, args.cpu)]
        evidence['listener6'] = []
        for mode, cpu in matrix:
            output = OUT/(mode+'-'+cpu)
            a = users(args.qemu, args.zig)
            binary, compiled = build(a, ROOT, output, mode)
            evidence['listener6'].append(dict(build=compiled, guests=guests(a, binary, output, mode, cpu=cpu)))
    if args.stage in ['controls', 'full']:
        evidence['controls'] = hardware_controls(args)
    if formal:
        evidence['regressions'] = [regression(args, kind, mode) for kind, mode in
            [('udp', 'intx'), ('tcp', 'msix'), ('listener', 'intx'), ('udp6', 'msix'), ('tcp6', 'intx')]]
    n.require(u.snapshot() == before and historical() == history and protected() == unchanged,
              'no frozen source or history changed during acceptance')
    value = dict(schema='elara.listener6-ring3.v1', status='milestone_passed' if formal else 'development_passed',
                 source=before, historical_receipts=history, protected=unchanged, evidence=evidence,
                 shared_tests=719 if formal else None, fresh_qemu_boots=len(s.qemu_runs(evidence)),
                 listener6_ring3=bool(evidence.get('listener6')), public_network_connections=0,
                 host_network_configuration_changes=False,
                 scope='actual IPv6 two-flow shared listener/backlog Ring3 on original Runtime, ABI/SDK, VirtIO and private hub',
                 not_verified=['IPv6 public Internet, RA/SLAAC and full NUD', 'per-socket wire attribution/fair/multiqueue/SMP',
                               'remaining coverage matrix and complete userspace NET'])
    if formal:
        validate(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x' if formal else 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2)+'\n'); f.flush(); os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete receipt JSON roundtrip')
    print('LISTENER6_RING3_OK status='+value['status']+' boots='+str(value['fresh_qemu_boots'])+' public_network_connections=0', flush=True)


if __name__ == '__main__':
    main()
