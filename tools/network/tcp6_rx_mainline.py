"""Frozen TCP6 established RX milestone; original Runtime and private NIC hub.

Run native, controls and each guest group before aggregate. Verify only replays
recorded evidence; it never starts a VM. No Windows networking API is used.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
import build_cache
import dhcp_shell_nss_mainline as native_base
import rx_combined_acceptance as rx
import tcp6_ring3_acceptance as old6
import tcp6_rx_wire as oracle
import tcp_attachment_acceptance as closure

ROOT, n, s = rx.ROOT, rx.n, rx.s
BASE = 'b0d2ace4dd84f995e1030c76bfbd046e63aa3767'
PRIOR = 'docs/network-active-stop-mainline-acceptance-2026-12-04.json'
PRIOR_SHA = 'cb59b8675784b7586bd06f68307798bb7d0179f2f39d2318d3fef1b78f741b5b'
SCHEMA = 'elara.tcp6-established-rx.v1'
MARKER = 'ring3_tcp6_established_rx_data_ack_wait_and_wire_charge'
KINDS = ['tcp6-intx', 'tcp6-msix', 'tcp6-original', 'tcp4', 'udp6', 'udp4',
         'tcp6-data-control', 'tcp6-ack-control']
LIMITS = ['TCP CPU attribution', 'TCP non-established states and IPv6 extensions/fragments',
          'fair receive scheduling and SMP/multiqueue', 'public IPv6 and physical NICs',
          'RA/SLAAC real user ABI', 'TLS/HTTPS and remaining network coverage matrix']
FORMAT_RUST = [
    'src/network/ingress/mod.rs', 'src/network/engine/ingress/mod.rs',
    'src/network/engine/ingress/ipv6.rs', 'src/network/tcp/channels/ingress/mod.rs',
    'src/network/tcp/channels/ingress/ipv6.rs', 'src/network/tcp/channels/ingress/tests6.rs',
    'src/network/tcp/channels/ingress/tests6/addresses.rs',
    'src/network_runtime/sockets/mod.rs', 'src/network_runtime/sockets/tests.rs',
    'src/network_runtime/sockets/tcp_rx/mod.rs', 'src/network_runtime/sockets/tcp_rx/ipv6_tests.rs',
    'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/socket_probe.rs',
    'src/user_runtime/baremetal/socket_probe/tcp6_rx/mod.rs',
]


def check(value, message):
    n.require(value, message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def snapshot():
    entries = dict(closure.snapshot()['entries'])
    for path in ['README.md', 'src/network_runtime/sockets/tcp_rx/README.md']:
        entries[path] = sha(ROOT/path)
    entries = dict(sorted(entries.items()))
    return dict(sha256=hashlib.sha256(json.dumps(entries, sort_keys=True,
                separators=(',', ':')).encode()).hexdigest(), files=len(entries), entries=entries)


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    check(read(path) == value, 'durable JSON round trip')


def environment():
    return native_base.environment()


def owned(path):
    path = Path(path).resolve()
    check(path.is_relative_to((ROOT/'target').resolve()), 'evidence below current target')
    return path


def ref(path):
    path = owned(path)
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=path.stat().st_size, sha256=sha(path))


def artifacts(directory):
    return {p.relative_to(ROOT).as_posix(): dict(bytes=p.stat().st_size, sha256=sha(p))
            for p in sorted(directory.rglob('*')) if p.is_file()
            and p.name not in {'acceptance.json', 'verification.json', 'delivery.json', 'guest.json'}}


def prior():
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], cwd=ROOT, check=True)
    raw = subprocess.check_output(['git', 'show', BASE+':'+PRIOR], cwd=ROOT)
    value = json.loads(raw)
    check(hashlib.sha256(raw).hexdigest() == PRIOR_SHA and value['status'] == 'milestone_passed',
          'exact committed prior formal milestone')
    identities = native_base.baseline()['identities']
    check(len(identities) == len(set(identities)) == 1069, '1069 committed baseline identities')
    return dict(commit=BASE, receipt=PRIOR, sha256=PRIOR_SHA, identities=identities)


def rust_command(source, output, flags, *, library=False):
    return ['rustc', '--edition=2021', '-D', 'warnings',
            *(['--crate-type', 'lib'] if library else ['--test']), *flags,
            source, '-o', output]


def format_command():
    return ['rustfmt', '--check', '--edition=2021', '--config',
            'reorder_modules=false,skip_children=true', *[ROOT/path for path in FORMAT_RUST]]


def native(output):
    before = snapshot()
    baseline = prior()
    env = environment()
    dependency_build = n.run(native_base.dependency_command(), env=env, timeout=900)
    dependency = native_base.dependency_identity(dependency_build)
    flags = native_base.dependency_flags(dependency)
    binary = output/'shared.exe'
    built = n.run(rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags), env=env, timeout=900)
    listed = n.run([binary, '--list'], env=env)
    ran = n.run([binary, '--test-threads=1'], env=env, timeout=900)
    names = native_base.executed_names(ran['output'])
    check(names == native_base.listed_names(listed['output'])
          and set(baseline['identities']) < set(names), 'full original identities plus TCP6 increment')
    value = dict(schema=SCHEMA+'.native', status='native_development_passed', source=before,
                 baseline=baseline, dependency_build=dependency_build, dependency=dependency,
                 shared=dict(build=built, listing=listed, run=ran, artifact=ref(binary)),
                 identities=names, added=sorted(set(names)-set(baseline['identities'])),
                 no_std=[], c_native=[], c_controls=[])
    for index, source in enumerate(native_base.NO_STD):
        dest = output/('no-std-'+str(index)+'.rlib')
        result = n.run(rust_command(ROOT/source, dest, flags if index < 2 else [], library=True), env=env, timeout=900)
        value['no_std'].append(dict(build=result, artifact=ref(dest)))
    for name, source, marker in native_base.c_sources():
        dest = output/(name+'.exe')
        built = n.run(native_base.c_command(rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], env=env)
        check(re.fullmatch(marker+r'\r?\n?', ran['output']), 'retained C business suite '+name)
        value['c_native'].append(dict(name=name, marker=marker, build=built, run=ran, artifact=ref(dest),
                                      source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    for case, source in native_base.mechanism_cases():
        dest = output/('without-'+case['name']+'.exe')
        built = n.run(native_base.c_command(rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], expected=1, env=env)
        check(re.fullmatch(native_base.control_failure(case), ran['output']), 'retained designated C mechanism failure')
        value['c_controls'].append(dict(case=case, build=built, run=ran, artifact=ref(dest),
                                        source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                            '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'], env=env, timeout=1800)
    value['formatting'] = n.run(format_command(), env=env)
    value['diff_check'] = n.run(['git', '-c', 'core.safecrlf=false', '-c', 'core.whitespace=cr-at-eol',
                                'diff', '--check'], env=env)
    check(before == snapshot(), 'native frozen source unchanged')
    save(output/'native.json', value)
    print('TCP6_RX_NATIVE_OK shared='+str(len(names))+' retained=1069 added='+str(len(value['added']))
          +' no_std=3 c_native='+str(len(value['c_native']))+' c_controls='+str(len(value['c_controls'])), flush=True)


def cases():
    # Kept in a separate pure-data definition so execution and replay use the
    # exact same real authority anchors and designated business assertions.
    return oracle.mechanism_cases()


def control_case(output, tree, flags, case):
    changed = dict(tree)
    for edit in [case, *case.get('additional_changes', [])]:
        source = changed[edit['file']]
        check(source.count(edit['old']) == 1, 'unique real gate '+case['name'])
        changed[edit['file']] = source.replace(edit['old'], edit['new'], 1)
    expanded = closure.inline(changed)
    dest = output/(case['name']+'.exe')
    built = n.run(rust_command('-', dest, flags), source=expanded, env=environment(), timeout=900)
    ran = n.run([dest, case['test'], '--exact', '--nocapture'], expected=101, env=environment())
    check(case['test'] in ran['output'] and case['assertion'] in ran['output']
          and '0 passed; 1 failed' in ran['output'], 'designated compiled business failure '+case['name'])
    return dict(case=case, build=built, run=ran, artifact=ref(dest),
                source_sha256=hashlib.sha256(expanded.encode()).hexdigest())


def controls(output, native_path):
    before = snapshot()
    native_value = read(native_path)
    check(native_value['schema'] == SCHEMA+'.native' and native_value['source'] == before,
          'current same-source native evidence before controls')
    identity = native_value['dependency']
    flags = native_base.dependency_flags(identity)
    tree = closure.source_tree()
    def execute(case):
        return control_case(output, tree, flags, case)
    results = []
    # Each compiler receives its own immutable stdin candidate and output path.
    # Bound parallelism while preserving reviewed case order in the evidence.
    with ThreadPoolExecutor(max_workers=3) as executor:
        for result in executor.map(execute, cases()):
            results.append(result)
            save(output/'progress.json', results)
    check(before == snapshot(), 'controls mutate only in-memory candidate')
    save(output/'controls.json', dict(source=before, results=results))
    print('TCP6_RX_CONTROLS_OK compiled='+str(len(results))+' designated_failures='+str(len(results)), flush=True)


def settings(kind):
    if kind.startswith('tcp6'):
        feature = 'network-tcp6-probe' if kind == 'tcp6-original' else 'network-tcp6-rx-probe'
        mode, cpu = ('msix', 'core2duo') if kind == 'tcp6-msix' else ('intx', 'max')
        features = [feature]+(['network-msix-probe'] if mode == 'msix' else [])
        failure = ('TCP6_RX_INJECTED_MUST_WAIT kind='+('ack' if 'ack' in kind else 'data')) if kind.endswith('control') else None
        return features, mode, cpu, failure
    feature = dict(tcp4='network-tcp-rx-probe', udp6='network-udp6-rx-owner-probe', udp4='network-rx-owner-probe')[kind]
    return [feature], 'intx', 'max', None


def builder(kind):
    if not kind.startswith('tcp6'):
        return rx.user_builder(kind)
    app = old6.users(rx.QEMU, rx.ZIG)
    if kind != 'tcp6-original':
        capture = app.capture
        def compile_user(command, *args, **kwargs):
            if any(Path(str(arg)).name == 'network_tcp6.c' for arg in command):
                command = [*command, '-DELARA_TCP6_RX_PROBE']
            return capture(command, *args, **kwargs)
        app.capture = compile_user
    return app


def guest_oracle(wire_semantics):
    """Keep historical records on v1; new execution uses explicit current phases."""
    if wire_semantics == 'legacy_established_v1':
        return oracle
    check(wire_semantics == 'phase_exact_v2', 'known explicit TCP6 wire semantics')
    import tcp6_current_rx_wire
    return tcp6_current_rx_wire


def guest(output, kind, *, wire_semantics='phase_exact_v2'):
    before = snapshot()
    features, mode, cpu, failure = settings(kind)
    selected = guest_oracle(wire_semantics) if kind.startswith('tcp6') and kind != 'tcp6-original' else None
    app = build_cache.wrap_guest_capture(builder(kind), build_cache.CACHE_ROOT)
    candidate = None
    if failure:
        candidate = output/'source'
        s.source_copy(candidate)
        case = next(c for c in cases() if c['name'] == ('ack-preview' if 'ack' in kind else 'tcp6-dispatch'))
        path = candidate/case['file']
        text = path.read_text(encoding='utf-8')
        check(text.count(case['old']) == 1, 'real designated guest necessity gate')
        path.write_text(text.replace(case['old'], case['new'], 1), encoding='utf-8')
        save(output/'mutation.json', case)
    built = output/'build-artifacts'
    app.build_kernel(candidate=candidate, output=built, features=features)
    shutil.copytree(built/'users', output/'users')
    relative = Path('app/x86_64-unknown-none/release/elara-user-fixture')
    (output/relative).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(built/relative, output/relative)
    for name in ['kernel.bin', 'kernel-build.json']:
        shutil.copyfile(built/name, output/name)
    shutil.copyfile(built/'kernel/x86_64-unknown-none/release/elara-user-kernel', output/'kernel.elf')
    raw, capture_vm = [], app.capture_vm
    def capture(command, expected):
        result = capture_vm(command, expected)
        raw.append(copy.deepcopy(result))
        save(output/'raw-guests.json', raw)
        return result
    app.capture_vm = capture
    old_wire, old_marker = s.wire, s.EXTRA
    if kind.startswith('tcp6'):
        s.wire, s.EXTRA = ((old6.oracle.wire, old6.EXTRA) if kind == 'tcp6-original'
                          else (lambda text: dict(wire=selected.wire(text), controls=selected.controls(text)), MARKER))
    elif kind == 'tcp4':
        s.wire, s.EXTRA = rx.tcp.wire, rx.tcp.MARKER
    elif kind == 'udp6':
        s.wire, s.EXTRA = lambda text: dict(udp6_rx=rx.udp.wire(text), oracle_controls=rx.udp.oracle_controls(text)), rx.udp.MARKER
    else:
        s.wire, s.EXTRA = rx.tcp.rx.wire, rx.tcp.rx.MARKER
    try:
        result = s.guests(app, output/'kernel.bin', output, mode, cpu=cpu, failure=failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_marker
    check(before == snapshot(), 'guest frozen source unchanged')
    value = dict(schema=SCHEMA+'.guest', status='designated_failure' if failure else 'development_guest_passed',
                 source=before, kind=kind, features=features, result=result, raw=raw,
                 build=read(output/'kernel-build.json'), elf_layout=s.entry_layout(output/'kernel.elf'),
                 artifacts=artifacts(output), windows_network_changes=0, public_connections=0)
    if selected is not None:
        value['wire_semantics'] = wire_semantics
    # The retained TCP4 wire oracle returns (sequence, payload) tuples. Freeze
    # their JSON representation before the strict durable round-trip check.
    save(output/'guest.json', oracle.canonical(value))
    print('TCP6_RX_GUEST_OK kind='+kind+' boots='+str(len(raw))+' status='+value['status'], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['native', 'controls', 'guest', 'aggregate', 'verify'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kind', choices=KINDS)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    build_cache.checked_cache(build_cache.CACHE_ROOT)
    n.environment = environment
    output = owned(args.output)
    n.OUT = output
    if args.stage in ['native', 'controls', 'guest']:
        check(not output.exists(), 'fresh stage output only')
        output.mkdir(parents=True)
        if args.stage == 'native':
            native(output)
        elif args.stage == 'controls':
            check(args.native and args.native.is_file(), 'current native identity artifact')
            controls(output, args.native)
        else:
            check(args.kind, 'explicit guest kind')
            guest(output, args.kind)
    else:
        oracle.formal(args.stage, output, args.receipt)


if __name__ == '__main__':
    main()
