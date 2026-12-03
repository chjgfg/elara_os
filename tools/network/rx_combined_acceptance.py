"""Compose TCP4/UDP6 RX ownership on the committed ping mainline and private VMs."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import build_cache
sys.dont_write_bytecode = True
import tcp_rx_acceptance as tcp
import udp6_rx_owner_acceptance as udp
s, n, ROOT = tcp.s, tcp.s.n, tcp.ROOT
OUT = ROOT/'target/network-rx-combined'
PLATFORM = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
QEMU = PLATFORM/'qemu-20260811/qemu-system-x86_64.exe'
ZIG = PLATFORM/'zig-x86_64-windows-0.14.1/zig.exe'
BASE = '0f667cdf8457f225252c4fdab2840a03471f661b'
CACHE = build_cache.CACHE_ROOT
UDP_GUARD = s.NET+'udp6_rx_tests::ipv6_rx_charges_exact_readable_socket_and_wait_keeps_the_original_frame'
PREVIEW = 'network::engine::ipv6::rx_tests::preview_requires_live_dad_filter_exact_mac_source_and_udp6_checksum'
V4_GUARD = s.NET+'ipv4_rx_charges_exact_readable_socket_and_wait_keeps_the_original_frame'
READ_GUARD = s.USER+'ownership_tests::only_owned_authorized_network_references_can_supply_a_task'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def flags():
    info = json.loads((OUT/'dependency.json').read_text(encoding='utf-8'))
    for i, arg in enumerate(info['flags']):
        if arg == '--extern':
            path = Path(info['flags'][i+1].split('=', 1)[1])
            n.require(sha(path) == info['dependency']['protocol']['library_sha256'], 'pinned smoltcp library bytes')
    return info['flags']


def native(output):
    output.mkdir(parents=True, exist_ok=False)
    before = s.u.snapshot()
    v = {'source': before, 'base': BASE, 'host_network_configuration_changes': 0}
    main = json.loads((ROOT/'docs/network-ping-mainline-acceptance-2026-12-03.json').read_text(encoding='utf-8'))
    older = json.loads((OUT/'tcp4-delivery.json').read_text(encoding='utf-8'))
    original = set(main['shared']['identities'])
    added = set(older['new_identities'])|{UDP_GUARD, PREVIEW}
    n.require(len(original) == 1002 and len(added) == 15 and not (original & added), 'exact 1002+13+2 identities')
    common = ['rustc', '--edition=2021', '-D', 'warnings', *flags()]
    binary = output/'tests.exe'
    v['build'] = n.run([*common, '--test', ROOT/'src/network_runtime/harness.rs', '-o', binary], env=n.environment(), timeout=1800)
    listing = n.run([binary, '--list', '--format', 'terse'], env=n.environment())
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', listing['output'], re.M)
    n.require(len(names) == len(set(names)) == 1017 and set(names) == original|added, 'complete mainline and both increments identity union')
    v['shared'] = {'listing': listing, 'identities': names, 'original': sorted(original), 'added': sorted(added),
                   'run': n.run([binary, '--test-threads=1', '--quiet'], env=n.environment(), timeout=1800)}
    n.require('1017 passed; 0 failed' in v['shared']['run']['output'], 'all combined tests executed')
    v['no_std'] = {}
    for label, file in [('network', 'src/network/standalone.rs'), ('runtime', 'src/network_runtime/harness.rs')]:
        v['no_std'][label] = n.run([*common, '--crate-type', 'lib', ROOT/file, '-o', output/(label+'.rlib')], env=n.environment(), timeout=1800)
    v['no_std']['user'] = n.run(['rustc', '--edition=2021', '-D', 'warnings', '--crate-type', 'lib', ROOT/'src/user_runtime/harness.rs', '-o', output/'user.rlib'], env=n.environment(), timeout=1800)
    changed = json.loads((OUT/'changed-files.json').read_text(encoding='utf-8'))
    rust = [ROOT/p for p in changed if p.endswith('.rs')]
    v['formatting'] = n.run(['rustfmt', '--check', '--edition=2021', '--config', 'reorder_modules=false,skip_children=true', *rust], env=n.environment())
    udp.save(output/'native-progress.json', v)
    v['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets', '--target-dir', CACHE/'native', '--', '-D', 'warnings'], env=n.environment(), timeout=1800)
    n.require(before == s.u.snapshot(), 'frozen combined source during native stage')
    v['status'] = 'combined_native_passed'
    udp.save(output/'native.json', v)
    print('RX_COMBINED_NATIVE_OK shared=1017 retained=1002 tcp_new=13 udp6_new=2 no_std=3 clippy=1', flush=True)


def controls(output):
    output.mkdir(parents=True, exist_ok=False)
    before = s.u.snapshot()
    cases = [
        ('worker-charge', 'src/network_runtime/sockets/mod.rs',
         'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();',
         'let charged_owner = owner;', [(tcp.DATA, 'TCP RX must wait'), (UDP_GUARD, 'Processed'), (V4_GUARD, 'Processed')]),
        ('ack-worker', 'src/network/engine/ingress/mod.rs',
         'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
         'if packet.payload().is_empty() { return Ok(None); }\n        if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
         [(tcp.ACK, 'assertion failed')]),
        ('read-reference', 'src/user_runtime/sockets/ownership/mod.rs',
         'handle.read\n                    } else {', 'handle.read || handle.write\n                    } else {',
         [(READ_GUARD, 'RX ownership requires a live owned read reference')]),
    ]
    results = []
    for name, file, old, new, guards in cases:
        dest = output/name; source = dest/'source'; tcp.rx.source_copy(source)
        path = source/file; text = path.read_text(encoding='utf-8')
        n.require(text.count(old) == 1, 'one real production gate '+name)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        binary = dest/'tests.exe'
        build = n.run(['rustc', '--edition=2021', '-D', 'warnings', *flags(), '--test', source/'src/network_runtime/harness.rs', '-o', binary], env=n.environment(), timeout=1800)
        runs = []
        for guard, reason in guards:
            run = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment())
            n.require(guard in run['output'] and reason in run['output'] and '0 passed; 1 failed' in run['output'], 'designated combined gate rejection '+guard)
            runs.append({'guard': guard, 'reason': reason, 'run': run})
        result = {'name': name, 'file': file, 'build': build, 'runs': runs}
        udp.save(dest/'control.json', result); results.append(result)
    n.require(before == s.u.snapshot(), 'controls change copies only')
    udp.save(output/'controls.json', {'status': 'combined_controls_passed', 'source': before, 'controls': results})
    print('RX_COMBINED_CONTROLS_OK compiled_mutants=3 designated_business_failures=5', flush=True)


def user_builder(kind):
    if kind.startswith('tcp4'):
        app = s.users(QEMU, ZIG)
        if kind == 'tcp4-original':
            return app
        old = app.capture
        def compile_user(args, *positional, **keywords):
            if any(Path(str(arg)).name == 'network.c' for arg in args):
                args = [*args, '-DELARA_TCP_RX_PROBE']
            return old(args, *positional, **keywords)
        app.capture = compile_user
        return app
    if kind == 'udp4':
        return tcp.rx.users(QEMU, ZIG)
    if kind == 'udp6-original':
        return udp.previous.users(QEMU, ZIG)
    return udp.users(QEMU, ZIG)


def guest(output, kind):
    output.mkdir(parents=True, exist_ok=False)
    before = s.u.snapshot()
    app = build_cache.wrap_guest_capture(user_builder(kind), CACHE)
    cache = output/'build-artifacts'; cache.mkdir(parents=True, exist_ok=False)
    feature = {'tcp4': 'network-tcp-rx-probe', 'tcp4-ack-control': 'network-tcp-rx-probe',
               'tcp4-original': 'network-tcp-probe', 'udp4': 'network-rx-owner-probe',
               'udp6': 'network-udp6-rx-owner-probe', 'udp6-worker-control': 'network-udp6-rx-owner-probe',
               'udp6-original': 'network-udp6-probe'}[kind]
    failure = {'tcp4-ack-control': 'TCP4_RX_INJECTED_MUST_WAIT kind=ack',
               'udp6-worker-control': 'RING3_UDP6_RX_OWNER_WAIT_NOT_OBSERVED'}.get(kind)
    candidate = None
    if failure:
        candidate = output/'source'; tcp.rx.source_copy(candidate)
        if kind == 'tcp4-ack-control':
            path = candidate/'src/network/engine/ingress/mod.rs'
            old = 'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {'
            new = 'if packet.payload().is_empty() { return Ok(None); }\n        '+old
        else:
            path = candidate/'src/network_runtime/sockets/mod.rs'
            old = 'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();'
            new = 'let charged_owner = owner;'
        text = path.read_text(encoding='utf-8'); n.require(text.count(old) == 1, 'real hardware control gate')
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
    app.build_kernel(candidate=candidate, output=cache, features=[feature])
    for name in ['users', 'app']:
        if name == 'users':
            shutil.copytree(cache/name, output/name)
        else:
            relative = Path('app/x86_64-unknown-none/release/elara-user-fixture')
            (output/relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cache/relative, output/relative)
    for name in ['kernel.bin', 'kernel-build.json']:
        shutil.copyfile(cache/name, output/name)
    elf = cache/'kernel/x86_64-unknown-none/release/elara-user-kernel'
    shutil.copyfile(elf, output/'kernel.elf')
    raw = []
    original_vm = app.capture_vm
    def capture_vm(command, expected):
        run = original_vm(command, expected)
        raw.append(copy.deepcopy(run)); udp.save(output/'raw-guests.json', raw)
        return run
    app.capture_vm = capture_vm
    old_wire, old_marker = s.wire, s.EXTRA
    try:
        if kind.startswith('tcp4') and kind != 'tcp4-original':
            s.wire, s.EXTRA = tcp.wire, tcp.MARKER
        elif kind == 'udp4':
            s.wire, s.EXTRA = tcp.rx.wire, tcp.rx.MARKER
        elif kind.startswith('udp6'):
            if kind == 'udp6-original':
                s.wire, s.EXTRA = udp.previous.wire, udp.previous.EXTRA
            else:
                s.wire = lambda text: {'udp6_rx': udp.wire(text), 'oracle_controls': udp.oracle_controls(text)}
                s.EXTRA = udp.MARKER
        result = s.tcp_guests(app, output/'kernel.bin', output, 'intx') if kind == 'tcp4-original' else s.guests(app, output/'kernel.bin', output, 'intx', failure=failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_marker
    n.require(before == s.u.snapshot(), 'frozen combined source throughout guest '+kind)
    value = {'status': 'designated_failure' if failure else 'combined_guest_passed', 'kind': kind,
             'source': before, 'result': result, 'build': json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
             'elf_layout': s.entry_layout(output/'kernel.elf'), 'host_network_configuration_changes': 0,
             'cached_target': str(CACHE), 'final_artifacts': cache.relative_to(ROOT).as_posix()}
    udp.save(output/'guest.json', json.loads(json.dumps(value)))
    print('RX_COMBINED_GUEST_OK kind='+kind+' boots='+str(len(raw))+' failure='+str(bool(failure)), flush=True)


def prepare(args):
    OUT.mkdir(parents=True, exist_ok=False)
    head = n.run(['git', 'rev-parse', 'HEAD'], env=n.environment())['output'].strip()
    n.require(head == BASE, 'exact committed ping baseline')
    older = json.loads(args.tcp_baseline.read_text(encoding='utf-8'))
    n.require(len(set(older['new_identities'])) == 13, 'thirteen pinned TCP identities')
    udp.save(OUT/'tcp4-delivery.json', {'new_identities': older['new_identities'],
              'origin_sha256': sha(args.tcp_baseline)})
    original = s.core.run
    def capture(command, **keywords):
        command = list(command)
        n.require(str(command[0]) == 'cargo' and '--target-dir' in command, 'explicit dependency target')
        command[command.index('--target-dir')+1] = CACHE/'native'
        return original(command, **keywords)
    s.core.run = capture
    try:
        dependency, selected = s.core.protocol_dependency()
    finally:
        s.core.run = original
    source = Path(selected[1].split('=', 1)[1])
    frozen = OUT/'protocol-deps'; frozen.mkdir()
    copied = {}
    protocol_crates = {'smoltcp', 'bitflags', 'byteorder', 'cfg_if', 'hash32',
                       'heapless', 'managed', 'stable_deref_trait'}
    for library in source.parent.glob('*.rlib'):
        if library.name[3:].split('-', 1)[0] not in protocol_crates:
            continue
        shutil.copyfile(library, frozen/library.name); copied[library.name] = sha(library)
    selected = ['--extern', 'smoltcp='+str(frozen/source.name), '-L', 'dependency='+str(frozen)]
    udp.save(OUT/'dependency.json', {'dependency': dependency, 'flags': selected, 'copied_dependencies': copied})
    files = n.run(['git','status','--porcelain=v1','--untracked-files=all'], env=n.environment())['output']
    changed = [line[3:] for line in files.splitlines() if line]
    udp.save(OUT/'changed-files.json', changed)
    udp.save(OUT/'prepared.json', {'base': BASE, 'source': s.u.snapshot(), 'cache_root': str(CACHE)})
    print('RX_MAINLINE_PREPARED base='+BASE+' changed='+str(len(changed)), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--stage', choices=['prepare', 'native', 'controls', 'guest'], required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--root-output', type=Path, required=True)
    p.add_argument('--cache-root', type=Path, required=True)
    p.add_argument('--tcp-baseline', type=Path)
    p.add_argument('--kind', choices=['tcp4', 'udp4', 'udp6', 'tcp4-original', 'udp6-original', 'tcp4-ack-control', 'udp6-worker-control'])
    args = p.parse_args(); output = args.output.resolve()
    global OUT, CACHE
    OUT = args.root_output.resolve(); CACHE = build_cache.checked_cache(args.cache_root)
    n.require(OUT.is_relative_to((ROOT/'target').resolve()), 'owned root artifacts')
    original_environment = n.environment
    n.environment = lambda: build_cache.native_environment(original_environment(), CACHE)
    n.require(output.is_relative_to((ROOT/'target').resolve()), 'artifacts only below target')
    if args.stage == 'prepare':
        n.require(args.tcp_baseline is not None and args.tcp_baseline.is_file(), 'existing TCP baseline')
        prepare(args)
    elif args.stage == 'native': native(output)
    elif args.stage == 'controls': controls(output)
    else:
        n.require(args.kind is not None and QEMU.is_file() and ZIG.is_file(), 'actual guest tools and kind')
        guest(output, args.kind)


if __name__ == '__main__':
    main()
