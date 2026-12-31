"""Real original-worker NUD development boots; not the formal full matrix."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import zlib
sys.dont_write_bytecode = True
import ping6_guest as h
import nic_acceptance as runner
import ipv6_nud_fixture as peer
import ipv6_nud_volume as volume
import ipv6_nud_wire as wire
ROOT = h.ROOT


def commands():
    result = h.commands('allowed')
    # Real Shell sleeps use the existing 10ms tick clock. No clock mutation.
    for index, ticks in ((1, 5000), (2, 510), (3, 400)):
        before = result.index('echo PING6_COMMAND_' + str(index) + '_BEGIN')
        result[before:before] = ['echo NUD_WAIT_' + str(index) + '_BEGIN',
                                'sleep ' + str(ticks), 'status',
                                'echo NUD_WAIT_' + str(index) + '_END']
    return result


def inputs():
    paths = [p for p in (ROOT/'src').rglob('*') if p.is_file()]
    paths += [p for p in (ROOT/'tools').rglob('*.py') if '__pycache__' not in p.parts]
    paths += [ROOT/'Cargo.toml', ROOT/'Cargo.lock']
    return sorted(set(paths))


def hashes(paths):
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def run(out, *, learning=False, router=False, slaac=False, prefix=False, query6=False):
    assert sum((learning, router, slaac, prefix, query6)) <= 1
    slaac = slaac or prefix or query6
    if slaac:
        import ipv6_slaac_fixture as fixture
        if query6:
            import ipv6_query_wire as replay
        else:
            import ipv6_slaac_wire as replay
        feature = 'network-ipv6-query-probe' if query6 else 'network-ipv6-slaac-probe'
    elif router:
        import ipv6_rs_fixture as fixture
        import ipv6_rs_wire as replay
        feature = 'network-ipv6-rs-probe'
    elif learning:
        import ipv6_nd_learning_fixture as fixture
        import ipv6_nd_learning_wire as replay
        feature = 'network-ipv6-nd-learning-probe'
    else:
        fixture, replay, feature = peer, wire, 'network-ipv6-nud-probe'
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(); runner.OUT = out
    paths = inputs(); sources = hashes(paths)
    with tarfile.open(out/'frozen-sources.tar.gz', 'x:gz') as archive:
        for p in paths:
            archive.add(p, arcname=p.relative_to(ROOT).as_posix(), recursive=False)
    state = dict(status='running', formal=False, sources=sources, boots={},
                 public_connections=0, windows_changes=0, full_nud=False)
    def save():
        (out/'development.json').write_text(json.dumps(state, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    save()
    try:
        cache = h.build_cache.checked_cache(h.build_cache.CACHE_ROOT)
        h.shared.configure_build_cache(cache)
        from types import SimpleNamespace
        args = SimpleNamespace(qemu=ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe',
                               zig=ROOT/'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        assert args.qemu.is_file() and args.zig.is_file()
        app = h.users(args, cache); app.snapshot = lambda: sources
        native_capture = app.capture_vm
        original_commands = list(app.UART_COMMANDS)
        image = out/'image'; image.mkdir()
        kernel = app.build_kernel(output=image, features=[feature])
        state['build'] = json.loads((image/'kernel-build.json').read_bytes()); save()
        ip = None
        if query6:
            sdk = ROOT/'src/user_runtime/sdk'
            ip = image/'users/ip'
            state['ip_build'] = app.capture([*h.compiler_memory.flags(args.zig), sdk/'start.S', sdk/'runtime.c',
                sdk/'threads.c', sdk/'thread.S', sdk/'net/config/mod.c', ROOT/'src/user_runtime/apps/net_config/mod.c', '-o', ip])
            assert state['ip_build']['exit_code'] == 0
        state['volume'] = volume.prepare(h, app, image, ip=ip); save()
        initial = zlib.decompress(h.product(state['volume']['initial']).read_bytes())
        disk = ROOT/state['volume']['disk']
        modes = ('prefix',) if query6 else fixture.RECOVERY_MODES if prefix else fixture.MODES
        for mode in modes:
            disk.write_bytes(initial)
            record = dict(status='running', fixture_errors=[])
            state['boots'][mode] = record; save()
            app.UART_COMMANDS = (fixture.commands(mode) if learning or router or slaac else commands()) + original_commands
            if query6:
                for after, label, index in [('SLAAC_WAIT_END','ACTIVE',1), ('SLAAC_NUD_END','CONFIRMED',1),
                                            ('PING6_COMMAND_3_END','DENIED',2)]:
                    at = app.UART_COMMANDS.index('echo '+after)+1
                    app.UART_COMMANDS[at:at] = ['echo QUERY6_'+label+'_BEGIN','/bin/ip -6 status net'+str(index),
                                               'status','echo QUERY6_'+label+'_END']
            server = fixture.Fixture(mode)
            try:
                with server:
                    def capture(command, expected, on_line=None):
                        def line(text):
                            server.on_line(text)
                            if on_line is not None: on_line(text)
                        return native_capture(command, expected, line, timeout=600)
                    app.capture_vm = capture
                    identity = dict(mode=mode, kernel_sha256=hashlib.sha256(kernel.read_bytes()).hexdigest(),
                                    disk_before_sha256=hashlib.sha256(initial).hexdigest())
                    record['run'] = h.config.capture(app, h.vm_command(args.qemu, kernel, disk, server.port, 'max'),
                                                    out/(mode+'-raw.json'), identity)
            finally:
                record.update(backend_events=server.events, fixture_errors=server.errors, peer_closed=server.peer_closed)
                save()
            assert not server.errors, server.errors
            h.kernel_guard(record['run'], 'allowed', 'intx', 'max', 'cold')
            if query6:
                replay.commands(record['run'])
            record['wire'] = replay.verify(record['run']['stdout'], server.events, mode)
            record['status'] = 'development_boot_passed'; save()
            assert sources == hashes(paths), 'frozen inputs changed'
            print('NUD_LIFECYCLE_BOOT_OK mode='+mode+' Echo=4 DNS=4 formal=false', flush=True)
        state['status'] = 'development_lifecycle_passed'; save()
        print('NUD_LIFECYCLE_DEVELOPMENT_OK boots='+str(len(modes))+' formal=false full_nud=false', flush=True)
    except BaseException as error:
        state.update(status='failed', error=repr(error)); save(); raise
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--out-dir', type=Path, required=True)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument('--learning', action='store_true')
    profile.add_argument('--router', action='store_true')
    profile.add_argument('--slaac', action='store_true')
    profile.add_argument('--prefix', action='store_true')
    profile.add_argument('--query6', action='store_true')
    args = parser.parse_args(); run(args.out_dir, learning=args.learning, router=args.router, slaac=args.slaac, prefix=args.prefix, query6=args.query6)
