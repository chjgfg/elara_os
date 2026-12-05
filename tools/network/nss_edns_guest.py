"""Full original kernel and private two-case NSS EDNS guests. Explicit APIs only."""
from pathlib import Path
import ast
import copy
import json
import re
import socket
import subprocess
import sys
import threading
import time
import zlib
sys.dont_write_bytecode = True
import nss_edns_installation as install
import nss_edns_marker as barrier
ROOT = install.ROOT
HELPER = ROOT / 'src/user_runtime/apps/net_nss_edns/mod.c'
FEATURE = 'network-nss-edns-seeded-probe'
GRANT = 'SHELL_NSS_EDNS_GRANT udp_server=10.0.2.3 udp_remote=53 udp_local=53000 tcp_server=10.0.2.3 tcp_remote=53 tcp_local=54000 inherited=true'
WATCHDOG = 600
require = install.require

def save(path, value):
    path = Path(path)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    require(json.loads(path.read_bytes()) == value, 'JSON-evidence-roundtrip')


def reference(path):
    path = Path(path).resolve()
    require(path.is_file() and path.is_relative_to(ROOT), 'real-workspace-file-reference')
    raw = path.read_bytes()
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=install.digest(raw))


def checked_reference(row):
    path = ROOT / row['path']
    require(reference(path) == row, 'exact-immutable-file:' + row['path'])
    return path


def original_modules():
    """Lazy imports retain original builders, original scenarios and D-drive cache."""
    sys.path.insert(0, str(ROOT / 'tools/network'))
    import build_cache
    import config_ring3_acceptance as config
    import dhcp_shell_nss_acceptance as shared
    import netd_renewal_acceptance as renewal
    import shell_acceptance as shell
    import user_http11_ring3_acceptance as http
    return dict(cache=build_cache, config=config, shared=shared, renewal=renewal, shell=shell, http=http)


def helper_command(zig, destination):
    path = ROOT / 'tools/network/user_nss_edns_acceptance.py'
    tree = ast.parse(path.read_text(encoding='utf-8'))
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'freestanding')
    expression = next(node.value for node in function.body if isinstance(node, ast.Assign)
                      and any(isinstance(name, ast.Name) and name.id == 'flags' for name in node.targets))
    flags = eval(compile(ast.Expression(expression), str(path), 'eval'), dict(zig=str(zig)))
    sdk = ROOT / 'src/user_runtime/sdk'
    sources = [sdk / relative for relative in ('start.S', 'runtime.c', 'threads.c', 'thread.S',
               'net/dns/mod.c', 'net/resolver/mod.c', 'net/nss/mod.c')] + [HELPER]
    return list(map(str, [*flags, '-I', sdk / 'net', '-I', sdk, *sources, '-o', destination]))


def disk_state(path):
    raw = Path(path).read_bytes()
    return dict(bytes=len(raw), sha256=install.digest(raw),
        archive_sha256=install.digest(raw[install.MIB:2*install.MIB]), tail_sha256=install.digest(raw[-512:]))


def commands(original):
    return ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status',
        'echo NET_SHELL_MEMORY_END', 'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN',
        '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END',
        'echo NSS_EDNS_CLIENT_BEGIN', '/bin/nss-edns-seeded ' + ' '.join(barrier.HOSTS),
        'status', 'echo NSS_EDNS_CLIENT_END', *original]


def capture(app, requested, path, identity, on_line):
    """Always save actual exit/UART/timeout/exception/cleanup before any gate."""
    command = list(map(str, requested))
    result = dict(schema='elara.nss-edns-boot.raw-development.v1', identity=identity,
        requested_command=list(command), command=None, expected_exit=33, exit_code=None,
        seconds=0, stdout='', diagnostics='', uart_commands=[], uart_controls=[],
        requested_uart_commands=list(app.UART_COMMANDS), watchdog_seconds=WATCHDOG,
        timed_out=False, exception=None, cleanup=None)
    lines, diagnostics, sent, controls = [], [], [], []
    listener = connection = stream = process = watchdog = diagnostic_thread = None
    started = time.monotonic()
    expired = threading.Event()
    cleanup_errors = []
    resources_closed = dict(stream=True, connection=True, listener=True)
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0)); listener.listen(1); listener.settimeout(30)
        require(command.count('-serial') == 1 and command[command.index('-serial')+1] == 'stdio', 'original-stdio-before-private-UART-rewrite')
        command[command.index('-serial')+1] = 'chardev:uart'
        command += ['-chardev', 'socket,id=uart,host=127.0.0.1,port=' + str(listener.getsockname()[1])]
        result['command'] = list(command)
        print('COMMAND', subprocess.list2cmdline(command), flush=True)
        process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace')
        def drain():
            try:
                for line in process.stdout:
                    diagnostics.append(line); print(line, end='', flush=True)
            except BaseException as error:
                cleanup_errors.append('diagnostic-reader:' + repr(error))
        diagnostic_thread = threading.Thread(target=drain, name='seeded-qemu-diagnostics', daemon=True)
        diagnostic_thread.start()
        def stop():
            expired.set()
            if process.poll() is None:
                try: process.kill()
                except BaseException as error: cleanup_errors.append('watchdog-kill:' + repr(error))
        watchdog = threading.Timer(WATCHDOG, stop); watchdog.start()
        connection, address = listener.accept()
        require(address[0] == '127.0.0.1', 'only-loopback-UART-peer')
        connection.settimeout(WATCHDOG)
        stream = connection.makefile('r', encoding='utf-8', errors='replace')
        while True:
            try: line = stream.readline()
            except ConnectionResetError: break
            if not line: break
            lines.append(line); print(line, end='', flush=True)
            on_line(line)
            for index, event in enumerate(app.UART_EVENTS):
                if index not in controls and sent and sent[-1] == event[0] and event[1] in line:
                    connection.sendall(event[2]); controls.append(index)
            if line.strip() == 'shell>' and len(sent) < len(app.UART_COMMANDS):
                text = app.UART_COMMANDS[len(sent)]
                connection.sendall((text + '\n').encode('utf-8')); sent.append(text)
        process.wait(timeout=10)
    except BaseException as error:
        result['exception'] = dict(type=type(error).__name__, message=str(error))
    finally:
        if watchdog is not None:
            watchdog.cancel()
            watchdog.join(3)
            if watchdog.is_alive(): cleanup_errors.append('watchdog-thread-not-stopped')
        for name, resource in [('stream', stream), ('connection', connection), ('listener', listener)]:
            if resource is not None:
                try: resource.close()
                except BaseException as error:
                    resources_closed[name] = False
                    cleanup_errors.append(name + ':' + repr(error))
        if process is not None:
            try:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
                result['exit_code'] = process.returncode
            except BaseException as error:
                cleanup_errors.append('process-reclaim:' + repr(error))
        if diagnostic_thread is not None:
            diagnostic_thread.join(3)
            if diagnostic_thread.is_alive(): cleanup_errors.append('diagnostic-thread-not-stopped')
        if process is not None and process.stdout is not None:
            try: process.stdout.close()
            except BaseException as error: cleanup_errors.append('process-stdout-close:' + repr(error))
        result.update(seconds=round(time.monotonic()-started, 3), stdout=''.join(lines),
            diagnostics=''.join(diagnostics), uart_commands=sent, uart_controls=controls,
            timed_out=expired.is_set(), cleanup=dict(errors=cleanup_errors,
                process_stopped=process is None or process.poll() is not None,
                diagnostic_thread_stopped=diagnostic_thread is None or not diagnostic_thread.is_alive(),
                watchdog_thread_stopped=watchdog is None or not watchdog.is_alive(),
                private_UART_resources_closed=all(resources_closed.values()), resources_closed=resources_closed))
        save(path, result)
    return result


def kernel_guard(modules, raw, mode):
    require(raw['exception'] is None and not raw['timed_out'] and not raw['cleanup']['errors'], 'complete-capture-no-timeout-or-hidden-error')
    require(raw['uart_commands'] == raw['requested_uart_commands'], 'all-original-and-helper-UART-commands-consumed')
    modules['http'].kernel_guard(raw, denied=False)
    text = raw['stdout']
    require(text.splitlines().count(GRANT) == 1, 'exact-production-TCP53-inherited-grant')
    require('SHELL_NETWORK_GRANT explicit_udp53_tcp80 inherited=true' not in text, 'no-false-TCP80-grant-marker')
    require(re.findall(r'^DATA_(CREATED|RETAINED)$', text, re.M) == ['CREATED' if mode == 'cold' else 'RETAINED'], 'original-cold-warm-persistence')
    for marker in ('hello shell', 'disk-input!', 'error=2', 'hello data\nagain', 'status=47'):
        require(marker in text, 'original-Shell-response:' + marker)
    segments = re.findall(r'^NSS_EDNS_CLIENT_BEGIN\n(.*?)^NSS_EDNS_CLIENT_END$', text, re.M | re.S)
    require(len(segments) == 1 and re.findall(r'^[0-9]+$', segments[0], re.M) == ['0'], 'real-helper-single-zero-status')


def features(irq):
    require(irq in ('intx', 'msix'), 'known-interrupt-profile')
    return [FEATURE] + (['network-msix-probe'] if irq == 'msix' else [])


def snapshot():
    import unified_irq_acceptance as unified
    return unified.snapshot()


def source_guard(source):
    require(isinstance(source, dict) and isinstance(source.get('entries'), dict), 'formal-source-closure-shape')
    entries = source['entries']; required = snapshot()['entries']
    require(source['files'] == len(entries) and all(entries.get(path) == digest for path, digest in required.items()), 'formal-source-covers-original-full-closure')
    require(source['sha256'] == install.digest(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()), 'formal-source-hash-binds-all-entries')
    for relative, expected in entries.items():
        path = (ROOT / relative).resolve()
        require(path.is_relative_to(ROOT) and path.is_file() and path.relative_to(ROOT).as_posix() == relative
                and not relative.startswith('target/'), 'formal-source-canonical-production-only')
        require(install.sha(path) == expected, 'formal-source-bytes:' + relative)
    return source


def git_head():
    result = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True, encoding='utf-8', check=True)
    return result.stdout.strip()


def app_for(value):
    modules = original_modules()
    cache = Path(value['cache_root']).resolve()
    require(cache == (ROOT / 'target/network-guest-build-cache').resolve(), 'same-existing-D-drive-cache-only')
    modules['shared'].configure_build_cache(cache)
    app = modules['shell'].users(Path(value['qemu']), Path(value['zig']))
    app = modules['cache'].wrap_guest_capture(app, cache)
    app.snapshot = snapshot
    return app, modules


def build(output, *, zig=None, qemu=None, cache_root=None, irq='intx', cpu='max', source=None, integration_base=None):
    output = Path(output).resolve()
    require(output.is_relative_to((ROOT / 'target').resolve()) and not output.exists(), 'fresh-owned-target-build')
    require(integration_base and git_head() == integration_base, 'explicit-current-integration-BASE')
    require(cpu == 'max', 'original-xsave-max-CPU-profile')
    platform = ROOT / 'target/platform-tools'
    zig = Path(zig) if zig else platform / 'zig-x86_64-windows-0.14.1/zig.exe'
    qemu = Path(qemu) if qemu else platform / 'qemu-20260811/qemu-system-x86_64.exe'
    require(zig.is_file() and qemu.is_file() and HELPER.is_file(), 'real-production-helper-and-tools')
    expected_source = source_guard(source or snapshot())
    value = dict(zig=str(zig.resolve()), qemu=str(qemu.resolve()), cache_root=str(Path(cache_root or ROOT / 'target/network-guest-build-cache').resolve()))
    app, modules = app_for(value); original = app.build_users
    def build_users(root, destination):
        require(Path(root).resolve() == ROOT, 'actual-production-build-root')
        original(root, destination)
        image = destination / 'users/nss_edns_seeded'
        result = app.capture(helper_command(zig, image)); raw = image.read_bytes()
        require(len(raw) <= 16384, 'unchanged-original-16KiB-helper')
        app.NSS_EDNS_BUILD = dict(result=result, image=reference(image), source=reference(HELPER),
            elf=install.original_gates()['elf_audit'](raw), capacity_controls=install.original_gates()['elf_controls'](raw))
    app.build_users = build_users; output.mkdir(parents=True)
    state = dict(schema='elara.nss-edns-guest.build.v1', status='building', integration_base=integration_base,
        output=output.relative_to(ROOT).as_posix(), source=expected_source, irq=irq, cpu=cpu,
        original_scenarios=reference(ROOT / 'docs/network-shell-acceptance-2026-12-02.json'),
        tools=value, features=features(irq), actual_guest_boots=0, formal_acceptance=False)
    save(output / 'build-state.json', state)
    try:
        kernel = app.build_kernel(output=output, features=features(irq))
        receipt = json.loads((output / 'kernel-build.json').read_bytes())
        require(receipt['features'] == features(irq) and receipt['build']['exit_code'] == receipt['clippy']['exit_code'] == 0, 'strict-original-full-kernel-build-clippy')
        disk, tail = modules['shell'].disk(app, output)
        volume = install.install_disk(disk, checked_reference(app.NSS_EDNS_BUILD['image']).read_bytes())
        require(disk.read_bytes()[-512:] == tail, 'unchanged-original-async-tail')
        state.update(status='built_not_booted', kernel=reference(kernel),
            kernel_elf=reference(output / 'kernel/x86_64-unknown-none/release/elara-user-kernel'),
            kernel_build=reference(output / 'kernel-build.json'), helper=app.NSS_EDNS_BUILD,
            original_uart_commands=list(app.UART_COMMANDS), original_uart_events=[
                [name, trigger, payload.hex()] for name, trigger, payload in app.UART_EVENTS],
            disk=disk.relative_to(ROOT).as_posix(), volume=volume, initial_disk=disk_state(disk))
        source_guard(expected_source)
        require(git_head() == integration_base, 'frozen-production-BASE-through-full-build')
        save(output / 'build-state.json', state); return state
    except BaseException as error:
        state.update(status='build_failed', exception=dict(type=type(error).__name__, message=str(error)))
        save(output / 'build-state.json', state); raise


def oracle():
    import nss_edns_oracle
    return nss_edns_oracle


def run_group(state):
    require(state['status'] == 'built_not_booted', 'exact-unbooted-build')
    source_guard(state['source'])
    require(git_head() == state['integration_base'], 'same-integration-BASE-through-guests')
    for key in ('kernel', 'kernel_elf', 'kernel_build', 'original_scenarios'):
        checked_reference(state[key])
    checked_reference(state['helper']['image'])
    previous = state['initial_disk']; boots = []
    for mode in ('cold', 'warm'):
        boot = run_boot(state['tools'], state, mode, previous)
        boots.append(reference(ROOT / state['output'] / ('boot-' + mode + '.json')))
        previous = boot['disk_after']
    result = dict(schema='elara.nss-edns-guest.group.v1', status='two-case-development-passed',
        irq=state['irq'], cpu=state['cpu'], source=state['source'], integration_base=state['integration_base'],
        build=reference(ROOT / state['output'] / 'build-state.json'), actual_guest_boots=2, cases_per_boot=2,
        boots=boots, final_disk=previous, formal_acceptance=False,
        interrupt_scope='NIC remains INTx; msix group is original block-device MSI-X coexistence only')
    save(ROOT / state['output'] / 'group.json', result); return result


def run(output, *, zig=None, qemu=None, cache_root=None, source=None, integration_base=None, irqs=('intx', 'msix')):
    output = Path(output).resolve()
    require(tuple(irqs) in (('intx',), ('intx', 'msix')), 'explicit-two-or-four-boot-mechanism-scope')
    require(output.is_relative_to((ROOT / 'target').resolve()) and not output.exists(), 'fresh-four-boot-output')
    require(integration_base and git_head() == integration_base, 'explicit-current-integration-BASE')
    output.mkdir(parents=True); groups = []
    for irq in irqs:
        state = build(output / irq, zig=zig, qemu=qemu, cache_root=cache_root, irq=irq,
                      source=source, integration_base=integration_base)
        groups.append(run_group(state))
    result = dict(schema='elara.nss-edns-guest.v1', status='not_accepted', groups=groups,
        source=source_guard(source or snapshot()), integration_base=integration_base,
        actual_guest_boots=2 * len(groups), cases_per_boot=2, formal_acceptance=False,
        full_matrix_proven=False, public_CLI_EDNS_proven=False, permission_negative_boots=0,
        public_network_connections=0, host_network_configuration_changes=False)
    save(output / 'guest.json', result); return result


def preflight(value):
    require(value['schema'] == 'elara.nss-edns-guest.v1' and value['actual_guest_boots'] == 2 * len(value['groups']), 'guest-shape-and-actual-boot-count')
    require([group['irq'] for group in value['groups']] in (['intx'], ['intx', 'msix']), 'ordered-declared-IRQ-groups')
    require(value['cases_per_boot'] == 2 and value['permission_negative_boots'] == 0
            and value['full_matrix_proven'] is False and value['public_CLI_EDNS_proven'] is False, 'precise-two-case-positive-scope')
    return dict(groups=len(value['groups']), success_profiles=2, actual_guest_boots=value['actual_guest_boots'], formal_acceptance=False)


def validate(value, source):
    scope = preflight(value)
    require(source == value['source'], 'same-driver-and-guest-source')
    source_guard(source)
    require(git_head() == value['integration_base'], 'same-BASE-independent-replay')
    modules = original_modules(); replayed = []
    for group in value['groups']:
        require(group['source'] == source and group['integration_base'] == value['integration_base']
                and group['actual_guest_boots'] == 2 and group['cases_per_boot'] == 2, 'same-source-two-cold-warm-group')
        state = json.loads(checked_reference(group['build']).read_bytes())
        require(state['irq'] == group['irq'] and state['source'] == source and state['features'] == features(group['irq']), 'exact-replayed-full-kernel-profile')
        for key in ('kernel', 'kernel_elf', 'original_scenarios'):
            checked_reference(state[key])
        kernel = json.loads(checked_reference(state['kernel_build']).read_bytes())
        require(kernel['features'] == features(group['irq']) and kernel['build']['exit_code'] == kernel['clippy']['exit_code'] == 0, 'replayed-real-build-clippy-features')
        helper = state['helper']; image = checked_reference(helper['image'])
        require(reference(HELPER) == helper['source'] and helper['result']['exit_code'] == 0
                and helper['result']['command'] == helper_command(state['tools']['zig'], image), 'same-production-app-and-strict-link-command')
        require(install.original_gates()['elf_audit'](image.read_bytes()) == helper['elf'], 'recomputed-real-helper-ELF-gate')
        require(install.original_gates()['elf_controls'](image.read_bytes()) == helper['capacity_controls'], 'recomputed-original-ELF-controls')
        require(len(group['boots']) == 2, 'exact-two-observation-artifacts')
        previous = state['initial_disk']
        for mode, row in zip(('cold', 'warm'), group['boots']):
            observed = json.loads(checked_reference(row).read_bytes())
            raw = json.loads(checked_reference(observed['raw_observation']).read_bytes())
            require(raw == observed['raw_capture'] and observed['mode'] == mode
                    and observed['disk_before'] == previous, 'raw-UART-and-same-disk-observation-chain')
            require(observed['identity']['kernel'] == state['kernel'] and observed['identity']['helper'] == helper['image']
                    and observed['identity']['source'] == source and observed['identity']['irq'] == group['irq'], 'same-kernel-source-helper-and-IRQ')
            require(observed['fixture_errors'] == [] and observed['fixture_peer_closed'] in ('eof', 'reset')
                    and observed['fixture_cleanup']['context_error'] is None and observed['fixture_cleanup']['thread_stopped']
                    and observed['fixture_cleanup']['pending_unarmed_frames'] == 0, 'replayed-real-adapter-cleanup')
            payload = zlib.decompress(checked_reference(observed['disk_snapshot']).read_bytes())
            after = dict(bytes=len(payload), sha256=install.digest(payload), archive_sha256=install.digest(payload[install.MIB:2*install.MIB]), tail_sha256=install.digest(payload[-512:]))
            require(after == observed['disk_after'] and after['archive_sha256'] == previous['archive_sha256']
                    and after['tail_sha256'] == previous['tail_sha256'], 'full-disk-reimport-and-original-archive-tail')
            require(install.members(payload[install.MIB:2*install.MIB]) == state['volume']['after_members'], 'replayed-all-original-USTAR-metadata-payloads')
            require(install.original_gates()['archive_preflight'](payload[install.MIB:2*install.MIB]) == state['volume']['capacity'], 'replayed-original-32-file-gate')
            require(barrier.bind_windows(raw['stdout'], observed['backend_events']) == observed['windows'], 'independent-UART-window-rebind')
            kernel_guard(modules, raw, mode)
            require(oracle().audit_helper_observation(observed) == observed['derived'], 'independent-original-provider-wire-report-deadline-replay')
            require(oracle().audit_capture_controls(observed) == observed['capture_controls'], 'independent-full-capture-cleanup-controls')
            require(modules['http'].kernel_controls(raw, denied=False) == observed['original_kernel_controls'], 'independent-original-21-kernel-controls')
            mechanisms = []
            for marker in ('USER_ACCEPTANCE_OK', 'EXTERNAL_DMA_RECLAIM pages=3', 'DEVICE_ASYNC_SUBMITTED 2',
                           'DEVICE_ASYNC_COMPLETED 2 irq=', 'CONTEXT_MODE xsave-avx', GRANT,
                           'DATA_CREATED' if mode == 'cold' else 'DATA_RETAINED'):
                changed = copy.deepcopy(raw); changed['stdout'] = changed['stdout'].replace(marker, 'OMITTED_CONTROL', 1)
                require(changed != raw, 'effective-replay-mechanism-control')
                try: kernel_guard(modules, changed, mode)
                except AssertionError: mechanisms.append(marker)
                else: raise AssertionError('accepted-replayed-missing-mechanism:' + marker)
            require(mechanisms == observed['mechanism_controls'], 'independent-DMA-reclaim-and-persistence-controls')
            previous = after
        require(previous == group['final_disk'] and disk_state(ROOT / state['disk']) == previous, 'final-same-disk-still-current')
        replayed.append(dict(irq=group['irq'], boots=2, original_kernel_scenarios=21))
    return dict(scope=scope, replayed=replayed, source=source['sha256'], formal_acceptance=False)

def run_boot(value, state, mode, previous):
    directory = ROOT / state['output']
    app, modules = app_for(value)
    app.UART_COMMANDS = commands(state['original_uart_commands'])
    require([[name, trigger, payload.hex()] for name, trigger, payload in app.UART_EVENTS] ==
            state['original_uart_events'], 'all-original-interactive-UART-events')
    disk = ROOT / state['disk']; before = disk_state(disk)
    require(before == previous, 'exact-initial-or-previous-same-disk-state')
    kernel = checked_reference(state['kernel'])
    destination = directory / ('boot-' + mode + '.json')
    raw_path = directory / ('boot-' + mode + '-raw.json')
    require(not destination.exists() and not raw_path.exists(), 'fresh-boot-evidence-no-overwrite')
    ident = dict(integration_base=state['integration_base'], mode=mode, kernel=state['kernel'],
                 helper=state['helper']['image'], disk_before=before, source=state['source'], irq=state['irq'], cpu=state['cpu'])
    server = barrier.MarkerServer(); context_error = None; raw = None
    try:
        server.__enter__()
        command = modules['config'].vm_command(app, kernel, disk)
        command[command.index('-cpu')+1] = state['cpu']
        command[command.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:' + str(server.port)
        modules['renewal'].command_guard(list(map(str, command)), kernel, Path(value['qemu']), server.port, disk)
        raw = capture(app, command, raw_path, ident, server.on_uart_line)
    except BaseException as error:
        context_error = dict(type=type(error).__name__, message=str(error))
    finally:
        try: server.__exit__(None, None, None)
        except BaseException as error:
            context_error = dict(type=type(error).__name__, message=str(error))
    after = disk_state(disk)
    compressed = directory / ('boot-' + mode + '-after.raw.zlib')
    disk_bytes = disk.read_bytes(); compressed.write_bytes(zlib.compress(disk_bytes, 9))
    require(zlib.decompress(compressed.read_bytes()) == disk_bytes, 'full-postboot-disk-reimport-roundtrip')
    record = dict(schema='elara.nss-edns-boot.observation-development.v1', status='captured_not_audited',
        mode=mode, identity=ident, raw_capture=raw, backend_events=copy.deepcopy(server.events),
        fixture_errors=list(server.errors), fixture_peer_closed=server.peer_closed,
        fixture_cleanup=dict(stopped=server.stopped.is_set(),
            thread_stopped=server.thread is None or not server.thread.is_alive(),
            pending_unarmed_frames=len(server.peer.pending_frames), context_error=context_error),
        fixture_rows=copy.deepcopy(server.peer.rows), uart_marker_observations=list(server.markers),
        barriers=list(server.peer.barriers), windows=[], disk_before=before, disk_after=after,
        disk_snapshot=reference(compressed), raw_observation=reference(raw_path) if raw_path.exists() else None,
        actual_port=server.port, guest_boot_attempted=raw is not None, formal_acceptance=False,
        host_network_configuration_changes=False, public_network_connections=0)
    save(destination, record)
    try:
        require(raw is not None and context_error is None and not server.errors, 'complete-private-adapter-and-capture')
        require(record['fixture_cleanup']['thread_stopped'] and not server.peer.pending_frames, 'fixture-full-bounded-reclaim')
        require(server.peer_closed in ('eof', 'reset'), 'actual-QEMU-peer-closed')
        require(after['archive_sha256'] == before['archive_sha256'] and after['tail_sha256'] == before['tail_sha256'], 'original-archive-and-async-tail-unchanged-after-boot')
        record['windows'] = barrier.bind_windows(raw['stdout'], server.events)
        save(destination, record)
        kernel_guard(modules, raw, mode)
        record['derived'] = oracle().audit_helper_observation(record)
        record['capture_controls'] = oracle().audit_capture_controls(record)
        record['original_kernel_controls'] = modules['http'].kernel_controls(raw, denied=False)
        missing_mechanisms = []
        for marker in ('USER_ACCEPTANCE_OK', 'EXTERNAL_DMA_RECLAIM pages=3',
                       'DEVICE_ASYNC_SUBMITTED 2', 'DEVICE_ASYNC_COMPLETED 2 irq=',
                       'CONTEXT_MODE xsave-avx', GRANT,
                       'DATA_CREATED' if mode == 'cold' else 'DATA_RETAINED'):
            changed = copy.deepcopy(raw); changed['stdout'] = changed['stdout'].replace(marker, 'OMITTED_CONTROL', 1)
            require(changed != raw, 'effective-kernel-mechanism-control')
            try: kernel_guard(modules, changed, mode)
            except AssertionError: missing_mechanisms.append(marker)
            else: raise AssertionError('accepted-missing-kernel-mechanism:' + marker)
        record['mechanism_controls'] = missing_mechanisms
        source_guard(state['source'])
        require(git_head() == state['integration_base'], 'frozen-production-through-boot')
        record['status'] = 'two_case_full_guest_passed_not_formal_module_acceptance'
        save(destination, record)
        print('NSS_EDNS_TWO_CASE_BOOT_OK mode=' + mode + ' actual_exit=33 full_original_kernel=1 status=not_accepted', flush=True)
        return record
    except BaseException as error:
        record.update(status='guest_or_audit_failed', audit_exception=dict(type=type(error).__name__, message=str(error)))
        save(destination, record)
        raise
