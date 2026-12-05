"""Thirteen real public-CLI entropy boots on private loopback Ethernet.

No Windows network configuration or public connection is changed. Every
negative boot must still finish the original successful kernel lifecycle.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import threading
import time
import zlib

sys.dont_write_bytecode = True
import build_cache
import cli_dns_entropy_driver as driver
import cli_dns_entropy_fixture as fixture
import cli_dns_entropy_wire as wire
import cli_vfs_denied_acceptance as vfs
import config_ring3_acceptance as config
import dhcp_shell_nss_acceptance as shared
import dhcp_shell_nss_fixed as fixed
import net_service_integration as service
import netd_renewal_acceptance as renewal
import shell_acceptance as sh
import tcp6_rx_mainline as closure
import user_http11_ring3_acceptance as http

ROOT = sh.ROOT
SCHEMA = 'elara.cli-dns-entropy-guest.v1'
MIB = 1024 * 1024
IMAGE = 'cli_dns_entropy'
EXPORTS = '{ global: _start; local: *; };'
require, sha, save = shared.require, shared.sha, shared.save
MATRIX = tuple((selector, state, mode) for selector in ('fixed', 'dhcp')
               for state in wire.STATES
               for mode in (('cold', 'warm') if state == 'approved' else ('cold',))) + (('fixed', 'vfs', 'cold'),)
PIPE_COMMAND = 'cat </home/input|cat|cat >/data/entropy-pipeline'
WATCHDOG_SECONDS = 600


def snapshot():
    return closure.snapshot()


def ref(path):
    path = Path(path).resolve()
    require(path.is_file() and path.is_relative_to((ROOT/'target').resolve()), 'real product below current target')
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=path.stat().st_size, sha256=sha(path))


def product(value):
    path = shared.artifact(value['path'])
    require(ref(path) == value, 'immutable product bytes: ' + value['path'])
    return path


def driver_command(zig, root, source, exports, destination):
    sdk = Path(root)/'src/user_runtime/sdk'
    return list(map(str, [*config.compiler_memory.flags(zig), '-flto',
        '-fno-inline-functions', '-finline-hint-functions', '-fomit-frame-pointer',
        '-fno-ident', '-I', sdk, '-Wl,--no-undefined',
        '-Wl,--version-script=' + str(exports), sdk/'start.S', sdk/'runtime.c',
        sdk/'threads.c', sdk/'thread.S', sdk/'net/dns_config/mod.c',
        sdk/'net/dhcp/mod.c', source, '-o', destination]))


def users(args):
    app = service.users(args)
    previous = app.build_users
    def build(root, output):
        previous(root, output)
        source, exports, destination = [output/'users'/name for name in
            ('cli_dns_entropy.c', 'cli_dns_entropy.exports', IMAGE)]
        source.write_text(driver.SOURCE, encoding='utf-8', newline='')
        exports.write_text(EXPORTS, encoding='ascii', newline='')
        result = app.capture(driver_command(args.zig, root, source, exports, destination))
        audit = config.elf.elf_audit(destination.read_bytes())
        require(destination.stat().st_size <= 16384, 'unchanged original coordinator ELF limit')
        app.ENTROPY_DRIVER_BUILD = dict(source=ref(source), exports=ref(exports),
                                        image=ref(destination), audit=audit, result=result)
    app.build_users = build
    app.snapshot = snapshot
    app.capture_vm = lambda command, expected, on_line=None: capture_vm(app, command, expected, on_line)
    return app


def capture_vm(app, command, expected, on_line=None):
    """Original UART choreography with an explicit, recorded 600s watchdog."""
    command = list(map(str, command)); listener = socket.socket()
    listener.bind(('127.0.0.1', 0)); listener.listen(1); listener.settimeout(30)
    command[command.index('-serial') + 1] = 'chardev:uart'
    command += ['-chardev', 'socket,id=uart,host=127.0.0.1,port=' + str(listener.getsockname()[1])]
    print('COMMAND', subprocess.list2cmdline(command), flush=True)
    started = time.monotonic(); lines, sent, controls = [], [], []
    requested = list(app.UART_COMMANDS)
    process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding='utf-8', errors='replace')
    expired = threading.Event()
    def stop():
        expired.set(); process.kill()
    watchdog = threading.Timer(WATCHDOG_SECONDS, stop); watchdog.start()
    connection = stream = None
    try:
        connection, peer = listener.accept()
        require(peer[0] == '127.0.0.1', 'only private UART peer')
        connection.settimeout(WATCHDOG_SECONDS)
        stream = connection.makefile('r', encoding='utf-8', errors='replace')
        while True:
            try: line = stream.readline()
            except ConnectionResetError: break
            if not line: break
            print(line, end='', flush=True); lines.append(line)
            if on_line is not None: on_line(line)
            for index, event in enumerate(app.UART_EVENTS):
                if index not in controls and sent and sent[-1] == event[0] and event[1] in line:
                    connection.sendall(event[2]); controls.append(index)
            if line.strip() == 'shell>' and len(sent) < len(requested):
                text = requested[len(sent)]; connection.sendall((text + '\n').encode()); sent.append(text)
        code = process.wait(); diagnostics = process.stdout.read()
        if diagnostics: print(diagnostics, end='', flush=True); lines.append(diagnostics)
    finally:
        watchdog.cancel(); listener.close()
        if stream is not None: stream.close()
        if connection is not None: connection.close()
        if process.poll() is None: process.kill(); process.wait()
    result = dict(command=command, exit_code=code, seconds=round(time.monotonic()-started, 3),
                  stdout=''.join(lines), uart_commands=sent, uart_controls=controls)
    print('COMMAND_EXIT', code, 'seconds', result['seconds'], flush=True)
    require(not expired.is_set() and code == expected, 'full guest finishes before explicit watchdog with expected exit')
    require(sent == requested, 'all original and new UART commands consumed')
    for text in ('hello shell', 'disk-input!', 'error=2', 'hello data\nagain', 'status=47'):
        require(text in result['stdout'], 'original Shell response retained: ' + text)
    return result


def command_list(selector, state):
    member = '/bin/dhcp_shell_nss' if selector == 'dhcp' else '/bin/cli_dns_entropy'
    result = ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status',
        'echo NET_SHELL_MEMORY_END', 'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN',
        '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END',
        member + ' ' + selector + ' ' + state, 'status']
    if state == 'approved':
        result += ['echo CLI_ENTROPY_PIPE_BEGIN', PIPE_COMMAND, 'status',
                   'cat /data/entropy-pipeline', 'status', 'echo CLI_ENTROPY_PIPE_END']
    return result


def archive_bytes(base, output, selector, state):
    stream = io.BytesIO()
    replacements = {}
    if selector == 'dhcp':
        replacements.update(shared.CONFIG)
        replacements.update({'bin/' + name: ((output/'users'/name).read_bytes(), 0o111)
                             for name in ('ip', 'netcfg', 'netd')})
    member = 'bin/dhcp_shell_nss' if selector == 'dhcp' else 'bin/cli_dns_entropy'
    replacements[member] = ((output/'users'/IMAGE).read_bytes(), 0o111)
    with tarfile.open(fileobj=io.BytesIO(base), mode='r:') as source:
        require(len(source.getmembers()) == 29, 'original fixed29 base archive')
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as target:
            for item in source.getmembers():
                if item.name in replacements or (selector == 'dhcp' and item.name == 'lib/net-http'): continue
                target.addfile(item, source.extractfile(item))
            for name, (payload, mode) in replacements.items():
                item = tarfile.TarInfo(name); item.size, item.mode, item.mtime = len(payload), mode, 0
                target.addfile(item, io.BytesIO(payload))
    data = stream.getvalue()
    if state == 'vfs': data = vfs.set_resolv_mode(data, 0)
    capacity = shared.archive_preflight(data)
    require(capacity['regular_files'] == (32 if selector == 'dhcp' else 30), 'original fixed30/DHCP32 capacity retained')
    return data + bytes(MIB - len(data))


def members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        items = archive.getmembers()
        require(len(items) == len({m.name for m in items}) and all(m.isfile() for m in items), 'unique real regular archive members')
        return {m.name: dict(mode=m.mode, bytes=m.size, sha256=hashlib.sha256(archive.extractfile(m).read()).hexdigest()) for m in items}


def prepare(app, output, selector, state):
    disk, block = sh.disk(app, output)
    original = disk.read_bytes(); base = original[MIB:2*MIB]
    data = archive_bytes(base, output, selector, state)
    changed = bytearray(original); changed[MIB:2*MIB] = data
    disk.write_bytes(changed)
    archive = output/'entropy-archive.tar'; archive.write_bytes(data)
    return dict(disk=disk.relative_to(ROOT).as_posix(), archive=ref(archive),
        members=members(data), initial=vfs.disk_state(disk),
        archive_capacity=shared.archive_preflight(data), tail_sha256=hashlib.sha256(block).hexdigest(),
        capacity_controls=shared.capacity_controls(data, (output/'users/net_http').read_bytes()) if selector == 'dhcp' else None)


def pipeline_guard(out, state):
    markers = re.findall(r'^NETWORK_CLI_UART_DUPLEX object=3 token=([0-9]+) stream_handles=1$', out, re.M)
    grant = wire.records(out, 'NETWORK_CLI_ENTROPY_GRANT')
    require(len(markers) == 1 and int(markers[0]) > 0 and len(grant) == 1 and markers[0] != grant[0]['token'], 'one real duplex UART capability plus separate entropy capability')
    if state != 'approved': return dict(duplex_uart=True, three_stage_redirect=False)
    part = re.findall(r'^CLI_ENTROPY_PIPE_BEGIN\n(.*?)^CLI_ENTROPY_PIPE_END$', out, re.M | re.S)
    require(len(part) == 1, 'one actual three-stage double-redirection Shell regression')
    cleaned = re.sub(r'^(?:shell>|foreground=[0-9]+)\n', '', part[0], flags=re.M)
    require(cleaned == '0\ndisk-input!\n0\n', 'three real stages, two redirections and readback preserve exact contents/status')
    return dict(duplex_uart=True, three_stage_redirect=True, command=PIPE_COMMAND, statuses=[0, 0], contents='disk-input!\n')


def kernel_guard(result, selector, mode):
    require(selector in ('fixed', 'dhcp') and mode in ('cold', 'warm'), 'known original kernel selector and persistence mode')
    if selector == 'dhcp': shared.kernel_guard(result)
    else: vfs.kernel_guard(result, mode)
    require(re.findall(r'^DATA_(CREATED|RETAINED)$', result['stdout'], re.M) == ['RETAINED' if mode == 'warm' else 'CREATED'], 'true cold/warm same-disk persistence')
    require('FAIL ' not in result['stdout'], 'zero hidden kernel assertion')


def kernel_controls(result, selector, mode):
    """Keep every original scenario and mechanism under its actual selector."""
    kernel_guard(result, selector, mode)
    names = renewal.config.expected_passes(False) if selector == 'dhcp' else http.expected_passes(False)
    cases = []
    for name in names:
        changed = copy.deepcopy(result)
        changed['stdout'] = changed['stdout'].replace('PASS ' + name + '\n', 'HIDDEN ' + name + '\n', 1)
        cases.append(('missing:' + name, changed))
    for name, key, value in (('exit-code', 'exit_code', 0), ('uart-controls', 'uart_controls', [0])):
        changed = copy.deepcopy(result); changed[key] = value; cases.append((name, changed))
    for name, text in (('duplicate-identity', 'PASS ' + names[0] + '\n' + result['stdout']),
                       ('identity-order', result['stdout'].replace('PASS ' + names[0], 'PASS ENTROPY_TEMP', 1).replace('PASS ' + names[1], 'PASS ' + names[0], 1).replace('PASS ENTROPY_TEMP', 'PASS ' + names[1], 1))):
        changed = copy.deepcopy(result); changed['stdout'] = text; cases.append((name, changed))
    grant = ('SHELL_CONFIG_GRANT query_dhcp_explicit_tcp80 inherited=true' if selector == 'dhcp'
             else 'SHELL_NETWORK_GRANT explicit_udp53_tcp80 inherited=true')
    for name, marker in (('acceptance', 'USER_ACCEPTANCE_OK'),
                         ('dma-reclaim', 'EXTERNAL_DMA_RECLAIM pages=3'),
                         ('async-submit', 'DEVICE_ASYNC_SUBMITTED 2'),
                         ('async-complete', 'DEVICE_ASYNC_COMPLETED 2 irq='),
                         ('context-mode', 'CONTEXT_MODE xsave-avx'),
                         ('selector-grant', grant),
                         ('persistence', 'DATA_RETAINED' if mode == 'warm' else 'DATA_CREATED')):
        changed = copy.deepcopy(result)
        changed['stdout'] = changed['stdout'].replace(marker, 'OMITTED_' + name, 1)
        cases.append(('missing-mechanism:' + name, changed))
    changed = copy.deepcopy(result); changed['stdout'] += 'FAIL kernel-control\n'
    cases.append(('hidden-kernel-failure', changed))
    rejected = []
    for name, changed in cases:
        require(changed != result, 'effective original kernel control: ' + name)
        try: kernel_guard(changed, selector, mode)
        except (AssertionError, KeyError, ValueError): rejected.append(name)
        else: raise AssertionError('accepted altered selector kernel evidence: ' + name)
    rejected.extend('original-memory:' + name for name in sh.memory_controls(result['stdout']))
    return rejected


def volume_guard(volume, apps, selector, state):
    archive = product(volume['archive']); data = archive.read_bytes()
    require(len(data) == MIB and members(data) == volume['members'] and shared.archive_preflight(data) == volume['archive_capacity'] and len(volume['members']) == (32 if selector == 'dhcp' else 30), 'exact immutable archive and original capacity')
    expected_control = shared.capacity_controls(data, product(apps['net_http']['artifact']).read_bytes()) if selector == 'dhcp' else None
    require(volume['capacity_controls'] == expected_control, 'actual wide33rd DHCP image still rejected by unchanged original capacity gate')
    expected = dict(fixed.IMAGES)
    if selector == 'dhcp': expected.pop('net_http')
    expected[IMAGE] = ('bin/dhcp_shell_nss' if selector == 'dhcp' else 'bin/cli_dns_entropy',)
    if selector == 'dhcp': expected.update({name: ('bin/' + name,) for name in ('netd', 'ip', 'netcfg')})
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as handle:
        for image, paths in expected.items():
            payload = product(apps[image]['artifact']).read_bytes()
            for path in paths:
                item = handle.getmember(path)
                require(item.mode == 0o111 and handle.extractfile(item).read() == payload, 'exact actual image at public/helper path: ' + path)
        configured = shared.CONFIG if selector == 'dhcp' else {name: (payload, 0o444) for name, payload in sh.FIXED_NSS.items()}
        for name, (payload, mode) in configured.items():
            if state == 'vfs' and name == 'etc/resolv.conf': mode = 0
            require(handle.getmember(name).mode == mode and handle.extractfile(name).read() == payload, 'exact NSS selector/configuration/permissions: ' + name)


def dhcp_metadata_guard(value, group):
    """Replay both strict links and byte-level ELF metadata-only equivalence."""
    compiler = config.compiler_memory
    proof = group['dhcp_comment_metadata']
    require(set(proof) == {'schema', 'script', 'original_artifact', 'artifact',
                           'original_link', 'final_link', 'comparison'}
            and proof['schema'] == 'elara.net-cli-dhcp-comment-metadata.v1',
            'exact DHCP non-executable comment metadata proof')
    root = shared.execution_root(value['execution_root'])
    script = root/compiler.DISCARD_COMMENTS_SCRIPT
    require(script.is_file() and script.read_text('utf-8') == compiler.DISCARD_COMMENTS_SOURCE
            and proof['script'] == dict(path=script.relative_to(root).as_posix(),
                bytes=script.stat().st_size, sha256=sha(script)),
            'actual exact linker script only discards non-executable comment metadata')
    final = product(group['apps']['net_cli_dhcp']['artifact'])
    output = final.parent.parent
    original = product(proof['original_artifact'])
    require(original == output/'users/net_cli_dhcp_with_comments'
            and proof['artifact'] == group['apps']['net_cli_dhcp']['artifact']
            and final.stat().st_size <= 16384,
            'both actual linked ELF products retain original final 16-KiB limit')
    objects = [output/'users'/('net-cli-dhcp-'+str(index)+'.o')
               for index, _ in enumerate(compiler.dhcp_cli_sources(root))]
    require(len(objects) == 14 and group['dhcp_link_objects'] == [ref(path) for path in objects],
            'same fourteen original compiled objects bound by exact bytes')
    for name, comments in [('original_link', True), ('final_link', False)]:
        command = list(map(str, compiler.dhcp_link_command(root, output, Path(value['zig']), comments=comments)))
        require(proof[name]['exit_code'] == 0 and proof[name]['command'] == command
                and all(command.count(str(path)) == 1 for path in objects),
                'actual unchanged strict DHCP link command and original objects: ' + name)
    require(proof['comparison'] == compiler.comment_metadata_compare(original.read_bytes(), final.read_bytes()),
            'recomputed identical ALLOC sections, full PHDR, entry and load bytes')


def identity(value, group, before, mode):
    return dict(selector=group['selector'], state=group['state'], mode=mode,
        source_sha256=value['source']['sha256'], kernel_sha256=group['build']['artifact']['sha256'],
        archive_sha256=group['volume']['archive']['sha256'], disk_before=before,
        watchdog_seconds=WATCHDOG_SECONDS)


def run_boot(args, app, kernel, value, group, mode):
    selector, state = group['selector'], group['state']; disk = ROOT/group['volume']['disk']
    before = vfs.disk_state(disk)
    expected = group['boots'][-1]['disk_after'] if mode == 'warm' else group['volume']['initial']
    require(before == expected, 'exact original starting disk or prior actual boot state')
    label = selector + '-' + state + '-' + mode; ident = identity(value, group, before, mode)
    raw_path = args.output_dir/(label + '-raw.json')
    app.UART_COMMANDS = command_list(selector, state) + value['original_uart_commands']
    with fixture.Server() as server:
        command = config.vm_command(app, kernel, disk)
        command[command.index('-netdev') + 1] = 'socket,id=external,connect=127.0.0.1:' + str(server.port)
        renewal.command_guard(list(map(str, command)), kernel, args.qemu, server.port, disk)
        result = config.capture(app, command, raw_path, ident)
    after = vfs.disk_state(disk)
    compressed = args.output_dir/(label + '-after.raw.zlib')
    payload = disk.read_bytes(); compressed.write_bytes(zlib.compress(payload, 9))
    require(zlib.decompress(compressed.read_bytes()) == payload, 'full postboot disk compress/reimport roundtrip')
    record = dict(schema=SCHEMA + '.observation', selector=selector, state=state, mode=mode,
        source=value['source'], build=group['build'], apps=group['apps'], volume=group['volume'],
        identity=ident, run=result, disk_before=before, disk_after=after,
        disk_snapshot=ref(compressed), raw_observation=ref(raw_path),
        port=server.port, backend_events=server.events, http_rows=server.rows,
        fixture_errors=server.errors, peer_closed=server.peer_closed,
        execution_root=value['execution_root'], watchdog_seconds=WATCHDOG_SECONDS,
        host_network_configuration_changes=False, public_network_connections=0)
    observed = args.output_dir/(label + '.json'); save(observed, record)
    require(not server.errors, 'strict private fixture errors: ' + repr(server.errors))
    kernel_guard(result, selector, mode)
    derived = wire.verify(result['stdout'], server.events, server.rows, selector, state)
    item = dict(mode=mode, observation=ref(observed), disk_before=before, disk_after=after,
        wire=derived, wire_controls=wire.controls(result['stdout'], server.events, server.rows, selector, state),
        pipeline=pipeline_guard(result['stdout'], state),
        raw_controls=config.observation_controls(json.loads(raw_path.read_text('utf-8')), result, ident),
        kernel_controls=kernel_controls(result, selector, mode))
    require(snapshot() == value['source'], 'same source through every actual boot')
    print('CLI_DNS_ENTROPY_BOOT_OK selector=' + selector + ' state=' + state + ' mode=' + mode + ' kernel_exit=33', flush=True)
    return item


def group_guard(value, group):
    selector, state = group['selector'], group['state']
    features = (shared.FEATURES if selector == 'dhcp' else ['network-shell-probe']) + ([] if state in ('approved', 'vfs') else ['network-cli-entropy-' + state + '-control'])
    build = group['build']; kernel = shared.artifact(build['artifact']['path'])
    require(build['source'] == value['source'] and build['features'] == features and build['build']['exit_code'] == build['clippy']['exit_code'] == 0 and sha(kernel) == build['artifact']['sha256'], 'exact frozen strict kernel, features and artifact')
    require(config.sockets.entry_layout(product(group['kernel_elf'])) == group['entry_layout'], 'actual original kernel ELF entry layout')
    root = shared.execution_root(value['execution_root'])
    for name, item in group['apps'].items():
        image = product(item['artifact']); require(config.elf.elf_audit(image.read_bytes()) == item['audit'], 'exact audited ELF: ' + name)
    require(set(group['http_profiles']) == set(shared.HTTP_IMAGES), 'both original HTTP production profiles retained')
    for name, reader in shared.HTTP_IMAGES.items():
        profile = group['http_profiles'][name]
        require(profile['profile'] == reader() and profile['image_sha256'] == group['apps'][name]['artifact']['sha256'] and profile['build']['exit_code'] == 0 and profile['build']['command'] == shared.http_command(value['zig'], root, product(group['apps'][name]['artifact']), profile['profile'], name == 'net_http_dhcp'), 'actual strict fixed/DHCP HTTP image build profiles: ' + name)
    built = group['driver_build']; source, exports = product(built['source']), product(built['exports'])
    require(source.read_text('utf-8') == driver.SOURCE and exports.read_text('ascii') == EXPORTS and built['image'] == group['apps'][IMAGE]['artifact'] and built['result']['exit_code'] == 0 and built['result']['command'] == driver_command(value['zig'], root, source, exports, product(built['image'])), 'actual strict acceptance-only coordinator build and source')
    dhcp_metadata_guard(value, group)
    volume_guard(group['volume'], group['apps'], selector, state)
    previous = group['volume']['initial']
    require([b['mode'] for b in group['boots']] == (['cold', 'warm'] if state == 'approved' else ['cold']), 'exact actual cold/warm boot roster')
    for boot in group['boots']:
        record = json.loads(product(boot['observation']).read_text('utf-8'))
        require(record['schema'] == SCHEMA + '.observation' and (record['selector'], record['state'], record['mode']) == (selector, state, boot['mode']) and record['source'] == value['source'] and record['build'] == build and record['apps'] == group['apps'] and record['volume'] == group['volume'] and record['execution_root'] == value['execution_root'], 'observation owns actual frozen build/apps/profile')
        require(record['disk_before'] == boot['disk_before'] == previous and record['disk_after'] == boot['disk_after'], 'actual same-disk state chain')
        ident = identity(value, group, previous, boot['mode'])
        require(record['identity'] == ident and record['host_network_configuration_changes'] is False and record['public_network_connections'] == 0 and not record['fixture_errors'], 'private observation identity and exact host scope')
        raw_value = json.loads(product(record['raw_observation']).read_text('utf-8')); result = record['run']
        config.observation_guard(raw_value, result, ident)
        renewal.command_guard(raw_value['requested_command'], kernel, Path(value['qemu']), record['port'], root/group['volume']['disk'])
        require(result['uart_commands'] == command_list(selector, state) + value['original_uart_commands'], 'exact public process and original UART roster')
        kernel_guard(result, selector, boot['mode'])
        require(boot['wire'] == wire.verify(result['stdout'], record['backend_events'], record['http_rows'], selector, state) and boot['wire_controls'] == wire.controls(result['stdout'], record['backend_events'], record['http_rows'], selector, state) and boot['pipeline'] == pipeline_guard(result['stdout'], state), 'independent provenance/wire/pipeline replay')
        require(boot['raw_controls'] == config.observation_controls(raw_value, result, ident) and boot['kernel_controls'] == kernel_controls(result, selector, boot['mode']), 'original raw and kernel counterexamples replay')
        payload = zlib.decompress(product(record['disk_snapshot']).read_bytes())
        actual = dict(bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest(), archive_sha256=hashlib.sha256(payload[MIB:2*MIB]).hexdigest(), tail_sha256=hashlib.sha256(payload[-512:]).hexdigest())
        require(actual == record['disk_after'] and payload[MIB:2*MIB] == product(group['volume']['archive']).read_bytes(), 'exact preserved full-disk reimport and unchanged archive')
        previous = boot['disk_after']
    require(vfs.disk_state(ROOT/group['volume']['disk']) == previous, 'actual final disk matches last captured boot')


def validate(value):
    require(value['schema'] == SCHEMA and value['status'] == 'guest_passed' and value['guest_boots'] == 13 and value['source'] == snapshot(), 'complete frozen13boot guest evidence')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections'] == 0 and value['tls_verified'] is False and value['old_dhcp_lifecycles_rerun'] is False, 'precise private CLI seed scope')
    require(value['watchdog_seconds'] == WATCHDOG_SECONDS and value['build_cache'] == str(build_cache.checked_cache(build_cache.CACHE_ROOT)) and value['cache_environment'] == shared.cache_environment(build_cache.CACHE_ROOT), 'explicit watchdog and only existing D cache')
    require(value['original_uart_commands'] == list(config.u.users(None, None).UART_COMMANDS), 'complete current original Shell UART command roster retained')
    actual = tuple((g['selector'], g['state'], b['mode']) for g in value['groups'] for b in g['boots'])
    require(actual == MATRIX and value['fixture_controls'] == fixture.controls(), 'all exact13profiles and strict fixture controls')
    for group in value['groups']: group_guard(value, group)


def tamper(value):
    rejected = []
    for name in ('boot-count', 'missing-profile', 'source', 'public-scope', 'wrong-derived-wire', 'wrong-pipeline', 'wrong-archive-count', 'missing-original-uart',
                 'metadata-script', 'metadata-link-command', 'metadata-original-artifact',
                 'metadata-comparison', 'metadata-original-object'):
        changed = copy.deepcopy(value)
        if name == 'boot-count': changed['guest_boots'] = 12
        elif name == 'missing-profile': changed['groups'].pop()
        elif name == 'source': changed['source']['sha256'] = '0'*64
        elif name == 'public-scope': changed['public_network_connections'] = 1
        elif name == 'wrong-derived-wire': changed['groups'][0]['boots'][0]['wire']['dns_queries'] = 0
        elif name == 'wrong-pipeline': changed['groups'][0]['boots'][0]['pipeline']['three_stage_redirect'] = False
        elif name == 'missing-original-uart': changed['original_uart_commands'].pop()
        elif name == 'metadata-script': changed['groups'][0]['dhcp_comment_metadata']['script']['sha256'] = '0'*64
        elif name == 'metadata-link-command': changed['groups'][0]['dhcp_comment_metadata']['final_link']['command'].remove('-Werror')
        elif name == 'metadata-original-artifact': changed['groups'][0]['dhcp_comment_metadata']['original_artifact']['sha256'] = '0'*64
        elif name == 'metadata-comparison': changed['groups'][0]['dhcp_comment_metadata']['comparison'] = {}
        elif name == 'metadata-original-object': changed['groups'][0]['dhcp_link_objects'][0]['sha256'] = '0'*64
        else: changed['groups'][0]['volume']['archive_capacity']['regular_files'] = 33
        require(changed != value, 'effective guest receipt mutation: ' + name)
        try: validate(changed)
        except (AssertionError, KeyError, ValueError): rejected.append(name)
        else: raise AssertionError('accepted forged guest receipt: ' + name)
    return rejected


def run(output, *, zig=None, qemu=None, cache_root=build_cache.CACHE_ROOT, build_only=False):
    if isinstance(output, argparse.Namespace): args = output
    else:
        platform = ROOT/'target/platform-tools'
        args = argparse.Namespace(output_dir=Path(output), cache_root=cache_root,
            zig=Path(zig) if zig else platform/'zig-x86_64-windows-0.14.1/zig.exe',
            qemu=Path(qemu) if qemu else platform/'qemu-20260811/qemu-system-x86_64.exe', build_only=build_only)
    args.output_dir = Path(args.output_dir).resolve()
    require(args.output_dir.is_relative_to((ROOT/'target').resolve()) and not args.output_dir.exists(), 'fresh explicit artifact-owning guest directory')
    args.zig, args.qemu = Path(args.zig).resolve(), Path(args.qemu).resolve()
    require(args.zig.is_file() and args.qemu.is_file(), 'actual compiler and QEMU tools')
    cache = build_cache.checked_cache(args.cache_root); environment = shared.configure_build_cache(cache)
    args.output_dir.mkdir(parents=True)
    value = dict(schema=SCHEMA, status='building', source=snapshot(), guest_boots=0,
        groups=[], execution_root=str(ROOT.resolve()), build_cache=str(cache), cache_environment=environment,
        qemu=str(args.qemu), zig=str(args.zig), watchdog_seconds=WATCHDOG_SECONDS,
        fixture_controls=fixture.controls(), host_network_configuration_changes=False,
        public_network_connections=0, tls_verified=False, old_dhcp_lifecycles_rerun=False)
    for selector, state, mode in MATRIX:
        if mode == 'warm':
            group['boots'].append(run_boot(args, app, kernel, value, group, mode)); value['guest_boots'] += 1; continue
        app = build_cache.wrap_guest_capture(users(args), cache)
        if 'original_uart_commands' not in value: value['original_uart_commands'] = list(app.UART_COMMANDS)
        output = args.output_dir/(selector + '-' + state); output.mkdir()
        features = (shared.FEATURES if selector == 'dhcp' else ['network-shell-probe']) + ([] if state in ('approved', 'vfs') else ['network-cli-entropy-' + state + '-control'])
        kernel = app.build_kernel(output=output, features=features)
        require(snapshot() == value['source'], 'source frozen through strict build')
        names = tuple(fixed.IMAGES) + ('ip', 'netcfg', 'netd', IMAGE)
        apps = {name: dict(artifact=ref(output/'users'/name), audit=config.elf.elf_audit((output/'users'/name).read_bytes())) for name in names}
        group = dict(selector=selector, state=state, build=json.loads((output/'kernel-build.json').read_text('utf-8')),
            apps=apps, driver_build=app.ENTROPY_DRIVER_BUILD, volume=prepare(app, output, selector, state), boots=[],
            dhcp_comment_metadata=copy.deepcopy(app.NET_CLI_IMAGES['net_cli_dhcp']['comment_metadata']),
            dhcp_link_objects=[ref(output/'users'/('net-cli-dhcp-'+str(index)+'.o'))
                for index, _ in enumerate(config.compiler_memory.dhcp_cli_sources(ROOT))],
            kernel_elf=ref(output/'kernel/x86_64-unknown-none/release/elara-user-kernel'),
            entry_layout=config.sockets.entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel'),
            http_profiles=shared.http_profiles(app, output))
        value['groups'].append(group)
        if getattr(args, 'build_only', False):
            value['status'] = 'build_only'; save(args.output_dir/'build-only.json', value); return value
        group['boots'].append(run_boot(args, app, kernel, value, group, mode))
        value['guest_boots'] += 1
    value['status'] = 'guest_passed'
    validate(value); value['replay_controls'] = tamper(value)
    save(args.output_dir/'guest.json', value)
    replay(args.output_dir/'guest.json')
    return value


def replay(path):
    path = Path(path); value = json.loads(path.read_text('utf-8'))
    validate(value); require(value['replay_controls'] == tamper(value), 'guest receipt tamper replay')
    print('CLI_DNS_ENTROPY_GUEST_REPLAY_OK boots=13 fresh_boots=0 sha256=' + sha(path), flush=True)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__); platform = ROOT/'target/platform-tools'
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--verify', '--verify-receipt', type=Path)
    parser.add_argument('--cache-root', type=Path, default=build_cache.CACHE_ROOT)
    parser.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--build-only', action='store_true')
    args = parser.parse_args()
    if args.verify: replay(args.verify)
    else:
        require(args.output_dir is not None, 'explicit fresh output directory'); run(args)


if __name__ == '__main__': main()
