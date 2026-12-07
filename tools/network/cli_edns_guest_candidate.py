"""Independent fixed CLI EDNS six-boot runner candidate.

The target copy cannot build or boot. After reviewed production installation,
the formal runner supplies the exact freshly delivered baseline and freeze.
Historical matrices, globals and receipts are never changed or relabeled.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import zlib

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.insert(0, str(ROOT / 'tools/network'))
import build_cache
import cli_dns_entropy_acceptance as original
import cli_edns_coordinator_candidate as coordinator
import cli_edns_fixture_candidate as fixture
import cli_edns_wire_candidate as wire

SCHEMA = 'elara.fixed-cli-edns-guest.v1'
IMAGE = original.IMAGE
EXPORTS = original.EXPORTS
WATCHDOG_SECONDS = original.WATCHDOG_SECONDS
MATRIX = tuple((profile, mode) for profile in fixture.PROFILES
               for mode in (('cold', 'warm')
                            if wire.PROFILES[profile] == 'approved'
                            else ('cold',)))
require, ref, product = original.require, original.ref, original.product
save, config, shared = original.save, original.config, original.shared


def integrated():
    """Fail before any write, compiler, fixture socket or VM in target."""
    require(Path(__file__).resolve() ==
            ROOT / 'tools/network/cli_edns_guest_candidate.py',
            'target-guest-candidate-cannot-build-or-boot')


def snapshot():
    """Use the independent formal source closure, including this runner."""
    import cli_edns_formal_candidate as formal
    return formal.snapshot()


def users(args):
    """Build all original apps, then the strictly linked new parent."""
    app = original.service.users(args)
    previous = app.build_users

    def build(root, output):
        previous(root, output)
        source, exports, destination = (output / 'users' / name for name in
            ('cli_dns_entropy.c', 'cli_dns_entropy.exports', IMAGE))
        source.write_text(coordinator.SOURCE, encoding='utf-8', newline='')
        exports.write_text(EXPORTS, encoding='ascii', newline='')
        result = app.capture(original.driver_command(
            args.zig, root, source, exports, destination))
        audit = config.elf.elf_audit(destination.read_bytes())
        require(destination.stat().st_size <= 16384,
                'unchanged-original-coordinator-ELF-limit')
        app.ENTROPY_DRIVER_BUILD = dict(
            source=ref(source), exports=ref(exports), image=ref(destination),
            audit=audit, result=result)

    app.build_users = build
    app.snapshot = snapshot
    app.capture_vm = lambda command, expected, on_line=None: (
        original.capture_vm(app, command, expected, on_line))
    return app


def commands(profile):
    """Preserve memory guards and approved real Shell pipeline."""
    return original.command_list('fixed', wire.PROFILES[profile])


def identity(value, group, before, mode):
    """Bind this actual profile, source and full preboot disk identity."""
    return original.identity(value, group, before, mode) | dict(
        profile=group['profile'],
        integration_base=value['integration_base'])


def backend_record(server):
    """Read the independent fixture observations before predicates."""
    return dict(port=server.port, backend_events=server.events,
        http_rows=server.rows, fixture_errors=server.errors,
        peer_closed=server.peer_closed, dns_rows=server.edns.rows)


def fixture_rows(backend, profile):
    """Replay real backend DNS bytes through the declared fixture sequence."""
    sequence = fixture.ReplySequence(profile)
    packets = [(event['direction'], wire.dns.decode_frame(event))
               for event in backend]
    dns_packets = [(direction, packet.payload) for direction, packet in packets
                   if packet is not None and packet.protocol == 17 and
                   packet.payload != wire.echo.PAYLOAD]
    queries = [payload for direction, payload in dns_packets
               if direction == 'TX']
    received = [payload for direction, payload in dns_packets
                if direction == 'RX']
    expected = [sequence.reply(payload) for payload in queries]
    require(received == expected, 'actual-RX-matches-declared-fixture-bytes')
    sequence.assert_complete()
    return sequence.rows


def run_boot(args, app, kernel, value, group, mode):
    """Persist raw UART/backend/disk evidence before acceptance checks."""
    profile, state = group['profile'], group['state']
    disk = ROOT / group['volume']['disk']
    before = original.vfs.disk_state(disk)
    expected = (group['boots'][-1]['disk_after'] if mode == 'warm'
                else group['volume']['initial'])
    require(before == expected, 'real-same-disk-cold-warm-chain')
    label = profile + '-' + mode
    ident = identity(value, group, before, mode)
    raw_path = args.output_dir / (label + '-raw.json')
    backend_path = args.output_dir / (label + '-backend.json')
    app.UART_COMMANDS = commands(profile) + value['original_uart_commands']
    server = fixture.Server(profile)
    try:
        with server:
            command = config.vm_command(app, kernel, disk)
            command[command.index('-netdev') + 1] = (
                'socket,id=external,connect=127.0.0.1:' + str(server.port))
            original.renewal.command_guard(
                list(map(str, command)), kernel, args.qemu, server.port, disk)
            result = config.capture(app, command, raw_path, ident)
    finally:
        save(backend_path, backend_record(server))
    after = original.vfs.disk_state(disk)
    compressed = args.output_dir / (label + '-after.raw.zlib')
    payload = disk.read_bytes()
    compressed.write_bytes(zlib.compress(payload, 9))
    require(zlib.decompress(compressed.read_bytes()) == payload,
            'full-disk-compress-reimport-roundtrip')
    record = dict(schema=SCHEMA + '.observation', selector='fixed',
        profile=profile, state=state, mode=mode, source=value['source'],
        build=group['build'], apps=group['apps'], volume=group['volume'],
        identity=ident, run=result, disk_before=before, disk_after=after,
        disk_snapshot=ref(compressed), raw_observation=ref(raw_path),
        backend_observation=ref(backend_path),
        execution_root=value['execution_root'],
        watchdog_seconds=WATCHDOG_SECONDS,
        host_network_configuration_changes=False,
        public_network_connections=0, **backend_record(server))
    observed = args.output_dir / (label + '.json')
    save(observed, record)
    complete = server.assert_complete()
    original.kernel_guard(result, 'fixed', mode)
    derived = wire.verify(result['stdout'], server.events, server.rows,
                          profile=profile)
    require(server.edns.rows == fixture_rows(server.events, profile),
            'live-fixture-rows-match-independent-backend-bytes')
    item = dict(mode=mode, observation=ref(observed), disk_before=before,
        disk_after=after, fixture_complete=complete, wire=derived,
        wire_controls=wire.controls(result['stdout'], server.events,
                                    server.rows, profile=profile),
        pipeline=original.pipeline_guard(result['stdout'], state),
        raw_controls=config.observation_controls(
            json.loads(raw_path.read_bytes()), result, ident),
        kernel_controls=original.kernel_controls(result, 'fixed', mode))
    require(snapshot() == value['source'], 'frozen-source-through-each-boot')
    print('CLI_EDNS_BOOT_OK profile=' + profile + ' mode=' + mode +
          ' kernel_exit=33', flush=True)
    return item


def features(profile):
    """Use unchanged VFS and actual inherited-capability denial paths."""
    state = wire.PROFILES[profile]
    return ['network-shell-probe'] + ([] if state != 'denied' else
        ['network-cli-entropy-denied-control'])


def build_guard(value, group):
    """Replay every original strict kernel/app/HTTP/DHCP metadata gate."""
    build = group['build']
    kernel = shared.artifact(build['artifact']['path'])
    require(build['source'] == value['source'] and
            build['features'] == features(group['profile']) and
            build['build']['exit_code'] == build['clippy']['exit_code'] == 0
            and original.sha(kernel) == build['artifact']['sha256'],
            'exact-frozen-strict-kernel-features-and-artifact')
    require(config.sockets.entry_layout(product(group['kernel_elf'])) ==
            group['entry_layout'], 'original-kernel-ELF-entry-layout')
    root = shared.execution_root(value['execution_root'])
    for name, item in group['apps'].items():
        image = product(item['artifact'])
        require(config.elf.elf_audit(image.read_bytes()) == item['audit'] and
                image.stat().st_size <= 16384,
                'actual-ELF-WX-and-size:' + name)
    require(set(group['http_profiles']) == set(shared.HTTP_IMAGES),
            'both-original-HTTP-production-profiles')
    for name, reader in shared.HTTP_IMAGES.items():
        profile = group['http_profiles'][name]
        require(profile['profile'] == reader() and
            profile['image_sha256'] ==
            group['apps'][name]['artifact']['sha256']
            and profile['build']['exit_code'] == 0 and
            profile['build']['command'] == shared.http_command(
                value['zig'], root, product(group['apps'][name]['artifact']),
                profile['profile'], name == 'net_http_dhcp'),
            'actual-original-strict-HTTP-build:' + name)
    built = group['driver_build']
    source, exports = product(built['source']), product(built['exports'])
    require(source.read_text('utf-8') == coordinator.SOURCE and
            exports.read_text('ascii') == EXPORTS and
            built['image'] == group['apps'][IMAGE]['artifact'] and
            built['result']['exit_code'] == 0 and
            built['result']['command'] == original.driver_command(
                value['zig'], root, source, exports, product(built['image'])),
            'actual-strict-new-coordinator-source-and-command')
    original.dhcp_metadata_guard(value, group)
    original.volume_guard(group['volume'], group['apps'],
                          'fixed', group['state'])
    return kernel, root


def boot_guard(value, group, boot, previous, kernel, root):
    """Reimport full disk and replay raw/kernel/wire/pipeline controls."""
    profile, state, mode = group['profile'], group['state'], boot['mode']
    record = json.loads(product(boot['observation']).read_bytes())
    require(record['schema'] == SCHEMA + '.observation' and
        (record['selector'], record['profile'],
         record['state'], record['mode'])
        == ('fixed', profile, state, mode) and
        all(record[key] == value[key] for key in ('source', 'execution_root'))
        and all(record[key] == group[key] for key in
                ('build', 'apps', 'volume')),
        'exact-profile-owned-observation')
    require(record['disk_before'] == boot['disk_before'] == previous and
            record['disk_after'] == boot['disk_after'], 'actual-disk-chain')
    ident = identity(value, group, previous, mode)
    require(record['identity'] == ident and
            record['host_network_configuration_changes'] is False and
            record['public_network_connections'] == 0 and
            not record['fixture_errors'] and
            record['watchdog_seconds'] == WATCHDOG_SECONDS,
            'exact-private-observation-scope-and-watchdog')
    backend = json.loads(product(record['backend_observation']).read_bytes())
    keys = ('port', 'backend_events', 'http_rows', 'fixture_errors',
            'peer_closed', 'dns_rows')
    require(set(backend) == set(keys) and
            backend == {key: record[key] for key in keys},
            'persisted-independent-raw-backend')
    expected_fixture = dict(schema=fixture.SCHEMA, profile=profile,
        queries=3 if state == 'approved' else 0, acceptance_proven=False,
        real_boot_proven=False)
    require(boot['fixture_complete'] == expected_fixture and
            len(record['dns_rows']) == expected_fixture['queries'] and
            record['dns_rows'] == fixture_rows(
                record['backend_events'], profile),
            'complete-fixture-sequence-not-acceptance-by-itself')
    raw = json.loads(product(record['raw_observation']).read_bytes())
    result = record['run']
    config.observation_guard(raw, result, ident)
    original.renewal.command_guard(raw['requested_command'], kernel,
        Path(value['qemu']), record['port'], root / group['volume']['disk'])
    require(result['uart_commands'] == commands(profile) +
            value['original_uart_commands'], 'complete-original-UART-roster')
    original.kernel_guard(result, 'fixed', mode)
    require(boot['wire'] == wire.verify(result['stdout'],
            record['backend_events'], record['http_rows'], profile=profile)
        and boot['wire_controls'] == wire.controls(result['stdout'],
            record['backend_events'], record['http_rows'], profile=profile)
        and boot['pipeline'] == original.pipeline_guard(
            result['stdout'], state),
        'independent-complete-wire-and-pipeline-replay')
    require(boot['raw_controls'] == config.observation_controls(
            raw, result, ident) and boot['kernel_controls'] ==
            original.kernel_controls(result, 'fixed', mode),
            'original-raw-kernel-and-memory-counterexamples')
    payload = zlib.decompress(product(record['disk_snapshot']).read_bytes())
    actual = dict(bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        archive_sha256=hashlib.sha256(
            payload[original.MIB:2 * original.MIB]).hexdigest(),
        tail_sha256=hashlib.sha256(payload[-512:]).hexdigest())
    require(actual == record['disk_after'] and
            payload[original.MIB:2 * original.MIB] ==
            product(group['volume']['archive']).read_bytes(),
            'full-postboot-disk-roundtrip-preserves-archive')
    return boot['disk_after']


def validate(value, source):
    """Validate precisely six fresh boots, each under every original gate."""
    require(value['schema'] == SCHEMA and value['status'] == 'guest_passed' and
            value['source'] == source == snapshot() and
            value['guest_boots'] == 6, 'complete-frozen-six-boot-evidence')
    require(value['host_network_configuration_changes'] is False and
            value['public_network_connections'] == 0 and
            value['tls_verified'] is False and
            value['old_dhcp_lifecycles_rerun'] is False,
            'bounded-private-scope')
    require(value['watchdog_seconds'] == WATCHDOG_SECONDS and
            value['build_cache'] == str(build_cache.checked_cache(
                build_cache.CACHE_ROOT)) and value['cache_environment'] ==
            shared.cache_environment(build_cache.CACHE_ROOT),
            'only-original-D-cache-and-watchdog')
    require(value['original_uart_commands'] ==
            list(config.u.users(None, None).UART_COMMANDS),
            'every-original-Shell-UART-command')
    actual = tuple((g['profile'], b['mode']) for g in value['groups']
                   for b in g['boots'])
    require(actual == MATRIX and
            [g['profile'] for g in value['groups']] == list(fixture.PROFILES),
            'exact-independent-six-boot-profile-matrix')
    for group in value['groups']:
        require(group['selector'] == 'fixed' and group['state'] ==
                wire.PROFILES[group['profile']], 'fixed-profile-state-binding')
        kernel, root = build_guard(value, group)
        previous = group['volume']['initial']
        require([b['mode'] for b in group['boots']] ==
                (['cold', 'warm'] if group['state'] == 'approved'
                 else ['cold']),
                'real-cold-warm-group-roster')
        for boot in group['boots']:
            previous = boot_guard(value, group, boot, previous, kernel, root)
        require(original.vfs.disk_state(ROOT / group['volume']['disk']) ==
                previous, 'actual-final-disk-is-last-captured-state')


def run(output, *, frozen, zig, qemu, cache_root=build_cache.CACHE_ROOT):
    """Execute only a production-installed and formally frozen candidate."""
    integrated()
    import cli_edns_formal_candidate as formal
    formal.execution_gate(frozen, actual_execution=True)
    args = argparse.Namespace(output_dir=Path(output).resolve(),
        zig=Path(zig).resolve(), qemu=Path(qemu).resolve())
    require(args.output_dir.is_relative_to((ROOT / 'target').resolve()) and
            not args.output_dir.exists(), 'fresh-explicit-guest-output')
    require(args.zig.is_file() and args.qemu.is_file(),
            'real-build-and-VM-tools')
    cache = build_cache.checked_cache(cache_root)
    environment = shared.configure_build_cache(cache)
    args.output_dir.mkdir(parents=True)
    value = dict(schema=SCHEMA, status='building', source=frozen['source'],
        integration_base=frozen['baseline']['commit'], guest_boots=0,
        groups=[], execution_root=str(ROOT.resolve()), build_cache=str(cache),
        cache_environment=environment, qemu=str(args.qemu), zig=str(args.zig),
        watchdog_seconds=WATCHDOG_SECONDS,
        host_network_configuration_changes=False, public_network_connections=0,
        tls_verified=False, old_dhcp_lifecycles_rerun=False)
    for profile, mode in MATRIX:
        if mode == 'warm':
            group['boots'].append(run_boot(
                args, app, kernel, value, group, mode))
            value['guest_boots'] += 1
            continue
        app = build_cache.wrap_guest_capture(users(args), cache)
        if 'original_uart_commands' not in value:
            value['original_uart_commands'] = list(app.UART_COMMANDS)
        destination = args.output_dir / profile
        destination.mkdir()
        kernel = app.build_kernel(
            output=destination, features=features(profile))
        require(snapshot() == value['source'], 'source-frozen-through-build')
        names = tuple(original.fixed.IMAGES) + ('ip', 'netcfg', 'netd', IMAGE)
        apps = {name: dict(artifact=ref(destination / 'users' / name),
            audit=config.elf.elf_audit(
                (destination / 'users' / name).read_bytes()))
            for name in names}
        state = wire.PROFILES[profile]
        kernel_elf = (destination /
            'kernel/x86_64-unknown-none/release/elara-user-kernel')
        group = dict(selector='fixed', profile=profile, state=state,
            build=json.loads((destination / 'kernel-build.json').read_bytes()),
            apps=apps, driver_build=app.ENTROPY_DRIVER_BUILD, boots=[],
            volume=original.prepare(app, destination, 'fixed', state),
            dhcp_comment_metadata=copy.deepcopy(
                app.NET_CLI_IMAGES['net_cli_dhcp']['comment_metadata']),
            dhcp_link_objects=[ref(destination / 'users' /
                ('net-cli-dhcp-' + str(index) + '.o')) for index, _ in
                enumerate(config.compiler_memory.dhcp_cli_sources(ROOT))],
            kernel_elf=ref(kernel_elf),
            entry_layout=config.sockets.entry_layout(kernel_elf),
            http_profiles=shared.http_profiles(app, destination))
        value['groups'].append(group)
        group['boots'].append(run_boot(args, app, kernel, value, group, mode))
        value['guest_boots'] += 1
    value['status'] = 'guest_passed'
    validate(value, frozen['source'])
    save(args.output_dir / 'guest.json', value)
    return value
