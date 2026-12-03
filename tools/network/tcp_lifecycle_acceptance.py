"""Original-storage idle TCP suspension/rebind; no host network or QEMU changes."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import nic_acceptance as runner

ROOT = runner.ROOT
OUT = ROOT / 'target/network-tcp-lifecycle'
HARNESS = ROOT / 'src/network_runtime/harness.rs'
SOURCE = ROOT / 'src'
POOL = 'network::tcp::channels::lifecycle::tests::'
ENGINE = 'network::engine::tcp_lifecycle::tests::'
SERVICE = 'network_runtime::sockets::tcp_lifecycle_tests::'
SCOPED = [
    'src/network/engine.rs', 'src/network/engine/dhcp/mod.rs', 'src/network/fragment.rs', 'src/network/tcp/mod.rs',
    'src/network/tcp/channels/mod.rs', 'src/network_runtime/sockets/mod.rs',
    'src/network_runtime/sockets/listeners/mod.rs',
    'src/network_runtime/sockets/tcp_attachment/mod.rs',
    *['src/network/' + path for path in [
        'engine/tcp_lifecycle/mod.rs', 'engine/tcp_lifecycle/tests.rs',
        'tcp/lifecycle/mod.rs', 'tcp/channels/lifecycle/mod.rs',
        'tcp/channels/lifecycle/tests.rs', 'tcp/channels/lifecycle/dhcp.rs']],
    *['src/network_runtime/sockets/tcp_lifecycle/' + file for file in ['mod.rs', 'tests.rs', 'fixture.rs']],
]


def protocol():
    built = runner.run(['cargo', 'build', '--offline', '--locked', '--lib', '--message-format=json',
                        '--target-dir', 'target/network-tcp-lifecycle-cargo'],
                       env=runner.environment(), timeout=600)
    artifacts = [json.loads(line) for line in built['output'].splitlines() if line.startswith('{')]
    artifacts = [item for item in artifacts if item.get('reason') == 'compiler-artifact'
                 and item.get('target', {}).get('name') == 'smoltcp']
    runner.require(len(artifacts) == 1, 'one pinned protocol artifact')
    item = artifacts[0]
    runner.require(item['package_id'].endswith('#smoltcp@0.14.0'), 'pinned smoltcp version')
    runner.require(not set(item['features']).intersection(
        {'alloc', 'std', 'default', 'phy-raw_socket', 'phy-tuntap_interface'}),
        'no host socket or allocation protocol features')
    files = [Path(path) for path in item['filenames'] if path.endswith('.rlib')]
    runner.require(len(files) == 1 and files[0].is_file(), 'real protocol library')
    library = files[0]
    return built, ['--extern', 'smoltcp=' + str(library), '-L', 'dependency=' + str(library.parent)]


def sources():
    return {path.relative_to(ROOT).as_posix(): path.read_text(encoding='utf-8')
            for path in SOURCE.rglob('*.rs')}


def inline(tree):
    declaration = re.compile(
        r'(?m)^(?P<attrs>(?:[ \t]*#\[[^\n]*\][ \t]*\n)*)'
        r'(?P<indent>[ \t]*)(?P<vis>pub(?:\([^)]*\))?[ \t]+)?'
        r'mod[ \t]+(?P<name>[A-Za-z_][A-Za-z_0-9]*)[ \t]*;[ \t]*$')

    def expand(file, directory, stack):
        runner.require(file not in stack, 'no cyclic modules: ' + file)

        def replace(match):
            attrs, name = match['attrs'], match['name']
            explicit = re.search(r'#\[path\s*=\s*"([^"]+)"\]', attrs)
            if explicit:
                choices = [(ROOT / file).parent / explicit[1]]
            else:
                choices = [directory / (name + '.rs'), directory / name / 'mod.rs']
            choices = [path.resolve().relative_to(ROOT.resolve()).as_posix() for path in choices]
            found = [path for path in choices if path in tree]
            runner.require(len(found) == 1, 'one actual module: ' + file + '::' + name)
            child = Path(found[0])
            child_directory = child.parent if explicit or child.name == 'mod.rs' else child.with_suffix('')
            kept = re.sub(r'#\[path\s*=\s*"[^"]+"\][ \t]*\n', '', attrs)
            return (kept + match['indent'] + (match['vis'] or '') + 'mod ' + name + ' {\n'
                    + expand(found[0], ROOT / child_directory, (*stack, file)) + '\n}')

        return declaration.sub(replace, tree[file])

    return expand('src/network_runtime/harness.rs', ROOT / 'src/network_runtime', ())


def cases():
    transport = 'src/network/tcp/lifecycle/mod.rs'
    pool = 'src/network/tcp/channels/lifecycle/mod.rs'
    engine = 'src/network/engine/tcp_lifecycle/mod.rs'
    service = 'src/network_runtime/sockets/tcp_lifecycle/mod.rs'
    return [
        ('staged-tx', transport, 'return Ok(Some(LifecycleBusy::StagedTransmit));', 'let _ = ();',
         POOL + 'staged_bytes_are_busy_and_keep_fifo_bytes_counters_and_epoch',
         'old staged TCP bytes cannot acquire a new epoch'),
        ('core-tx', engine, 'return Ok(Some(LifecycleBusy::CoreTransmit));', 'let _ = ();',
         POOL + 'core_tcp_transmit_is_busy_and_preserves_original_wire_origin',
         'core TX bytes prevent epoch replacement'),
        ('core-rx', engine, 'return Ok(Some(LifecycleBusy::CoreReceive));', 'let _ = ();',
         POOL + 'core_tcp_receive_is_busy_and_does_not_discard_received_bytes',
         'core RX bytes prevent epoch replacement'),
        ('tcp-fragments', engine, 'return Ok(Some(LifecycleBusy::Reassembly));', 'let _ = ();',
         POOL + 'incomplete_tcp_reassembly_is_busy_and_preserves_fragment_ledger',
         'unfinished TCP fragments must retain their original epoch'),
        ('listener-body', pool, 'return Ok(Some(LifecycleBusy::Listeners));',
         'if self.slots.iter().any(|slot| core::matches!(slot, Slot::Active(_) | Slot::Pending { .. })) { return Ok(Some(LifecycleBusy::Listeners)); }',
         POOL + 'listener_body_and_pending_backlog_are_busy_even_if_active_counter_is_zero',
         'zero channels do not erase listener ownership'),
        ('closed-channel', pool, 'return Ok(Some(LifecycleBusy::Channels));',
         'if self.slots.iter().any(|slot| match slot { Slot::Active(id) => self.transport.state(network, *id) != Ok(State::Closed), Slot::Pending { .. } => true, _ => false }) { return Ok(Some(LifecycleBusy::Channels)); }',
         POOL + 'active_and_closed_unreleased_channels_are_busy_without_mutation',
         'closed channel remains owned until release'),
        ('user-stream-tombstone', service, 'return Some(LifecycleBusy::UserStreams);', 'let _ = ();',
         SERVICE + 'denied_tombstone_with_no_active_channels_still_blocks_until_last_reference',
         'denied capabilities remain owned until their final close'),
        ('user-listener-reference', service, 'return Some(LifecycleBusy::UserListeners);', 'let _ = ();',
         SERVICE + 'retained_listener_capability_is_busy_after_backend_listener_retirement',
         'listener user references outlive backend reservations'),
        ('wire-epoch', 'src/network/tcp/channels/wire/mod.rs',
         'origin.transport_epoch() != self.transport.lease.epoch',
         '(origin.transport_epoch() != self.transport.lease.epoch && false)',
         POOL + 'same_address_new_epoch_rejects_old_channel_listener_and_wire_origin',
         'old wire origins cannot bind to a new transport epoch'),
        ('fresh-epoch', engine,
         'let epoch = lease.epoch.checked_add(1).ok_or(Error::IdentityExhausted)?;',
         'let epoch = lease.epoch.checked_add(0).ok_or(Error::IdentityExhausted)?;',
         POOL + 'same_address_new_epoch_rejects_old_channel_listener_and_wire_origin',
         'same IPv4 requires a fresh TCP epoch'),
        ('lease-expiry', engine, 'if now >= applied.expires_at {', 'if now >= applied.expires_at && false {',
         POOL + 'dhcp::expired_or_forced_lost_lease_stays_suspended_instead_of_silently_resuming',
         'expired lease cannot silently become a usable TCP binding'),
        ('sticky-ipv4-loss', engine, 'if i.tcp_ipv4_lost {', 'if i.tcp_ipv4_lost && false {',
         POOL + 'dhcp::suspended_pool_cannot_resume_after_same_address_is_reacquired',
         'same address cannot hide a forced DHCP loss from a suspended TCP pool'),
        ('suspended-loss-mark', 'src/network/engine/dhcp/mod.rs',
         'if i.tcp_epoch != 0 {', 'if i.tcp_active {',
         POOL + 'dhcp::suspended_pool_cannot_resume_after_same_address_is_reacquired',
         'same address cannot hide a forced DHCP loss from a suspended TCP pool'),
        ('deferred-service-identity', 'src/network_runtime/sockets/tcp_attachment/mod.rs',
         'if actual != id {', 'if actual == id {',
         SERVICE + 'service_attaches_original_deferred_or_suspended_pool_and_resumes_it_in_place',
         'Service must attach the original deferred or suspended pool'),
        ('historical-client-loss', engine,
         'if let Some(client) = i.dhcp {',
         'if let Some(client) = i.dhcp { if client.state.last_loss.is_some() { return Err(LifecycleError::ConfigurationLost); }',
         POOL + 'dhcp::same_client_reacquisition_preserves_history_and_only_new_tcp_epoch_becomes_usable',
         'historical DHCP loss cannot revoke a TCP epoch that never existed'),
        ('free-reservation-lease', pool, 'id.lease = self.transport.lease;', 'let _ = id;',
         POOL + 'same_address_new_epoch_rejects_old_channel_listener_and_wire_origin',
         'rebound free reservation must carry the new lease'),
    ]


def identities(result):
    names = re.findall(r'^test (\S+) \.\.\. ok$', result['output'], re.M)
    runner.require(len(names) == len(set(names)), 'executed identities are unique')
    return names


def controls(tree, flags, selected):
    choices = [case for case in cases() if not selected or case[0] in selected]
    runner.require(not selected or set(selected) == {case[0] for case in choices}, 'all named controls exist')
    results = []
    for name, file, old, new, test, assertion in choices:
        variant = dict(tree)
        runner.require(variant[file].count(old) == 1, 'one mutation anchor: ' + name)
        variant[file] = variant[file].replace(old, new, 1)
        source = inline(variant)
        output = OUT / 'controls' / name
        output.mkdir(parents=True, exist_ok=True)
        binary = output / 'tests.exe'
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_tcp_lifecycle_control',
                            '-D', 'warnings', *flags, '-', '-o', binary], source=source,
                           env=runner.environment(), timeout=300)
        ran = runner.run([binary, test, '--exact', '--nocapture'], expected=101,
                         env=runner.environment(), timeout=60)
        runner.require(built['exit'] == 0 and ran['exit'] == 101 and assertion in ran['output']
                       and 'panicked at ' in ran['output'] and 'assertion' in ran['output']
                       and '0 passed; 1 failed' in ran['output'] and f'test {test} ... FAILED' in ran['output'],
                       'compiled designated business red, never compiler failure: ' + name)
        results.append(dict(name=name, file=file, guard=test, assertion=assertion, build=built, test=ran,
                            mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    return results


def snapshot():
    paths = [*(ROOT / 'src').rglob('*.rs'), *(ROOT / 'tests').rglob('*.rs'),
             ROOT / 'Cargo.toml', ROOT / 'Cargo.lock',
             Path(__file__).resolve(), ROOT / 'src/network/tcp/channels/lifecycle/README.md']
    return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--control', action='append', default=[])
    parser.add_argument('--receipt', type=Path, default=Path('target/network-tcp-lifecycle/acceptance.json'))
    args = parser.parse_args()
    path = (ROOT / args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()), 'receipt remains within this exact worktree')
    runner.require(args.quick or (not args.control and not path.exists()), 'full receipt is new and exhaustive')
    OUT.mkdir(parents=True, exist_ok=True)
    tree = sources()
    # The shared harness includes timekeeping's explicit ../../tests path.
    # Keep the original helper unchanged and provide every native test source.
    tree.update({p.relative_to(ROOT).as_posix(): p.read_text(encoding='utf-8')
                 for p in (ROOT / 'tests').rglob('*.rs')})
    before = None if args.quick else snapshot()
    if args.quick:
        _, flags = protocol()
        binary = OUT / 'quick-tests.exe'
        runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_tcp_lifecycle', '-D', 'warnings',
                    *flags, HARNESS, '-o', binary], env=runner.environment(), timeout=300)
        tested = runner.run([binary, 'tcp_lifecycle', '--test-threads=1'], env=runner.environment(), timeout=60)
        pool = runner.run([binary, POOL, '--test-threads=1'], env=runner.environment(), timeout=60)
        negative = controls(tree, flags, args.control) if args.control else []
        print('TCP_LIFECYCLE_QUICK_OK', 'management=' + str(len(identities(tested))),
              'pool=' + str(len(identities(pool))), 'controls=' + str(len(negative)), flush=True)
        return
    dependency, flags = protocol()
    formatting = runner.run(['rustfmt', '--check', '--edition=2021', '--config',
                             'reorder_modules=false,skip_children=true', *[ROOT / file for file in SCOPED]],
                            env=runner.environment(), timeout=60)
    diff = runner.run(['git', 'diff', '--check'], env=runner.environment(), timeout=60)
    no_std = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_tcp_lifecycle',
                         '-D', 'warnings', *flags, HARNESS, '-o', OUT / 'libshared.rlib'],
                        env=runner.environment(), timeout=300)
    binary = OUT / 'shared-tests.exe'
    built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_tcp_lifecycle',
                        '-D', 'warnings', *flags, HARNESS, '-o', binary], env=runner.environment(), timeout=300)
    tested = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=300)
    names = identities(tested)
    own = {name for name in names if name.startswith((POOL, ENGINE, SERVICE))}
    declared = set()
    for file, prefix in [
        ('src/network/tcp/channels/lifecycle/tests.rs', POOL),
        ('src/network/tcp/channels/lifecycle/dhcp.rs', POOL + 'dhcp::'),
        ('src/network/engine/tcp_lifecycle/tests.rs', ENGINE),
        ('src/network_runtime/sockets/tcp_lifecycle/tests.rs', SERVICE),
    ]:
        declared |= {prefix + name for name in re.findall(r'#\[test\]\s+fn (\w+)\(', tree[file])}
    runner.require(own == declared and len(own) >= 30, 'every declared lifecycle test actually executed')
    root_tests = {}
    for prefix in ['network::', 'network_runtime::', 'user_runtime::']:
        result = runner.run(['cargo', 'test', '--offline', '--locked', '--lib', prefix,
                             '--target-dir', 'target/network-ra-cargo', '--', '--test-threads=1'],
                            env=runner.environment(), timeout=900)
        actual = identities(result)
        expected = {name for name in names if name.startswith(prefix)}
        if prefix == 'user_runtime::':
            expected |= {'user_runtime::tests::service_tests::host_tests::' + name for name in
                         re.findall(r'#\[test\]\s+fn (\w+)\(', tree['src/user_runtime/host_tests.rs'])}
        runner.require(set(actual) == expected, 'same root-library production test identities: ' + prefix)
        root_tests[prefix] = dict(test=result, test_identities=actual)
    negative = controls(tree, flags, [])
    lint = runner.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                       '--target-dir', 'target/network-ra-clippy', '--', '-D', 'warnings'],
                      env=runner.environment(), timeout=900)
    runner.require(snapshot() == before, 'source freeze unchanged through all checks')
    receipt = dict(schema='elara.network-tcp-lifecycle.v1', status='bounded_idle_rebind_passed', source=before,
                   dependency=dependency, formatting=formatting, diff_check=diff, no_std=no_std,
                   shared_build=built, shared_tests=tested, test_identities=names, lifecycle_test_identities=sorted(own),
                   root_library_tests=root_tests, negative_controls=negative, all_targets_clippy=lint,
                   scope='original SocketSet/caller RX-TX storage, idle-only suspend/resume, applied DHCP binding, fresh TCP epoch, retained Service capabilities and Runtime accounting',
                   limitations=['forced DHCP loss/NAK family-aware TCP retirement remains explicitly unsupported',
                                'no new user ABI or automatic userspace network configuration policy',
                                'no public network, Windows NIC, QEMU, DMA completion or peer confirmation claim'],
                   host_network_configuration_changes=0, host_network_socket_operations=0, qemu_operations=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as output:
        json.dump(receipt, output, ensure_ascii=False, indent=2)
        output.write('\n')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == receipt, 'entire receipt JSON roundtrip')
    print('TCP_LIFECYCLE_ACCEPTANCE_OK', 'shared=' + str(len(names)), 'lifecycle=' + str(len(own)),
          'controls=' + str(len(negative)), 'host_network_operations=0', flush=True)


if __name__ == '__main__':
    main()
