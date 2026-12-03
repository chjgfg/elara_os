"""Exact address-epoch TCP Service retirement; no host socket or NIC changes."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import nic_acceptance as runner
import ra_acceptance as ra

ROOT = runner.ROOT
OUT = ROOT / 'target/network-tcp-retirement'
TEST = 'network_runtime::sockets::retirement_tests::'
HARNESS = 'src/network_runtime/harness.rs'
SCOPED = [
    'src/network/tcp/channels/mod.rs',
    'src/network/tcp/channels/listeners/mod.rs',
    'src/network_runtime/sockets/mod.rs',
    'src/network_runtime/sockets/listeners/mod.rs',
    'src/network_runtime/sockets/tcp6/mod.rs',
    'src/network_runtime/sockets/retirement/mod.rs',
    'src/network_runtime/sockets/retirement/tests.rs',
    'src/network_runtime/sockets/retirement/fixture.rs',
    'src/network_runtime/sockets/retirement/peer.rs',
]


def sources():
    return {p.relative_to(ROOT).as_posix(): p.read_text(encoding='utf-8')
            for p in (ROOT / 'src').rglob('*.rs')}


def inline(tree, *, focused):
    """Resolve native module paths in memory; never rewrite source for controls.

    Focused controls prune other cfg(test) modules only. The normal shared test
    build and no_std build use the unmodified real harness and strict warnings.
    """
    declaration = re.compile(
        r'(?m)^(?P<attrs>(?:[ \t]*#\[[^\n]*\][ \t]*\n)*)'
        r'(?P<indent>[ \t]*)(?P<vis>pub(?:\([^)]*\))?[ \t]+)?'
        r'mod[ \t]+(?P<name>[A-Za-z_][A-Za-z_0-9]*)[ \t]*;[ \t]*$')

    def expand(file, directory, stack):
        runner.require(file not in stack, 'no cyclic modules: ' + file)

        def replace(match):
            attrs, name = match['attrs'], match['name']
            if focused and '#[cfg(test)]' in attrs and name != 'retirement_tests':
                return ''
            explicit = re.search(r'#\[path\s*=\s*"([^"]+)"\]', attrs)
            if explicit:
                choices = [(ROOT / file).parent / explicit[1]]
            else:
                choices = [directory / (name + '.rs'), directory / name / 'mod.rs']
            choices = [p.resolve().relative_to(ROOT.resolve()).as_posix() for p in choices]
            found = [p for p in choices if p in tree]
            runner.require(len(found) == 1, 'one actual module: ' + file + '::' + name)
            child = Path(found[0])
            child_directory = child.parent if explicit or child.name == 'mod.rs' else child.with_suffix('')
            kept = re.sub(r'#\[path\s*=\s*"[^"]+"\][ \t]*\n', '', attrs)
            return (kept + match['indent'] + (match['vis'] or '') + 'mod ' + name + ' {\n'
                    + expand(found[0], ROOT / child_directory, (*stack, file)) + '\n}')

        return declaration.sub(replace, tree[file])

    return expand(HARNESS, (ROOT / HARNESS).parent, ())


def compile_focused(tree, flags, binary):
    source = inline(tree, focused=True)
    # Pruning unrelated test modules leaves their existing test helpers unused.
    # Only focused controls allow those two diagnostics; full builds use -D warnings.
    built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_tcp_retirement',
                        '-D', 'warnings', '-A', 'dead_code', '-A', 'unused_imports', *flags,
                        '-', '-o', binary], source=source, env=runner.environment(), timeout=300)
    return built, hashlib.sha256(source.encode()).hexdigest()


def cases():
    service = 'src/network_runtime/sockets/mod.rs'
    retirement = 'src/network_runtime/sockets/retirement/mod.rs'
    channels = 'src/network/tcp/channels/mod.rs'
    listeners = 'src/network_runtime/sockets/listeners/mod.rs'
    return [
        ('pre-poll-reconciliation', service, '', 'self.reconcile_tcp_retirement()?;', '',
         'revoked_stream_zero_work_poll_keeps_service_alive_and_final_release_exact',
         'revoked stream cannot abort shared service polling'),
        ('retired-stream-poll-skip', service, 'pub fn poll_tcp(', ' || description.backend.retired()', '',
         'revoked_stream_zero_work_poll_keeps_service_alive_and_final_release_exact',
         'revoked stream cannot abort shared service polling'),
        ('retired-listener-final-close', listeners, '',
         'if description.backend.retired() {\n            self.listeners[at] = None;\n            return Ok(Retirement::AlreadyRemoved);\n        }', '',
         'revoked_listener_last_close_releases_description_after_backend_poll_retirement',
         'revoked listener final close must reconcile exact retired backend'),
        ('stream-reference-preservation', retirement, '',
         'self.tcp_descriptions[at]\n                    .as_mut()\n                    .expect("exact stream")\n                    .backend = backend;',
         'self.tcp_descriptions[at].as_mut().expect("exact stream").references = 1;\n'
         'self.tcp_descriptions[at].as_mut().expect("exact stream").backend = backend;',
         'revoked_stream_repeated_zero_work_poll_preserves_exact_references_and_buffers_until_last_close',
         'poll never consumes user references'),
        ('buffers-until-last-reference', retirement, '',
         '// Pool.poll retires the transport descriptor, retaining its',
         'self.tcp_pools[pool_at].as_mut().expect("pool").1.release(&mut self.network, description.channel, TcpRemove::AbortUnconfirmed).map_err(tcp_errno)?;\n'
         '// Pool.poll retires the transport descriptor, retaining its',
         'revoked_stream_repeated_zero_work_poll_preserves_exact_references_and_buffers_until_last_close',
         'retired buffers remain owned until the final close'),
        ('listener-reference-preservation', retirement, '',
         'self.listeners[at].as_mut().expect("exact listener").backend =',
         'self.listeners[at].as_mut().expect("exact listener").references = 1;\n'
         'self.listeners[at].as_mut().expect("exact listener").backend =',
         'revoked_listener_retain_repeated_poll_and_last_close_preserve_service_reference_count',
         'listener retirement cannot consume a retained user handle'),
        ('backend-error-classification', channels, 'fn address_binding_state(',
         'Err(error) => Err(Failure::Core(error)),',
         'Err(_error) => Ok(BindingState::AddressRevoked(address)),',
         'link_failure_remains_an_error_and_does_not_retire_live_descriptions',
         'link failure is not typed address revocation'),
        ('deprecated-valid-not-revoked', channels, 'fn address_binding_state(',
         'network.tcp_binding6(self.transport.lease, address, false)',
         'network.tcp_binding6(self.transport.lease, address, true)',
         'refreshed_lifetimes_and_preferred_expiry_keep_stream_live_until_exact_valid_expiry',
         'deprecated but still valid address cannot retire an existing stream'),
        ('listener-exact-generation', 'src/network/tcp/channels/listeners/mod.rs', 'pub fn listener_binding_state(',
         'let at = self.listener_index(id)?;\n        let listener = self.listeners[at].as_ref().ok_or(Failure::StaleSocket)?;\n        if let Some(binding) = listener.ipv4_binding {\n            return self.ipv4_binding_state(network, binding);\n        }\n        self.address_binding_state',
         'let at = id.slot;\n        let listener = self.listeners[at].as_ref().ok_or(Failure::StaleSocket)?;\n        if let Some(binding) = listener.ipv4_binding {\n            return self.ipv4_binding_state(network, binding);\n        }\n        self.address_binding_state',
         'exact_old_channel_and_listener_generation_fail_instead_of_becoming_revocation',
         'old listener generation is an identity error, never address revocation'),
        ('channel-active-ownership', channels, 'pub fn channel_binding_state(',
         'self.active(channel)?;\n        let entry = self.transport.identity_entry(network, channel.0)?;',
         'let entry = self.transport.identity_entry(network, channel.0)?;',
         'revoked_stream_repeated_zero_work_poll_preserves_exact_references_and_buffers_until_last_close',
         'released channel never becomes a revocation result'),
        ('stale-close-not-consumed', service, 'pub fn retire(',
         'Err(error) => return Err(tcp_errno(error)),',
         'Err(TcpFailure::StaleSocket) => Retirement::AlreadyRemoved,\n'
         '                    Err(error) => return Err(tcp_errno(error)),',
         'foreign_pool_identity_is_not_normal_retirement_and_last_close_keeps_the_owned_description',
         'foreign backend close cannot silently consume an owned Service description'),
    ]


def mutation(source, scope, old, new):
    start = source.index(scope) if scope else 0
    runner.require(source[start:].count(old) == 1, 'one exact mutation anchor: ' + scope + ' / ' + old)
    return source[:start] + source[start:].replace(old, new, 1)


def controls(tree, flags, selected):
    choices = [case for case in cases() if not selected or case[0] in selected]
    runner.require(not selected or set(selected) == {case[0] for case in choices}, 'all requested controls exist')
    result = []
    for name, file, scope, old, new, suffix, message in choices:
        variant = dict(tree)
        variant[file] = mutation(variant[file], scope, old, new)
        output = OUT / 'controls' / name
        output.mkdir(parents=True, exist_ok=True)
        built, digest = compile_focused(variant, flags, output / 'tests.exe')
        guard = TEST + suffix
        ran = runner.run([output / 'tests.exe', guard, '--exact', '--nocapture'], expected=101,
                         env=runner.environment(), timeout=60)
        text = ran['output']
        runner.require(built['exit'] == 0 and ran['exit'] == 101 and message in text
                       and 'panicked at ' in text and 'assertion' in text
                       and '0 passed; 1 failed' in text and f'test {guard} ... FAILED' in text,
                       'compiled designated business assertion only: ' + name)
        result.append(dict(name=name, file=file, guard=guard, assertion=message, build=built,
                           test=ran, mutated_source_sha256=digest))
    return result


def identities(result):
    names = re.findall(r'^test (\S+) \.\.\. ok$', result['output'], re.M)
    runner.require(len(names) == len(set(names)), 'each executed test identity is unique')
    return names


def snapshot():
    paths = [*(ROOT / 'src').rglob('*.rs'), ROOT / 'Cargo.toml', ROOT / 'Cargo.lock',
             Path(__file__).resolve(), ROOT / 'src/network_runtime/sockets/retirement/README.md']
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--control', action='append', default=[])
    parser.add_argument('--receipt', type=Path, default=Path('target/network-tcp-retirement/acceptance.json'))
    args = parser.parse_args()
    path = (ROOT / args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()), 'receipt remains in this worktree')
    runner.require(args.quick or (not args.control and not path.exists()), 'new full receipt, or focused development only')
    OUT.mkdir(parents=True, exist_ok=True)
    tree = sources()
    before = None if args.quick else snapshot()
    dependency, flags = ra.protocol()
    binary = OUT / ('focused-tests.exe' if args.quick else 'shared-tests.exe')
    if args.quick:
        built, digest = compile_focused(tree, flags, binary)
        tested = runner.run([binary, TEST, '--test-threads=1', '--nocapture'], env=runner.environment(), timeout=60)
        negative = controls(tree, flags, args.control) if args.control else []
        print('TCP_RETIREMENT_QUICK_OK', 'tests=' + str(len(identities(tested))),
              'controls=' + str(len(negative)), 'source_sha256=' + digest, flush=True)
        return
    formatting = runner.run(['rustfmt', '--check', '--edition=2021', '--config',
                             'reorder_modules=false,skip_children=true', *[ROOT / p for p in SCOPED]],
                            env=runner.environment(), timeout=60)
    diff_check = runner.run(['git', 'diff', '--check'], env=runner.environment(), timeout=60)
    no_std = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_retirement_shared',
                         '-D', 'warnings', *flags, ROOT / HARNESS, '-o', OUT / 'libshared.rlib'],
                        env=runner.environment(), timeout=300)
    built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_retirement_shared',
                        '-D', 'warnings', *flags, ROOT / HARNESS, '-o', binary],
                       env=runner.environment(), timeout=300)
    tested = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=300)
    names = identities(tested)
    own = [name for name in names if name.startswith(TEST)]
    declared = {TEST + name for name in re.findall(r'#\[test\]\s+fn (\w+)\(',
                tree['src/network_runtime/sockets/retirement/tests.rs'])}
    runner.require(set(own) == declared and len(own) == 13, 'all thirteen declared actual Service retirement tests')
    root_tests = {}
    for prefix in ['network::', 'network_runtime::', 'user_runtime::']:
        result = runner.run(['cargo', 'test', '--offline', '--locked', '--lib', prefix,
                             '--target-dir', 'target/network-retirement-cargo', '--', '--test-threads=1'],
                            env=runner.environment(), timeout=900)
        actual = identities(result)
        expected = {name for name in names if name.startswith(prefix)}
        if prefix == 'user_runtime::':
            expected |= {'user_runtime::tests::service_tests::host_tests::' + name for name in
                         re.findall(r'#\[test\]\s+fn (\w+)\(', tree['src/user_runtime/host_tests.rs'])}
        runner.require(set(actual) == expected, 'same production root-library test identities: ' + prefix)
        root_tests[prefix] = dict(test=result, test_identities=actual)
    negative = controls(tree, flags, [])
    lint = runner.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                       '--target-dir', 'target/network-ra-clippy', '--', '-D', 'warnings'],
                      env=runner.environment(), timeout=900)
    runner.require(snapshot() == before, 'all source authorities remain unchanged during acceptance')
    value = dict(schema='elara.network-tcp-service-retirement.v1', status='bounded_service_retirement_passed',
                 source=before, dependency=dependency, formatting=formatting, diff_check=diff_check,
                 no_std=no_std, shared_build=built, shared_tests=tested, test_identities=names,
                 retirement_test_identities=own, root_library_tests=root_tests,
                 negative_controls=negative, all_targets_clippy=lint,
                 scope='typed exact IPv6 address revocation before original Pool polling; retained user references until final release; real syscall49 dup/fork/exec/exit and in-process Ethernet backlog/IPv4/static6 data',
                 limitations=['no new autonomous-listener user ABI: fixture substitutes only a real backend ID after normal authorized listener creation',
                              'foreign/stale pool identities and IPv4 configuration changes remain errors, not normal typed retirement',
                              'no pool detach/rebuild or DHCP-to-HTTP integration',
                              'no NIC, QEMU, DMA completion, remote confirmation or public IPv6 claim'],
                 host_network_configuration_changes=0, host_network_socket_operations=0, qemu_operations=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write('\n')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == value, 'full receipt JSON roundtrip')
    print('TCP_SERVICE_RETIREMENT_OK', 'shared=' + str(len(names)), 'retirement=' + str(len(own)),
          'controls=' + str(len(negative)), 'host_network_operations=0', flush=True)


if __name__ == '__main__':
    main()
