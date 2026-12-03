"""Exact IPv4 TCP family retirement. Native evidence only; no host networking."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
import build_cache
import nic_acceptance as runner
import tcp_retirement_acceptance as retirement
import unified_irq_acceptance as unified

ROOT = runner.ROOT
TCP = 'network::tcp::channels::lifecycle::tests::dhcp::ipv4_retirement::'
RECOVERY = TCP + 'expiry_same_address_recovers_on_original_pool_without_resurrecting_old_tcp_or_revoking_ipv6'
SCOPED = [
    'src/network/engine.rs', 'src/network/engine/dhcp/mod.rs',
    'src/network/engine/ipv4_tcp/mod.rs', 'src/network/engine/ipv4_tcp/tests.rs',
    'src/network/tcp/mod.rs', 'src/network/tcp/ipv4/mod.rs',
    'src/network/tcp/channels/mod.rs', 'src/network/tcp/channels/listeners/mod.rs',
    'src/network/tcp/channels/lifecycle/dhcp.rs',
    'src/network/tcp/channels/lifecycle/ipv4_retirement.rs',
    'src/network_runtime/sockets/retirement/mod.rs',
    'src/network_runtime/sockets/dns_publication/tests.rs',
    'src/network_runtime/sockets/dns_publication/tcp_retirement.rs',
    'src/user_runtime/baremetal/external/mod.rs',
]
DOCS = ['src/network/tcp/ipv4/README.md',
        'src/network/tcp/channels/lifecycle/README.md',
        'src/network_runtime/sockets/retirement/README.md',
        'src/user_runtime/apps/net_tcp_recovery/README.md']
BASELINE_RECEIPT = 'docs/network-rx-mainline-acceptance-2026-12-03.json'
BASELINE_COMMIT = 'a48b93a242a23375256fc82cba3a54f38c8aad96'
DEPENDENCY = Path('target/network-netd-renewal-mainline-r3/dependency.json')


def save(path, value):
    text = json.dumps(value, ensure_ascii=False, indent=2) + '\n'
    path.write_text(text, encoding='utf-8')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == value, 'JSON roundtrip')


def snapshot():
    value = unified.snapshot()
    for file in DOCS:
        value['entries'][file] = hashlib.sha256((ROOT / file).read_bytes()).hexdigest()
    value['files'] = len(value['entries'])
    value['sha256'] = hashlib.sha256(json.dumps(value['entries'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return value


def names(result, listed=False):
    pattern = r'^(\S+): test$' if listed else r'^test (\S+) \.\.\. ok$'
    result = [match.group(1) for line in result['output'].splitlines()
              if (match := re.fullmatch(pattern, line)) is not None]
    runner.require(len(result) == len(set(result)), 'unique test identities')
    return result


def committed_baseline():
    head = BASELINE_COMMIT
    runner.run(['git', 'merge-base', '--is-ancestor', head, 'HEAD'], env=runner.environment())
    original = subprocess.run(['git', 'show', head + ':' + BASELINE_RECEIPT], cwd=ROOT,
                              env=runner.environment(), capture_output=True, check=True)
    receipt = json.loads(original.stdout.decode('utf-8'))
    prior = receipt['native']['shared']['identities']
    runner.require(receipt['status'] == 'milestone_passed'
                   and len(prior) == len(set(prior)) == 1017, '1017 unique delivered identities from HEAD')
    cargo = {file: receipt['source']['entries'][file] for file in ['Cargo.toml', 'Cargo.lock']}
    for file, expected in cargo.items():
        runner.require(hashlib.sha256((ROOT / file).read_bytes()).hexdigest() == expected,
                       'same delivered Cargo protocol configuration ' + file)
    return dict(commit=head, receipt=BASELINE_RECEIPT,
                receipt_sha256=hashlib.sha256(original.stdout).hexdigest(), identities=prior, cargo=cargo)


def protocol_dependency(path):
    path = (ROOT / path).resolve()
    dependency = json.loads(path.read_text(encoding='utf-8'))
    flags = dependency['flags']
    library = Path(flags[flags.index('--extern') + 1].split('=', 1)[1]).resolve()
    dependency_dir = Path(flags[flags.index('-L') + 1].split('=', 1)[1]).resolve()
    artifacts = dependency['artifacts']
    runner.require(bool(artifacts), 'pinned delivered dependency artifacts')
    for file, expected in artifacts.items():
        artifact = (ROOT / file).resolve()
        runner.require(artifact.parent == dependency_dir and artifact.is_file()
                       and hashlib.sha256(artifact.read_bytes()).hexdigest() == expected,
                       'exact original protocol dependency ' + file)
    runner.require(library.relative_to(ROOT).as_posix() in artifacts, 'extern library is pinned')
    origin = dependency['origin']
    origin_path = (ROOT / origin['path']).resolve()
    runner.require(hashlib.sha256(origin_path.read_bytes()).hexdigest() == origin['sha256'],
                   'exact original dependency receipt')
    evidence = json.loads(origin_path.read_text(encoding='utf-8'))
    runner.require(hashlib.sha256(library.read_bytes()).hexdigest()
                   == evidence['dependency']['protocol']['library_sha256'], 'exact delivered smoltcp bytes')
    return dict(path=path.relative_to(ROOT).as_posix(),
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                flags=flags, artifacts=artifacts, origin=origin), flags


def cases():
    current = [
        ('ordinary-old-binding', 'src/network/tcp/mod.rs', 'fn entry(',
         '        if let Some(binding) = entry.ipv4_binding {\n            network\n                .tcp_binding4(self.lease, binding)\n                .map_err(|_| Failure::StaleSocket)?;\n        }\n', '',
         TCP + 'expired_ipv4_rejects_old_stream_send_before_transport_poll',
         'forced IPv4 loss must reject ordinary old TCP before any transport poll'),
        ('same-address-generation', 'src/network/engine/ipv4_tcp/mod.rs', '',
         'i.tcp_ipv4_generation != Some(binding.generation)', 'false', RECOVERY,
         'same-address reacquisition cannot resurrect old TCP'),
        ('retirement-before-dhcp-apply', 'src/network/engine/dhcp/mod.rs', '',
         '            && !(self.interface(at).tcp_ipv4_lost && self.interface(at).tcp_ipv4_retired)', '', RECOVERY,
         'retired IPv4 family must allow applied DHCP configuration'),
        ('actual-descriptor-retirement', 'src/network/tcp/ipv4/mod.rs', 'fn retire_invalid_ipv4(',
         'if !matches!(entry.owned, Owned::Active(_)) {',
         'if matches!(entry.owned, Owned::Active(_)) {',
         TCP + 'expired_ipv4_rejects_old_stream_send_before_transport_poll',
         'forced IPv4 descriptor retirement must precede protocol timers'),
        ('listener-backlog-retirement', 'src/network/tcp/channels/listeners/mod.rs', 'fn poll_listeners(',
         'BindingState::Usable\n', 'BindingState::Usable | BindingState::Ipv4Revoked(_)\n',
         TCP + 'loss_retires_listener_backlog_but_holds_accepted_buffers_until_explicit_release',
         'forced IPv4 listener retirement must complete during zero-work polling'),
        ('runtime-typed-retirement', 'src/network_runtime/sockets/retirement/mod.rs', '',
         'BindingState::Ipv4Revoked(binding) => Self::Ipv4Retired { binding },',
         'BindingState::Ipv4Revoked(binding) => { let _retired = Self::Ipv4Retired { binding }; Self::Live },',
         'network_runtime::sockets::dns_publication::tests::tcp_retirement::ipv4_expiry_retirement_preserves_references_and_revokes_dns_across_same_address_recovery',
         'typed IPv4 retirement must not abort the shared Service'),
    ]
    legacy = [
        ('legacy-' + name, file, scope, old, new, retirement.TEST + guard, assertion)
        for name, file, scope, old, new, guard, assertion in retirement.cases()
        if name in ('stream-reference-preservation', 'listener-exact-generation')
    ]
    runner.require(len(legacy) == 2, 'both original retirement compatibility controls')
    return current + legacy


def controls(flags, output, selected):
    tree = retirement.sources()
    tree.update({path.relative_to(ROOT).as_posix(): path.read_text(encoding='utf-8')
                 for path in (ROOT / 'tests').rglob('*.rs')})
    result = []
    choices = [case for case in cases() if not selected or case[0] in selected]
    runner.require(not selected or set(selected) == {case[0] for case in choices}, 'known selected controls')
    for name, file, scope, old, new, guard, assertion in choices:
        changed = dict(tree)
        changed[file] = retirement.mutation(changed[file], scope, old, new)
        # Preserve the whole original shared harness, including consumers of
        # test-only ingress helpers. Network-only pruning creates dead-code
        # failures before the designated business assertion can execute.
        source = retirement.inline(changed, focused=False)
        binary = output / (name + '.exe')
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_ipv4_retirement_control',
                            '-D', 'warnings', *flags, '-', '-o', binary], source=source,
                           env=runner.environment(), timeout=600)
        ran = runner.run([binary, guard, '--exact', '--nocapture'], expected=101,
                         env=runner.environment(), timeout=60)
        text = ran['output']
        runner.require(built['exit'] == 0 and ran['exit'] == 101 and assertion in text
                       and 'panicked at' in text and '0 passed; 1 failed' in text
                       and f'test {guard} ... FAILED' in text, 'designated strict business failure: ' + name)
        result.append(dict(name=name, file=file, guard=guard, assertion=assertion,
                           build=built, run=ran, mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
        save(output / 'controls.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--dependency', type=Path, default=DEPENDENCY)
    parser.add_argument('--cache-root', type=Path, default=build_cache.CACHE_ROOT)
    parser.add_argument('--baseline-executable', type=Path)
    parser.add_argument('--controls-only', action='store_true')
    parser.add_argument('--control', action='append', default=[])
    args = parser.parse_args()
    runner.require(not args.control or args.controls_only, 'selected controls are diagnostic only')
    cache = build_cache.checked_cache(args.cache_root)
    original_environment = runner.environment
    runner.environment = lambda: build_cache.native_environment(original_environment(), cache)
    output = (ROOT / args.out_dir).resolve()
    runner.require(output.is_relative_to((ROOT / 'target').resolve()) and not output.exists(), 'new target output')
    output.mkdir(parents=True)
    before = snapshot()
    dependency, flags = protocol_dependency(args.dependency)
    baseline = committed_baseline()
    receipt = dict(status='running', source=before, dependency=dependency, windows_network_changes=0, public_connections=0,
                   tcp_recovery_guest_boots=0, scope='native_exact_ipv4_family_retirement',
                   baseline=baseline, cache_root=cache.as_posix())
    save(output / 'acceptance.json', receipt)
    if not args.controls_only:
        receipt['formatting'] = runner.run(['rustfmt', '--check', '--edition=2021', '--config',
                                          'reorder_modules=false,skip_children=true', *[ROOT / file for file in SCOPED]], env=runner.environment())
        receipt['no_std'] = []
        for index, file in enumerate(['src/network/standalone.rs', 'src/network_runtime/harness.rs', 'src/user_runtime/harness.rs']):
            receipt['no_std'].append(runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name',
                                                'elara_ipv4_retirement_' + str(index), '-D', 'warnings', *flags,
                                                ROOT / file, '-o', output / ('no-std-' + str(index) + '.rlib')], env=runner.environment(), timeout=600))
            save(output / 'acceptance.json', receipt)
        binary = output / 'shared-tests.exe'
        receipt['native_build'] = runner.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                                             ROOT / 'src/network_runtime/harness.rs', '-o', binary], env=runner.environment(), timeout=600)
        receipt['native_run'] = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=600)
        save(output / 'acceptance.json', receipt)
        receipt['identities'] = names(receipt['native_run'])
        prior = baseline['identities']
        receipt['retained_baseline'] = prior
        receipt['added_identities'] = sorted(set(receipt['identities']) - set(prior))
        runner.require(set(prior).issubset(receipt['identities']), 'every committed baseline shared identity retained')
        runner.require({case[5] for case in cases()}.issubset(receipt['identities']),
                       'every designated retirement guard executed')
        if args.baseline_executable:
            baseline = runner.run([(ROOT / args.baseline_executable).resolve(), '--list'], env=runner.environment())
            prior = names(baseline, listed=True)
            receipt['baseline_list'] = baseline
            receipt['additional_baseline'] = prior
            runner.require(set(prior).issubset(receipt['identities']), 'every baseline shared identity retained')
        save(output / 'acceptance.json', receipt)
    receipt['controls'] = controls(flags, output, args.control)
    save(output / 'acceptance.json', receipt)
    if not args.controls_only:
        receipt['clippy'] = runner.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                                       '--target-dir', cache / 'native', '--', '-D', 'warnings'], env=runner.environment(), timeout=1200)
        receipt['diff_check'] = runner.run(['git', '-c', 'core.whitespace=cr-at-eol', 'diff', '--check'], env=runner.environment())
    runner.require(snapshot() == before, 'source snapshot unchanged')
    receipt['status'] = 'native_development_passed'
    save(output / 'acceptance.json', receipt)
    print('TCP4_FAMILY_NATIVE_OK tests=' + str(len(receipt.get('identities', [])))
          + ' no_std=' + str(len(receipt.get('no_std', []))) + ' controls=' + str(len(receipt['controls']))
          + ' tcp_recovery_guest_boots=0 windows_network_changes=0', flush=True)


if __name__ == '__main__':
    main()
