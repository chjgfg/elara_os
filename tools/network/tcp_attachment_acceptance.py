"""Native TCP attachment lifecycle acceptance and independent read-only replay."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True
import build_cache
import nic_acceptance as runner

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'elara.network-tcp-attachment.v2'
SCOPE = 'native_tcp_attachment_lifecycle_only'
BASE = 'b9d879f4222291ec0696dab3e803946b0a64b36c'
BASE_RECEIPT = 'docs/network-entropy-acceptance-2026-12-04-native.json'
BASE_SHA = '77e7c366cd14147c2b47439b1fed605d6b4ae164680b9797f3c46df73207c08c'
NAMES_SHA = 'bdaecd804087846783ec61397b13a89d1a6ee43d884405e17156ca11030dda9e'
HARNESS = 'src/network_runtime/harness.rs'
MODULE = 'src/network_runtime/sockets/tcp_attachment/mod.rs'
TEST_FILE = 'src/network_runtime/sockets/tcp_attachment/tests.rs'
TEST = 'network_runtime::sockets::tcp_attachment::tests::'
ADDED = [TEST + 'tcp_attachment_' + name for name in [
    'deferred_and_suspended_preserve_queue_grant_and_original_runtime',
    'same_address_resume_rejects_old_channel_listener_and_wire_epoch',
    'superseded_suspended_epoch_cannot_be_revived_by_same_address',
    'foreign_suspended_rejection_returns_original_for_legal_retry',
]]
NO_STD = ['src/network/standalone.rs', HARNESS, 'src/user_runtime/harness.rs']
RUST_FILES = [MODULE, TEST_FILE, 'src/network_runtime/sockets/mod.rs']
CONTRACTS = ['src/network_runtime/sockets/tcp_attachment/README.md', 'docs/network.md']
PREFIXES = ['network::', 'network_runtime::', 'user_runtime::']
FEATURES = sorted(['medium-ip', 'proto-ipv4', 'proto-ipv6', 'socket',
                   'socket-tcp', 'socket-tcp-reno', 'iface-max-addr-count-3'])
IDENTITY = ('.interface_identity(&self.network)\n'
            '            .map_err(TcpAttachError::Pool)?\n            .0')


class Rejected(AssertionError):
    """Only a named evidence rejection qualifies for a tamper experiment."""


def check(condition, tag):
    if not condition:
        raise Rejected(tag)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return sha(Path(path).read_bytes())


def text_identity(source):
    data = source.encode('utf-8')
    return dict(sha256=sha(data), bytes=len(data))


def source_tree():
    return {p.relative_to(ROOT).as_posix(): p.read_text(encoding='utf-8')
            for folder in ['src', 'tests'] for p in (ROOT / folder).rglob('*.rs')}


def snapshot():
    suffixes = {'.rs', '.S', '.ld', '.c', '.h', '.toml', '.lock', '.py'}
    paths = {p for folder in ['src', 'tests', 'tools']
             for p in (ROOT / folder).rglob('*')
             if p.is_file() and p.suffix in suffixes}
    paths.update(ROOT / p for p in ['Cargo.toml', 'Cargo.lock', 'build.rs']
                 if (ROOT / p).is_file())
    paths.update(p for p in (ROOT / '.cargo').rglob('*') if p.is_file())
    entries = {p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(paths)}
    # Match the established shared closure, including its five public ledgers.
    entries.update(runner.snapshot()['entries'])
    entries = dict(sorted(entries.items()))
    return dict(sha256=sha(json.dumps(entries, sort_keys=True,
                                    separators=(',', ':')).encode()),
                files=len(entries), entries=entries)


def contracts():
    return {name: digest(ROOT / name) for name in CONTRACTS}


def inline(tree):
    """Expand the entire actual harness; no focused pruning or warning bypass."""
    declaration = re.compile(
        r'(?m)^(?P<attrs>(?:[ \t]*#\[[^\n]*\][ \t]*\n)*)'
        r'(?P<indent>[ \t]*)(?P<vis>pub(?:\([^)]*\))?[ \t]+)?'
        r'mod[ \t]+(?P<name>[A-Za-z_][A-Za-z_0-9]*)[ \t]*;[ \t]*$')

    def expand(file, directory, stack):
        check(file not in stack, 'harness.cycle')

        def replace(match):
            attrs, name = match['attrs'], match['name']
            explicit = re.search(r'#\[path\s*=\s*"([^"]+)"\]', attrs)
            choices = ([(ROOT / file).parent / explicit[1]] if explicit else
                       [directory / (name + '.rs'), directory / name / 'mod.rs'])
            found = [p.resolve().relative_to(ROOT).as_posix() for p in choices
                     if p.resolve().relative_to(ROOT).as_posix() in tree]
            check(len(found) == 1, 'harness.module:' + file + '::' + name)
            child = Path(found[0])
            child_dir = (child.parent if explicit or child.name == 'mod.rs'
                         else child.with_suffix(''))
            kept = re.sub(r'#\[path\s*=\s*"[^"]+"\][ \t]*\n', '', attrs)
            return (kept + match['indent'] + (match['vis'] or '') + 'mod '
                    + name + ' {\n' + expand(found[0], ROOT / child_dir,
                                            (*stack, file)) + '\n}')

        return declaration.sub(replace, tree[file])

    return expand(HARNESS, (ROOT / HARNESS).parent, ())


def baseline():
    subprocess.run(['git', '--no-optional-locks', 'merge-base', '--is-ancestor',
                    BASE, 'HEAD'], cwd=ROOT, check=True)
    blob = subprocess.check_output(['git', '--no-optional-locks', 'show',
                                    BASE + ':' + BASE_RECEIPT], cwd=ROOT)
    check(sha(blob) == BASE_SHA, 'baseline.blob')
    prior = json.loads(blob)
    names = prior['regression']['test_names']
    check(prior['status'] == 'native_development_passed'
          and prior['regression']['passed'] == 1065
          and len(names) == len(set(names)) == 1065, 'baseline.identities')
    files = {x['path']: x['sha256'] for x in prior['source']['code']['files']}
    return dict(commit=BASE, receipt=BASE_RECEIPT, sha256=BASE_SHA, identities=names,
                cargo={p: files[p] for p in ['Cargo.toml', 'Cargo.lock']})


def expected_identities(prior):
    names = sorted(set(prior['identities']) | set(ADDED))
    check(len(names) == 1069 and len(set(ADDED)) == 4
          and not set(prior['identities']).intersection(ADDED)
          and sha(json.dumps(names, separators=(',', ':')).encode()) == NAMES_SHA,
          'identities.expected')
    return names


def cases():
    values = [
        ('requested-interface', 'self.network.config(id).map_err(TcpAttachError::Interface)?;', 'let _ = id;', 'invalid_interface_keeps_live_pool_queue_identity_and_budget', 'requested interface gate must reject before moving the pool'),
        ('pool-identity', 'let actual = pool\n            ' + IDENTITY + ';', 'let actual = { let _ = pool; id };', 'foreign_service_returns_original_pool_with_its_queue_intact', 'foreign Pool must keep the original transport error'),
        ('interface-mismatch', 'if actual != id {', 'if false {', 'interface_mismatch_returns_pool_for_correct_retry', 'matching Network is insufficient for a different live interface'),
        ('already-attached', 'if self.tcp_pools.iter().flatten().any(|(old, _)| *old == id) {', 'if false {', 'already_attached_preserves_both_pools_and_active_candidate', 'AlreadyAttached must not overwrite the original Service slot'),
        ('legacy-bad-handle', 'Self::Pool(error) => tcp_errno(error),', 'Self::Pool(_) => Errno::Invalid,', 'closed_pool_returns_bad_handle_without_losing_the_input', 'closed Pool must preserve legacy BadHandle mapping'),
        ('no-memory', '.ok_or(TcpAttachError::NoMemory)', '.ok_or(TcpAttachError::AlreadyAttached { interface: id })', 'full_service_returns_no_memory_and_recoverable_live_pool', 'full attachment array must preserve NoMemory and the rejected input'),
        ('rejection-preserves-pool', 'Err(reason) => TcpAttachment::Rejected { pool, reason },', 'Err(reason) => { let mut pool = pool; let _ = pool.shutdown(&mut self.network); TcpAttachment::Rejected { pool, reason } },', 'invalid_interface_keeps_live_pool_queue_identity_and_budget', 'rejected live pool must retain full identity'),
        ('management-identity', IDENTITY, '.interface_id(&self.network)\n            .map_err(TcpAttachError::Pool)?', 'deferred_and_suspended_preserve_queue_grant_and_original_runtime', 'typed attachment must accept original deferred or suspended storage'),
        ('suspended-rejection-preserves-pool', 'Err(reason) => TcpAttachment::Rejected { pool, reason },', 'Err(reason) => { let mut pool = pool; let _ = pool.shutdown(&mut self.network); TcpAttachment::Rejected { pool, reason } },', 'foreign_suspended_rejection_returns_original_for_legal_retry', 'rejection must preserve the original suspended transport for retry'),
    ]
    values = [(n, MODULE, a, b, t, m) for n, a, b, t, m in values]
    values += [
        ('superseded-suspended-epoch', 'src/network/engine/tcp_lifecycle/mod.rs', 'if i.tcp_epoch != lease.epoch || i.tcp_active != attached {', 'if i.tcp_active != attached {', 'superseded_suspended_epoch_cannot_be_revived_by_same_address', 'typed attachment must reject superseded suspended epochs even at the same address'),
        ('fresh-epoch', 'src/network/engine/tcp_lifecycle/mod.rs', 'let epoch = lease.epoch.checked_add(1).ok_or(Error::IdentityExhausted)?;', 'let epoch = lease.epoch.checked_add(0).ok_or(Error::IdentityExhausted)?;', 'same_address_resume_rejects_old_channel_listener_and_wire_epoch', 'typed same-address resume must acquire a fresh epoch'),
        ('wire-epoch', 'src/network/tcp/channels/wire/mod.rs', 'origin.transport_epoch() != self.transport.lease.epoch', '(origin.transport_epoch() != self.transport.lease.epoch && false)', 'same_address_resume_rejects_old_channel_listener_and_wire_epoch', 'typed attachment cannot revive old wire epochs at the same address'),
    ]
    return [dict(name=n, file=f, old=a, new=b, test=TEST + 'tcp_attachment_' + t,
                 assertion=m) for n, f, a, b, t, m in values]


def variants(tree):
    result = []
    for case in cases():
        source = tree[case['file']]
        check(source.count(case['old']) == 1, 'control.anchor:' + case['name'])
        changed = dict(tree)
        changed[case['file']] = source.replace(case['old'], case['new'], 1)
        result.append((case, inline(changed)))
    return result


def environment():
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT) / 'native'
    check(cache.is_dir(), 'cache.existing_native')
    env = build_cache.native_environment(os.environ, build_cache.CACHE_ROOT)
    return dict(env, TMP=str(cache), TEMP=str(cache), TMPDIR=str(cache),
                CARGO_BUILD_JOBS='2', CARGO_PROFILE_DEV_DEBUG='0')


def dependency_command():
    return ['cargo', 'build', '--offline', '--locked', '--lib',
            '--message-format=json', '--target-dir',
            str(build_cache.CACHE_ROOT / 'native')]


def dependency_identity(result):
    check(result['exit'] == 0 and result['command'] == dependency_command(),
          'dependency.command')
    events = [json.loads(line) for line in result['output'].splitlines()
              if line.startswith('{')]
    events = [x for x in events if x.get('reason') == 'compiler-artifact']
    selected = [x for x in events if x.get('target', {}).get('name') == 'smoltcp']
    check(len(selected) == 1, 'dependency.artifact')
    event = selected[0]
    pin = tomllib.loads((ROOT / 'Cargo.toml').read_text())['dependencies']['smoltcp']
    check(pin['version'] == '=0.14.0' and pin['default-features'] is False
          and sorted(pin['features'] + ['socket']) == FEATURES
          and sorted(event['features']) == FEATURES
          and event['package_id'] == 'registry+https://github.com/rust-lang/crates.io-index#smoltcp@0.14.0',
          'dependency.pin')
    cache = (build_cache.checked_cache(build_cache.CACHE_ROOT) / 'native').resolve()
    paths = sorted({Path(p).resolve() for x in events for p in x['filenames']
                    if p.endswith('.rlib')})
    libraries = [Path(p).resolve() for p in event['filenames'] if p.endswith('.rlib')]
    check(len(libraries) == 1 and paths and all(
        p.is_relative_to(cache) and p.is_file() for p in paths), 'dependency.cache')
    library = libraries[0]
    check(library in paths, 'dependency.cache')
    return dict(path=library.relative_to(cache).as_posix(), sha256=digest(library),
                package_id=event['package_id'], features=event['features'],
                requested_features=pin['features'],
                artifacts={p.relative_to(cache).as_posix(): digest(p) for p in paths})


def dependency_flags(identity):
    library = build_cache.CACHE_ROOT / 'native' / identity['path']
    return ['--extern', 'smoltcp=' + str(library), '-L',
            'dependency=' + str(library.parent)]


def rust_command(destination, flags, *, source='-', no_std=False, index=0):
    kind = ['--crate-type=lib'] if no_std else ['--test']
    return [str(x) for x in ['rustc', '--edition=2021', '-D', 'warnings',
            '--crate-name', 'elara_tcp_attachment_' + str(index), *kind, *flags,
            source, '-o', destination]]


def cargo_command(prefix):
    return ['cargo', 'test', '--offline', '--locked', '--lib', prefix,
            '--target-dir', str(build_cache.CACHE_ROOT / 'native'),
            '--', '--test-threads=1']


def clippy_command():
    return ['cargo', 'clippy', '--offline', '--locked', '--all-targets',
            '--target-dir', str(build_cache.CACHE_ROOT / 'native'),
            '--', '-D', 'warnings']


def format_command(root):
    return ['rustfmt', '--check', '--edition=2021', '--config',
            'reorder_modules=false,skip_children=true', *[str(root / p) for p in RUST_FILES]]


def diff_command():
    return ['git', '-c', 'core.whitespace=cr-at-eol', 'diff', '--check']


def ref(path):
    path = Path(path).resolve()
    check(path.is_relative_to((ROOT / 'target').resolve()) and path.is_file(), 'artifact.path')
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=path.stat().st_size,
                sha256=digest(path))


def deref(record):
    check(set(record) == {'path', 'bytes', 'sha256'}, 'artifact.record')
    path = (ROOT / record['path']).resolve()
    check(not Path(record['path']).is_absolute()
          and path.is_relative_to((ROOT / 'target').resolve()) and path.is_file(), 'artifact.path')
    check(path.stat().st_size == record['bytes'] and digest(path) == record['sha256'], 'artifact.digest')
    return path


def recorded(value, record):
    deref(record)
    return Path(value['execution_root']) / record['path']


def executed(output):
    names = re.findall(r'^test (\S+) \.\.\. ok$', output, re.M)
    check(names and len(names) == len(set(names)), 'identities.unique')
    return sorted(names)


def listed(output):
    names = re.findall(r'^(\S+): test$', output, re.M)
    check(names and len(names) == len(set(names)), 'identities.unique')
    check(re.search(r'^' + str(len(names)) + r' tests, 0 benchmarks$', output, re.M)
          is not None, 'list.summary')
    return sorted(names)


def summary(output, passed, filtered, *, failed=0):
    status = 'FAILED' if failed else 'ok'
    pattern = (r'^test result: ' + status + r'\. ' + str(passed) + r' passed; '
               + str(failed) + r' failed; 0 ignored; 0 measured; '
               + str(filtered) + r' filtered out;')
    return re.search(pattern, output, re.M) is not None


def stage_command(stage, command, tag, *, code=0):
    check(stage['exit'] == code and stage['command'] == command, tag)


def control_failure(output, case):
    """The real on_stack helper emits one business panic then its join panic."""
    failed = re.findall(r'^test (\S+) \.\.\. FAILED$', output, re.M)
    panics = list(re.finditer(
        r"^thread '([^']+)'(?: \([0-9]+\))? panicked at <anon>:[0-9]+:[0-9]+:\s*$",
        output, re.M))
    check(len(panics) == 2 and panics[0][1] == '<unnamed>'
          and panics[1][1] == case['test'], 'control.assertion')
    business = output[panics[0].end():panics[1].start()]
    join = output[panics[1].end():]
    check(failed == [case['test']] and case['assertion'] in business
          and 'assertion' in business
          and 'called ' + chr(96) + 'Result::unwrap()' + chr(96) in join
          and case['assertion'] not in join
          and summary(output, 0, 1068, failed=1), 'control.assertion')


def guard(value):
    """Recreate expected identities and mutations; never execute receipt commands."""
    check(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'receipt.status')
    check(value['scope'] == SCOPE and value['guest_boots'] == 0
          and value['public_connections'] == 0 and value['windows_network_changes'] == 0, 'receipt.scope')
    check(value['source'] == snapshot() and value['source_drift'] == 0, 'receipt.source')
    check(value['contracts'] == contracts(), 'receipt.contracts')
    prior = baseline()
    check(value['baseline'] == prior, 'receipt.baseline')
    check(all(digest(ROOT / p) == h for p, h in prior['cargo'].items()), 'baseline.cargo')
    names = expected_identities(prior)
    check(value['identities'] == names and value['retained_baseline'] == prior['identities']
          and value['added_identities'] == sorted(ADDED), 'receipt.identities')
    dependency = dependency_identity(value['dependency_build'])
    check(value['dependency'] == dependency, 'receipt.dependency')
    flags = dependency_flags(dependency)
    tree = source_tree()
    check(value['harness'] == text_identity(inline(tree)), 'harness.identity')
    root = Path(value['execution_root'])
    check(root.is_absolute(), 'receipt.execution_root')
    shared = value['shared']
    binary = recorded(value, shared['artifact'])
    stage_command(shared['build'], rust_command(binary, flags), 'shared.build')
    stage_command(shared['list'], [str(binary), '--list'], 'shared.list')
    stage_command(shared['run'], [str(binary), '--test-threads=1'], 'shared.run')
    check(listed(shared['list']['output']) == names
          and executed(shared['run']['output']) == names, 'shared.identities')
    check(summary(shared['run']['output'], 1069, 0), 'shared.summary')
    declared = sorted(TEST + n for n in re.findall(r'#\[test\]\s+fn (\w+)\(', tree[TEST_FILE]))
    own = [n for n in names if n.startswith(TEST)]
    attachment = value['attachment']
    check(len(declared) == 13 and declared == own
          and attachment['identities'] == own, 'attachment.identities')
    stage_command(attachment['run'], [str(binary), TEST, '--test-threads=1', '--nocapture'], 'attachment.command')
    check(executed(attachment['run']['output']) == own
          and summary(attachment['run']['output'], 13, 1056), 'attachment.summary')
    expected_controls = variants(tree)
    check(len(value['controls']) == len(expected_controls) == 12, 'control.count')
    for item, (case, mutation) in zip(value['controls'], expected_controls):
        check(item['mechanism'] == case, 'control.mechanism')
        check(item['source'] == text_identity(mutation), 'control.source')
        destination = recorded(value, item['artifact'])
        stage_command(item['build'], rust_command(destination, flags), 'control.build')
        stage_command(item['failed'], [str(destination), case['test'], '--exact', '--nocapture'],
                      'control.command', code=101)
        control_failure(item['failed']['output'], case)
    check(set(value['root_library_tests']) == set(PREFIXES), 'cargo.prefixes')
    for prefix in PREFIXES:
        stage = value['root_library_tests'][prefix]
        stage_command(stage, cargo_command(prefix), 'cargo.command')
        expected = [n for n in names if n.startswith(prefix)]
        if prefix == 'user_runtime::':
            expected += ['user_runtime::tests::service_tests::host_tests::' + n
                         for n in re.findall(r'#\[test\]\s+fn (\w+)\(',
                                             tree['src/user_runtime/host_tests.rs'])]
        check(executed(stage['output']) == sorted(expected), 'cargo.identities')
        result = re.findall(r'^test result: ok\. (\d+) passed; 0 failed; 0 ignored; '
                            r'0 measured; (\d+) filtered out;', stage['output'], re.M)
        check(len(result) == 1 and int(result[0][0]) == len(expected), 'cargo.summary')
    check(len(value['no_std']) == 3, 'no_std.count')
    for index, (item, file) in enumerate(zip(value['no_std'], NO_STD)):
        destination = recorded(value, item['artifact'])
        stage_command(item['build'], rust_command(destination, flags if index < 2 else [],
                      source=root / file, no_std=True, index=index), 'no_std.command')
    stage_command(value['formatting'], format_command(root), 'formatting.command')
    stage_command(value['clippy'], clippy_command(), 'clippy.command')
    stage_command(value['diff_check'], diff_command(), 'diff.command')
    return dict(shared=1069, retained=1065, added=4, attachment=13, controls=12,
                no_std=3, cargo_prefixes=3)


def receipt_controls(value):
    """Every mutation must hit its exact predicate; I/O or coding errors do not pass."""
    experiments = []

    def reject(name, tag, mutate):
        changed = copy.deepcopy(value)
        mutate(changed)
        try:
            guard(changed)
        except Rejected as error:
            check(str(error) == tag, 'tamper.wrong_tag:' + name)
        else:
            raise Rejected('tamper.accepted:' + name)
        experiments.append(dict(name=name, rejected_by=tag))

    reject('status', 'receipt.status', lambda x: x.update(status='passed'))
    reject('scope', 'receipt.scope', lambda x: x.update(scope='full_network'))
    reject('guest', 'receipt.scope', lambda x: x.update(guest_boots=1))
    reject('source', 'receipt.source', lambda x: x['source'].update(sha256='0' * 64))
    reject('contracts', 'receipt.contracts', lambda x: x['contracts'].update({CONTRACTS[0]: '0' * 64}))
    reject('missing-identity', 'receipt.identities', lambda x: x['identities'].pop())
    reject('duplicate-identity', 'receipt.identities', lambda x: x['identities'].append(x['identities'][0]))
    reject('extra-identity', 'receipt.identities', lambda x: x['identities'].append('unrelated::test'))
    reject('filtered-shared', 'shared.summary', lambda x: x['shared']['run'].update(output=x['shared']['run']['output'].replace('0 filtered out;', '1 filtered out;')))
    reject('harness', 'harness.identity', lambda x: x['harness'].update(sha256='0' * 64))
    reject('mutation', 'control.source', lambda x: x['controls'][0]['source'].update(sha256='0' * 64))
    reject('control-build', 'control.build', lambda x: x['controls'][0]['build'].update(exit=1))
    reject('control-exit', 'control.command', lambda x: x['controls'][0]['failed'].update(exit=0))
    reject('control-exact', 'control.command', lambda x: x['controls'][0]['failed']['command'].__setitem__(1, 'unrelated::test'))
    reject('control-assertion', 'control.assertion', lambda x: x['controls'][0]['failed'].update(output=x['controls'][0]['failed']['output'].replace(cases()[0]['assertion'], 'unrelated panic')))
    reject('control-panic', 'control.assertion', lambda x: x['controls'][0]['failed'].update(output=x['controls'][0]['failed']['output'].replace("thread '<unnamed>'", "thread 'unrelated::test'")))
    reject('dependency-cache', 'receipt.dependency', lambda x: x['dependency'].update(path='../elsewhere.rlib'))
    reject('dependency-build', 'dependency.command', lambda x: x['dependency_build']['command'].__setitem__(-1, str(ROOT / 'target/other-cache')))
    reject('dependency-feature', 'dependency.pin', lambda x: x['dependency_build'].update(output=x['dependency_build']['output'].replace('"socket-tcp-reno"', '"unauthorized-feature"')))
    reject('no-std', 'no_std.count', lambda x: x['no_std'].pop())
    reject('clippy', 'clippy.command', lambda x: x['clippy'].update(exit=1))
    return experiments


def verify(path):
    """Only reads: no mkdir, environment, compilation, tests or cache creation."""
    value = json.loads(path.read_text(encoding='utf-8'))
    counts = guard(value)
    check(value['counts'] == counts, 'receipt.counts')
    check(value['receipt_controls'] == receipt_controls(value), 'receipt.controls')
    print('TCP_ATTACHMENT_RECEIPT_OK shared=1069 attachment=13 controls=12 '
          'fresh_builds=0 guest_boots=0 scope=' + SCOPE, flush=True)


def execute(args):
    out = (ROOT / args.out_dir).resolve()
    check(out.is_relative_to((ROOT / 'target').resolve()) and not out.exists(), 'output.fresh_target')
    receipt = ((ROOT / args.write_receipt).resolve() if args.write_receipt
               else out / 'acceptance.json')
    check(receipt.is_relative_to(ROOT.resolve()) and not receipt.exists(), 'receipt.fresh')
    check(not args.control or args.quick, 'control.development_only')
    check(not args.quick or args.write_receipt is None, 'quick.no_receipt')
    before, docs = snapshot(), contracts()
    prior, tree = baseline(), source_tree()
    names, source = expected_identities(prior), inline(tree)
    mutations = variants(tree)
    check(not args.control or set(args.control).issubset({c['name'] for c, _ in mutations}), 'control.selection')
    out.mkdir(parents=True)
    runner.OUT = out
    env = environment()
    run = lambda command, **kw: runner.run(command, env=env, **kw)
    dependency_build = run(dependency_command(), timeout=900)
    dependency = dependency_identity(dependency_build)
    flags = dependency_flags(dependency)
    binary = out / 'shared.exe'
    build = run(rust_command(binary, flags), source=source, timeout=900)
    own = run([binary, TEST, '--test-threads=1', '--nocapture'], timeout=300)
    value = dict(schema=SCHEMA, status='milestone_passed', scope=SCOPE,
                 source=before, contracts=docs, source_drift=0,
                 execution_root=str(ROOT.resolve()), baseline=prior,
                 retained_baseline=prior['identities'], added_identities=sorted(ADDED),
                 identities=names, harness=text_identity(source),
                 dependency_build=dependency_build, dependency=dependency,
                 attachment=dict(run=own, identities=[n for n in names if n.startswith(TEST)]),
                 controls=[], no_std=[], root_library_tests={},
                 guest_boots=0, public_connections=0, windows_network_changes=0)
    check(executed(own['output']) == value['attachment']['identities']
          and summary(own['output'], 13, 1056), 'attachment.summary')
    for case, mutation in mutations:
        if args.quick and case['name'] not in args.control:
            continue
        destination = out / ('without-' + case['name'] + '.exe')
        compiled = run(rust_command(destination, flags), source=mutation, timeout=900)
        failed = run([destination, case['test'], '--exact', '--nocapture'], expected=101, timeout=120)
        control_failure(failed['output'], case)
        value['controls'].append(dict(mechanism=case, source=text_identity(mutation),
                                     build=compiled, failed=failed, artifact=ref(destination)))
    if args.quick:
        check(snapshot() == before and contracts() == docs, 'receipt.source')
        print('TCP_ATTACHMENT_DEVELOPMENT_OK tests=13 controls='
              + str(len(value['controls'])) + ' no_formal_receipt=1', flush=True)
        return
    value['shared'] = dict(build=build, artifact=ref(binary),
                           list=run([binary, '--list']),
                           run=run([binary, '--test-threads=1'], timeout=900))
    for prefix in PREFIXES:
        value['root_library_tests'][prefix] = run(cargo_command(prefix), timeout=900)
    for index, file in enumerate(NO_STD):
        destination = out / ('no-std-' + str(index) + '.rlib')
        result = run(rust_command(destination, flags if index < 2 else [],
                     source=ROOT / file, no_std=True, index=index), timeout=900)
        value['no_std'].append(dict(build=result, artifact=ref(destination)))
    value['formatting'] = run(format_command(ROOT), timeout=120)
    value['clippy'] = run(clippy_command(), timeout=900)
    value['diff_check'] = run(diff_command())
    check(snapshot() == before and contracts() == docs, 'receipt.source')
    value['counts'] = guard(value)
    value['receipt_controls'] = receipt_controls(value)
    check(receipt.parent.is_dir(), 'receipt.parent')
    with receipt.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    check(json.loads(receipt.read_text(encoding='utf-8')) == value, 'receipt.roundtrip')
    verify(receipt)
    print('TCP_ATTACHMENT_ACCEPTANCE_OK receipt=' + str(receipt), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path)
    parser.add_argument('--write-receipt', type=Path)
    parser.add_argument('--verify-receipt', type=Path)
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--control', action='append', default=[])
    args = parser.parse_args()
    if args.verify_receipt:
        check(args.out_dir is None and args.write_receipt is None
              and not args.quick and not args.control, 'verify.read_only')
        verify((ROOT / args.verify_receipt).resolve())
        return
    check(args.out_dir is not None, 'output.required')
    execute(args)


if __name__ == '__main__':
    main()
