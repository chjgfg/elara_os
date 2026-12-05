"""Frozen, bounded seeded NSS EDNS integration; no implicit build or boot.

Install this reviewed candidate as tools/network/nss_edns_mainline.py first.
The 199-case native census and 45 compiled mechanism omissions must run again;
development reports and synthetic oracle fixtures are never formal evidence.
"""
from pathlib import Path
import argparse
import ast
import copy
import hashlib
import importlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/network'))
SCHEMA = 'elara.nss-edns-seeded-mainline.v1'
RECEIPT = ROOT / 'docs/network-nss-edns-seeded-mainline-acceptance-2026-12-05.json'
PRIOR = 'docs/network-echo-rx-mainline-acceptance-2026-12-05-r2.json'
MODES = ('intx', 'msix')
COUNTS = dict(distinct_native_cases=199, nss_edns=60, legacy_nss=42,
              edns_resolver=57, seeded=40, duplicate_edns_rerun=60,
              compiled_native_programs=49, native_commands=98,
              native_mechanism_controls=45, edns_controls=10,
              legacy_nss_controls=8, resolver_controls=15, seeded_controls=12,
              shared_rust=1169, no_std=3, strict_clippy=1,
              guest_boots=4, guest_cases_per_boot=2)
LIMITS = [
    'Two successful private-fixture profiles only: seeded EDNS UDP>512 and TC-to-TCP53 fallback',
    'INTx and MSI-X each use one original full-kernel build and the same-disk cold/warm pair',
    'MSI-X covers original block-device coexistence; the NIC remains INTx, without multiqueue or network SMP',
    'Native 199 is 60+42+57+40 distinct case census; the seeded binary reruns the same EDNS60',
    '45 omissions are compiled native business failures, not guest permission or failure scenarios',
    'Default CLI, DHCP-to-NSS publication, DNSSEC, TLS/HTTPS, raw ERS1 bytes and entropy quality are outside scope',
    'No public acceptance, Windows network configuration changes or complete networking claim',
]


def require(ok, gate):
    if not ok:
        raise AssertionError(gate)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(Path(path).read_bytes())


def save(path, value):
    raw = (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    with Path(path).open('xb') as stream:
        require(stream.write(raw) == len(raw), 'complete-exclusive-output-write')
        stream.flush()
        os.fsync(stream.fileno())
    require(Path(path).read_bytes() == raw and read(path) == value, 'exclusive-JSON-roundtrip')


def owned(path, exists=False):
    path = Path(path).absolute()
    require('..' not in path.parts and path.resolve().is_relative_to((ROOT / 'target').resolve()),
            'evidence-only-inside-existing-project-target')
    if exists:
        require(path.is_dir(), 'existing-owned-evidence-directory')
    return path


def ref(path):
    path = Path(path).resolve(strict=True)
    require(path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(),
            'existing-owned-regular-artifact')
    raw = path.read_bytes()
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=digest(raw))


def git(*args, env=None, data=None):
    result = subprocess.run(['git', '-c', 'core.safecrlf=false', '-c',
        'core.whitespace=cr-at-eol', *map(str, args)], cwd=ROOT,
        env=env, input=data, capture_output=True, timeout=120)
    require(result.returncode == 0, ('git-command', args, result.returncode,
                                   result.stdout.decode('utf-8', 'replace'),
                                   result.stderr.decode('utf-8', 'replace')))
    return result.stdout


def paths(raw):
    return set(raw.decode('utf-8').split(chr(0))) - {''}


def files_below(directory):
    for current, directories, files in os.walk(directory, followlinks=False):
        directories[:] = sorted(name for name in directories if name not in ('target', '.git', '__pycache__')
            and not getattr(os.lstat(Path(current) / name), 'st_file_attributes', 0)
            & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0))
        for name in sorted(files):
            path = Path(current) / name
            require(not path.is_symlink() and not getattr(path.lstat(), 'st_file_attributes', 0)
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0), 'no-reparse-source-input')
            yield path


def snapshot():
    import unified_irq_acceptance as unified
    required = unified.snapshot()['entries']
    selected = set()
    selected.update(ROOT / name for name in required)
    for name in ('src', 'tests', 'tools', '.cargo'):
        if (ROOT / name).is_dir():
            selected.update(files_below(ROOT / name))
    for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'rust-toolchain',
                 'README.md', 'docs/network.md'):
        if (ROOT / name).is_file():
            selected.add(ROOT / name)
    selected.update(p for p in files_below(ROOT / 'docs')
                    if p.suffix == '.json' and p.resolve() != RECEIPT.resolve())
    entries = dict(sorted((p.relative_to(ROOT).as_posix(), ref(p)['sha256']) for p in selected))
    require(all(entries.get(name) == expected for name, expected in required.items()),
            'complete-original-unified-source-closure')
    return dict(entries=entries, files=len(entries), sha256=digest(
        json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()))


def integrated():
    require(Path(__file__).resolve() == ROOT / 'tools/network/nss_edns_mainline.py',
            'target-candidate-cannot-freeze-or-accept-production')


def modules():
    return (importlib.import_module('user_nss_edns_acceptance'),
            importlib.import_module('user_nss_acceptance'),
            importlib.import_module('user_dns_edns_resolver_acceptance'),
            importlib.import_module('nss_edns_seeded_native'))


def replace_once(raw, before, after, name):
    require(before != after and raw.count(before) == 1, 'unique-real-mechanism:' + name)
    return raw.replace(before, after, 1)


def suite_specs():
    edns, legacy, resolver, seeded = modules()
    return [
        ('nss-edns', edns.native_source(), edns.MARK, 60),
        ('legacy-nss', legacy.native_source(), 'USER_NSS_NATIVE_OK cases=42 transport=modeled_only', 42),
        ('edns-resolver', resolver.native_source(), resolver.MARK, 57),
        ('seeded', seeded.native_source(), seeded.MARKER, 40),
    ]


def control_specs():
    edns, legacy, resolver, seeded = modules()
    result = []
    production = (ROOT / edns.MODULE).read_text(encoding='utf-8')
    tests = (ROOT / edns.TESTS).read_text(encoding='utf-8')
    for name, before, after, targeted, assertion in edns.control_cases():
        changed = replace_once(production, before, after, name)
        selected = replace_once(tests, 'int main(void){',
                                'int main(void){\n' + targeted + 'return 0;\n', name)
        source = edns.native_source({edns.MODULE: changed, edns.TESTS: selected})
        result.append((dict(name='edns-' + name, suite='nss-edns', file=edns.MODULE,
            old=before, new=after, targeted=targeted,
            guard='NSS_EDNS_ASSERT ' + assertion), source))
    require(len(result) == 10, 'exact-ten-EDNS-mechanism-controls')
    for name, kind, before, after, guard in edns.original_nss_cases():
        path = 'src/user_runtime/sdk/net/' + kind + '/mod.c'
        changed = replace_once((ROOT / path).read_text('utf-8'), before, after, name)
        engine = legacy.native_source if kind == 'nss' else legacy.prior.native_source
        result.append((dict(name='legacy-' + name, suite='legacy-nss', file=path,
                            old=before, new=after, guard=guard), engine({path: changed})))
    require(len(result) == 18, 'exact-eight-original-NSS-controls')
    # Extract the real resolver's literal declarations, retaining its test selection.
    tree = ast.parse(Path(resolver.__file__).read_text(encoding='utf-8'))
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == 'controls')
    assignments = [node for node in function.body if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == 'cases' for t in node.targets)]
    require(len(assignments) == 1, 'one-original-literal-resolver-control-roster')
    cases = ast.literal_eval(assignments[0].value)
    require(len(cases) == 15 and [c[0] for c in cases] == edns.RESOLVER_CONTROLS,
            'exact-fifteen-original-resolver-controls')
    path = 'src/user_runtime/sdk/net/resolver/mod.c'
    production = (ROOT / path).read_text('utf-8')
    for name, before, after, guard in cases:
        overrides = {path: replace_once(production, before, after, name)}
        targeted = ''
        if name in ('one-absolute-deadline', 'legacy-udp-final-deadline'):
            targeted = ('reset(TCP_GOOD);config.transport.deadline=deadline=25;\n'
                'CHECK(run()==EL_NET_TIMEOUT&&tick<=deadline&&tcp_opens==1&&closes==2);return 0;\n')
            if name == 'legacy-udp-final-deadline':
                targeted = ('reset(UDP_LATE);plain_query=1;\n'
                    'CHECK(el_net_resolve_config("www.baidu.com",&config.transport,scratch,sizeof(scratch),'
                    '&ip,&report.transport)==EL_NET_TIMEOUT&&tick==deadline&&!tcp_opens&&closes==1);return 0;\n')
            test_path = 'src/user_runtime/sdk/net/resolver/edns_tests.c'
            overrides[test_path] = replace_once((ROOT / test_path).read_text('utf-8'),
                'int main(void){', 'int main(void){' + targeted, name)
        result.append((dict(name='resolver-' + name, suite='edns-resolver', file=path,
            old=before, new=after, guard=guard, targeted=targeted), resolver.native_source(overrides)))
    for case, source in seeded.mechanism_cases():
        result.append((dict(case, guard_regex=case['expected_output_regex']), source))
    require(len(result) == len({case['name'] for case, _ in result}) == 45,
            'exact-forty-five-unique-compiled-mechanism-specifications')
    return result


def c_command(zig, destination):
    return list(map(str, [zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                          '-O1', '-x', 'c', '-', '-o', destination]))


def environment():
    import build_cache
    _, legacy, _, _ = modules()
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT)
    require((cache / 'native').is_dir() and (cache / 'native/tmp').is_dir(),
            'reuse-existing-D-native-cache-and-temporary-directory')
    actual = legacy.environment(cache)
    require(all(Path(actual[key]).resolve().is_relative_to(cache)
                for key in ('CARGO_TARGET_DIR', 'TEMP', 'TMP', 'TMPDIR',
                            'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR')),
            'all-compiler-artifacts-strictly-below-existing-D-cache')
    return actual


def run(command, destination, expected, source=None):
    argv = list(map(str, command))
    started = time.monotonic()
    result = dict(command=argv, cwd=str(ROOT), expected=expected,
                  cache_environment={k: environment()[k] for k in (
                      'CARGO_TARGET_DIR', 'CARGO_INCREMENTAL', 'TEMP', 'TMP', 'TMPDIR',
                      'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR')})
    print('COMMAND ' + subprocess.list2cmdline(argv), flush=True)
    try:
        done = subprocess.run(argv, cwd=ROOT, env=environment(), input=source,
            text=True, encoding='utf-8', errors='replace', stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=300)
        result.update(exit=done.returncode, output=done.stdout, timed_out=False)
    except subprocess.TimeoutExpired as error:
        text = error.stdout or ''
        if isinstance(text, bytes):
            text = text.decode('utf-8', 'replace')
        result.update(exit=None, output=text, timed_out=True)
    except OSError as error:
        result.update(exit=None, output='', timed_out=False,
                      exception=dict(type=type(error).__name__, message=str(error)))
    result['seconds'] = round(time.monotonic() - started, 3)
    save(destination, result)
    print(result['output'], end='', flush=True)
    print('COMMAND_EXIT ' + str(result['exit']), flush=True)
    require(result['exit'] == expected and not result['timed_out'],
            'actual-command-exit-after-persisted-failure-evidence')
    return result


def program(output, name, source, zig, expected, case=None, marker=None):
    source_path, binary = output / (name + '.c'), output / (name + '.exe')
    with source_path.open('xb') as stream:
        raw = source.encode('utf-8')
        require(stream.write(raw) == len(raw), 'complete-C-source-write')
    require(source_path.read_bytes() == raw, 'C-input-source-roundtrip')
    built = run(c_command(zig, binary), output / (name + '-build.json'), 0, source)
    tested = run([binary], output / (name + '-run.json'), expected)
    value = dict(name=name, source=ref(source_path), artifact=ref(binary),
                 build=built, tests=tested, case=case, marker=marker)
    audit_program(value, source, zig, expected, case=case, marker=marker)
    return value


def audit_program(value, source, zig, expected, case=None, marker=None):
    binary = ROOT / value['artifact']['path']
    source_path = ROOT / value['source']['path']
    require(value['source'] == ref(source_path) and source_path.read_bytes() == source.encode('utf-8')
            and value['artifact'] == ref(binary), 'exact-compiled-source-and-executed-artifact')
    build, tested = value['build'], value['tests']
    expected_env = {k: environment()[k] for k in build['cache_environment']}
    require(set(build['cache_environment']) == {'CARGO_TARGET_DIR', 'CARGO_INCREMENTAL',
        'TEMP', 'TMP', 'TMPDIR', 'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR'} and
        build['cache_environment'] == tested['cache_environment'] == expected_env,
        'exact-original-D-cache-environment')
    require(build['command'] == c_command(zig, binary) and build['exit'] == 0
            and tested['command'] == [str(binary)] and tested['exit'] == expected
            and not build['timed_out'] and not tested['timed_out']
            and build['expected'] == 0 and tested['expected'] == expected
            and build['cwd'] == tested['cwd'] == str(ROOT), 'strict-compiled-program-command-and-exit')
    require(value['case'] == case and value['marker'] == marker, 'exact-program-business-contract')
    output = tested['output']
    if case is None:
        require(output.splitlines().count(marker) == 1, 'exact-native-business-census')
    elif 'guard_regex' in case:
        require(len(re.findall(case['guard_regex'], output)) == 1 and 'NSS_EDNS_MODEL ' not in output,
                'exact-designated-seeded-business-failure:' + case['name'])
    else:
        require(case['guard'] in output, 'exact-designated-native-business-failure:' + case['name'])


def rust_context():
    # Reuse only the original low-level build APIs. Never call Echo prior(),
    # snapshot(), frozen(), validate(), native(), or relabel its raw-source proof.
    import cli_socket_diagnostic_mainline as shared
    return shared.base


def format_command(frozen_value):
    paths = [ROOT / name for name in frozen_value['candidates']['files'] if name.endswith('.rs')]
    require(paths, 'scoped-current-Rust-feature-format-inputs')
    return list(map(str, ['rustfmt', '--check', '--edition=2021', '--config',
                         'reorder_modules=false,skip_children=true', *paths]))


def diff_command(frozen_value):
    return ['git', '-c', 'core.safecrlf=false', '-c', 'core.whitespace=cr-at-eol',
            'diff', '--check', '--', *frozen_value['candidates']['files']]


def rust_native(output, frozen_value):
    import build_cache
    base = rust_context()
    env, runner = base.environment(), base.n
    runner.OUT = output
    dependency_build = runner.run(base.native_base.dependency_command(), env=env, timeout=900)
    dependency = base.native_base.dependency_identity(dependency_build)
    flags = base.native_base.dependency_flags(dependency)
    binary = output / 'shared.exe'
    built = runner.run(base.rust_command(ROOT / 'src/network_runtime/harness.rs', binary, flags),
                       env=env, timeout=900)
    listed = runner.run([binary, '--list'], env=env)
    tested = runner.run([binary, '--test-threads=1'], env=env, timeout=900)
    names = base.native_base.executed_names(tested['output'])
    require(names == base.native_base.listed_names(listed['output']) ==
            frozen_value['baseline']['identities'] and len(names) == len(set(names)) == 1169,
            'all-1169-original-shared-Rust-identities-reexecuted')
    value = dict(dependency_build=dependency_build, dependency=dependency,
                 shared=dict(build=built, listing=listed, run=tested, artifact=ref(binary)),
                 identities=names, no_std=[])
    for index, source in enumerate(base.native_base.NO_STD):
        destination = output / ('no-std-' + str(index) + '.rlib')
        result = runner.run(base.rust_command(ROOT / source, destination,
            flags if index < 2 else [], library=True), env=env, timeout=900)
        value['no_std'].append(dict(build=result, artifact=ref(destination)))
    value['clippy'] = runner.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
        '--target-dir', build_cache.CACHE_ROOT / 'native', '--', '-D', 'warnings'], env=env, timeout=1800)
    value['formatting'] = runner.run(format_command(frozen_value), env=env)
    value['diff_check'] = runner.run(diff_command(frozen_value), env=env)
    audit_rust(value, frozen_value)
    return value


def audit_rust(value, frozen_value):
    import build_cache
    base = rust_context()
    shared = value['shared']
    names = base.native_base.executed_names(shared['run']['output'])
    require(names == value['identities'] == base.native_base.listed_names(shared['listing']['output'])
            == frozen_value['baseline']['identities'] and len(names) == len(set(names)) == 1169,
            'exact-1169-original-shared-Rust-identities')
    identity = base.native_base.dependency_identity(value['dependency_build'])
    require(identity == value['dependency'], 'exact-original-native-dependency')
    flags = base.native_base.dependency_flags(identity)
    binary = ROOT / shared['artifact']['path']
    require(shared['artifact'] == ref(binary) and shared['build']['command'] == list(map(str,
        base.rust_command(ROOT / 'src/network_runtime/harness.rs', binary, flags))) and
        shared['listing']['command'] == [str(binary), '--list'] and
        shared['run']['command'] == [str(binary), '--test-threads=1'] and
        all(shared[k]['exit'] == 0 for k in ('build', 'listing', 'run')) and
        '1169 passed; 0 failed; 0 ignored;' in shared['run']['output'], 'strict-full-shared-Rust-run')
    require(len(value['no_std']) == len(base.native_base.NO_STD) == 3, 'exact-three-no-std-builds')
    for index, record in enumerate(value['no_std']):
        destination = ROOT / record['artifact']['path']
        require(record['artifact'] == ref(destination) and record['build']['exit'] == 0 and
                record['build']['command'] == list(map(str, base.rust_command(
                    ROOT / base.native_base.NO_STD[index], destination,
                    flags if index < 2 else [], library=True))), 'strict-original-no-std-command')
    require(value['clippy']['exit'] == value['formatting']['exit'] == value['diff_check']['exit'] == 0 and
            value['clippy']['command'] == list(map(str, ['cargo', 'clippy', '--offline', '--locked',
                '--all-targets', '--target-dir', build_cache.CACHE_ROOT / 'native', '--', '-D', 'warnings'])) and
            value['formatting']['command'] == format_command(frozen_value) and
            value['diff_check']['command'] == diff_command(frozen_value),
            'strict-Clippy-scoped-formatting-and-diff-check')


def native(output, frozen_value):
    require(not output.exists(), 'fresh-native-stage')
    output.mkdir()
    zig = ROOT / frozen_value['tools']['zig']['path']
    suites, controls = suite_specs(), control_specs()
    value = dict(schema=SCHEMA + '.native', status='native_development_passed',
                 source=frozen_value['source'], counts=COUNTS,
                 rust=rust_native(output, frozen_value), suites=[], controls=[],
                 census_basis='159 original cases use runtime CASE counters; seeded40 emit explicit stdout IDs; EDNS60 rerun is deduplicated',
                 fresh_boots=0, host_network_configuration_changes=False, public_network_connections=0)
    for name, source, marker, cases in suites:
        record = program(output, name, source, zig, 0, marker=marker)
        record['distinct_cases'] = cases
        value['suites'].append(record)
    for case, source in controls:
        value['controls'].append(program(output, case['name'], source, zig, 1, case=case))
    audit_native(value, frozen_value)
    save(output / 'native.json', value)
    print('NSS_EDNS_NATIVE_OK shared=1169 no_std=3 distinct_c=199 original_repeat=60 '
          'compiled_c_controls=45 c_commands=98', flush=True)
    return value


def audit_native(value, frozen_value):
    require(value['schema'] == SCHEMA + '.native' and value['status'] == 'native_development_passed'
            and value['source'] == frozen_value['source'] and value['counts'] == COUNTS,
            'native-exact-frozen-source-and-counts')
    audit_rust(value['rust'], frozen_value)
    suites, controls = suite_specs(), control_specs()
    require(len(value['suites']) == 4 and len(value['controls']) == 45 and
            [r['name'] for r in value['suites']] == [s[0] for s in suites] and
            [r['name'] for r in value['controls']] == [c['name'] for c, _ in controls],
            'native-exact-program-and-control-rosters')
    zig = ROOT / frozen_value['tools']['zig']['path']
    for record, (_, source, marker, cases) in zip(value['suites'], suites):
        require(record['distinct_cases'] == cases, 'native-exact-distinct-case-census')
        audit_program(record, source, zig, 0, marker=marker)
    _, _, _, seeded = modules()
    seed_output = value['suites'][3]['tests']['output']
    require(re.findall(r'^NSS_EDNS_SEEDED_CASE id=(.+)$', seed_output, re.M) == seeded.ROSTER
            and len(seeded.ROSTER) == len(set(seeded.ROSTER)) == 40 and
            seed_output.splitlines().count(suites[0][2]) == 1,
            'forty-exact-seeded-identities-and-sixty-explicitly-deduplicated-reruns')
    for record, (case, source) in zip(value['controls'], controls):
        audit_program(record, source, zig, 1, case=case)
    require(value['fresh_boots'] == 0 and value['host_network_configuration_changes'] is False
            and value['public_network_connections'] == 0, 'native-only-evidence-boundary')


def prior(base):
    require(re.fullmatch('[0-9a-f]{40}', base) is not None, 'explicit-full-integration-baseline')
    git('merge-base', '--is-ancestor', base, 'HEAD')
    raw = git('show', base + ':' + PRIOR)
    value = json.loads(raw)
    require(value['status'] == 'milestone_passed' and value['counts']['shared'] == 1169
            and value['counts']['guest_boots'] == 10 and (ROOT / PRIOR).read_bytes() == raw,
            'committed-unaltered-Echo-r2-baseline')
    protected = value['protected_shell']
    require(len(protected) == 11 and all(ref(ROOT / p)['sha256'] == h for p, h in protected.items()),
            'eleven-other-session-Shell-inputs-preserved')
    identities = value['native']['identities']
    require(len(identities) == len(set(identities)) == 1169, 'exact-committed-prior-Rust-identities')
    return dict(commit=base, receipt=PRIOR, sha256=digest(raw), identities=identities), protected


def guest_module():
    module = importlib.import_module('nss_edns_guest')
    require(all(callable(getattr(module, name, None)) for name in ('run', 'preflight', 'validate')),
            'complete-real-guest-run-preflight-validate-API')
    return module


def strict_candidates(output, base, candidates, protected):
    require(not any(os.environ.get(k) for k in ('GIT_INDEX_FILE', 'GIT_DIR', 'GIT_WORK_TREE')),
            'no-inherited-git-overrides')
    require(git('diff', '--cached', '--name-only', '-z') == b'', 'empty-real-index-before-freeze')
    original_index = git('ls-files', '--stage', '-z')
    dirty = paths(git('diff', '--name-only', '--no-renames', '-z')) | paths(
        git('ls-files', '--others', '--exclude-standard', '-z'))
    require(candidates and len(candidates) == len(set(candidates)) and
            not set(candidates) & set(protected) and dirty == set(candidates) | set(protected),
            'explicit-exact-candidate-roster-excluding-other-session-Shell')
    for name in candidates:
        require(not Path(name).is_absolute() and '..' not in Path(name).parts
                and (ROOT / name).is_file(), 'existing-explicit-relative-candidate')
    index = output / 'freeze-candidate.index'
    require(not index.exists(), 'fresh-independent-freeze-index')
    env = dict(os.environ, GIT_INDEX_FILE=str(index.resolve()))
    git('read-tree', base, env=env)
    git('add', '--', *candidates, env=env)
    require(paths(git('diff', '--cached', '--name-only', '--no-renames', '-z', base, env=env))
            == set(candidates), 'all-tracked-and-untracked-candidates-in-strict-freeze-index')
    git('diff', '--cached', '--check', base, env=env)
    tree = git('write-tree', env=env).decode().strip()
    require(git('ls-files', '--stage', '-z') == original_index, 'real-index-untouched-by-freeze')
    return dict(files=sorted(candidates), candidate_index=ref(index), tree=tree,
                strict_whitespace_includes_untracked=True)


def freeze(output, base, candidates, zig, qemu):
    integrated()
    require(not output.exists(), 'fresh-formal-freeze-output')
    require(git('rev-parse', 'HEAD').decode().strip() == base and
            git('rev-parse', 'refs/heads/main').decode().strip() == base, 'exact-current-main-baseline')
    baseline, protected = prior(base)
    environment()
    suites, controls = suite_specs(), control_specs()
    require([c for _, _, _, c in suites] == [60, 42, 57, 40] and len(controls) == 45,
            'complete-native-contract-before-freeze')
    guest_module()
    source = snapshot()
    output.mkdir(parents=True)
    candidate = strict_candidates(output, base, candidates, protected)
    archive = output / 'frozen-sources.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as bundle:
        for name, expected in source['entries'].items():
            raw = (ROOT / name).read_bytes()
            require(digest(raw) == expected, 'source-stable-during-freeze')
            bundle.writestr(name, raw)
    value = dict(schema=SCHEMA + '.freeze', source=source, baseline=baseline,
                 protected_shell=protected, candidates=candidate, counts=COUNTS,
                 limits=LIMITS, archive=ref(archive), tools=dict(zig=ref(zig), qemu=ref(qemu)))
    save(output / 'frozen.json', value)
    frozen(output)
    print('NSS_EDNS_FREEZE_OK files=' + str(source['files']) + ' sha256=' + source['sha256'], flush=True)


def frozen(output):
    value = read(output / 'frozen.json')
    require(value['schema'] == SCHEMA + '.freeze' and value['source'] == snapshot()
            and value['counts'] == COUNTS and value['limits'] == LIMITS, 'exact-current-frozen-inputs')
    baseline, protected = prior(value['baseline']['commit'])
    require(value['baseline'] == baseline and value['protected_shell'] == protected,
            'frozen-committed-prior-and-protected-Shell')
    for item in [value['archive'], value['candidates']['candidate_index'], *value['tools'].values()]:
        require(ref(ROOT / item['path']) == item, 'frozen-source-tool-or-index-artifact-drift')
    entries = value['source']['entries']
    with zipfile.ZipFile(ROOT / value['archive']['path']) as bundle:
        require(bundle.namelist() == list(entries), 'complete-unique-frozen-ZIP-roster')
        require(all(digest(bundle.read(name)) == expected for name, expected in entries.items()),
                'every-frozen-ZIP-member-byte-roundtrip')
    return value


def artifacts(output):
    excluded = {'acceptance.json', 'verification.json'}
    return {p.relative_to(ROOT).as_posix(): dict(bytes=p.stat().st_size, sha256=digest(p.read_bytes()))
            for p in sorted(files_below(output)) if p.parent != output or p.name not in excluded}


def preflight(value):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'formal-schema-status')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections'] == 0,
            'formal-host-boundary')
    require(value['counts'] == COUNTS and value['limits'] == LIMITS and value['dnssec_validated'] is False,
            'formal-exact-census-and-bounded-scope')
    require(value['native']['source'] == value['source'], 'formal-native-source')
    require(value['guest']['source'] == value['source'], 'formal-guest-source')
    guest = value['guest']
    require(guest['actual_guest_boots'] == COUNTS['guest_boots']
            and [group['irq'] for group in guest['groups']] == list(MODES)
            and guest['integration_base'] == value['baseline']['commit']
            and guest['host_network_configuration_changes'] is False
            and guest['public_network_connections'] == 0, 'formal-four-boot-source-BASE-and-host-boundary')
    guest_module().preflight(value['guest'])


def validate(value, output):
    preflight(value)
    current = frozen(output)
    require(value['source'] == current['source'] and value['baseline'] == current['baseline']
            and value['protected_shell'] == current['protected_shell'], 'formal-exact-source-baseline-protection')
    audit_native(value['native'], current)
    guest_module().validate(value['guest'], value['source'])
    require(value['artifacts'] == artifacts(output), 'formal-complete-artifact-manifest')


def receipt_controls(value, output):
    mutations = [
        ('schema', ('schema',), 'invalid', 'formal-schema-status'),
        ('status', ('status',), 'native_development_passed', 'formal-schema-status'),
        ('host', ('host_network_configuration_changes',), True, 'formal-host-boundary'),
        ('public', ('public_network_connections',), 1, 'formal-host-boundary'),
        ('counts', ('counts', 'distinct_native_cases'), 259, 'formal-exact-census-and-bounded-scope'),
        ('scope', ('limits',), [], 'formal-exact-census-and-bounded-scope'),
        ('dnssec', ('dnssec_validated',), True, 'formal-exact-census-and-bounded-scope'),
        ('native-source', ('native', 'source', 'sha256'), '0' * 64, 'formal-native-source'),
        ('guest-source', ('guest', 'source', 'sha256'), '0' * 64, 'formal-guest-source'),
        ('two-guest-boots', ('guest', 'actual_guest_boots'), 2,
         'formal-four-boot-source-BASE-and-host-boundary'),
        ('one-guest-group', ('guest', 'groups'), value['guest']['groups'][:1],
         'formal-four-boot-source-BASE-and-host-boundary'),
        ('guest-BASE', ('guest', 'integration_base'), '0' * 40,
         'formal-four-boot-source-BASE-and-host-boundary'),
        ('baseline', ('baseline', 'sha256'), '0' * 64, 'formal-exact-source-baseline-protection'),
        ('protection', ('protected_shell',), {}, 'formal-exact-source-baseline-protection'),
        ('native-control-roster', ('native', 'controls'), value['native']['controls'][:-1],
         'native-exact-program-and-control-rosters'),
        ('shared-identities', ('native', 'rust', 'identities'), value['native']['rust']['identities'][:-1],
         'exact-1169-original-shared-Rust-identities'),
        ('no-std', ('native', 'rust', 'no_std'), value['native']['rust']['no_std'][:-1],
         'exact-three-no-std-builds'),
        ('clippy', ('native', 'rust', 'clippy', 'exit'), 1,
         'strict-Clippy-scoped-formatting-and-diff-check'),
        ('artifact-manifest', ('artifacts',), {}, 'formal-complete-artifact-manifest'),
    ]
    rejected = []
    for name, path, replacement, gate in mutations:
        changed = copy.deepcopy(value)
        cursor = changed
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = replacement
        require(changed != value, 'effective-receipt-control:' + name)
        try:
            validate(changed, output)
        except AssertionError as error:
            require(str(error) == gate, 'designated-receipt-rejection:' + name + ':' + str(error))
            rejected.append(dict(name=name, gate=gate))
        else:
            raise AssertionError('accepted-formal-receipt-mutation:' + name)
    return rejected


def formal_ref(path):
    path = Path(path).absolute()
    require('..' not in path.parts and path == RECEIPT and path.resolve(strict=True) == RECEIPT,
            'only-authoritative-formal-receipt')
    require(stat.S_ISREG(path.lstat().st_mode) and not getattr(path.lstat(), 'st_file_attributes', 0)
            & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0), 'normal-authoritative-formal-receipt')
    return ref(path)


def aggregate(output):
    require(not RECEIPT.exists() and not (output / 'acceptance.json').exists(), 'new-formal-receipt-only')
    current = frozen(output)
    value = dict(schema=SCHEMA, status='milestone_passed', source=current['source'],
                 baseline=current['baseline'], protected_shell=current['protected_shell'],
                 native=read(output / 'native/native.json'), guest=read(output / 'guest/guest.json'),
                 counts=COUNTS, limits=LIMITS, dnssec_validated=False,
                 host_network_configuration_changes=False, public_network_connections=0,
                 artifacts=artifacts(output))
    validate(value, output)
    controls = receipt_controls(value, output)
    save(output / 'acceptance.json', value)
    save(RECEIPT, value)
    require(formal_ref(RECEIPT) == ref(output / 'acceptance.json') | {'path': RECEIPT.relative_to(ROOT).as_posix()},
            'formal-receipt-byte-roundtrip')
    print('NSS_EDNS_AGGREGATE_OK native=199 compiled_controls=45 boots=4 receipt_controls=' + str(len(controls)), flush=True)


def verify(output, receipt):
    formal_reference = formal_ref(receipt)
    value = read(receipt)
    validate(value, output)
    controls = receipt_controls(value, output)
    require(Path(receipt).read_bytes() == (output / 'acceptance.json').read_bytes(),
            'formal-and-original-target-receipt-byte-roundtrip')
    save(output / 'verification.json', dict(schema=SCHEMA + '.verification',
        status='independent_replay_passed', receipt=formal_reference, source=value['source'],
        counts=COUNTS, receipt_controls=controls, fresh_boots=0, fresh_native_commands=0,
        host_network_configuration_changes=False, public_network_connections=0))
    print('NSS_EDNS_VERIFY_OK native=199 compiled_controls=45 boots=4 fresh_boots=0', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=('inspect', 'check', 'freeze', 'native', 'guest', 'aggregate', 'verify'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--base')
    parser.add_argument('--candidate', action='append', default=[])
    parser.add_argument('--receipt', type=Path)
    platform = ROOT / 'target/platform-tools'
    parser.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    args = parser.parse_args()
    if args.stage == 'inspect':
        pending = [str(ROOT / name) for name in (
            'tools/network/nss_edns_mainline.py', 'tools/network/nss_edns_seeded_native.py',
            'tools/network/nss_edns_guest.py', 'src/user_runtime/sdk/net/nss/edns_seeded_tests.c')
            if not (ROOT / name).is_file()]
        print(json.dumps(dict(status='candidate_not_accepted', counts=COUNTS,
              pending_production_inputs=pending, fresh_boots=0, production_writes=0), ensure_ascii=False), flush=True)
        return
    integrated()
    if args.stage == 'check':
        environment(); suite_specs(); control_specs(); guest_module()
        print('NSS_EDNS_CONTRACT_OK native=199 controls=45 guest_boots=4 fresh_boots=0', flush=True)
        return
    require(args.output is not None, 'explicit-evidence-output-required')
    output = owned(args.output)
    if args.stage == 'freeze':
        require(args.base is not None, 'explicit-new-delivered-Echo-baseline-required')
        freeze(output, args.base, args.candidate, args.zig.resolve(), args.qemu.resolve())
        return
    current = frozen(output)
    if args.stage == 'native':
        native(output / 'native', current)
    elif args.stage == 'guest':
        require(not (output / 'guest').exists(), 'fresh-guest-stage')
        import build_cache
        guest_module().run(output / 'guest', zig=ROOT / current['tools']['zig']['path'],
                           qemu=ROOT / current['tools']['qemu']['path'],
                           cache_root=build_cache.CACHE_ROOT, source=current['source'],
                           integration_base=current['baseline']['commit'], irqs=MODES)
        frozen(output)
    elif args.stage == 'aggregate':
        aggregate(output)
    else:
        require(args.receipt is not None, 'explicit-authoritative-receipt-for-independent-verify')
        verify(output, args.receipt)
    frozen(output)


if __name__ == '__main__':
    main()
