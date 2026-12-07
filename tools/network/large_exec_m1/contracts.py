"""Canonical18, historical delivery, and designated business-assertion gates."""
from __future__ import annotations
import io
import json
import re
from types import SimpleNamespace
import zipfile
from common import *

TEST_PATH = 'src/user_runtime/large_exec_m1_tests.rs'
R14_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r14/source-manifest.json'
R14_MANIFEST_SHA = 'c0c7f5266aefa84e78232d9a31d160c22e6addfb32121da144514fc31e1419bc'
R14_ARCHIVE_SHA = '87e3dd74ffe00dccdd3c94cf1ac43001ee2805d10fdbca6e6a8beb0179eef023'
IDENTITY = 'user_runtime::tests::large_exec_m1_tests::'


def source_provenance_contract(rows, recomputed):
    need(len(rows) == len(recomputed) == len({row['path'] for row in rows})
         and {row['path'] for row in rows} == set(recomputed)
         and all(row['sources'] == recomputed[row['path']] for row in rows),
         'complete-recomputed-canonical-source-provenance')


def source_domains(runtime, docs, tests, tools, support, origin):
    """No docs/** wildcard and no new source disguised as predecessor support."""
    domains = [runtime, docs, tests, tools, support]
    paths = [{r['path'] for r in rows} for rows in domains]
    need(all(len(rows) == len(names) for rows,names in zip(domains,paths)), 'unique-source-domain-paths')
    need(len(paths[0]) == 18 and paths[1] == set(DOC4)
         and len(tests) == 2 and paths[2] == set(TEST2)
         and paths[3] == {(INSTALL_TOOLS / name).relative_to(ROOT).as_posix() for name in TOOL_NAMES},
         'runtime18-DOC4-TEST2-exact-persistent-tooling-domains')
    need(set(DOC2) | set(TEST2) | {'README.md'} <= set(origin)
         and 'docs/network-completion-plan.md' not in origin, 'existing-P-DOC2-README-TEST2-and-new-plan')
    need(sum(map(len,paths)) == len(set().union(*paths)), 'five-pairwise-disjoint-source-domains')
    need(not paths[3] & set(origin), 'new-tooling-must-not-claim-P-origin')
    expected = {k:v for k,v in origin.items() if k not in set().union(*paths[:4])}
    need({r['path']:r['sha256'] for r in support} == expected, 'exact-complete-P-only-supporting-domain')


def canonical(manifest_path, baseline, *, installed):
    actual_P(baseline)
    p = owned(manifest_path)
    need(p.name == 'source-manifest.json' and p.parent.parent == PREP
         and p.parent.name.startswith('candidate-'), 'actual-preparation-candidate-manifest')
    m = read(p)
    need(ref(R14_MANIFEST)['sha256'] == R14_MANIFEST_SHA and
         ref(R14_MANIFEST.parent / 'source-candidate.zip')['sha256'] == R14_ARCHIVE_SHA,
         'exact-r14-parent-manifest-and-archive-lineage')
    need(m['provenance'].get('revision14_parent_manifest') == ref(R14_MANIFEST) and
         m['provenance'].get('revision14_parent_archive') == ref(R14_MANIFEST.parent / 'source-candidate.zip'),
         'r15-manifest-binds-r14-parent-candidate')
    need(m['schema'] == 'elara.large-exec-documented-source-proposal.v1'
         and m['status'] == 'source_prepared_not_installed_not_compiled_not_accepted'
         and m['revision'] == 15 and m['baseline'] == baseline
         and m['canonical_sources'] == 18 and m['existing_preimages'] == 13
         and m['new_files'] == 5 and m['formal_acceptance'] is False, 'canonical18-source-only-contract')
    prep = preparation()
    need(m['provenance']['preparation_helper'] == ref(SOURCE_TOOLS / 'prepare_documented.py')
         and m['provenance']['formatted_preparation_helper'] == ref(PREP / 'prepare_formatted.py')
         and m['provenance']['original_preparation_helper'] == ref(PREP / 'prepare.py')
         and m['provenance']['migration_source'] == migration_source()
         and m['provenance']['preflight'] == ref(PREP / 'acceptance-route-preflight.json')
         and m['provenance']['bootstrap_source'] == prep.bootstrap_source()
         and m['provenance']['failed_predecessor'] == prep.failed_predecessor()
         and m['provenance']['previous_manifest'] == prep.previous_manifest()
         and m['provenance']['control_log_predecessor'] == prep.control_log_predecessor()
         and m['provenance']['owner_log_predecessor'] == prep.owner_log_predecessor()
         and m['provenance']['authorized_plan'] == prep.authorized_plan()
         and m['provenance']['observer_preflight'] == prep.observer_preflight()
         and m['provenance']['linker_predecessor'] == prep.linker_predecessor()
         and m['provenance']['launcher_predecessor'] == prep.launcher_predecessor()
         and m['provenance']['path_predecessor'] == prep.path_predecessor()
         and m['provenance']['tool_output_predecessor'] == prep.tool_output_predecessor(), 'exact-reviewed-preparation-tools')
    rows = m['files']
    need(len(rows) == len({r['path'] for r in rows}) == 18, 'canonical-eighteen-unique-paths')
    before, after = {}, {}
    for row in rows:
        name = row['path']; source_path(name)
        raw = owned(p.parent / 'candidate' / name).read_bytes()
        need(len(raw) == row['bytes'] and sha(raw) == row['candidate_sha256'], 'canonical-candidate-byte-identity:' + name)
        after[name] = raw
        if row['preimage_sha256'] is None:
            need(not (p.parent / 'preimage' / name).exists(), 'new-source-no-preimage')
            before[name] = None
        else:
            old = owned(p.parent / 'preimage' / name).read_bytes()
            need(sha(old) == row['preimage_sha256'], 'canonical-preimage-byte-identity')
            before[name] = old
        if installed:
            need(source_path(name).is_file() and source_path(name).read_bytes() == raw, 'all-eighteen-exact-installed:' + name)
    planned, sources, _, layer = prep.plan_with_layer(before)
    need(planned == after, 'canonical18-recomputed-from-all-reviewed-inputs')
    source_provenance_contract(rows, sources)
    need(m['formatting_layer'] == layer
         and m['designated_controls'] == prep.control_definitions(layer['formatter']), 'explicit-exact-rustfmt-layer-and-six-original-control-rebases')
    docs_before, docs_after = {}, {}
    docs_rows = m['documentation_overlay']
    need(m['documentation_sources'] == 4 and len(docs_rows) == 4
         and {r['path'] for r in docs_rows} == set(DOC4), 'exact-DOC4-documentation-overlay')
    for row in docs_rows:
        name = row['path']
        preimage_path = p.parent / 'preimage' / name
        if row['preimage_sha256'] is None:
            need(name == 'docs/network-completion-plan.md' and not preimage_path.exists(), 'only-plan-is-new-document')
            old = None
        else:
            old = owned(preimage_path).read_bytes()
            need(sha(old) == row['preimage_sha256'], 'exact-existing-document-P-preimage')
        raw = owned(p.parent / 'candidate' / name).read_bytes()
        need(dict(bytes=len(raw), sha256=sha(raw)) == dict(bytes=row['bytes'], sha256=row['candidate_sha256']),
             'documentation-exact-preimage-and-candidate:' + name)
        docs_before[name], docs_after[name] = old, raw
        if installed:
            need(source_path(name).read_bytes() == raw, 'all-four-exact-installed-docs:' + name)
    expected_docs, doc_sources = prep.documentation(docs_before, baseline, m['provenance']['delivery'])
    need(docs_after == expected_docs, 'documentation-recomputed-from-actual-P-and-pending-M1-only')
    source_provenance_contract(docs_rows, doc_sources)
    test_rows = m['integration_test_overlay']
    need(m['integration_test_sources'] == 2 and len(test_rows) == 2
         and {row['path'] for row in test_rows} == set(TEST2), 'exact-TEST2-integration-overlay')
    tests_before, tests_after = {}, {}
    for row in test_rows:
        name = row['path']
        old = owned(p.parent / 'preimage' / name).read_bytes()
        raw = owned(p.parent / 'candidate' / name).read_bytes()
        need(sha(old) == row['preimage_sha256']
             and dict(bytes=len(raw),sha256=sha(raw)) == dict(bytes=row['bytes'],sha256=row['candidate_sha256']),
             'test-exact-preimage-and-candidate:' + name)
        tests_before[name], tests_after[name] = old, raw
        if installed:
            need(source_path(name).read_bytes() == raw, 'all-two-exact-installed-integration-tests:' + name)
    expected_tests, test_sources = prep.integration_tests(tests_before, baseline,
        exact(m['provenance']['integration_manifest']), exact(m['provenance']['integration_review']))
    need(tests_after == expected_tests, 'integration-tests-recomputed-from-reviewed-source')
    source_provenance_contract(test_rows, test_sources)
    tools = tooling_contract(m['tooling_sources'], installed=installed)
    all_after = {**after, **docs_after, **tests_after, **tools}
    need(len(all_after) == 46, 'four-disjoint-explicit-candidate-domains46')
    for name, raw in tools.items():
        need(owned(p.parent / 'candidate' / name).read_bytes() == raw
             and not (p.parent / 'preimage' / name).exists(), 'new-tooling-exact-proposal-copy')
    archive = owned(p.parent / m['archive']['path'])
    need(ref(archive) == dict(path=archive.relative_to(ROOT).as_posix(), bytes=m['archive']['bytes'], sha256=m['archive']['sha256']), 'canonical-archive-identity')
    with zipfile.ZipFile(archive) as z:
        need(len(z.namelist()) == len(all_after) and set(z.namelist()) == set(all_after), 'canonical-DOC2-tooling-ZIP-no-extra-or-duplicate-members')
        need(all(z.read(k) == v for k, v in all_after.items()), 'canonical-DOC2-tooling-ZIP-roundtrip')
    support = m['supporting_sources']
    origin = m['supporting_source_origin']
    source_domains(rows, docs_rows, test_rows, m['tooling_sources'], support, origin['entries'])
    need(not set(tools) & set(origin['entries']), 'tooling-new-to-predecessor-source-closure')
    expected = {k: v for k, v in origin['entries'].items() if k not in all_after}
    need(len(support) == len({r['path'] for r in support}) == len(expected)
         and {r['path']: r['sha256'] for r in support} == expected, 'full-actual-P-support-closure')
    for row in support:
        exact(row)
    historical_before = {**before, **docs_before, **tests_before}
    need(len(historical_before) == 24
         and sum(raw is not None for raw in historical_before.values()) == 18
         and historical_before['docs/network-completion-plan.md'] is None,
         'exact-original-runtime13-DOC2-README-TEST2-eighteen-preimages-plus-new-plan')
    return m, historical_before, after


def historical_delivery(baseline, delivery_path, before, manifest, *, delivered_commit=None):
    """Revalidate historical P bytes explicitly, separately from installed18.

    Only helper.ref gets a historical view for thirteen runtime plus DOC2
    preimages. Post-delivery M is an explicit single-parent identity, not a skip.
    """
    actual_P(baseline)
    prep = preparation(); d = read(delivery_path)
    need(d['schema'] == 'elara.ping6-command.delivery.v1'
         and d['status'] == 'merged_main_both_remotes_verified'
         and d['commit'] == baseline and d['baseline'] == FIXED_C
         and d['remote_main_heads'] == dict(gitee=baseline, github=baseline)
         and d['file_count'] == 17 and d['full_formal_validator_calls'] == 1, 'actual-delivered-ping6-predecessor')
    need(manifest['provenance']['delivery'] == ref(delivery_path), 'canonical-binds-real-ping6-delivery')
    for key in ('windows_network_configuration_changes', 'public_acceptance_connections', 'force_pushes',
                'automatic_retries', 'rollbacks', 'worktree_checkouts'):
        need(d[key] == 0, 'prior-delivery-zero-side-effect:' + key)
    need(d['network_module_complete'] is False, 'no-complete-network-claim')
    current = baseline
    if delivered_commit is not None:
        actual_P(delivered_commit)
        need(delivered_commit != baseline
             and git('rev-list', '--parents', '-n', '1', delivered_commit).decode().split() == [delivered_commit, baseline],
             'post-delivery-exact-M-single-parent-P')
        current = delivered_commit
    for name in ('HEAD', 'refs/heads/main', d['branch']):
        need(git('rev-parse', '--verify', name).decode().strip() == current, 'actual-local-ref-equals-current-delivery:' + name)
    need(git('rev-list', '--parents', '-n', '1', baseline).decode().split() == [baseline, FIXED_C], 'actual-single-P-parent')
    need(git('rev-parse', baseline + '^{tree}').decode().strip() == d['tree'] == manifest['baseline_tree'], 'actual-P-tree')
    for row in d['sealed_inputs'].values():
        exact(row)
    need(d['sealed_inputs']['helper'] == ref(prep.PING_HELPER), 'reviewed-ping6-delivery-helper')
    helper = module('m1_historical_ping6_helper', prep.PING_HELPER)
    def historical_ref(path):
        name = owned(path).relative_to(ROOT).as_posix()
        raw = before.get(name)
        return dict(path=name, bytes=len(raw), sha256=sha(raw)) if raw is not None else ref(path)
    original_ref = helper.ref; helper.ref = historical_ref
    ins = d['sealed_inputs']; default = read(exact(ins['prior_delivery']))['branch']
    args = SimpleNamespace(output=owned(delivery_path).parent, source_sha256=d['source_sha256'],
                           branch=prep.branch_argument(d['branch'], default))
    for key in ('frozen', 'approval', 'review', 'verification', 'prior_delivery', 'execution_delivery'):
        setattr(args, key, exact(ins[key]))
    for key in ('frozen', 'approval', 'review', 'receipt', 'verification'):
        setattr(args, key + '_sha256', ins[key]['sha256'])
    try:
        sealed = helper.sealed(args)
    finally:
        helper.ref = original_ref
    need(sealed['inputs'] == ins and sealed['branch'] == d['branch'], 'full-original-ping6-pure-seals')
    names = git('diff-tree', '--no-commit-id', '--name-only', '--no-renames', '-r', '-z', baseline).decode().rstrip('\0').split('\0')
    need(set(names) == set(helper.DELIVERED) and sorted(d['files']) == sorted(helper.DELIVERED), 'actual-seventeen-P-commit-paths')
    historical_blobs = {}
    for name in sorted(set(helper.DELIVERED) | {k for k, v in before.items() if v is not None}):
        raw = before.get(name)
        if raw is None:
            raw = source_path(name).read_bytes()
        historical_blobs[name] = bind_historical_blob(
            baseline, name, raw, reader=git)
    need([historical_blobs[name] for name in sorted(helper.DELIVERED)]
         == manifest['provenance']['reviewed_commit_blobs'],
         'historical-reviewed-raw-to-tree-bindings-unchanged')
    spec = prep.journal_spec(prep.PING_HELPER, FIXED_C); operations = []; counts = dict(gitee=0, github=0)
    for row in d['commands']:
        path = exact(row); record = read(path)
        need(record['exit_code'] == 0 and record['failure'] is None and Path(record['cwd']).resolve() == ROOT, 'durable-delivery-command')
        stdout = exact(record['stdout']).read_bytes(); exact(record['stderr'])
        op = prep.record_index_guard(record, path, spec)
        if op is not None:
            operations.append(op)
        argv = record['argv']
        if 'ls-remote' in argv:
            need(record['index_override'] is None, 'remote-has-no-index-override')
            tail = argv[argv.index('ls-remote'):]
            for name in counts:
                if tail == ['ls-remote', '--exit-code', '--refs', name, 'refs/heads/main'] and stdout == (baseline + '\trefs/heads/main\n').encode():
                    counts[name] += 1
    prep.index_sequence_guard(operations, spec)
    need(all(v >= 2 for v in counts.values()), 'two-durable-remote-readbacks-each')
    fresh = {}
    for name, url in prep.REMOTES.items():
        need(git('remote', 'get-url', name).decode().strip() == url, 'fixed-remote-identity:' + name)
        raw = git('ls-remote', '--exit-code', '--refs', name, 'refs/heads/main')
        need(raw == (current + '\trefs/heads/main\n').encode(), 'fresh-remote-main-current-delivery:' + name)
        fresh[name] = raw.decode('ascii')
    frozen = sealed['frozen']
    with zipfile.ZipFile(exact(frozen['archive'])) as z:
        entries = frozen['source']['entries']
        need(len(z.namelist()) == len(set(z.namelist())) == len(entries) and set(z.namelist()) == set(entries), 'whole-P-source-archive')
        for name, expected in entries.items():
            raw = before.get(name)
            if raw is None:
                raw = source_path(name).read_bytes()
            need(sha(raw) == expected and z.read(name) == raw, 'P-historical-source-byte-identity:' + name)
    need(manifest['supporting_source_origin'] == frozen['source'], 'canonical-full-support-is-real-P-freeze')
    return dict(delivery=ref(delivery_path), durable_remote_counts=counts, fresh_remote_readbacks=fresh,
                historical_view='thirteen runtime plus DOC2 plus TEST2 exact preimages; current installed runtime18/DOC2/TEST2/tooling separately checked',
                delivery_mode='post-delivery-M' if delivered_commit else 'pre-execution-P',
                current_commit=current, protected_shell=d['protected_shell'])



PROTOCOL_COMMAND = ['cargo', 'build', '--offline', '--locked', '--lib',
                    '--message-format=json-render-diagnostics']
TEST_SUPPORT = ('src/user_runtime', 'src/memory', 'src/task_runtime/policy',
                'src/script', 'src/entropy', 'src/device', 'src/timekeeping',
                'src/network', 'src/network_runtime', 'tests/timekeeping')


def test_source_files(root):
    return sorted(path for name in TEST_SUPPORT for path in (root / name).rglob('*') if path.is_file())


def test_tree(root):
    return {path.relative_to(root).as_posix(): path.read_text('utf-8').replace('\r\n', '\n')
            for path in test_source_files(root) if path.suffix == '.rs'}


def test_root(tree, *, large):
    name = 'src/user_runtime/' + ('large_exec_m1_harness.rs' if large else 'harness.rs')
    source = tree[name]
    anchor = '#[path = "mod.rs"]\n' + 'pub mod user_runtime;'
    need(source.count(anchor) == 1, 'exact-original-user-runtime-test-root')
    modules = ('device', 'timekeeping', 'network', 'network_runtime')
    for module_name in modules:
        need('src/' + module_name + '/mod.rs' in tree, 'complete-test-root-module:' + module_name)
    extra = ''.join('#[path = "../' + module_name + '/mod.rs"]\npub mod ' + module_name + ';\n'
                    for module_name in modules)
    source = source.replace(anchor, extra + anchor, 1)
    if large:
        need(source.count('mod large_exec_m1_allocator;') == 1, 'one-original-measured-allocator')
        source = source.replace('mod large_exec_m1_allocator;',
            '#[path = "large_exec_m1_allocator.rs"]\nmod large_exec_m1_allocator;', 1)
    return source


def file_test_root(tree, *, large, root=ROOT):
    source = test_root(tree, large=large)
    def absolute(match):
        path = (root / 'src/user_runtime' / match[1]).resolve()
        need(path.is_relative_to(root.resolve()) and path.is_file(), 'owned-complete-file-test-module')
        return '#[path = "' + path.as_posix() + '"]'
    return re.sub(r'#\[path = "([^"]+)"\]', absolute, source)


def expanded_test_root(tree, *, large):
    old = module('m1_complete_inline_helpers', ROOT / 'target/next-large-elf-m1-acceptance-r1/run_native.py')
    variant = dict(tree)
    variant['src/user_runtime/large_exec_m1_harness.rs'] = test_root(tree, large=large)
    return old.inline_sources(variant)


def protocol_dependencies(result, artifacts, *, persist=False):
    """Bind the real pinned protocol rlib and its complete Cargo.lock closure."""
    import tomllib
    directory = owned(artifacts / 'protocol-dependencies', exists=False)
    need(not directory.is_relative_to(CACHE), 'persistent-protocol-evidence-outside-mutable-cache')
    if persist:
        need(not directory.exists(), 'fresh-persistent-protocol-evidence')
        directory.mkdir()
    packages = tomllib.loads((ROOT / 'Cargo.lock').read_text('utf-8'))['package']
    closure = {}
    def include(name, version=None):
        found = [p for p in packages if p['name'] == name and (version is None or p['version'] == version)]
        need(len(found) == 1, 'unique-locked-protocol-dependency:' + name)
        package = found[0]; key = (package['name'], package['version'])
        if key in closure:
            return
        closure[key] = package
        for value in package.get('dependencies', []):
            fields = value.split()
            include(fields[0], fields[1] if len(fields) > 1 else None)
    include('smoltcp', '0.14.0')
    items = []
    for line in result['stdout'].splitlines():
        if line.startswith('{'):
            item = json.loads(line)
            if item.get('reason') == 'compiler-artifact':
                items.append(item)
    rows = []
    for (name, version), package in sorted(closure.items()):
        found = [item for item in items if item['package_id'].endswith('#' + name + '@' + version)
                 and item.get('target', {}).get('kind') == ['lib']
                 and any(value.endswith('.rlib') for value in item.get('filenames', []))]
        need(len(found) == 1, 'one-real-protocol-dependency-artifact:' + name)
        item = found[0]
        need(item['target']['name'] == name.replace('-', '_') and item.get('profile', {}).get('test') is False,
             'real-nontest-protocol-library:' + name)
        libraries = [owned(value, exists=persist) for value in item['filenames'] if value.endswith('.rlib')]
        need(len(libraries) == 1 and libraries[0].is_relative_to(CACHE / 'native')
             and libraries[0].parent == CACHE / 'native/debug/deps', 'existing-sole-native-protocol-rlib:' + name)
        if name == 'smoltcp':
            need(not set(item['features']) & {'alloc', 'std', 'default', 'phy-raw_socket', 'phy-tuntap_interface'},
                 'protocol-without-host-sockets-or-allocator')
        source = libraries[0]; destination = directory / source.name
        if persist:
            original = ref(source); raw = source.read_bytes()
            need(sha(raw) == original['sha256'] and len(raw) == original['bytes'], 'stable-protocol-cache-read')
            write(destination, raw)
            need(ref(source) == original and destination.read_bytes() == raw, 'whole-protocol-rlib-persisted-from-cache')
        rows.append(dict(package_id=item['package_id'], locked_name=name, locked_version=version,
                         locked_checksum=package['checksum'], features=item['features'],
                         reported_cache_path=source.relative_to(ROOT).as_posix(), library=ref(destination)))
    library = exact(next(row['library'] for row in rows if row['locked_name'] == 'smoltcp'))
    return dict(libraries=rows, extern=['--extern', 'smoltcp=' + str(library), '-L', 'dependency=' + str(library.parent)])

def control_cases(tree):
    source = expanded_test_root(tree, large=True)
    cases = preparation().control_definitions()
    needles = {
        'no-execute': ('assert_eq!(f.large_executable_info(p.pid, PATH), Err(Errno::Permission));', 'Err(Permission)'),
        'no-charge': ('254 => {\n                assert_eq!(error, Errno::NoMemory);', 'NoMemory'),
        'leak-owner': ('assert_eq!(measured::snapshots(), owners);', '1'),
        'small-256': ('assert!(\n        Image::parse_large(&bytes).is_ok(),\n        "M1 real 1472 RELA requires LargeRelative"\n    );', None),
        'no-relative-info': ('assert_eq!(\n            LinkPlan::large_single(&set, SNAPSHOT_PAGES, 512).err(),\n            Some(expected)\n        );', 'Some(Unsupported)'),
        'no-write-target': ('assert_eq!(\n            LinkPlan::large_single(&set, SNAPSHOT_PAGES, 512).err(),\n            Some(expected)\n        );', 'Some(Permissions)'),
    }
    def assertion_offset(text, case, needle):
        declaration = 'fn ' + case['test'] + '()'
        need(text.count(declaration) == 1, 'unique-designated-test-function')
        start = text.index(declaration)
        end = text.find('\n#[test]', start)
        body = text[start:] if end == -1 else text[start:end]
        need(body.count(needle) == 1, 'unique-designated-business-assertion:' + case['name'])
        return start + body.index(needle)
    for case in cases:
        needle, right = needles[case['name']]
        need(case['business_needle'] == needle, 'unchanged-designated-business-assertion')
        for row in case['formatting']['sources']:
            raw = tree[row['path']].encode('utf-8')
            need(dict(bytes=len(raw), sha256=sha(raw)) == row['formatted_base'], 'whole-formatted-original-control-base')
        offset = assertion_offset(source, case, needle)
        if case['name'] == 'no-charge':
            offset = source.index('assert_eq!', offset)
        first = source[:offset].count('\n') + 1
        case['assertion'] = dict(first_line=first, last_line=first + needle.count('\n'),
                                 expected_right=right, needle=needle)
        mutated = dict(tree)
        for change in case['changes']:
            text = mutated[change['path']]
            need(text.count(change['old']) == 1, 'unique-exact-production-mutation:' + case['name'])
            mutated[change['path']] = text.replace(change['old'], change['new'], 1)
        variant = expanded_test_root(mutated, large=True)
        for row in case['formatting']['sources']:
            raw = mutated[row['path']].encode('utf-8')
            need(dict(bytes=len(raw), sha256=sha(raw)) == row['formatted_mutant'], 'whole-formatted-original-control-mutant')
        first = variant[:assertion_offset(variant, case, needle)].count('\n') + 1
        if case['name'] == 'no-charge':
            first += 1
        case['assertion']['first_line'] = first
        case['assertion']['last_line'] = first + needle.count('\n')
        case['expanded_source_sha256'] = sha(variant.encode())
        case['identity'] = IDENTITY + case['test']
    return cases, source


def audit_control(result, case):
    output = result['stdout'].replace('\r\n', '\n'); target = case['identity']; a = case['assertion']
    need(result['exit_code'] == 101 and result['timed_out'] is False, 'control-real-exit101')
    need(re.search(r'^running 1 test\r?$', output, re.M) is not None
         and re.search(r'^test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured;', output, re.M) is not None, 'one-designated-test-failed')
    headers = re.findall(r'^thread [^\n]* panicked at [^\n]*$', output, re.M)
    panics = re.findall(r"^thread '([^'\n]+)'(?: \([1-9][0-9]*\))? panicked at <anon>:(\d+):[1-9][0-9]*:$", output, re.M)
    need(len(headers) == len(panics) == 1 and panics[0][0] == target
         and a['first_line'] <= int(panics[0][1]) <= a['last_line'], 'designated-business-panic-location')
    if a['expected_right'] is None:
        need('M1 real 1472 RELA requires LargeRelative' in output, 'exact-LargeRelative-business-message')
    else:
        need(re.search(r'^\s*right: ' + re.escape(a['expected_right']) + r'\r?$', output, re.M) is not None
             and 'assertion `left == right` failed' in output, 'exact-designated-assertion-value')

    if case['name'] == 'leak-owner':
        need(re.search(r'^\s*left: 2$', output, re.M) is not None
             and re.search(r'^\s*right: 1$', output, re.M) is not None,
             'exact-one-extra-real-snapshot-owner-two-versus-one')
