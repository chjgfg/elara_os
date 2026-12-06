"""Freeze, execute and independently replay bounded Echo6 RX acceptance.

Target copies support source checks only. Every execution stage requires the
reviewed production installation, exact CLI baseline and existing D cache.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.append(str(ROOT / 'tools/network'))
import nss_edns_mainline as original

SCHEMA = 'elara.echo6-reader-rx-mainline.v1'
BASE = '99c75d89435c6c3543d6500781948d1c68be127f'
PRIOR = 'docs/network-cli-edns-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = ('5fcff9ecec8ffeb81ea1e7e07296283bf2d69d0bb8d8c8376328936fcc315f58')
RECEIPT = ROOT / 'docs/network-echo6-rx-mainline-acceptance-2026-12-05.json'
MODULES = ('echo6_rx_fixture', 'echo6_rx_wire', 'echo6_rx_guest',
           'echo6_rx_guest_controls', 'echo6_rx_compat', 'echo6_rx_native',
           'echo6_rx_mainline')
GROUPS = (('echo6', 4), ('echo6-controls', 2), ('echo4', 10),
          ('udp6', 2), ('tcp6', 2))
LIMITS = [
    'Fixed-header unfragmented private IPv6 Echo requests and replies only',
    'Echo6 new INTx/max and MSI-X/core2duo+rdseed cold/warm boots: four',
    'Two strict compiled source omissions fail designated kernel assertions',
    'Retain entire Echo4 ten-boot chain and UDP6/TCP6 cold/warm pairs',
    'No automatic Echo Reply, ping6, public IPv6, extensions or fragments',
    'No full IPv6, SMP, multiqueue, DNSSEC, TLS or complete network claim',
    'No Windows network configuration change or public acceptance',
]
require, read, save, ref, git = (original.require, original.read,
    original.save, original.ref, original.git)


def digest(raw):
    """Hash original bytes rather than normalized text."""
    return hashlib.sha256(raw).hexdigest()


def integrated():
    """Do not let an uninstalled candidate execute a formal stage."""
    require(Path(__file__).resolve() ==
            ROOT / 'tools/network/echo6_rx_mainline.py',
            'echo6-target-formal-candidate-cannot-execute')
    require(all((ROOT / 'tools/network' / (name + '.py')).is_file()
                for name in MODULES), 'echo6-complete-installed-runner')


def module(name):
    """Import one declared driver without constructing a fixture."""
    require(name in MODULES, 'echo6-known-driver-module')
    return importlib.import_module(name)


def snapshot():
    """Seal every inherited source plus both authority ledgers."""
    import cli_edns_formal_candidate as delivered
    entries = dict(delivered.snapshot()['entries'])
    entries.pop(RECEIPT.relative_to(ROOT).as_posix(), None)
    entries[PRIOR] = digest((ROOT / PRIOR).read_bytes())
    entries['docs/network-resume.md'] = digest(
        (ROOT / 'docs/network-resume.md').read_bytes())
    entries = dict(sorted(entries.items()))
    return dict(entries=entries, files=len(entries), sha256=digest(
        json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()))


def owned_output(path):
    """Keep evidence below target and outside the only build cache."""
    import build_cache
    selected, target = Path(path).resolve(), (ROOT / 'target').resolve()
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT)
    require(selected != target and selected.is_relative_to(target)
            and not selected.is_relative_to(cache)
            and not cache.is_relative_to(selected),
            'echo6-evidence-outside-build-cache')
    return selected


def stage_owned(value, directory, label):
    """Follow JSON products and confine each reference to this new stage."""
    directory = Path(directory)
    target = (ROOT / 'target').resolve()
    gate = 'echo6-fresh-stage-evidence-closure:' + label
    require(directory.is_absolute() and directory.is_relative_to(target), gate)
    for ancestor in (directory, *directory.parents):
        if ancestor == target.parent:
            break
        require(not ancestor.is_symlink() and not
            getattr(ancestor.lstat(), 'st_file_attributes', 0)
            & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0), gate)
    directory = directory.resolve()
    visited = set()
    environment_maps = frozenset((
        'behavior_environment', 'environment_value_hashes',
        'parent_environment_value_hashes', 'cache_environment',
        'execution_environment'))
    lexical_names = {}

    request_keys = frozenset((
        'schema', 'command', 'cwd', 'timeout', 'expected', 'source',
        'native_source', 'cache_environment', 'execution_environment',
        'environment_sha256', 'environment_value_hashes',
        'environment_map_sha256', 'behavior_environment',
        'parent_environment_sha256', 'parent_environment_value_hashes',
        'parent_environment_map_sha256', 'input_source_sha256'))
    raw_result_keys = frozenset(('command', 'exit', 'seconds', 'output',
        'cwd', 'cache_environment', 'expected', 'timed_out'))
    result_keys = frozenset((
        'command', 'exit', 'seconds', 'output', 'cwd', 'cache_environment',
        'timeout', 'expected', 'execution_environment', 'execution_request',
        'environment_sha256', 'environment_value_hashes',
        'environment_map_sha256', 'behavior_environment', 'source_sha256',
        'parent_environment_before_sha256', 'parent_environment_after_sha256',
        'parent_environment_before_map_sha256',
        'parent_environment_after_map_sha256', 'parent_environment_unchanged'))

    def is_digest(value):
        return (isinstance(value, str) and len(value) == 64
                and all(char in '0123456789abcdef' for char in value))

    def map_digest(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True,
            separators=(',', ':')).encode('utf-8')).hexdigest()

    def digest_map(value):
        return (isinstance(value, dict) and bool(value)
                and all(isinstance(key, str) and is_digest(child)
                        for key, child in value.items()))

    def reference_identity(value, source=False):
        if (not isinstance(value, dict)
                or set(value) != {'path', 'bytes', 'sha256'}
                or not isinstance(value.get('path'), str)
                or type(value.get('bytes')) is not int or value['bytes'] <= 0
                or not is_digest(value.get('sha256'))):
            return False
        path = Path(value['path'])
        if (path.is_absolute() or '..' in path.parts
                or path.as_posix() != value['path']):
            return False
        selected = ROOT / path
        if source:
            if value['path'] != 'tools/network/echo6_rx_native.py':
                return False
        elif not selected.resolve().is_relative_to(directory):
            return False
        try:
            raw = selected.read_bytes()
        except OSError:
            return False
        return (len(raw) == value['bytes']
                and hashlib.sha256(raw).hexdigest() == value['sha256'])

    def environment_roles(item):
        # A familiar field name or a schema string alone confers no role.
        keys = frozenset(item)
        if keys == request_keys:
            if (item.get('schema') != (
                    'elara.echo6-reader-rx-native.v1.command-request.v2')
                    or not reference_identity(item.get('native_source'), True)):
                return frozenset()
            source = item.get('source')
            if (not isinstance(source, dict)
                    or set(source) != {'entries', 'files', 'sha256'}
                    or not digest_map(source.get('entries'))
                    or type(source.get('files')) is not int
                    or source['files'] != len(source['entries'])
                    or source.get('sha256') != map_digest(source['entries'])
                    or (item.get('input_source_sha256') is not None
                        and not is_digest(item['input_source_sha256']))
                    or not digest_map(item.get('parent_environment_value_hashes'))
                    or not is_digest(item.get('parent_environment_sha256'))
                    or item.get('parent_environment_map_sha256') !=
                        map_digest(item['parent_environment_value_hashes'])):
                return frozenset()
            roles = environment_maps
        elif keys == raw_result_keys:
            roles = frozenset(('cache_environment',))
        elif keys in (result_keys, result_keys | {'raw_receipt', 'timed_out'}):
            if (not reference_identity(item.get('execution_request'))
                    or not is_digest(item.get('source_sha256'))
                    or item.get('parent_environment_unchanged') is not True
                    or not is_digest(item.get('parent_environment_before_sha256'))
                    or item.get('parent_environment_before_sha256') !=
                        item.get('parent_environment_after_sha256')
                    or not is_digest(item.get('parent_environment_before_map_sha256'))
                    or item.get('parent_environment_before_map_sha256') !=
                        item.get('parent_environment_after_map_sha256')
                    or ('raw_receipt' in item
                        and not reference_identity(item['raw_receipt']))):
                return frozenset()
            roles = environment_maps - {'parent_environment_value_hashes'}
        else:
            return frozenset()
        if (not isinstance(item.get('command'), list) or not item['command']
                or not all(isinstance(part, str) and part for part in item['command'])
                or item.get('cwd') != str(ROOT)
                or type(item.get('expected')) is not int
                or not all(isinstance(item.get(role), dict) for role in roles)
                or not item['cache_environment']
                or not all(isinstance(key, str) and isinstance(child, str)
                           for key, child in item['cache_environment'].items())
                or ('exit' in item and (type(item['exit']) is not int
                    or not isinstance(item.get('seconds'), (int, float))
                    or isinstance(item['seconds'], bool) or item['seconds'] < 0
                    or not isinstance(item.get('output'), str)))
                or ('timed_out' in item and type(item['timed_out']) is not bool)):
            return frozenset()
        if keys != raw_result_keys:
            if (type(item.get('timeout')) is not int or item['timeout'] <= 0
                    or not is_digest(item.get('environment_sha256'))
                    or not digest_map(item.get('environment_value_hashes'))
                    or item.get('environment_map_sha256') !=
                        map_digest(item['environment_value_hashes'])
                    or not item['behavior_environment']
                    or not all(isinstance(key, str) and
                        (child is None or is_digest(child)) for key, child
                        in item['behavior_environment'].items())
                    or not all(isinstance(key, str) and
                        (child is None or isinstance(child, str)) for key, child
                        in item['execution_environment'].items())):
                return frozenset()
        return roles

    def lexical_name(name):
        # Cache only string/Path parsing, never filesystem state or identity.
        if name not in lexical_names:
            path = Path(name)
            environment_key = (bool(name) and
                (name[0].isascii() and (name[0].isalpha() or name[0] == '_'))
                and all(char.isascii() and
                    (char.isalnum() or char in '_()') for char in name))
            lexical_names[name] = (ROOT / path, '..' in path.parts,
                                   environment_key)
        return lexical_names[name]

    def below_target(name):
        if not isinstance(name, str):
            return False
        try:
            selected, parent_component, _ = lexical_name(name)
            if selected.is_relative_to(target) or parent_component:
                return selected.resolve().is_relative_to(target)
            # A lexical non-target name can still resolve through an alias.
            # Inspect it and its ancestors live; no lstat/resolve result is cached.
            for ancestor in (selected, *selected.parents):
                if ancestor == ROOT:
                    break
                try:
                    attributes = ancestor.lstat()
                except FileNotFoundError:
                    continue
                if (stat.S_ISLNK(attributes.st_mode) or
                        getattr(attributes, 'st_file_attributes', 0)
                        & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)):
                    return selected.resolve().is_relative_to(target)
            return False
        except (OSError, ValueError):
            return False

    def path_guard(name, relative_root=ROOT):
        path = Path(name)
        require(not path.is_absolute() and '..' not in path.parts
                and path.as_posix() == name, gate)
        selected = relative_root / path
        require(selected.resolve().is_relative_to(directory), gate)
        # Resolving a reparse point inside the stage must not conceal it.
        for ancestor in (selected, *selected.parents):
            if ancestor == directory.parent:
                break
            require(not ancestor.is_symlink() and not
                getattr(ancestor.lstat(), 'st_file_attributes', 0)
                & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0), gate)
        if selected.suffix == '.json' and selected.is_file():
            resolved = selected.resolve()
            if resolved not in visited:
                visited.add(resolved)
                walk(read(selected))
        return selected

    def walk(item, candidate=None, metadata_root=None, environment_map=False):
        if isinstance(item, dict):
            roles = environment_roles(item)
            if isinstance(item.get('candidate'), str):
                candidate = path_guard(item['candidate'])
            for key, child in item.items():
                environment_scalar = (environment_map and isinstance(key, str)
                    and lexical_name(key)[2]
                    and (child is None or isinstance(child, (str, bool, int, float))))
                if not environment_scalar and below_target(key):
                    path_guard(key)
                if key in ('disk', 'candidate') and isinstance(child, str):
                    path_guard(child)
                elif key == 'path' and isinstance(child, str):
                    if metadata_root is not None and child.startswith('target/'):
                        path_guard(child, metadata_root)
                    elif below_target(child):
                        path_guard(child)
                if key == 'dhcp_comment_metadata':
                    require(isinstance(child, dict) and child.get('schema') ==
                        'elara.net-cli-dhcp-comment-metadata.v1', gate)
                    # The original negative runner stores these two product
                    # names relative to its isolated candidate source root.
                    walk(child, candidate, candidate)
                else:
                    walk(child, candidate, metadata_root,
                         key in roles)
        elif isinstance(item, list):
            for child in item:
                walk(child, candidate, metadata_root)

    walk(value)


def committed_prior():
    """Read only the exact committed and delivered CLI baseline."""
    git('merge-base', '--is-ancestor', BASE, 'HEAD')
    raw = git('show', BASE + ':' + PRIOR)
    value = json.loads(raw)
    identities = value['native']['rust']['identities']
    require(digest(raw) == PRIOR_SHA
            and value['status'] == 'milestone_passed'
            and len(identities) == len(set(identities)) == 1169,
            'echo6-exact-delivered-CLI-baseline-and-shared-identities')
    protected = value['protected_shell']
    require(len(protected) == 11, 'echo6-original-eleven-Shell-files')
    baseline = dict(commit=BASE, receipt=PRIOR, sha256=PRIOR_SHA,
                    identities=identities)
    return baseline, protected


def protected_guard(protected):
    """Preserve every byte owned by the other Shell session."""
    require(len(protected) == 11 and all(
        digest((ROOT / name).read_bytes()) == expected
        for name, expected in protected.items()),
        'echo6-protected-Shell-original-bytes')


def installation(path, candidates):
    """Bind the parent-reviewed installation roster to actual bytes."""
    path = owned_output(path)
    value = read(path)
    rows = value['files']
    require(value['status'] == 'approved_for_formal_acceptance'
            and value['baseline'] == BASE
            and len(rows) == len(candidates)
            and {r['path'] for r in rows} == set(candidates),
            'echo6-exact-approved-installation-roster')
    require(all(r.get('reviewed') is True
        and (ROOT / r['path']).is_file()
        and len((ROOT / r['path']).read_bytes()) == r['bytes']
        and digest((ROOT / r['path']).read_bytes()) == r['sha256']
        for r in rows), 'echo6-exact-reviewed-installed-source-bytes')
    return dict(reference=ref(path), files=rows)


def resource_profile():
    """Bind the only permitted new resource contract to formal metadata."""
    value = module('echo6_rx_guest').resource_profile()
    require(value == dict(schema='elara.echo6-scoped-resource-profile.v1',
        name='echo6-21MiB-two-numa-r1', memory='21M',
        numa_memory=['10752K', '10752K'], predecessor_memory='20M',
        changed_fields=['-m', 'mem0.size', 'mem1.size'],
        retained_gates='all-original-pressure-oom-wire-cpu-backend-kernel-disk',
        predecessor_status='failed-pressure-evidence-retained',
        guest_acceptance_required=True), 'echo6-formal-exact-resource-profile')
    return value


def spec_preflight():
    """Freeze actual native specs, exact mutations and twenty boots."""
    guest = module('echo6_rx_guest')
    controls = module('echo6_rx_guest_controls')
    compat = module('echo6_rx_compat')
    native = module('echo6_rx_native')
    cases = controls.cases()
    require(len(cases) == 2
            and [r['name'] for r in cases] == [
                'discard-reader-selection', 'charge-worker-after-selection']
            and [r['assertion'] for r in cases] == [
                'ECHO6_RX_EXPECTED_SOCKET 1',
                'ECHO6_RX_ACTUAL_CALLBACK_OWNER_AND_FULL_WIRE'],
            'echo6-two-exact-designated-business-omissions')
    require(guest.GROUPS == (('intx', 'max'),
                            ('msix', 'core2duo,+rdseed'))
            and guest.features('intx') == ['network-echo6-rx-probe']
            and compat.specs() == [dict(group=k, boots=v)
                                   for k, v in GROUPS[2:]],
            'echo6-original-twenty-boot-contract')
    for case in cases:
        controls.changed_source((ROOT / case['file']).read_bytes(), case)
    return dict(native=native.specs(), cases=cases,resource_profile=resource_profile(),
        fixture_controls=guest.fixture_controls(),
        groups=[dict(group=k, boots=v) for k, v in GROUPS],
        boots=20, successful_boots=16, designated_failure_boots=4)


def remote_preflight(remotes):
    """Require both already delivered remote main heads at freeze time."""
    import cli_edns_formal_candidate as delivered
    return delivered.remote_heads(BASE, remotes)


def execution_gate(value, *, actual_execution=False):
    """Fail closed on source, baseline, installation or tool drift."""
    integrated()
    baseline, protected = committed_prior()
    require(value['schema'] == SCHEMA + '.freeze'
            and value['baseline'] == baseline
            and value['source'] == snapshot()
            and value['limits'] == LIMITS
            and value['protected_shell'] == protected
            and value.get('resource_profile') == resource_profile(),
            'echo6-exact-frozen-source-baseline-and-scope')
    protected_guard(protected)
    require(value['spec_preflight'] == spec_preflight(),
            'echo6-same-native-and-guest-source-specs')
    install = value['installation']
    require(install == installation(ROOT / install['reference']['path'],
                                    value['candidates']['files']),
            'echo6-unchanged-approved-installation')
    require(len(value['remote_preflight']) == 2
            and all(row['head'] == BASE
                    for row in value['remote_preflight']),
            'echo6-delivered-dual-remote-preflight')
    require(all(ref(ROOT / item['path']) == item
                for item in value['tools'].values()),
            'echo6-exact-existing-build-tool-bytes')
    if actual_execution:
        require(git('rev-parse', 'HEAD').decode().strip() == BASE
                and git('rev-parse', 'refs/heads/main').decode().strip()
                == BASE, 'echo6-actual-execution-on-delivered-baseline')
    original.environment()


def freeze(output, candidates, approval, remotes, zig, qemu):
    """Freeze reviewed installed bytes before any formal compilation."""
    integrated()
    require(not output.exists(), 'echo6-fresh-formal-output')
    baseline, protected = committed_prior()
    require(git('rev-parse', 'HEAD').decode().strip() == BASE
            and git('rev-parse', 'refs/heads/main').decode().strip() == BASE,
            'echo6-preceding-CLI-batch-actually-delivered')
    protected_guard(protected)
    approved = installation(approval, candidates)
    specs, source = spec_preflight(), snapshot()
    heads = remote_preflight(remotes)
    tools = dict(zig=ref(zig), qemu=ref(qemu))
    output.mkdir(parents=True)
    changed = original.strict_candidates(
        output, BASE, candidates, protected)
    archive = output / 'frozen-sources.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as bundle:
        for name, expected in source['entries'].items():
            raw = (ROOT / name).read_bytes()
            require(digest(raw) == expected, 'echo6-source-stable-at-freeze')
            bundle.writestr(name, raw)
    value = dict(schema=SCHEMA + '.freeze', source=source, baseline=baseline,
        protected_shell=protected, candidates=changed, installation=approved,
        spec_preflight=specs, remote_preflight=heads, limits=LIMITS,resource_profile=specs['resource_profile'],
        archive=ref(archive), tools=tools)
    save(output / 'frozen.json', value)
    frozen(output)
    print('ECHO6_FREEZE_OK files=' + str(source['files'])
          + ' source=' + source['sha256'], flush=True)


def candidate_index_guard(value, output):
    """Compare via Git using a disposable copy of the sealed index."""
    changed = value['candidates']
    index = output / 'freeze-candidate.index'
    require(changed['candidate_index'] == ref(index)
            and changed['files'] == sorted(set(changed['files']))
            and changed['strict_whitespace_includes_untracked'] is True,
            'echo6-exact-frozen-candidate-index-identity')
    real_index = git('ls-files', '--stage', '-z')
    try:
        # Git may refresh stat data even with optional locks disabled. Never
        # give a command the sealed index; retain only its disposable copy.
        with tempfile.TemporaryDirectory(
                prefix='candidate-index-replay-', dir=output) as temporary:
            comparison = Path(temporary) / 'comparison.index'
            with comparison.open('xb') as stream:
                stream.write(index.read_bytes())
            require(ref(comparison)['sha256'] ==
                    changed['candidate_index']['sha256'],
                    'echo6-exact-index-comparison-copy')
            env = dict(os.environ, GIT_INDEX_FILE=str(comparison.resolve()),
                       GIT_OPTIONAL_LOCKS='0')
            require(original.paths(git('diff', '--cached', '--name-only',
                '--no-renames', '-z', BASE, env=env)) == set(changed['files']),
                'echo6-frozen-index-exact-candidate-diff')
            git('diff', '--cached', '--check', BASE, env=env)
            stages = git('ls-files', '--stage', '-z', env=env)
            indexed = {}
            for raw in stages.split(b'\0'):
                if not raw:
                    continue
                metadata, name = raw.split(b'\t', 1)
                mode, oid, stage = metadata.decode('ascii').split()
                name = name.decode('utf-8')
                require(stage == '0' and name not in indexed,
                        'echo6-frozen-index-unique-stage-zero')
                indexed[name] = (mode, oid)
            tree = {}
            for raw in git('ls-tree', '-r', '-z', changed['tree']).split(b'\0'):
                if not raw:
                    continue
                metadata, name = raw.split(b'\t', 1)
                mode, kind, oid = metadata.decode('ascii').split()
                name = name.decode('utf-8')
                require(kind == 'blob' and name not in tree,
                        'echo6-frozen-tree-unique-blob-members')
                tree[name] = (mode, oid)
            require(tree == indexed, 'echo6-frozen-tree-exact-index-members')
            # Unlike hash-object --path, this respects the existing index's
            # CRLF history while still rejecting changed business content.
            require(git('diff', '--no-ext-diff', '--no-textconv',
                '--no-renames', '--name-only', '-z', '--',
                *changed['files'], env=env) == b'',
                'echo6-current-candidate-exact-index-content')
            require(git('ls-files', '--stage', '-z', env=env) == stages,
                    'echo6-comparison-copy-preserves-all-stage-entries')
    finally:
        require(changed['candidate_index'] == ref(index)
                and git('ls-files', '--stage', '-z') == real_index,
                'echo6-index-replay-is-read-only')


def frozen(output):
    """Replay the complete source ZIP and independent strict index."""
    value = read(output / 'frozen.json')
    execution_gate(value)
    require(value['archive'] == ref(output / 'frozen-sources.zip'),
            'echo6-current-batch-owned-source-archive')
    candidate_index_guard(value, output)
    for item in (value['archive'], value['candidates']['candidate_index']):
        require(ref(ROOT / item['path']) == item,
                'echo6-immutable-source-freeze-product')
    with zipfile.ZipFile(ROOT / value['archive']['path']) as bundle:
        entries = value['source']['entries']
        require(bundle.namelist() == list(entries) and all(
            digest(bundle.read(name)) == expected
            and bundle.read(name) == (ROOT / name).read_bytes()
            for name, expected in entries.items()),
            'echo6-complete-source-ZIP-current-byte-roundtrip')
    return value


def guest_group(output, group, current):
    """Run one exact new or retained group under the shared freeze."""
    execution_gate(current, actual_execution=True)
    require(group in dict(GROUPS), 'echo6-known-guest-group')
    root = output / 'guest'
    root.mkdir(exist_ok=True)
    destination = root / group
    require(not destination.exists(), 'echo6-fresh-guest-group')
    if group in ('echo6', 'echo6-controls'):
        import build_cache
        guest = module('echo6_rx_guest')
        options = dict(zig=ROOT / current['tools']['zig']['path'],
            qemu=ROOT / current['tools']['qemu']['path'],
            cache_root=build_cache.CACHE_ROOT)
        if group == 'echo6':
            guest.run(destination, **options)
        else:
            guest.run_controls(destination, **options)
    else:
        module('echo6_rx_compat').run(
            destination, group, current['source'])
    frozen(output)


def guest_evidence(output, source):
    """Replay all twenty actual boots and their complete original gates."""
    guest, compat = module('echo6_rx_guest'), module('echo6_rx_compat')
    root = output / 'guest'
    positive = read(root / 'echo6/guest.json')
    negative = read(root / 'echo6-controls/controls.json')
    require(positive['source'] == negative['source'] == source,
            'echo6-six-new-boots-exact-full-source')
    stage_owned(positive, root / 'echo6', 'echo6')
    stage_owned(negative, root / 'echo6-controls', 'echo6-controls')
    guest.validate(positive)
    guest.validate_controls(negative)
    require(positive['guest_boots'] == 4 and negative['guest_boots'] == 2,
            'echo6-four-new-positive-two-designated-failure-boots')
    retained = []
    for name, count in GROUPS[2:]:
        path = root / name / 'compat.json'
        value = read(path)
        compat.audit(value, path.parent, source)
        require(value['guest_boots'] == count,
                'echo6-retained-guest-count:' + name)
        retained.append(dict(group=name, boots=count, receipt=ref(path)))
    return dict(source=source, guest_boots=20, successful_boots=16,resource_profile=resource_profile(),
        designated_failure_boots=4, positive=ref(root / 'echo6/guest.json'),
        controls=ref(root / 'echo6-controls/controls.json'), retained=retained)


def artifacts(output):
    """Manifest evidence, excluding only final receipt/lifecycle products."""
    paths = []
    for folder, directories, names in os.walk(output, followlinks=False):
        for name in directories + names:
            path = Path(folder) / name
            attributes = getattr(path.lstat(), 'st_file_attributes', 0)
            require(not path.is_symlink() and not attributes
                    & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
                    'echo6-no-reparse-evidence-input')
        paths.extend(Path(folder) / name for name in names)
    return {p.relative_to(ROOT).as_posix():
        dict(bytes=p.stat().st_size, sha256=digest(p.read_bytes()))
        for p in sorted(paths) if p.parent != output or p.name not in
        {'acceptance.json', 'verification.json', 'delivery.json'}}


def validate(value, output):
    """Independently replay formal native and every actual guest."""
    current = frozen(output)
    require(value['schema'] == SCHEMA
            and value['status'] == 'milestone_passed'
            and value['source'] == current['source']
            and value['baseline'] == current['baseline']
            and value['protected_shell'] == current['protected_shell']
            and value['limits'] == LIMITS
            and value.get('resource_profile') == current['resource_profile'] == resource_profile(),
            'echo6-formal-exact-source-baseline-and-scope')
    require(value['host_network_configuration_changes'] is False
            and value['public_network_connections'] == 0
            and value['automatic_echo_reply'] is False
            and value['public_ipv6_verified'] is False,
            'echo6-formal-private-bounded-host-scope')
    require(value['native'] == read(output / 'native/native.json'),
            'echo6-exact-durable-native-stage-record')
    stage_owned(value['native'], output / 'native', 'native')
    module('echo6_rx_native').audit(value['native'], current)
    require(value['guest'] == guest_evidence(output, current['source']),
            'echo6-formal-all-twenty-guest-gates')
    require(value['artifacts'] == artifacts(output),
            'echo6-formal-complete-artifact-manifest')


def receipt_controls(value, output):
    """Require effective source, scope and missing-stage mutations red."""
    cases = (
        ('status', ('status',), 'native_development_passed',
         'echo6-formal-exact-source-baseline-and-scope'),
        ('resource-memory', ('resource_profile', 'memory'), '20M',
         'echo6-formal-exact-source-baseline-and-scope'),
        ('resource-node', ('resource_profile', 'numa_memory'), ['10M', '10752K'],
         'echo6-formal-exact-source-baseline-and-scope'),
        ('source', ('source', 'sha256'), '0' * 64,
         'echo6-formal-exact-source-baseline-and-scope'),
        ('baseline', ('baseline', 'commit'), '0' * 40,
         'echo6-formal-exact-source-baseline-and-scope'),
        ('public', ('public_network_connections',), 1,
         'echo6-formal-private-bounded-host-scope'),
        ('automatic-reply', ('automatic_echo_reply',), True,
         'echo6-formal-private-bounded-host-scope'),
        ('guest-count', ('guest', 'guest_boots'), 6,
         'echo6-formal-all-twenty-guest-gates'),
        ('retained', ('guest', 'retained'), [],
         'echo6-formal-all-twenty-guest-gates'),
        ('manifest', ('artifacts',), {},
         'echo6-formal-complete-artifact-manifest'),
    )
    rejected = []
    for name, path, replacement, gate in cases:
        changed = copy.deepcopy(value)
        node = changed
        for key in path[:-1]:
            node = node[key]
        require(node[path[-1]] != replacement,
                'echo6-effective-receipt-control:' + name)
        node[path[-1]] = replacement
        try:
            validate(changed, output)
        except AssertionError as error:
            require(str(error) == gate,
                    'echo6-designated-receipt-rejection:' + name)
            rejected.append(dict(name=name, expected_gate=gate))
        else:
            raise AssertionError('echo6-accepted-altered-receipt:' + name)
    return rejected


def aggregate(output):
    """Publish a receipt only after native and all twenty boots replay."""
    current = frozen(output)
    require(not RECEIPT.exists() and not (output / 'acceptance.json').exists(),
            'echo6-no-overwrite-of-authoritative-receipt')
    value = dict(schema=SCHEMA, status='milestone_passed',
        source=current['source'], baseline=current['baseline'],resource_profile=current['resource_profile'],
        protected_shell=current['protected_shell'], limits=LIMITS,
        native=read(output / 'native/native.json'),
        guest=guest_evidence(output, current['source']),
        artifacts=artifacts(output), aggregate_process=os.getpid(),
        host_network_configuration_changes=False,
        public_network_connections=0, automatic_echo_reply=False,
        public_ipv6_verified=False)
    validate(value, output)
    receipt_controls(value, output)
    save(output / 'acceptance.json', value)
    save(RECEIPT, value)
    require(RECEIPT.read_bytes() == (output / 'acceptance.json').read_bytes(),
            'echo6-authoritative-receipt-exact-roundtrip')


def verify(output, receipt):
    """Replay in a separate process, without compiling or booting."""
    require(Path(receipt).resolve(strict=True) == RECEIPT.resolve(strict=True),
            'echo6-only-new-authoritative-receipt')
    value = read(receipt)
    require(type(value['aggregate_process']) is int
            and value['aggregate_process'] != os.getpid(),
            'echo6-independent-process-replay')
    validate(value, output)
    controls = receipt_controls(value, output)
    require(Path(receipt).read_bytes() ==
            (output / 'acceptance.json').read_bytes(),
            'echo6-original-and-authoritative-receipt-bytes')
    save(output / 'verification.json', dict(
        schema=SCHEMA + '.verification', status='independent_replay_passed',
        source=value['source'], receipt=ref(receipt),
        receipt_controls=controls, fresh_boots=0, fresh_native_commands=0,
        host_network_configuration_changes=False,
        public_network_connections=0))


def check():
    """Parse available source and report bounded preparation honestly."""
    here = Path(__file__).resolve().parent
    files = [here / (name + '.py') for name in MODULES
             if (here / (name + '.py')).is_file()]
    for path in files:
        ast.parse(path.read_bytes())
        compile(path.read_bytes(), str(path), 'exec')
    return dict(status='source_candidate_not_formal_acceptance',
        baseline=BASE, source_files=[ref(p) for p in files],
        groups=[dict(group=k, boots=v) for k, v in GROUPS],
        fresh_boots=0, fresh_native_commands=0, production_writes=0,
        Windows_network_configuration_changes=0)


def main():
    """Dispatch one explicit bounded formal stage."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=(
        'check', 'freeze', 'native', 'guest', 'aggregate', 'verify'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--group', choices=tuple(dict(GROUPS)))
    parser.add_argument('--candidate', action='append', default=[])
    parser.add_argument('--approval', type=Path)
    parser.add_argument('--remote', action='append', default=[])
    parser.add_argument('--receipt', type=Path)
    platform = ROOT / 'target/platform-tools'
    parser.add_argument('--zig', type=Path, default=platform /
        'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path, default=platform /
        'qemu-20260811/qemu-system-x86_64.exe')
    args = parser.parse_args()
    if args.stage == 'check':
        print(json.dumps(check(), ensure_ascii=False, indent=2), flush=True)
        return
    integrated()
    require(args.output is not None, 'echo6-explicit-formal-output')
    output = owned_output(args.output)
    if args.stage == 'freeze':
        require(args.approval is not None, 'echo6-explicit-source-review')
        freeze(output, args.candidate, args.approval, args.remote,
               args.zig.resolve(), args.qemu.resolve())
        return
    current = frozen(output)
    if args.stage == 'native':
        execution_gate(current, actual_execution=True)
        module('echo6_rx_native').run(output / 'native', current)
    elif args.stage == 'guest':
        selected = (args.group,) if args.group else tuple(dict(GROUPS))
        for group in selected:
            guest_group(output, group, current)
    elif args.stage == 'aggregate':
        aggregate(output)
    else:
        require(args.receipt is not None, 'echo6-explicit-receipt-to-verify')
        verify(output, args.receipt)
    frozen(output)


if __name__ == '__main__':
    main()
