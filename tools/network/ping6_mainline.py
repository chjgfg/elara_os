"""Freeze and replay a private ping6 command plus all twenty Echo6-era boots.

Uninstalled target copies support pure source checks only. Formal stages require
sealed Echo6 evidence, its sole cache successor and reviewed production bytes.
"""
from __future__ import annotations
import argparse
import ast
from contextlib import contextmanager
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'AGENTS.md').is_file())
sys.path.append(str(ROOT / 'tools/network'))
import nss_edns_mainline as common
import echo6_rx_mainline as prior

SCHEMA = 'elara.ping6-command-mainline.v1'
ECHO6_COMMIT = '33f6c780db7e35cb81864600cfe891d3dafa857e'
EXECUTION_COMMIT = '45d372c608cc1ab199526581f3df7e4191e846ef'
EXECUTION_RECEIPT = (
    'docs/network-native-cache-profile-acceptance-2026-12-06.json')
EXECUTION_VERIFICATION = (
    'target/network-native-cache-profile-2026-12-06-r1/'
    'run-r3/verification.json')
EXECUTION_DELIVERY = (
    'target/network-native-cache-profile-2026-12-06-r1/'
    'run-r3/delivery.json')
EXECUTION_FILES = (
    EXECUTION_RECEIPT, 'docs/network-resume.md', 'docs/network.md',
    'tools/network/build_cache.py',
    'tools/network/build_cache_profile_acceptance.py',
    'tools/network/user_dns_records.py',
)
CACHE_SCHEMA = 'elara.native-cache-profile.v1'
CACHE_LIMITS = [
    'Only native_environment and user_dns_records dev/test environment paths',
    'Guest/release, direct rustc/Zig and existing artifact sizes are unchanged',
    'No new network capability, guest/public acceptance, cleanup or measured GiB saving',
    'No Windows network configuration changes or public connections',
]
RECEIPT = ROOT / 'docs/network-ping6-mainline-acceptance-2026-12-05.json'
MODULES = ('ping6_fixture', 'ping6_wire', 'ping6_guest',
           'ping6_candidate_checks', 'ping6_native', 'ping6_mainline')
GROUPS = (('ping6', 10), *prior.GROUPS)
SOURCE_FILES = (
    'src/user_runtime/baremetal/Cargo.toml',
    'src/user_runtime/baremetal/main.rs',
    'src/user_runtime/baremetal/external/mod.rs',
    'src/user_runtime/baremetal/external/ping6.rs',
    *(f'src/user_runtime/apps/net_ping6/{name}' for name in
      ('mod.c', 'address.c', 'address.h', 'native_tests.c')),
    *(f'tools/network/{name}.py' for name in MODULES),
)
LEDGERS = ('docs/network.md', 'docs/network-resume.md')
LIMITS = [
    'Private fixed-header unfragmented IPv6 literal /bin/ping6 -c 1 only',
    'Real static address DAD, NS/NA and initially granted Echo6 endpoint',
    'Ten new cold/warm boots; all twenty retained boots freshly rebuilt and run',
    'Allowed INTx/max and MSI-X/core2duo+rdseed, denied, timeout and bad payload',
    'Four real getent A baseline calls per boot, accounted outside Echo6',
    'Retain exact 1228 shared Rust identities, no_std3, strict C20/87 and SDK',
    'No automatic Echo Reply, public IPv6, fragments, extensions or hostname ping',
    'No full IPv6, SMP, multiqueue, DNSSEC, TLS or complete network claim',
    'No Windows network configuration changes or public acceptance',
]
require, read, save, ref, git = common.require, common.read, common.save, common.ref, common.git
_base_snapshot = common.snapshot
_scope_depth = 0
_scope_originals = None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def module(name):
    require(name in MODULES, 'ping6-known-driver-module')
    return importlib.import_module(name)


def integrated():
    require(Path(__file__).resolve() == ROOT / 'tools/network/ping6_mainline.py'
        and all((ROOT / f'tools/network/{name}.py').is_file() for name in MODULES),
        'ping6-complete-reviewed-production-installation-required')


def snapshot():
    """Capture all inherited sources and JSON; exclude only this own receipt."""
    entries = dict(_base_snapshot()['entries'])
    entries.pop(RECEIPT.relative_to(ROOT).as_posix(), None)
    for path in (common.RECEIPT, prior.RECEIPT, *(ROOT / name for name in LEDGERS)):
        entries[path.relative_to(ROOT).as_posix()] = digest(path.read_bytes())
    require(all(name in entries for name in SOURCE_FILES), 'ping6-complete-source-roster')
    entries = dict(sorted(entries.items()))
    return dict(entries=entries, files=len(entries), sha256=digest(
        json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()))


@contextmanager
def source_scope():
    """Bind inherited gates to one fuller closure, with safe same-binding reentry."""
    global _scope_depth, _scope_originals
    native = importlib.import_module('echo6_rx_native')
    # This is the explicit native adapter added for the Echo6 own-receipt fix.
    # Never guess another helper or weaken the generic NSS snapshot function.
    helper = 'command_snapshot'
    require(callable(getattr(native, helper, None)),
            'ping6-delivered-Echo6-explicit-source-snapshot-adapter')
    targets = ((common, 'snapshot'), (prior, 'snapshot'), (native, helper))
    if _scope_depth:
        require(all(getattr(owner, name) is snapshot for owner, name in targets),
                'ping6-source-scope-same-binding-reentry')
    else:
        _scope_originals = [(owner, name, getattr(owner, name)) for owner, name in targets]
        for owner, name in targets:
            setattr(owner, name, snapshot)
    _scope_depth += 1
    try:
        yield
    finally:
        _scope_depth -= 1
        if not _scope_depth:
            for owner, name, original in _scope_originals:
                setattr(owner, name, original)
            _scope_originals = None


def owned_output(path):
    return prior.owned_output(path)


def exact_ref(item):
    require(isinstance(item, dict) and set(item) == {'path', 'bytes', 'sha256'}
        and isinstance(item['path'], str) and not Path(item['path']).is_absolute()
        and '..' not in Path(item['path']).parts
        and ref(ROOT / item['path']) == item, 'ping6-existing-exact-owned-reference')
    return ROOT / item['path']


def execution_ref(item, expected):
    """Check one exact cache evidence path without rewriting old refs."""
    require(isinstance(item, dict)
        and set(item) == {'path', 'bytes', 'sha256'}
        and isinstance(item['path'], str)
        and '..' not in Path(item['path']).parts,
        'ping6-cache-reference-shape')
    path = Path(item['path'])
    path = path if path.is_absolute() else ROOT / path
    path = path.resolve(strict=True)
    expected_path = (ROOT / expected).resolve(strict=True)
    require(path == expected_path and path.is_file()
        and path.is_relative_to(ROOT.resolve()),
        'ping6-cache-exact-expected-owned-reference')
    actual = ref(path)
    require(all(actual[key] == item[key] for key in ('bytes', 'sha256')),
        'ping6-cache-reference-exact-bytes')
    return path


def execution_evidence(execution_delivery_path, echo6_commit, protected):
    """Read only the sealed evidence for the single delivered cache successor."""
    path = owned_output(execution_delivery_path)
    execution_ref(ref(path), EXECUTION_DELIVERY)
    delivery = read(path)
    require(delivery['schema'] == 'elara.native-cache-profile.delivery.v1'
        and delivery['status'] == 'merged_main_both_remotes_verified'
        and echo6_commit == ECHO6_COMMIT
        and delivery['baseline'] == ECHO6_COMMIT
        and delivery['commit'] == EXECUTION_COMMIT
        and delivery['remote_main_heads'] == dict(
            gitee=EXECUTION_COMMIT, github=EXECUTION_COMMIT),
        'ping6-exact-delivered-cache-successor')
    require(delivery['files'] == list(EXECUTION_FILES)
        and delivery['protected_shell'] == protected
        and len(protected) == 11
        and delivery['windows_network_configuration_changes'] == 0
        and delivery['deleted_paths'] == delivery['new_cache_roots'] == 0
        and delivery['network_module_complete'] is False,
        'ping6-cache-exact-six-files-and-original-scope')
    receipt_path = execution_ref(delivery['receipt'], EXECUTION_RECEIPT)
    verification_path = execution_ref(
        delivery['verification'], EXECUTION_VERIFICATION)
    require(delivery['receipt']['bytes'] == 11748
        and delivery['receipt']['sha256'] ==
        'b9c4cf495371157b3360aa4a681027c8c42bfdd1f2fd1290a706cef2d0b82e5a'
        and delivery['verification']['bytes'] == 736
        and delivery['verification']['sha256'] ==
        '836e42e1dda50b41ba1d22e8a86da42739b51865f277df0f89ddd53b4b084d2d',
        'ping6-cache-exact-delivered-receipt-and-independent-proof')
    receipt, verified = read(receipt_path), read(verification_path)
    execution_ref(verified['receipt'], EXECUTION_RECEIPT)
    require(receipt['schema'] == CACHE_SCHEMA
        and receipt['status'] == 'native_build_profile_passed'
        and receipt['limits'] == CACHE_LIMITS
        and verified['schema'] == CACHE_SCHEMA
        and verified['status'] == 'independent_build_profile_replay_passed'
        and verified['limits'] == CACHE_LIMITS
        and verified['fresh_builds'] == verified['fresh_guest_boots'] == 0
        and all(verified['receipt'][key] == delivery['receipt'][key]
            for key in ('bytes', 'sha256')),
        'ping6-cache-independent-replay-and-original-limits')
    sources = ('tools/network/build_cache.py',
        'tools/network/user_dns_records.py',
        'tools/network/nss_edns_mainline.py')
    require(len(receipt['sources']) == 3, 'ping6-cache-three-sealed-sources')
    for item, expected in zip(receipt['sources'], sources):
        execution_ref(item, expected)
    execution_ref(receipt['script'],
        'tools/network/build_cache_profile_acceptance.py')
    require(len(receipt['commands']) == 3
        and all(item['exit_code'] == 0 for item in receipt['commands']),
        'ping6-cache-three-recorded-successful-commands')
    return dict(commit=EXECUTION_COMMIT, echo6_commit=echo6_commit,
        execution_delivery=ref(path))


def pure_delivery_evidence(delivery_path, execution_delivery_path):
    """Read Echo6 plus cache evidence, without Git or executable launches."""
    delivery_path = owned_output(delivery_path)
    delivery = read(delivery_path)
    commit = delivery['commit']
    require(delivery['status'] == 'merged_main_both_remotes_verified'
        and re.fullmatch(r'[0-9a-f]{40}', commit) is not None
        and delivery['baseline'] == prior.BASE
        and set(delivery['remote_main_heads']) == {'gitee', 'github'}
        and set(delivery['remote_main_heads'].values()) == {commit},
        'ping6-real-completed-Echo6-dual-remote-delivery')
    sealed = delivery['sealed_inputs']
    require({'frozen', 'receipt', 'verification', 'acceptance', 'review'} <= set(sealed),
            'ping6-delivery-complete-sealed-inputs')
    for item in sealed.values():
        exact_ref(item)
    for item in delivery['commands']:
        exact_ref(item)
    receipt_path = exact_ref(sealed['receipt'])
    require(receipt_path.resolve() == prior.RECEIPT.resolve(), 'ping6-delivered-Echo6-receipt-path')
    receipt, frozen_prior, verified = (read(receipt_path), read(exact_ref(sealed['frozen'])),
                                     read(exact_ref(sealed['verification'])))
    identities = receipt['native']['rust']['identities']
    protected = receipt['protected_shell']
    require(receipt['schema'] == prior.SCHEMA and receipt['status'] == 'milestone_passed'
        and receipt['guest']['guest_boots'] == 20
        and len(identities) == len(set(identities)) == 1228
        and identities == sorted(identities)
        and frozen_prior['schema'] == prior.SCHEMA + '.freeze'
        and receipt['source'] == frozen_prior['source']
        and receipt['baseline'] == frozen_prior['baseline']
        and receipt['baseline']['commit'] == prior.BASE
        and delivery['source_sha256'] == receipt['source']['sha256']
        and delivery['protected_shell'] == frozen_prior['protected_shell'] == protected
        and len(protected) == 11,
        'ping6-delivered-Echo6-1228-identities-twenty-boots-and-source')
    require(verified['schema'] == prior.SCHEMA + '.verification'
        and verified['status'] == 'independent_replay_passed'
        and verified['source'] == receipt['source'] and verified['receipt'] == sealed['receipt']
        and len(verified['receipt_controls']) == 10
        and verified['fresh_boots'] == verified['fresh_native_commands'] == 0
        and verified['host_network_configuration_changes'] is False
        and verified['public_network_connections'] == 0
        and exact_ref(sealed['acceptance']).read_bytes() == receipt_path.read_bytes(),
        'ping6-delivered-Echo6-independent-replay-and-byte-roundtrip')
    execution = execution_evidence(execution_delivery_path, commit, protected)
    return dict(**execution,
        receipt=receipt_path.relative_to(ROOT).as_posix(),
        sha256=sealed['receipt']['sha256'], identities=identities), protected


def execution_git_guard(baseline):
    """Prove the unique cache parent, six-file delta and committed evidence."""
    commit, echo6 = baseline['commit'], baseline['echo6_commit']
    require(commit == EXECUTION_COMMIT and echo6 == ECHO6_COMMIT
        and git('rev-list', '--parents', '-n', '1', commit).decode().split()
            == [commit, echo6],
        'ping6-cache-unique-direct-Echo6-parent')
    changed = git('diff-tree', '--no-commit-id', '--name-only', '-r',
        commit).decode().splitlines()
    require(changed == list(EXECUTION_FILES),
        'ping6-cache-committed-exact-six-file-delta')
    receipt_path = ROOT / EXECUTION_RECEIPT
    require(git('show', commit + ':' + EXECUTION_RECEIPT)
        == receipt_path.read_bytes(),
        'ping6-cache-exact-actually-committed-receipt')
    receipt = read(receipt_path)
    for item in (*receipt['sources'], receipt['script']):
        path = Path(item['path'])
        name = path.relative_to(ROOT).as_posix()
        # Receipt refs seal working-tree bytes; Git owns CRLF/clean conversion.
        require(git('hash-object', '--path=' + name, str(path))
            == git('rev-parse', commit + ':' + name),
            'ping6-cache-committed-source-identity')


def committed_prior(delivery_path, execution_delivery_path):
    """Verify sealed evidence, exact Git successor and original Shell guards."""
    baseline, protected = pure_delivery_evidence(
        delivery_path, execution_delivery_path)
    execution_git_guard(baseline)
    receipt_path = ROOT / baseline['receipt']
    commit = baseline['echo6_commit']
    git('merge-base', '--is-ancestor', commit, 'HEAD')
    require(git('show', commit + ':' + baseline['receipt'])
            == receipt_path.read_bytes(), 'ping6-exact-actually-committed-Echo6-receipt')
    require(git('show', baseline['commit'] + ':' + baseline['receipt'])
        == receipt_path.read_bytes(), 'ping6-cache-preserves-Echo6-receipt')
    _, original_protected = prior.committed_prior()
    require(protected == original_protected, 'ping6-original-eleven-Shell-identities')
    prior.protected_guard(protected)
    return baseline, protected


def execution_approval(value, baseline):
    """Bind reviewed source bytes to both delivered identities."""
    require(value.get('baseline') == baseline['commit']
        and value.get('echo6_commit') == baseline['echo6_commit']
        and value.get('execution_delivery') == baseline['execution_delivery'],
        'ping6-formal-reviewed-execution-identity')


def installation(path, candidates, baseline):
    path = owned_output(path)
    value = read(path)
    execution_approval(value, baseline)
    rows = value['files']
    require(set(candidates) == set(SOURCE_FILES) | set(LEDGERS)
        and len(candidates) == len(set(candidates))
        and value['status'] == 'approved_for_formal_acceptance'
        and value['baseline'] == baseline['commit']
        and len(rows) == len(candidates) and {row['path'] for row in rows} == set(candidates),
        'ping6-exact-fourteen-sources-two-ledgers-reviewed-roster')
    for row in rows:
        require(row.get('reviewed') is True and ref(ROOT / row['path']) ==
                {key: row[key] for key in ('path', 'bytes', 'sha256')},
                'ping6-exact-reviewed-installed-source-bytes')
    return dict(reference=ref(path), files=rows)


def spec_preflight():
    guest = module('ping6_guest')
    retained = prior.spec_preflight()
    require(prior.GROUPS == (('echo6', 4), ('echo6-controls', 2), ('echo4', 10),
        ('udp6', 2), ('tcp6', 2)) and guest.GROUPS == (
        ('allowed', 'intx', 'max'), ('allowed', 'msix', 'core2duo,+rdseed'),
        ('no-echo6-grant', 'intx', 'max'), ('ND-ok-drop-Echo-Reply', 'intx', 'max'),
        ('valid-checksum-wrong-payload', 'intx', 'max')),
        'ping6-exact-ten-new-plus-twenty-retained-boot-roster')
    require(guest.retained_boot_contract()['total_same_source_boots'] == 30
        and retained['boots'] == 20 and retained['successful_boots'] == 16
        and retained['designated_failure_boots'] == 4,
        'ping6-original-twenty-boot-gates-retained')
    return dict(native=module('ping6_native').specs(), retained=retained,
        fixture_controls=guest.fixture_controls(),
        groups=[dict(group=name, boots=count) for name, count in GROUPS],
        resource_profile=prior.resource_profile(), retained_contract=guest.retained_boot_contract(),
        boots=30, new_boots=10, retained_boots=20,
        extra_compiled_guest_controls=guest.compiled_control_design(),
        extra_compiled_guest_controls_status='design_only_not_counted_as_executed')


def execution_gate(value, *, actual_execution=False):
    integrated()
    exact_ref(value['prior_delivery'])
    exact_ref(value['execution_delivery'])
    baseline, protected = committed_prior(
        ROOT / value['prior_delivery']['path'],
        ROOT / value['execution_delivery']['path'])
    require(value['schema'] == SCHEMA + '.freeze' and value['baseline'] == baseline
        and value['source'] == snapshot() and value['limits'] == LIMITS
        and value['protected_shell'] == protected
        and value['resource_profile'] == prior.resource_profile(),
        'ping6-exact-frozen-source-baseline-and-scope')
    require(value['spec_preflight'] == spec_preflight(), 'ping6-same-native-and-guest-specs')
    require(value['installation'] == installation(ROOT / value['installation']['reference']['path'],
        value['candidates']['files'], baseline), 'ping6-unchanged-approved-installation')
    require(len(value['remote_preflight']) == 2
        and all(row['head'] == baseline['commit'] for row in value['remote_preflight']),
        'ping6-delivered-dual-remote-preflight')
    for item in value['tools'].values():
        exact_ref(item)
    if actual_execution:
        require(git('rev-parse', 'HEAD').decode().strip() == baseline['commit']
            and git('rev-parse', 'refs/heads/main').decode().strip() == baseline['commit'],
            'ping6-actual-execution-on-delivered-cache-baseline')
    common.environment()


def freeze(output, candidates, approval, delivery, execution_delivery, remotes,
           zig, qemu):
    integrated()
    require(not output.exists(), 'ping6-fresh-formal-output')
    baseline, protected = committed_prior(delivery, execution_delivery)
    require(git('rev-parse', 'HEAD').decode().strip() == baseline['commit']
        and git('rev-parse', 'refs/heads/main').decode().strip() == baseline['commit'],
        'ping6-exact-cache-successor-actually-delivered')
    approved = installation(approval, candidates, baseline)
    specs, source = spec_preflight(), snapshot()
    import cli_edns_formal_candidate as delivered
    heads = delivered.remote_heads(baseline['commit'], remotes)
    tools = dict(zig=ref(zig), qemu=ref(qemu))
    output.mkdir(parents=True)
    changed = common.strict_candidates(output, baseline['commit'], candidates, protected)
    archive = output / 'frozen-sources.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as bundle:
        for name, expected in source['entries'].items():
            raw = (ROOT / name).read_bytes()
            require(digest(raw) == expected, 'ping6-source-stable-at-freeze')
            bundle.writestr(name, raw)
    value = dict(schema=SCHEMA + '.freeze', source=source, baseline=baseline,
        prior_delivery=ref(delivery),
        execution_delivery=ref(execution_delivery),
        protected_shell=protected, candidates=changed,
        installation=approved, spec_preflight=specs, remote_preflight=heads,
        limits=LIMITS, resource_profile=specs['resource_profile'], archive=ref(archive), tools=tools)
    save(output / 'frozen.json', value)
    frozen(output)
    print('PING6_FREEZE_OK files=' + str(source['files']) + ' source=' + source['sha256'], flush=True)


def frozen(output):
    value = read(output / 'frozen.json')
    execution_gate(value)
    require(value['archive'] == ref(output / 'frozen-sources.zip'),
            'ping6-current-batch-owned-source-archive')
    # The inherited index replay is generic except for this baseline constant.
    # Bind the actual completed delivery only for that replay, then restore it.
    previous = prior.BASE
    try:
        prior.BASE = value['baseline']['commit']
        prior.candidate_index_guard(value, output)
    finally:
        prior.BASE = previous
    exact_ref(value['archive'])
    exact_ref(value['candidates']['candidate_index'])
    with zipfile.ZipFile(ROOT / value['archive']['path']) as bundle:
        entries = value['source']['entries']
        require(bundle.namelist() == list(entries) and all(
            digest(bundle.read(name)) == expected and bundle.read(name) == (ROOT / name).read_bytes()
            for name, expected in entries.items()), 'ping6-full-source-ZIP-current-byte-roundtrip')
    return value


def guest_group(output, group, current):
    execution_gate(current, actual_execution=True)
    require(group in dict(GROUPS), 'ping6-known-guest-group')
    root = output / 'guest'
    root.mkdir(exist_ok=True)
    destination = root / group
    require(not destination.exists(), 'ping6-fresh-current-batch-guest-group')
    import build_cache
    options = dict(zig=ROOT / current['tools']['zig']['path'],
        qemu=ROOT / current['tools']['qemu']['path'], cache_root=build_cache.CACHE_ROOT)
    with source_scope():
        if group == 'ping6':
            module('ping6_guest').run(destination, **options)
        elif group == 'echo6':
            prior.module('echo6_rx_guest').run(destination, **options)
        elif group == 'echo6-controls':
            prior.module('echo6_rx_guest').run_controls(destination, **options)
        else:
            prior.module('echo6_rx_compat').run(destination, group, current['source'])
    frozen(output)


def guest_evidence(output, source):
    path = output / 'guest/ping6/guest.json'
    value = read(path)
    require(value['source'] == source and value['guest_boots'] == 10,
            'ping6-ten-current-batch-boots-exact-full-source')
    prior.stage_owned(value, path.parent, 'ping6')
    with source_scope():
        module('ping6_guest').validate(value)
        retained = prior.guest_evidence(output, source)
    require(retained['guest_boots'] == 20, 'ping6-all-original-twenty-boots-replayed')
    return dict(source=source, guest_boots=30, new_boots=10, retained_boots=20,
        ping6=ref(path), retained=retained, resource_profile=prior.resource_profile(),
        no_historical_receipt_or_binary_reuse=True)


def native_stage_owned(value, current, directory):
    """Scope fresh native products after frozen() checked the predecessor.

    Only the outer exact baseline.execution_delivery is historical identity
    metadata. Every other field still enters the original fresh-stage gate.
    """
    baseline = value.get('baseline')
    historical = baseline.get('execution_delivery') if isinstance(baseline, dict) else None
    require(value.get('schema') == 'elara.ping6-command-native.v1'
        and current.get('schema') == SCHEMA + '.freeze'
        and isinstance(baseline, dict) and baseline == current.get('baseline')
        and isinstance(historical, dict)
        and set(historical) == {'path', 'bytes', 'sha256'}
        and historical['path'] == EXECUTION_DELIVERY
        and historical == current.get('execution_delivery'),
        'ping6-native-exact-identity-metadata-before-fresh-closure')
    fresh = dict(value)
    identity = dict(baseline)
    identity.pop('execution_delivery')
    fresh['baseline'] = identity
    prior.stage_owned(fresh, directory, 'ping6-native')


def validate(value, output):
    current = frozen(output)
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed'
        and value['source'] == current['source'] and value['baseline'] == current['baseline']
        and value['protected_shell'] == current['protected_shell'] and value['limits'] == LIMITS
        and value['resource_profile'] == current['resource_profile'] == prior.resource_profile(),
        'ping6-formal-exact-source-baseline-and-scope')
    require(value['host_network_configuration_changes'] is False
        and value['public_network_connections'] == 0 and value['automatic_echo_reply'] is False
        and value['public_ipv6_verified'] is False,
        'ping6-formal-private-bounded-host-scope')
    require(value['native'] == read(output / 'native/native.json'),
            'ping6-exact-durable-native-stage-record')
    native_stage_owned(value['native'], current, output / 'native')
    module('ping6_native').audit(value['native'], current)
    require(value['guest'] == guest_evidence(output, current['source']),
            'ping6-formal-all-thirty-guest-gates')
    require(value['artifacts'] == prior.artifacts(output), 'ping6-formal-complete-artifact-manifest')


def receipt_controls(value, output):
    cases = (
        ('status', ('status',), 'native_development_passed', 'ping6-formal-exact-source-baseline-and-scope'),
        ('resource-memory', ('resource_profile', 'memory'), '20M', 'ping6-formal-exact-source-baseline-and-scope'),
        ('resource-node', ('resource_profile', 'numa_memory'), ['10M', '10752K'], 'ping6-formal-exact-source-baseline-and-scope'),
        ('source', ('source', 'sha256'), '0' * 64, 'ping6-formal-exact-source-baseline-and-scope'),
        ('baseline', ('baseline', 'commit'), '0' * 40, 'ping6-formal-exact-source-baseline-and-scope'),
        ('public', ('public_network_connections',), 1, 'ping6-formal-private-bounded-host-scope'),
        ('automatic-reply', ('automatic_echo_reply',), True, 'ping6-formal-private-bounded-host-scope'),
        ('native-ping6', ('native', 'ping6', 'cli_cases'), 52, 'ping6-exact-durable-native-stage-record'),
        ('native-retained', ('native', 'retained', 'rust', 'identities'), [], 'ping6-exact-durable-native-stage-record'),
        ('total-count', ('guest', 'guest_boots'), 10, 'ping6-formal-all-thirty-guest-gates'),
        ('new-count', ('guest', 'new_boots'), 9, 'ping6-formal-all-thirty-guest-gates'),
        ('retained-count', ('guest', 'retained_boots'), 0, 'ping6-formal-all-thirty-guest-gates'),
        ('retained', ('guest', 'retained'), {}, 'ping6-formal-all-thirty-guest-gates'),
        ('manifest', ('artifacts',), {}, 'ping6-formal-complete-artifact-manifest'),
    )
    rejected = []
    for name, path, replacement, gate in cases:
        changed = copy.deepcopy(value)
        node = changed
        for key in path[:-1]:
            node = node[key]
        require(node[path[-1]] != replacement, 'ping6-effective-receipt-control:' + name)
        node[path[-1]] = replacement
        try:
            validate(changed, output)
        except AssertionError as error:
            require(str(error) == gate, 'ping6-designated-receipt-rejection:' + name)
            rejected.append(dict(name=name, expected_gate=gate))
        else:
            raise AssertionError('ping6-accepted-altered-receipt:' + name)
    return rejected


def aggregate(output):
    current = frozen(output)
    require(not RECEIPT.exists() and not (output / 'acceptance.json').exists(),
            'ping6-no-overwrite-of-authoritative-receipt')
    value = dict(schema=SCHEMA, status='milestone_passed', source=current['source'],
        baseline=current['baseline'], protected_shell=current['protected_shell'], limits=LIMITS,
        resource_profile=current['resource_profile'], native=read(output / 'native/native.json'),
        guest=guest_evidence(output, current['source']), artifacts=prior.artifacts(output),
        aggregate_process=os.getpid(), host_network_configuration_changes=False,
        public_network_connections=0, automatic_echo_reply=False, public_ipv6_verified=False)
    validate(value, output)
    receipt_controls(value, output)
    save(output / 'acceptance.json', value)
    save(RECEIPT, value)
    require(RECEIPT.read_bytes() == (output / 'acceptance.json').read_bytes(),
            'ping6-authoritative-receipt-exact-byte-roundtrip')
    frozen(output)


def verify(output, receipt):
    require(Path(receipt).resolve(strict=True) == RECEIPT.resolve(strict=True),
            'ping6-only-new-authoritative-receipt')
    require(not (output / 'verification.json').exists(), 'ping6-fresh-independent-verification')
    value = read(receipt)
    require(type(value['aggregate_process']) is int and value['aggregate_process'] != os.getpid(),
            'ping6-independent-process-replay')
    validate(value, output)
    controls = receipt_controls(value, output)
    require(Path(receipt).read_bytes() == (output / 'acceptance.json').read_bytes(),
            'ping6-original-and-authoritative-receipt-bytes')
    save(output / 'verification.json', dict(schema=SCHEMA + '.verification',
        status='independent_replay_passed', source=value['source'], receipt=ref(receipt),
        receipt_controls=controls, fresh_boots=0, fresh_native_commands=0,
        host_network_configuration_changes=False, public_network_connections=0))


def check():
    for name in MODULES:
        path = Path(__file__).parent / (name + '.py')
        ast.parse(path.read_text('utf-8'), filename=str(path))
    return dict(schema=SCHEMA + '.source-check', status='syntax_only', modules=len(MODULES),
        required_sources=len(SOURCE_FILES), required_ledger_updates=len(LEDGERS),
        required_boots=30, executed_boots=0, compiled_programs=0, formal_acceptance=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=('check', 'freeze', 'native', 'guest', 'aggregate', 'verify'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--group', choices=tuple(dict(GROUPS)))
    parser.add_argument('--candidate', action='append', default=[])
    parser.add_argument('--approval', type=Path)
    parser.add_argument('--prior-delivery', type=Path)
    parser.add_argument('--execution-delivery', type=Path)
    parser.add_argument('--remote', action='append', default=[])
    parser.add_argument('--receipt', type=Path)
    platform = ROOT / 'target/platform-tools'
    parser.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    args = parser.parse_args()
    if args.stage == 'check':
        print(json.dumps(check(), ensure_ascii=False, indent=2), flush=True)
        return
    integrated()
    require(args.output is not None, 'ping6-explicit-formal-output')
    output = owned_output(args.output)
    if args.stage == 'freeze':
        require(args.approval is not None and args.prior_delivery is not None
            and args.execution_delivery is not None,
            'ping6-explicit-review-Echo6-and-execution-deliveries')
        freeze(output, args.candidate, args.approval, args.prior_delivery,
            args.execution_delivery, args.remote, args.zig.resolve(),
            args.qemu.resolve())
        return
    current = frozen(output)
    if args.stage == 'native':
        execution_gate(current, actual_execution=True)
        module('ping6_native').run(output / 'native', current)
    elif args.stage == 'guest':
        for group in ((args.group,) if args.group else tuple(dict(GROUPS))):
            guest_group(output, group, current)
    elif args.stage == 'aggregate':
        aggregate(output)
    else:
        require(args.receipt is not None, 'ping6-explicit-receipt-to-verify')
        verify(output, args.receipt)
    frozen(output)


if __name__ == '__main__':
    main()
