"""Fail-closed formal candidate for the next fixed CLI EDNS milestone.

The target copy permits inspect/check only. Freeze/native/guest/aggregate and
independent verify require prior reviewed production installation and a newly
delivered, committed NSS baseline; no future commit is embedded in this file.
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
import re
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools/network'))
import nss_edns_mainline as original

SCHEMA = 'elara.fixed-cli-edns-mainline.v1'
PRIOR = 'docs/network-nss-edns-seeded-mainline-acceptance-2026-12-05.json'
RECEIPT = ROOT / 'docs/network-cli-edns-mainline-acceptance-2026-12-05.json'
MODULES = ('cli_edns_coordinator_candidate', 'cli_edns_fixture_candidate',
           'cli_edns_wire_candidate', 'cli_edns_guest_candidate',
           'cli_edns_native_runner_candidate', 'cli_edns_formal_candidate')
LIMITS = [
    'Only fixed-selector public CLI EDNS UDP1232 DO0 in a private fixture',
    'Large UDP and legal no-OPT replies each use cold/same-disk-warm boots',
    'TC is explicitly refused under unchanged UDP-only grant; zero TCP53',
    'VFS mode0000 and actual entropy-capability denial each use a cold boot',
    ('No DHCP EDNS/publication, DNSSEC, HTTPS or physical '
     'entropy-strength claim'),
    'No public acceptance, Windows networking changes or full network claim',
]
require, read, save, ref, git = (original.require, original.read,
    original.save, original.ref, original.git)


def digest(raw):
    """Hash exact original bytes, never normalized text."""
    return hashlib.sha256(raw).hexdigest()


def integrated():
    """Prevent the target candidate from executing any formal stage."""
    require(Path(__file__).resolve() ==
            ROOT / 'tools/network/cli_edns_formal_candidate.py',
            'target-formal-candidate-cannot-freeze-build-boot-or-accept')
    require(all((ROOT / 'tools/network' / (name + '.py')).is_file()
                for name in MODULES + ('cli_edns_native_candidate',)),
            'complete-reviewed-production-runner-and-adapter-installation')


def modules():
    """Import sibling candidates without starting any compiler or socket."""
    return tuple(importlib.import_module(name) for name in MODULES)


def snapshot():
    """Keep complete original source closure and the committed NSS receipt."""
    entries = dict(original.snapshot()['entries'])
    entries.pop(RECEIPT.relative_to(ROOT).as_posix(), None)
    if (ROOT / PRIOR).is_file():
        entries[PRIOR] = digest((ROOT / PRIOR).read_bytes())
    entries = dict(sorted(entries.items()))
    return dict(entries=entries, files=len(entries), sha256=digest(
        json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()))


def owned_output(path):
    """Allow only a normal explicit target descendant, outside build cache."""
    import build_cache
    selected = Path(path).resolve()
    target = (ROOT / 'target').resolve()
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT)
    require(selected != target and selected.is_relative_to(target) and
            not selected.is_relative_to(cache) and
            not cache.is_relative_to(selected),
            'new-evidence-not-a-build-cache')
    return selected


def committed_prior(base):
    """Read actual accepted NSS identities and Shell hashes from Git."""
    require(re.fullmatch('[0-9a-f]{40}', base) is not None,
            'explicit-full-new-delivered-baseline')
    git('merge-base', '--is-ancestor', base, 'HEAD')
    raw = git('show', base + ':' + PRIOR)
    value = json.loads(raw)
    require(value['schema'] == original.SCHEMA and
            value['status'] == 'milestone_passed' and
            (ROOT / PRIOR).read_bytes() == raw and
            value['guest']['actual_guest_boots'] ==
            value['counts']['guest_boots'] == 4 and
            value['host_network_configuration_changes'] is False and
            value['public_network_connections'] == 0,
            'actual-committed-accepted-four-boot-NSS-prior')
    identities = value['native']['rust']['identities']
    protected = value['protected_shell']
    require(identities and len(identities) == len(set(identities)) and
            value['counts']['shared_rust'] == len(identities),
            'derive-Rust-census-from-new-committed-receipt')
    require(len(protected) == 11 and all(
            digest((ROOT / name).read_bytes()) == expected
            for name, expected in protected.items()),
            'preserve-eleven-other-session-Shell-inputs')
    return dict(commit=base, receipt=PRIOR, sha256=digest(raw),
                identities=identities), protected


def remote_heads(base, remotes):
    """Require both actual remote main refs to equal the delivered base."""
    require(len(remotes) == len(set(remotes)) == 2,
            'two-explicit-remote-names')
    rows = []
    for name in remotes:
        require(re.fullmatch('[A-Za-z0-9_.-]+', name) is not None,
                'literal-configured-remote-name')
        url = git('remote', 'get-url', name).decode().strip()
        result = git(
            'ls-remote', name, 'refs/heads/main').decode().splitlines()
        require(result == [base + '\trefs/heads/main'],
                'actual-ls-remote-main-equals-baseline:' + name)
        rows.append(dict(name=name, url=url, head=base,
            command=['git', 'ls-remote', name, 'refs/heads/main'],
            output=result))
    require(any(re.search(r'(?:@|//)gitee\.com[:/]', row['url'])
                for row in rows)
            and any(re.search(r'(?:@|//)github\.com[:/]', row['url'])
                    for row in rows), 'one-Gitee-and-one-GitHub-remote')
    return rows


def installation(path, base, prepared):
    """Bind separate preinstall working bytes and Git blobs to installation."""
    source = Path(path).resolve(strict=True)
    require(source.is_relative_to((ROOT / 'target').resolve()),
            'explicit-preinstallation-manifest-in-target')
    value = read(source)
    require(value['schema'] ==
            'elara.fixed-cli-edns.installation-manifest.v2' and
            value['status'] == 'candidate_inventory_not_installed_or_accepted'
            and value['base'] == base and
            value['preparation'] == prepared['reference'] and
            value['production_writes'] == value['Git_writes'] == 0,
            'actual-preinstallation-inventory-and-delivered-base')
    expected = set(prepared['value']['candidates']) | {
        'tools/network/' + name + '.py'
        for name in MODULES + ('cli_edns_native_candidate',
                              'user_dns_edns_resolver_acceptance')}
    rows = value['files']
    require(len(rows) == len(expected) == 13 and
            {row['destination'] for row in rows} == expected and
            value['python_mappings'] == 8 and
            value['C_or_header_mappings'] == 5,
            'complete-five-C-and-eight-Python-installation-roster')
    sources = {}
    for row in rows:
        name = row['destination']
        candidate = row['candidate']
        installed = ref(ROOT / name)
        require(ref(ROOT / candidate['path']) == candidate and
                installed['bytes'] == candidate['bytes'] and
                installed['sha256'] == candidate['sha256'],
                'exact-reviewed-and-installed-candidate-raw-bytes:' + name)
        sources[name] = candidate['sha256']
        if row['original_exists']:
            blob = git('show', base + ':' + name)
            require(row['original_exists'] is True and
                    row['tracked_working_matches_baseline'] is True and
                    row['original_working_raw']['path'] == name and
                    row['original_working_raw']['bytes'] > 0 and
                    re.fullmatch('[0-9a-f]{64}',
                        row['original_working_raw']['sha256']) is not None and
                    row['original_git_blob'] == dict(
                        bytes=len(blob), sha256=digest(blob)),
                    'separate-exact-original-working-and-Git-blob:' + name)
            if name in prepared['value']['candidates']:
                require(row['original_working_raw']['sha256'] ==
                        prepared['value']['install_precondition'][name],
                        'exact-original-C-preparation-precondition:' + name)
            else:
                require(name == 'tools/network/'
                        'user_dns_edns_resolver_acceptance.py',
                        'only-reviewed-existing-Python-control-repair')
        else:
            require(row['original_exists'] is False and
                    row['original_working_raw'] is None and
                    row['original_git_blob'] is None and
                    row['tracked_working_matches_baseline'] is False and
                    git('ls-tree', base, '--', name) == b'',
                    'new-Python-candidate-has-no-overwritten-original:' + name)
    require(value['candidate_roster_sha256'] == digest(json.dumps(
        sources, sort_keys=True, separators=(',', ':')).encode()),
        'exact-preinstallation-candidate-roster-digest')
    return dict(reference=ref(source), value=value)


def capacity_preflight(prepared):
    """Replay both compiled CLI images and the original DHCP metadata gate."""
    import build_cache
    import compiler_memory as cm
    import user_dns_pipeline_ring3_acceptance as elf
    require(isinstance(prepared.get('capacity_repair'), dict),
            'explicit-new-dual-CLI-capacity-proof')
    selected = prepared['capacity_repair']
    source = ROOT / selected['path']
    require(source.resolve().is_relative_to((ROOT / 'target').resolve())
            and ref(source) == selected,
            'exact-new-target-capacity-proof')
    value = read(source)
    require(value['production_writes'] == value['vm_boots'] == 0
            and value['all_dhcp_objects_recompiled'] is True
            and value['within_original_bounds'] is True
            and value['commands']
            and all(row['exit_code'] == 0 for row in value['commands']),
            'complete-strict-fixed-and-DHCP-build-before-freeze')
    require(value['compiler_memory'] ==
            ref(ROOT / 'tools/network/compiler_memory.py')
            and Path(value['cache_root']).resolve() ==
            build_cache.checked_cache(build_cache.CACHE_ROOT),
            'unchanged-compiler-memory-and-existing-shared-cache')
    for key, expected in (
            ('fixed_sources', cm.cli_sources(ROOT)),
            ('dhcp_sources', cm.dhcp_cli_sources(ROOT))):
        rows = value[key]
        require(set(rows) == {path.relative_to(ROOT).as_posix()
                             for path in expected},
                'complete-same-source-CLI-capacity-inputs:' + key)
        for name, item in rows.items():
            require(ref(ROOT / item['path']) == item
                    and digest((ROOT / name).read_bytes()) == item['sha256'],
                    'compiled-capacity-source-matches-installed-bytes:' + name)
    images = value['images']
    require(set(images) == {
            'net_cli_fixed', 'net_cli_dhcp_with_comments', 'net_cli_dhcp'}
            and all(ref(ROOT / item['path']) == item
                    for item in images.values()),
            'exact-fixed-and-both-DHCP-ELF-bytes')
    fixed, original_image, compact = (
        images[name] for name in (
            'net_cli_fixed', 'net_cli_dhcp_with_comments', 'net_cli_dhcp'))
    commands = [row['command'] for row in value['commands']]
    require(len(commands) == len(cm.dhcp_cli_sources(ROOT)) + 3,
            'all-fourteen-DHCP-compiles-and-three-original-links')
    zig = Path(commands[0][0])
    common = cm.flags(zig)
    compile_flags = [flag for flag in common if flag != '-shared'
                     and not str(flag).startswith('-Wl,')]
    compile_flags.append('-fomit-frame-pointer')
    users = (ROOT / compact['path']).parent
    expected_commands = []
    for index, source_path in enumerate(cm.dhcp_cli_sources(ROOT)):
        name = source_path.relative_to(ROOT).as_posix()
        actual = ROOT / value['dhcp_sources'][name]['path']
        flags = list(compile_flags)
        if 'net/dns_config/' in name:
            flags.extend(['-fno-inline-functions', '-finline-hint-functions'])
        expected_commands.append([*flags, '-c', actual, '-o',
            users / ('net-cli-dhcp-' + str(index) + '.o')])
    fixed_sources = [ROOT / value['fixed_sources'][path.relative_to(ROOT)
                     .as_posix()]['path'] for path in cm.cli_sources(ROOT)]
    expected_commands.extend([
        [*common, *fixed_sources, '-o', ROOT / fixed['path']],
        cm.dhcp_link_command(ROOT, users.parent, zig, comments=True),
        cm.dhcp_link_command(ROOT, users.parent, zig, comments=False)])
    require(commands == [list(map(str, row)) for row in expected_commands],
            'exact-original-compiler-flags-sources-and-DHCP-links')
    require(fixed == prepared['build']['artifact']
            and fixed['bytes'] <= 16384
            and original_image['bytes'] > 16384 >= compact['bytes'],
            'both-CLI-images-fit-unchanged-16KiB-and-original-exceeds-it')
    comparison = cm.comment_metadata_compare(
        (ROOT / original_image['path']).read_bytes(),
        (ROOT / compact['path']).read_bytes())
    require(value['comment_metadata'] == dict(
            passed=True, comparison=comparison),
            'exact-original-DHCP-comment-metadata-comparison')
    audits = {name: elf.elf_audit((ROOT / item['path']).read_bytes())
              for name, item in images.items()
              if name != 'net_cli_dhcp_with_comments'}
    return dict(reference=ref(source), images=images,
                comment_metadata=comparison, elf_audits=audits)


def preparation(path, base, installation_path):
    """Reject oversized, stale or uninstalled source before formal freeze."""
    source = Path(path).resolve(strict=True)
    require(source.is_relative_to((ROOT / 'target').resolve()),
            'explicit-target-preparation-evidence')
    value = read(source)
    require(value['status'] == 'candidate_not_accepted' and
            value['production_writes'] == value['fresh_boots'] == 0 and
            value['qemu_started'] is False and
            value['production_unchanged'] is True,
            'preparation-is-not-acceptance-and-original-source-was-preserved')
    capacity = capacity_preflight(value)
    build = value['build']
    image = ROOT / build['artifact']['path']
    require(ref(image) == build['artifact'] and build['exit_code'] == 0 and
            build['within_original_limit'] is True and
            build['elf_limit'] == 16384 and image.stat().st_size <= 16384,
            'candidate-must-fit-original-16KiB-before-freeze')
    import user_dns_pipeline_ring3_acceptance as elf
    require(build['elf_audit'] == elf.elf_audit(image.read_bytes()),
            'actual-candidate-ELF-WX-audit')
    require(set(value['candidates']) == set(value['install_precondition']),
            'exact-candidate-and-original-install-roster')
    for name, candidate in value['candidates'].items():
        path = ROOT / candidate['path']
        require(ref(path) == candidate and
                digest((ROOT / name).read_bytes()) == candidate['sha256'],
                'installed-same-source-on-actual-delivered-baseline:' + name)
    contract = value['source_contract']
    require(contract['default_edns_udp_payload'] == 1232 and
            contract['default_do'] == 0 and
            contract['fallback'] == 'EL_NET_DNS_UDP_ONLY' and
            contract['permission_grant_changes'] ==
            contract['dhcp_source_changes'] == 0,
            'bounded-fixed-CLI-no-new-permission-or-DHCP-change')
    proof = dict(reference=ref(source), value=value,
                 capacity_preflight=capacity)
    proof['installation'] = installation(installation_path, base, proof)
    return proof


def native_module():
    """Load only independent native orchestration."""
    return importlib.import_module('cli_edns_native_runner_candidate')


def guest_module():
    """Load only the independent new six-boot guest matrix."""
    return importlib.import_module('cli_edns_guest_candidate')


def spec_preflight():
    """Generate every same-source suite/control before creating evidence."""
    nss_suites, nss_controls = original.suite_specs(), original.control_specs()
    cli_suites, cli_controls = native_module().specs()
    require((len(nss_suites), len(nss_controls),
             len(cli_suites), len(cli_controls)) == (4, 45, 16, 42),
            'complete-four-45-and-sixteen-42-source-spec-preflight')
    suite_rows, control_rows = [], []
    for family, suites in (('nss', nss_suites), ('cli', cli_suites)):
        for row in suites:
            name, source, marker = row[:3]
            require(source and (marker or (family == 'cli' and
                    name == 'entropy-sdk' and marker == '')),
                    'original-suite-source-and-exact-marker-contract:' + name)
            suite_rows.append(dict(family=family, name=name,
                source_sha256=digest(source.encode()), marker=marker))
    for family, controls in (('nss', nss_controls), ('cli', cli_controls)):
        for case, source in controls:
            guard = ((case.get('guard_regex') or case['guard'])
                     if family == 'nss' else
                     native_module().historical.control_marker(case))
            require(source and guard,
                    'nonempty-designated-control-spec:' + case['name'])
            control_rows.append(dict(family=family, name=case['name'],
                source_sha256=digest(source.encode()), guard=guard))
    require(len({(r['family'], r['name']) for r in suite_rows}) == 20 and
            len({(r['family'], r['name']) for r in control_rows}) == 87,
            'unique-complete-suite-and-control-spec-identities')
    return dict(status='source_specs_generated_not_executed',
        suites=suite_rows, controls=control_rows,
        nss_suites=4, nss_controls=45, cli_suites=16, cli_controls=42,
        fresh_boots=0, fresh_native_commands=0)


def execution_gate(value, *, actual_execution=False):
    """All actual execution requires installed, same-source frozen inputs."""
    integrated()
    require(value['schema'] == SCHEMA + '.freeze' and
            value['source'] == snapshot() and value['limits'] == LIMITS,
            'exact-new-frozen-source-and-bounded-scope')
    require(value['spec_preflight'] == spec_preflight(),
            'same-complete-generated-suite-and-control-spec-preflight')
    baseline, protected = committed_prior(value['baseline']['commit'])
    require(value['baseline'] == baseline and
            value['protected_shell'] == protected,
            'same-delivered-baseline-and-protected-Shell')
    if actual_execution:
        require(git('rev-parse', 'HEAD').decode().strip() ==
                baseline['commit'] and
                git('rev-parse', 'refs/heads/main').decode().strip() ==
                baseline['commit'],
                'same-delivered-HEAD-and-main-during-actual-execution')
    prep = value['preparation']
    require(prep == preparation(
        ROOT / prep['reference']['path'], baseline['commit'],
        ROOT / prep['installation']['reference']['path']),
            'same-reviewed-installation-and-capacity-proof')
    require(len(value['remote_preflight']) == 2 and all(
            row['head'] == baseline['commit'] for row in
            value['remote_preflight']),
            'dual-remote-delivery-preflight-record')
    for item in value['tools'].values():
        require(ref(ROOT / item['path']) == item, 'same-compiler-and-VM-bytes')
    original.environment()


def freeze(output, base, candidates, prep, install, remotes, zig, qemu):
    """Freeze exact reviewed source only after the preceding batch delivers."""
    integrated()
    require(not output.exists(), 'fresh-independent-formal-root')
    baseline, protected = committed_prior(base)
    require(git('rev-parse', 'HEAD').decode().strip() == base and
            git('rev-parse', 'refs/heads/main').decode().strip() == base,
            'preceding-batch-actually-merged-before-next-freeze')
    heads = remote_heads(base, remotes)
    proof = preparation(prep, base, install)
    preflight = spec_preflight()
    require(len(guest_module().MATRIX) == 6, 'new-six-boot-contract')
    source = snapshot()
    output.mkdir(parents=True)
    changed = original.strict_candidates(output, base, candidates, protected)
    archive = output / 'frozen-sources.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as bundle:
        for name, expected in source['entries'].items():
            raw = (ROOT / name).read_bytes()
            require(digest(raw) == expected, 'source-stable-during-new-freeze')
            bundle.writestr(name, raw)
    value = dict(schema=SCHEMA + '.freeze', source=source, baseline=baseline,
        protected_shell=protected, candidates=changed, preparation=proof,
        spec_preflight=preflight,
        remote_preflight=heads, limits=LIMITS, archive=ref(archive),
        tools=dict(zig=ref(zig), qemu=ref(qemu)))
    save(output / 'frozen.json', value)
    frozen(output)


def frozen(output):
    """Replay the immutable source ZIP and all pre-execution guards."""
    integrated()
    value = read(output / 'frozen.json')
    execution_gate(value)
    for item in (value['archive'], value['candidates']['candidate_index']):
        require(ref(ROOT / item['path']) == item, 'unchanged-freeze-product')
    with zipfile.ZipFile(ROOT / value['archive']['path']) as bundle:
        entries = value['source']['entries']
        require(bundle.namelist() == list(entries) and
                all(digest(bundle.read(name)) == expected
                    for name, expected in entries.items()),
                'complete-original-byte-ZIP-roundtrip')
    return value


def artifacts(output):
    """Manifest every stage byte, excluding only the two final receipts."""
    return {p.relative_to(ROOT).as_posix():
            dict(bytes=p.stat().st_size, sha256=digest(p.read_bytes()))
            for p in sorted(original.files_below(output)) if
            p.parent != output or p.name not in
            {'acceptance.json', 'verification.json'}}


def validate(value, output):
    """Independently replay all fresh native and six actual guest boots."""
    current = frozen(output)
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed'
            and value['source'] == current['source'] and
            value['baseline'] == current['baseline'] and
            value['protected_shell'] == current['protected_shell'] and
            value['limits'] == LIMITS,
            'formal-exact-source-baseline-and-scope')
    require(value['host_network_configuration_changes'] is False and
            value['public_network_connections'] == 0 and
            value['tls_verified'] is False and
            value['dnssec_validated'] is False, 'formal-private-host-boundary')
    native_module().audit(value['native'], current)
    guest = value['guest']
    require(guest['integration_base'] == current['baseline']['commit'],
            'fresh-guest-bound-to-new-delivered-baseline')
    guest_module().validate(guest, current['source'])
    import cli_vfs_denied_mainline as original_ownership
    original_ownership.stage_owned(
        value['native'], output / 'native', 'native')
    original_ownership.stage_owned(guest, output / 'guest', 'guest')
    require(value['artifacts'] == artifacts(output),
            'complete-new-stage-artifact-manifest')


def receipt_controls(value, output):
    """Reject effective profile/source/native/raw/kernel/disk mutations."""
    cases = (
        ('source', ('source', 'sha256'), '0' * 64),
        ('status', ('status',), 'native_development_passed'),
        ('host', ('public_network_connections',), 1),
        ('baseline', ('baseline', 'commit'), '0' * 40),
        ('native-source', ('native', 'source', 'sha256'), '0' * 64),
        ('missing-native-suite', ('native', 'cli_suites'), []),
        ('missing-native-control', ('native', 'cli_controls'), []),
        ('missing-no-std', ('native', 'rust', 'no_std'), []),
        ('missing-Rust-identity', ('native', 'rust', 'identities'), []),
        ('guest-source', ('guest', 'source', 'sha256'), '0' * 64),
        ('guest-count', ('guest', 'guest_boots'), 4),
        ('guest-profiles', ('guest', 'groups'), []),
        ('wire', ('guest', 'groups', 0, 'boots', 0, 'wire'), {}),
        ('pipeline', ('guest', 'groups', 0, 'boots', 0, 'pipeline'), {}),
        ('raw-controls',
            ('guest', 'groups', 0, 'boots', 0, 'raw_controls'), []),
        ('kernel-controls',
            ('guest', 'groups', 0, 'boots', 0, 'kernel_controls'), []),
        ('disk-chain', ('guest', 'groups', 0, 'boots', 0,
                        'disk_after', 'sha256'), '0' * 64),
        ('fixture-proof',
            ('guest', 'groups', 0, 'boots', 0, 'fixture_complete'), {}),
        ('capacity',
            ('guest', 'groups', 0, 'volume', 'archive_capacity'), {}),
        ('manifest', ('artifacts',), {}),
    )
    gates = {
        'source': 'formal-exact-source-baseline-and-scope',
        'status': 'formal-exact-source-baseline-and-scope',
        'baseline': 'formal-exact-source-baseline-and-scope',
        'host': 'formal-private-host-boundary',
        'native-source': 'native-fresh-source-and-delivered-baseline',
        'missing-native-suite':
            'every-retained-and-new-CLI-program-and-control',
        'missing-native-control':
            'every-retained-and-new-CLI-program-and-control',
        'missing-no-std': 'three-original-no-std-builds',
        'missing-Rust-identity': 'exact-retained-fresh-Rust-census',
        'guest-source': 'complete-frozen-six-boot-evidence',
        'guest-count': 'complete-frozen-six-boot-evidence',
        'guest-profiles': 'exact-independent-six-boot-profile-matrix',
        'wire': 'independent-complete-wire-and-pipeline-replay',
        'pipeline': 'independent-complete-wire-and-pipeline-replay',
        'raw-controls': 'original-raw-kernel-and-memory-counterexamples',
        'kernel-controls': 'original-raw-kernel-and-memory-counterexamples',
        'disk-chain': 'actual-disk-chain',
        'fixture-proof':
            'complete-fixture-sequence-not-acceptance-by-itself',
        'capacity': 'exact immutable archive and original capacity',
        'manifest': 'complete-new-stage-artifact-manifest',
    }
    require(set(gates) == {name for name, _, _ in cases},
            'every-receipt-mutation-has-one-designated-gate')
    rejected = []
    for name, path, replacement in cases:
        changed = copy.deepcopy(value)
        node = changed
        for key in path[:-1]:
            node = node[key]
        require(node[path[-1]] != replacement,
                'effective-new-receipt-counterexample:' + name)
        node[path[-1]] = replacement
        try:
            validate(changed, output)
        except AssertionError as error:
            require(str(error) == gates[name],
                    'unrelated-new-receipt-rejection:' + name)
            rejected.append(dict(name=name, expected_gate=gates[name]))
        else:
            raise AssertionError('accepted-altered-new-CLI-receipt:' + name)
    return rejected


def aggregate(output):
    """Write the authoritative receipt only after complete replay passes."""
    integrated()
    require(not RECEIPT.exists() and
            not (output / 'acceptance.json').exists(),
            'no-overwrite-of-existing-authoritative-acceptance')
    current = frozen(output)
    value = dict(schema=SCHEMA, status='milestone_passed',
        source=current['source'], baseline=current['baseline'],
        protected_shell=current['protected_shell'], limits=LIMITS,
        native=read(output / 'native/native.json'),
        guest=read(output / 'guest/guest.json'),
        aggregate_process=os.getpid(),
        host_network_configuration_changes=False, public_network_connections=0,
        tls_verified=False, dnssec_validated=False,
        artifacts=artifacts(output))
    validate(value, output)
    receipt_controls(value, output)
    save(output / 'acceptance.json', value)
    save(RECEIPT, value)
    require(RECEIPT.read_bytes() == (output / 'acceptance.json').read_bytes(),
            'authoritative-receipt-byte-roundtrip')


def verify(output, receipt):
    """Replay in a separate process with zero new builds or VM boots."""
    integrated()
    require(Path(receipt).resolve(strict=True) == RECEIPT.resolve(strict=True),
            'only-new-authoritative-receipt')
    value = read(receipt)
    require(type(value['aggregate_process']) is int and
            value['aggregate_process'] != os.getpid(),
            'independent-process-replay-required')
    validate(value, output)
    controls = receipt_controls(value, output)
    require(Path(receipt).read_bytes() ==
            (output / 'acceptance.json').read_bytes(),
            'same-authoritative-and-original-receipt-bytes')
    save(output / 'verification.json', dict(
        schema=SCHEMA + '.verification', status='independent_replay_passed',
        source=value['source'], receipt=ref(receipt),
        receipt_controls=controls, fresh_boots=0, fresh_native_commands=0,
        host_network_configuration_changes=False,
        public_network_connections=0))


def check():
    """Check candidate syntax and immutable historical API contracts only."""
    files = [(Path(__file__).resolve() if name == Path(__file__).stem else
              ROOT / 'tools/network' / (name + '.py')) for name in MODULES]
    for path in files:
        raw = path.read_bytes()
        compile(raw, str(path), 'exec')
        ast.parse(raw)
    coordinator, fixture, wire, guest, native, _ = modules()
    require(coordinator.SOURCE.count('command("TC"') == 1 and
            len(guest.MATRIX) == 6 and tuple(fixture.PROFILES) ==
            tuple(wire.PROFILES), 'independent-new-matrix-and-TC-child')
    require(len(native.CLI_SUITES) == 14 and len(native.CLI_CONTROLS) == 34,
            'retained-native-suite-and-control-rosters')
    preflight = spec_preflight()
    try:
        integrated()
    except AssertionError:
        blocked = True
    else:
        blocked = False
    return dict(status='formal_candidate_contracts_passed_not_acceptance',
        candidate_files=[dict(path=p.relative_to(ROOT).as_posix(),
            bytes=p.stat().st_size, sha256=digest(p.read_bytes()))
            for p in files],
        proposed_boots=6, target_execution_blocked=blocked,
        spec_preflight=preflight,
        fresh_boots=0, fresh_native_commands=0, production_writes=0,
        windows_network_configuration_changes=0, public_connections=0)


def main():
    """Keep target preparation and authorized formal execution distinct."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=(
        'inspect', 'check', 'freeze', 'native',
        'guest', 'aggregate', 'verify'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--base')
    parser.add_argument('--preparation', type=Path)
    parser.add_argument('--installation-manifest', type=Path)
    parser.add_argument('--candidate', action='append', default=[])
    parser.add_argument('--remote', action='append', default=[])
    parser.add_argument('--receipt', type=Path)
    platform = ROOT / 'target/platform-tools'
    parser.add_argument('--zig', type=Path,
        default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path,
        default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    args = parser.parse_args()
    if args.stage in ('inspect', 'check'):
        print(json.dumps(check(), ensure_ascii=False), flush=True)
        return
    integrated()
    require(args.output is not None, 'explicit-new-evidence-output')
    output = owned_output(args.output)
    if args.stage == 'freeze':
        require(args.base is not None and args.preparation is not None and
                args.installation_manifest is not None,
                'explicit-delivered-baseline-capacity-and-installation-proof')
        freeze(output, args.base, args.candidate, args.preparation,
               args.installation_manifest, args.remote,
               args.zig.resolve(), args.qemu.resolve())
        return
    current = frozen(output)
    if args.stage == 'native':
        native_module().run(output / 'native', current)
    elif args.stage == 'guest':
        import build_cache
        guest_module().run(output / 'guest', frozen=current,
            zig=ROOT / current['tools']['zig']['path'],
            qemu=ROOT / current['tools']['qemu']['path'],
            cache_root=build_cache.CACHE_ROOT)
    elif args.stage == 'aggregate':
        aggregate(output)
    else:
        require(args.receipt is not None,
                'explicit-authoritative-replay-input')
        verify(output, args.receipt)
    frozen(output)


if __name__ == '__main__':
    main()
