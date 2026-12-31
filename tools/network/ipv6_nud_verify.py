"""Independent original-byte replay, business-source attribution and safe roundtrip."""
from pathlib import Path, PurePosixPath
import argparse
import copy
import hashlib
import io
import json
import re
import sys
import tarfile
import zlib
sys.dont_write_bytecode = True
import ipv6_nud_formal as contract
import ipv6_nud_controls as controls
import ipv6_nud_guest as guest
import ipv6_nud_wire as wire
import ipv6_nud_volume as volume
import default_boot_verify as defaults
import manual_config_foundation_verify as foundation
import manual_config_default_smoke as release

ROOT = contract.ROOT


def require(value, gate):
    if not value: raise AssertionError(gate)


def sha(data): return hashlib.sha256(data).hexdigest()
def text(data): return data.decode('utf-8').replace('\r\n', '\n')


def safe_members(data):
    result = {}; total = 0; folded = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for item in archive:
            name = PurePosixPath(item.name)
            require(item.isfile() and not item.issym() and not item.islnk() and
                    not name.is_absolute() and '..' not in name.parts and
                    str(name) == item.name and not any(c in item.name for c in (':', '\\', '\0')) and
                    item.name.casefold() not in folded and 0 <= item.size <= 64*1024*1024, 'safe bounded archive member')
            folded.add(item.name.casefold()); total += item.size
            require(len(folded) <= 10000 and total <= 512*1024*1024, 'safe bounded archive total')
            result[item.name] = archive.extractfile(item).read()
            require(len(result[item.name]) == item.size, 'complete archive member')
    return result


class Evidence:
    def __init__(self, blobs, original, overrides=None):
        self.blobs, self.folder = blobs, original
        self.files = json.loads(blobs['evidence-members.json'])
        self.frozen = safe_members(blobs['frozen-inputs.tar.gz'])
        self.overrides = overrides or {}

    def read(self, name):
        return self.frozen[name[7:]] if name.startswith('frozen/') else self.blobs[name]

    def load(self, name):
        return copy.deepcopy(self.overrides[name]) if name in self.overrides else json.loads(self.read(name))


def runtime_source(e, prefix, original, *, mutation=None, worker=None):
    module = 'user_runtime' if mutation and mutation[0].startswith('user_runtime/') else 'network_runtime'
    root = 'src/'+module+'/'
    relative = {n.removeprefix(root): d for n, d in e.frozen.items() if n.startswith(root) and n.endswith('.rs')}
    if module == 'user_runtime':
        for name, data in relative.items():
            for ref in re.findall(rb'#\[path = "(\.\./[^"]+)"\]', data):
                resolved = ((ROOT/root/name).parent/ref.decode()).resolve()
                require(resolved.relative_to(ROOT).as_posix() in e.frozen, 'frozen external user module')
                data = data.replace(b'#[path = "'+ref+b'"]', b'#[path = '+json.dumps(resolved.as_posix()).encode()+b']')
            relative[name] = data
    require(relative, 'complete Runtime overlay originals')
    if mutation:
        file, old, new = mutation; key = file.removeprefix(module+'/')
        value = text(relative[key]); require(value.count(old) == 1, 'unique Runtime mutation')
        relative[key] = value.replace(old, new, 1).encode()
    if worker:
        template = text(e.frozen['tools/network/ipv6_nud_worker_harness.rs'])
        relative['tests.rs'] = (text(relative['tests.rs'])+'\n#[cfg(test)] mod worker_profile {\n'+
            template.replace('__WORKER_SOURCE__', worker.as_posix())+'\n}\n').encode()
    base = prefix+'/'+module+'/'
    actual = {n.removeprefix(base): d for n, d in e.blobs.items() if n.startswith(base) and n.endswith('.rs')}
    require(actual == relative, 'exact original Runtime overlay except named mutation')
    harness = text(e.frozen['src/network_runtime/harness.rs'])
    def rewrite(match):
        selected = 'mod.rs' if module == 'network_runtime' else '../user_runtime/mod.rs'
        p = original/module/'mod.rs' if match[1] == selected else (ROOT/'src/network_runtime'/match[1]).resolve()
        return '#[path = '+json.dumps(p.as_posix())+']'
    return re.sub(r'#\[path = "([^"]+)"\]', rewrite, harness)


def business(e, roster=controls.CASES):
    state = e.load('controls/controls.json')
    require(state['status'] == 'business_controls_passed' and state['guest'] is False and
            state['host_stack_bytes'] == 16777216, 'actual original host controls')
    require(state['sources'] == {n: sha(d) for n, d in e.frozen.items() if n.startswith('src/') and n.endswith('.rs')},
            'all controls use frozen original sources')
    require(len(state['controls']) == len(roster), 'complete business control roster')
    network = {n.removeprefix('src/network/'): text(d) for n, d in e.frozen.items()
               if n.startswith('src/network/') and n.endswith('.rs')}
    for row, case in zip(state['controls'], roster):
        name, file, old, new, guard = case
        require([row[k] for k in ('name', 'file', 'old', 'new', 'guard')] == list(case), 'exact business control identity')
        value = text(e.frozen['src/'+file]); require(value.count(old) == 1, 'unique business mutation')
        prefix = 'controls/'+name
        if file.startswith('network/'):
            changed = dict(network); changed[file.removeprefix('network/')] = value.replace(old, new, 1)
            expected = controls.core.inline_source(changed)
        else:
            expected = runtime_source(e, prefix, e.folder/prefix, mutation=(file, old, new))
        require(e.read(prefix+'/root.rs') == expected.encode() and sha(expected.encode()) == row['source_sha256'],
                'actual compiler input is exact named mechanism mutation')
        require(row['build']['exit'] == 0 and '-D' in row['build']['command'] and 'warnings' in row['build']['command'] and
                '--test' in row['build']['command'] and '-' in row['build']['command'], 'compile success is required before business failure')
        require(row['test']['exit'] == 101 and guard in row['test']['command'] and '--exact' in row['test']['command'] and
                '0 passed; 1 failed' in row['test']['output'] and 'test '+guard+' ... FAILED' in row['test']['output'],
                'named business test, not compile failure or timeout')
    original = text(e.frozen['src/user_runtime/baremetal/external/nud/mod.rs'])
    old, new = '        self.enabled\n    }', '        true\n    }'
    require(original.count(old) == 1, 'unique worker return gate')
    for name, code, worker_text in [('worker-original', 0, original), ('worker-no-return-gate', 101, original.replace(old, new, 1))]:
        row = state[name]; prefix = 'controls/'+name
        require(e.read(prefix+'/worker.rs') == worker_text.encode() and row['worker_sha256'] == sha(worker_text.encode()),
                'actual imported original worker or exact return mutation')
        expected = runtime_source(e, prefix, e.folder/prefix, worker=e.folder/prefix/'worker.rs')
        require(e.read(prefix+'/root.rs') == expected.encode() and row['source_sha256'] == sha(expected.encode()), 'actual worker compiler input')
        require(row['build']['exit'] == 0 and '-D' in row['build']['command'] and 'warnings' in row['build']['command'] and
                row['test']['exit'] == code and row['guard'] in row['test']['command'] and '--exact' in row['test']['command'] and
                ('1 passed; 0 failed' if not code else '0 passed; 1 failed') in row['test']['output'], 'worker host business result')
        if code: require('NUD_WORKER_NO_FALLBACK' in row['test']['output'], 'worker no-fallback necessity')
    return len(roster)+1


def query_sdk(e):
    sdk = e.load('sdk/config-acceptance.json')
    elf = e.read('sdk/ip.elf')
    require(0 < len(elf) <= 16384 and sha(elf) == sdk['elf']['sha256'] and
            sdk['freestanding_build']['exit'] == sdk['native_build']['exit'] == sdk['native']['exit'] == 0 and
            'NET_CONFIG_NATIVE_OK checks=565 ' in sdk['native']['output'] and
            'NET_CONFIG6_NATIVE_OK checks=356 ' in sdk['native']['output'], 'static and IPv6 native SDK checks')
    require(all(sha(e.frozen[n]) == h for n,h in sdk['sources'].items()) and
            {'src/user_runtime/sdk/net/config/mod.c', 'src/user_runtime/apps/net_config/mod.c',
             'src/user_runtime/apps/net_config/native_tests.c'} <= set(sdk['sources']), 'frozen SDK and command')
    for group, gates in [('native_controls', {'query-op':'only actual query syscall is permitted',
                                             'snapshot-validation':'malformed kernel bytes are not rendered'}),
                         ('native6_controls', {'status6-op':'only IPv6 status syscall is permitted',
                                              'status6-validation':'invalid status never rendered'})]:
        require([row['name'] for row in sdk[group]] == list(gates), 'exact SDK controls')
        for row in sdk[group]:
            require(row['build']['exit'] == 0 and '-Werror' in row['build']['command'] and
                    row['failed']['exit'] == 1 and 'NET_CONFIG_NATIVE_FAIL '+gates[row['name']] in row['failed']['output'],
                    'compiled SDK business rejection')


def lifecycle(e, *, learning=False, router=False, slaac=False, prefix=False, query6=False):
    require(sum((learning, router, slaac, query6)) <= 1, 'one lifecycle per replay')
    require(not prefix or slaac, 'prefix requires SLAAC')
    if query6:
        import ipv6_query_wire as replay
        root, modes = 'query6/', {'prefix'}
        feature, expected_refusals = 'network-ipv6-query-probe', 36
    elif slaac:
        import ipv6_slaac_wire as replay
        root, modes = 'slaac/', {'acquire', 'reacquire', 'duplicate'}
        feature, expected_refusals = 'network-ipv6-slaac-probe', 40
        if prefix:
            modes.add('prefix')
            expected_refusals += 19
    elif router:
        import ipv6_rs_wire as replay
        root, modes = 'router/', {'first', 'zero', 'expire', 'loss'}
        feature, expected_refusals = 'network-ipv6-rs-probe', 37
    elif learning:
        import ipv6_nd_learning_wire as replay
        root, modes = 'learning/', {'ra', 'ns', 'bare'}
        feature, expected_refusals = 'network-ipv6-nd-learning-probe', 23
    else:
        root, modes, replay = 'guest/', {'confirm', 'fail'}, wire
        feature, expected_refusals = 'network-ipv6-nud-probe', 19
    state = e.load(root+'development.json')
    require(state['status'] == 'development_lifecycle_passed' and not state['formal'] and
            set(state['boots']) == modes, 'complete actual boot subset')
    source = safe_members(e.read(root+'frozen-sources.tar.gz'))
    require({n: sha(d) for n, d in source.items()} == state['sources'] and
            all(e.frozen[n] == d for n, d in source.items()), 'exact guest and matrix frozen inputs')
    image = e.load(root+'image/kernel-build.json'); kernel = e.read(root+'image/kernel.bin')
    require(image['features'] == [feature] and image['source'] == state['sources'] and
            image['build']['exit_code'] == image['clippy']['exit_code'] == 0 and sha(kernel) == image['artifact']['sha256'],
            'actual strict NUD kernel and frozen source')
    compressed = e.read(root+'image/initial.raw.zlib')
    reference = state['volume']['initial']
    require(sha(compressed) == reference['sha256'] and len(compressed) == reference['bytes'], 'actual initial guest volume')
    initial = zlib.decompress(compressed); window = initial[volume.BLOCK:2*volume.BLOCK]
    members, boundary, regular = volume.inspect(window)
    extra = ['bin/ping6', 'bin/ip'] if query6 else ['bin/ping6']
    require(members == state['volume']['members'] and regular == state['volume']['regular_count'] == 30+len(extra) and
            len(members) == state['volume']['member_count'] == 32+len(extra) and
            members[:-len(extra)] == state['volume']['original_members'] and
            [item['name'] for item in members[-len(extra):]] == extra and
            sha(window[:state['volume']['original_prefix_bytes']]) == state['volume']['original_prefix_sha256'],
            'original unchanged archive prefix and 32 regular slot bound')
    if query6:
        build = state['ip_build']
        require(build['exit_code'] == 0 and Path(build['command'][0]).resolve() == Path(e.load('toolchain.json')['zig']['path']) and
                all(str(ROOT/p) in build['command'] for p in ('src/user_runtime/sdk/net/config/mod.c',
                    'src/user_runtime/apps/net_config/mod.c')), 'actual ip compiler and inputs')
        for item, path in zip(members[-2:], ['net_ping6', 'ip']):
            data = e.read(root+'image/users/'+path)
            require(0 < len(data) <= 16384 and item['mode'] == 0o111 and item['sha256'] == sha(data),
                    'exact executable in boot volume')
            guest.h.config.elf.elf_audit(data)
    summaries = {}; refusals = 0
    for mode, boot in state['boots'].items():
        require(boot['status'] == 'development_boot_passed' and not boot['fixture_errors'], 'actual error-free NUD boot')
        observed = e.load(root+mode+'-raw.json')
        identity = dict(mode=mode, kernel_sha256=sha(kernel), disk_before_sha256=sha(initial))
        require(observed['identity'] == identity, 'actual NUD boot image identity')
        guest.h.config.observation_guard(observed, boot['run'], identity)
        guest.h.kernel_guard(boot['run'], 'allowed', 'intx', 'max', 'cold')
        command = boot['run']['command']
        require(Path(command[command.index('-kernel')+1]).resolve() == e.folder/root/'image/kernel.bin', 'actual executed NUD kernel')
        require(Path(command[0]).resolve() == Path(e.load('toolchain.json')['qemu']['path']), 'actual frozen NUD emulator')
        if query6: replay.commands(boot['run'])
        result = replay.verify(boot['run']['stdout'], boot['backend_events'], mode)
        require(result == boot['wire'], 'independent original-byte NUD replay')
        rejected = replay.controls(boot['run']['stdout'], boot['backend_events'], mode)
        refusals += len(rejected); summaries[mode] = result
    require(refusals == expected_refusals, 'complete wire semantic necessity controls')
    return summaries, refusals


def audit(e, current=False, *, spec=contract):
    require(set(e.blobs) == set(e.files)|{'evidence-members.json'}, 'complete evidence member roster')
    for name, item in e.files.items():
        require(dict(bytes=len(e.read(name)), sha256=sha(e.read(name))) == item, 'exact evidence bytes '+name)
    frozen = e.load('inputs.json')
    require({n: dict(bytes=len(d), sha256=sha(d)) for n, d in e.frozen.items()} == frozen, 'exact full frozen source archive')
    if current: require(frozen == spec.inputs(), 'unchanged live frozen inputs')
    tools = e.load('toolchain.json')
    require(set(tools) == {'rustc', 'cargo', 'qemu', 'zig'} and
            all(row['version'] and re.fullmatch('[0-9a-f]{64}', row['sha256']) for row in tools.values()),
            'complete actual compiler and emulator identities')
    if current: require(tools == spec.toolchain(), 'unchanged actual toolchain')
    expected = spec.expected()
    require(e.load('formal.json') == expected, 'complete unexpanded passed formal contract')
    scope = e.load('ownership.json')
    require(len(scope['protected']) == 47, 'complete protected ownership roster')
    if current: require(all(spec.digest(ROOT/n) == h for n, h in scope['protected'].items()), 'unchanged protected external inputs')
    for name in spec.STEPS:
        row = e.load(name+'-execution.json')
        require(row['name'] == name and row['exit_code'] == 0 and row['log'] == name+'.log' and
                row['log_sha256'] == sha(e.read(name+'.log')), 'completed actual formal step '+name)
    native = e.load('native/native.json')
    require(len(native['identities']) == len(set(native['identities'])) == expected['shared_tests'] and
            native['identities'] == spec.roster(e.frozen) and
            str(expected['shared_tests'])+' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;' in native['run']['output'], 'complete original shared native run')
    for row in [native['compile'], native['listing'], native['run'], native['format'], native['clippy'], *native['no_std'].values()]:
        require(foundation.code(row) == 0, 'strict native build format Clippy and no_std')
    require(set(native['no_std']) == {'network', 'runtime', 'user', 'user-large'}, 'all four no_std roots')
    require(sha(e.read('native/libsmoltcp.rlib')) == native['dependency']['sha256'], 'actual frozen native dependency')
    count = business(e, getattr(spec, 'CASES', controls.CASES))
    require(count == expected['business_controls'], 'exact control count')
    summaries, refusals = lifecycle(e)
    if 'learning' in spec.STEPS:
        learned, additional = lifecycle(e, learning=True)
        summaries.update(learned); refusals += additional
        require(set(scope['files']) == spec.TRACKED-{spec.RECEIPT}, 'exact ND learning scope')
    if 'router' in spec.STEPS:
        routes, additional = lifecycle(e, router=True)
        summaries.update(routes); refusals += additional
        require(len(summaries) == 9 and refusals == 79, 'complete worker wire coverage')
    if 'slaac' in spec.STEPS:
        prefix = getattr(spec, 'PREFIX_RECOVERY', False)
        addresses, additional = lifecycle(e, slaac=True, prefix=prefix)
        summaries.update(addresses); refusals += additional
        require((len(summaries), refusals) == ((13, 138) if prefix else (12, 119)), 'complete autonomous wire coverage')
    if 'query6' in spec.STEPS:
        query_sdk(e)
        queries, additional = lifecycle(e, query6=True)
        summaries['query6'] = queries['prefix']; refusals += additional
        require((len(summaries), refusals) == (14, 174), 'complete IPv6 query coverage')
    if 'managed6' in spec.STEPS:
        import ipv6_managed_verify as managed
        profiles, additional = managed.audit(e)
        summaries.update(profiles); refusals += additional
        require((len(summaries), refusals) == (16, 201), 'complete managed IPv6 coverage')
    defaults.regressions(e, {n: item['sha256'] for n, item in frozen.items()})
    foundation.default_kernel(e, frozen)
    manifest = e.load('default-image/image.json')
    disk = zlib.decompress(e.read('default-image/disk.raw.zlib'))
    require(sha(disk[volume.BLOCK:2*volume.BLOCK]) == manifest['boot_volume_sha256'], 'actual unchanged default boot volume')
    smoke = e.load('default-smoke/smoke.json')
    with tarfile.open(fileobj=io.BytesIO(disk[volume.BLOCK:2*volume.BLOCK])) as archive:
        netd = archive.extractfile('bin/netd').read()
        library = archive.extractfile('lib/net-manual.so').read()
    require(netd == e.read('default-image/users/netd') and
            library == e.read('default-image/users/net-manual.so'), 'actual current release linked members')
    profile = release.build_profile(e.load('default-image/netd-build.json'), netd, library)
    require(profile == smoke['build_profile'] == 'CurrentManualApply', 'current release observation profile')
    require(smoke['status'] == 'development_passed' and smoke['ring3'] and not smoke['manual_apply'] and
            smoke['windows_configuration_changes'] == 0 and smoke['disk_after_sha256'] == sha(disk), 'actual default compatibility and final disk')
    return dict(shared=expected['shared_tests'], no_std=4, business_controls=count, wire_semantic_refusals=refusals,
                boots=expected['total_boots'], summaries=summaries, full_ipv6=False, complete_nud=False, complete_network_plan=False)


def semantic_controls(e, *, spec=contract):
    cases = [
        ('declared-scope', 'formal.json', lambda d: d.update(shared_tests=1473), 'complete unexpanded passed formal contract'),
        ('shared-roster', 'native/native.json', lambda d: d['identities'].pop(), 'complete original shared native run'),
        ('no-std', 'native/native.json', lambda d: d['no_std']['network'].update(exit_code=1), 'strict native build format Clippy and no_std'),
        ('compile-not-business', 'controls/controls.json', lambda d: d['controls'][0]['build'].update(exit=1), 'compile success is required before business failure'),
        ('missing-business-failure', 'controls/controls.json', lambda d: d['controls'][0]['test'].update(exit=0), 'named business test, not compile failure or timeout'),
        ('worker-fallback-marker', 'controls/controls.json', lambda d: d['worker-no-return-gate']['test'].update(
            output=d['worker-no-return-gate']['test']['output'].replace('NUD_WORKER_NO_FALLBACK', 'MISSING_WORKER_MARKER')), 'worker no-fallback necessity'),
        ('release-build-flag', 'default-image/netd-build.json', lambda d: d['main_build']['command'].remove(
            '-DEL_NETD_MANUAL_APPLY=1'), 'current release manual Apply build'),
        ('release-linked-library', 'default-image/netd-build.json', lambda d: d['library'].update(
            sha256='0'*64), 'actual loaded manual Apply library'),
    ]
    if 'learning' in spec.STEPS:
        cases.extend([
            ('missing-bare', 'learning/development.json', lambda d: d['boots'].pop('bare'), 'complete actual boot subset'),
            ('wrong-profile', 'learning/image/kernel-build.json', lambda d: d.update(features=['network-ipv6-nud-probe']),
             'actual strict NUD kernel and frozen source'),
        ])
    if 'router' in spec.STEPS:
        cases.extend([
            ('missing-loss', 'router/development.json', lambda d: d['boots'].pop('loss'), 'complete actual boot subset'),
            ('wrong-router-profile', 'router/image/kernel-build.json', lambda d: d.update(features=['network-ipv6-nd-learning-probe']),
             'actual strict NUD kernel and frozen source'),
        ])
    if 'slaac' in spec.STEPS:
        cases.extend([
            ('missing-duplicate', 'slaac/development.json', lambda d: d['boots'].pop('duplicate'), 'complete actual boot subset'),
            ('wrong-slaac-profile', 'slaac/image/kernel-build.json', lambda d: d.update(features=['network-ipv6-rs-probe']),
             'actual strict NUD kernel and frozen source'),
            ('old-active-epoch', 'slaac/development.json', lambda d: d['boots']['reacquire']['wire'].update(active_generation=1),
             'independent original-byte NUD replay'),
        ])
    if getattr(spec, 'PREFIX_RECOVERY', False):
        cases.extend([
            ('missing-prefix', 'slaac/development.json', lambda d: d['boots'].pop('prefix'), 'complete actual boot subset'),
            ('expired-default', 'slaac/development.json', lambda d: d['boots']['prefix']['wire'].update(router_until=0),
             'independent original-byte NUD replay'),
        ])
    if 'query6' in spec.STEPS:
        cases.extend([
            ('missing-status', 'query6/development.json', lambda d: d['boots'].pop('prefix'), 'complete actual boot subset'),
            ('status-authority', 'query6/development.json', lambda d: d['boots']['prefix']['wire'].update(denied_errno=0),
             'independent original-byte NUD replay'),
            ('status-sdk-gate', 'sdk/config-acceptance.json', lambda d: d['native6_controls'][1]['failed'].update(exit=0),
             'compiled SDK business rejection'),
            ('status-ip-build', 'query6/development.json', lambda d: d['ip_build'].update(exit_code=1),
             'actual ip compiler and inputs'),
        ])
    if 'managed6' in spec.STEPS:
        cases.extend([
            ('managed-native', 'managed-native/managed-native.json', lambda d: d['controls'][0]['build'].update(exit=1),
             'managed compiled native business result'),
            ('managed-disk', 'managed6/guest.json', lambda d: d.update(disk_before='0'*64), 'managed actual fresh disk'),
            ('managed-linked', 'managed6/guest.json', lambda d: d.update(netd='0'*64), 'managed matched native and guest netd'),
            ('managed-kernel', 'denied6/image/kernel-build.json', lambda d: d.update(features=['network-netd-ipv6-probe']),
             'managed strict kernel and profile'),
            ('managed-command', 'denied6/guest.json', lambda d: d['run']['command'].append('-no-shutdown'),
             'managed private two CPU VM identity'),
            ('managed-exit', 'managed6/guest.json', lambda d: d['run'].update(exit=1), 'managed original pre-init roster and exit'),
        ])
    rejected = []
    for label, name, mutate, gate in cases:
        value = e.load(name); mutate(value)
        try: audit(Evidence(e.blobs, e.folder, {name: value}), spec=spec)
        except (AssertionError, RuntimeError) as error:
            require(str(error) == gate, 'semantic control hit wrong gate '+label+': '+str(error))
            rejected.append(label)
        else: raise AssertionError('semantic control was accepted '+label)
    return rejected


def run(folder, out, receipt, *, spec=contract):
    folder, out = folder.resolve(), out.resolve()
    require(folder.is_relative_to(ROOT/'target/network-manual-apply') and
            out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists(), 'owned new verification directory')
    manifest = json.loads((folder/'evidence-members.json').read_bytes())
    blobs = {name: (folder/name).read_bytes() for name in manifest}
    blobs['evidence-members.json'] = (folder/'evidence-members.json').read_bytes()
    evidence = Evidence(blobs, folder)
    before = audit(evidence, current=True, spec=spec); rejected = semantic_controls(evidence, spec=spec)
    out.mkdir(); archive = out/'evidence.tar.gz'
    with tarfile.open(archive, 'x:gz') as tar:
        for name, data in blobs.items():
            item = tarfile.TarInfo(name); item.size = len(data); item.mode = 0o444; item.mtime = 0
            tar.addfile(item, io.BytesIO(data))
    imported = safe_members(archive.read_bytes())
    require(imported == blobs, 'complete archive roundtrip equality')
    destination = out/'reimport'; destination.mkdir()
    for name, data in imported.items():
        path = destination/name; require(path.resolve().is_relative_to(destination), 'bounded restored evidence')
        path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
    restored = {name: (destination/name).read_bytes() for name in imported}
    restored_evidence = Evidence(restored, folder)
    require(audit(restored_evidence, spec=spec) == before and semantic_controls(restored_evidence, spec=spec) == rejected,
            'complete semantic replay and designated refusals after disk reimport')
    result = dict(status='milestone_passed', schema=spec.expected()['schema'].replace('-results.', '-acceptance.'), **before,
                  formal_origin=folder.relative_to(ROOT).as_posix(), members=len(blobs), roundtrip=True,
                  archive_sha256=sha(archive.read_bytes()), protected=47, main_merged=False, pushed=False,
                  matrix_semantic_refusals=rejected,
                  default_nud_enabled=False, public_connections=0, windows_configuration_changes=0)
    spec.save(out/'verification.json', result)
    require(receipt.is_relative_to(ROOT/'docs') and not receipt.exists(), 'new formal receipt only')
    spec.save(receipt, result)
    print('NUD_EVIDENCE_OK shared={shared} business_controls={business_controls} wire_refusals={wire_semantic_refusals} boots={boots} protected=47 roundtrip=true'.format(**before), flush=True)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--formal', type=Path, required=True)
    parser.add_argument('--out-dir', type=Path, required=True); parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args(); run(args.formal, args.out_dir, args.receipt.resolve())
