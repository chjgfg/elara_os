"""Frozen public DNS seed milestone; private fixtures and original Runtime gates.

Stages never edit Windows networking. Builds use only the established D: cache.
The independent verify stage replays evidence without starting a fresh guest.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile

sys.dont_write_bytecode = True
import build_cache
import tcp6_rx_mainline as base
import cli_vfs_denied_mainline as previous

ROOT = base.ROOT
read, save, sha, require = base.read, base.save, base.sha, base.check
SCHEMA = 'elara.cli-dns-entropy-mainline.v1'
BASE = 'f276e9c35bc0c718b784d5caea632ad7206cd9ff'
PRIOR = 'docs/network-cli-vfs-denied-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = '121d0128b4a108d6d9cddda667b86097d22e75182a57a6e670d436ea3eeb9995'
ADDED_RUST = [
    'user_runtime::tests::entropy_tests::syscall50_spawn_path_inherits_only_explicit_read_capability',
    'user_runtime::tests::entropy_tests::syscall50_exec_preserves_read_only_grant_without_requiring_token_environment',
]
ADDED_C_SUITES = ['entropy-fixed-chain', 'entropy-selected-sdk']
ADDED_C_CONTROLS = [
    'entropy-fixed-stops-on-seed-error',
    'entropy-fixed-exact-raw-success',
    'entropy-fixed-quality-validation',
    'entropy-fixed-retry-sleeps',
    'entropy-fixed-completion-deadline',
    'entropy-dhcp-completion-deadline',
    'entropy-dhcp-error-provenance',
    'entropy-dhcp-seed-before-ticket',
    'entropy-dhcp-source-order-before-seed',
]
RUST_FILES = ['src/user_runtime/baremetal/main.rs',
              'src/user_runtime/baremetal/platform_entropy.rs',
              'src/user_runtime/baremetal/entropy_probe.rs',
              'src/user_runtime/entropy/runtime_tests.rs']
LIMITS = ['public DNS/Internet acceptance', 'physical entropy strength or general CSPRNG',
          'random DNS source ports and complete spoofing resistance', 'all explicit-nonce DNS SDK callers',
          'TLS/HTTPS or DNSSEC', 'DHCP full lifecycle rerun or automatic NSS publication',
          'capability revocation on generic exec', 'write-only attenuation when inheriting duplex UART',
          'network SMP/multiqueue and complete subsystem',
          'old residual directory cleanup']


def prior():
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], cwd=ROOT, check=True)
    raw = subprocess.check_output(['git', 'show', BASE+':'+PRIOR], cwd=ROOT)
    value = json.loads(raw)
    require(hashlib.sha256(raw).hexdigest() == PRIOR_SHA and value['status'] == 'milestone_passed',
            'exact committed VFS prior receipt')
    names = value['native']['identities']
    require(len(names) == len(set(names)) == 1094, '1094 committed prior shared identities')
    return dict(commit=BASE, receipt=PRIOR, sha256=PRIOR_SHA, identities=names)


def snapshot():
    entries = dict(base.snapshot()['entries'])
    for name in ['src/entropy/README.md', 'src/user_runtime/apps/net_cli/README.md']:
        entries[name] = sha(ROOT/name)
    entries = dict(sorted(entries.items()))
    return dict(entries=entries, files=len(entries), sha256=hashlib.sha256(
        json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest())


def freeze(output):
    require(not output.exists(), 'fresh formal output root')
    before = snapshot()
    protected = read(previous.PROTECTED)
    previous.protection(protected)
    require(ADDED_RUST and len(ADDED_RUST) == len(set(ADDED_RUST)), 'reviewed new Rust identities')
    c_suites()
    c_controls()
    output.mkdir(parents=True)
    bundle_path = output/'frozen-sources.zip'
    with zipfile.ZipFile(bundle_path, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
        for path, digest in before['entries'].items():
            data = (ROOT/path).read_bytes()
            require(hashlib.sha256(data).hexdigest() == digest, 'stable source during freeze')
            bundle.writestr(path, data)
    save(output/'frozen.json', dict(schema=SCHEMA+'.freeze', source=before, prior=prior(),
         protected_shell=protected, added_rust=ADDED_RUST, archive=base.ref(bundle_path)))
    frozen(output)
    print('CLI_DNS_ENTROPY_FREEZE_OK files='+str(before['files'])+' source='+before['sha256'], flush=True)


def frozen(output):
    value = read(output/'frozen.json')
    require(value['schema'] == SCHEMA+'.freeze' and value['source'] == snapshot()
            and value['prior'] == prior() and value['added_rust'] == ADDED_RUST,
            'current exact frozen source and prior')
    previous.protection(value['protected_shell'])
    path = ROOT/value['archive']['path']
    require(value['archive'] == base.ref(path), 'frozen source ZIP artifact')
    with zipfile.ZipFile(path) as bundle:
        require(bundle.namelist() == list(value['source']['entries']), 'exact source ZIP members')
        for name, digest in value['source']['entries'].items():
            require(hashlib.sha256(bundle.read(name)).hexdigest() == digest, 'source original-byte round trip')
    return value


def subset(source, complete):
    if isinstance(source.get('files'), list):
        files = source['files']
        names = [record['path'] for record in files]
        payload = '\n'.join(f"{p['path']}:{p['bytes']}:{p['sha256']}" for p in files).encode()
        require(files and source['count'] == len(files) == len(set(names))
                and source['sha256'] == hashlib.sha256(payload).hexdigest()
                and all(complete['entries'].get(p['path']) == p['sha256']
                        and (ROOT/p['path']).stat().st_size == p['bytes'] for p in files),
                'same-source original entropy stage subset')
        return
    require(source['entries'] and source['files'] == len(source['entries'])
            and source['sha256'] == hashlib.sha256(json.dumps(source['entries'], sort_keys=True,
               separators=(',', ':')).encode()).hexdigest()
            and all(complete['entries'].get(name) == digest for name, digest in source['entries'].items()),
            'same-source stage subset')


def artifacts(output):
    return {p.relative_to(ROOT).as_posix(): dict(bytes=p.stat().st_size, sha256=sha(p))
            for p in sorted(output.rglob('*')) if p.is_file()
            and p not in [output/'verification.json', output/'delivery.json']}


def c_adapter():
    import cli_dns_entropy_native
    return cli_dns_entropy_native


def sdk_source():
    abi = (ROOT/'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(abi.count(old) == 1, 'exact native Windows ABI adaptation')
        abi = abi.replace(old, new)
    header = (ROOT/'src/user_runtime/sdk/entropy/entropy.h').read_text(encoding='utf-8')
    header = header.replace('#include "../elara.h"', '')
    source = (ROOT/'src/user_runtime/sdk/entropy/tests.c').read_text(encoding='utf-8')
    return source.replace('#include "../elara.h"', abi).replace('#include "entropy.h"', header)


def sdk_inputs(output):
    # Preserve real header attribution instead of diagnosing unrelated inline
    # ABI wrappers as unused functions in an artificial stdin translation unit.
    abi = (ROOT/'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(abi.count(old) == 1, 'native entropy ABI adaptation')
        abi = abi.replace(old, new)
    directory = output/'entropy-sdk-input'
    return {directory/'elara.h': abi,
            directory/'entropy/entropy.h': (ROOT/'src/user_runtime/sdk/entropy/entropy.h').read_text('utf-8'),
            directory/'entropy/tests.c': (ROOT/'src/user_runtime/sdk/entropy/tests.c').read_text('utf-8')}


def sdk_command(output, binary):
    command = base.native_base.c_command(base.rx.ZIG, binary)
    require(command.count('-') == 1, 'one native C stdin input')
    return [output/'entropy-sdk-input/entropy/tests.c' if part == '-' else part for part in command]


def c_suites():
    adapter = c_adapter()
    added = adapter.added_sources()
    require([name for name, _, _ in added] == ADDED_C_SUITES, 'exact reviewed new C suites')
    return [*adapter.c_sources(), *added, ('entropy-sdk', sdk_source(), '')]


def c_controls():
    adapter = c_adapter()
    added = adapter.added_mechanism_cases()
    require([case['name'] for case, _ in added] == ADDED_C_CONTROLS,
            'exact reviewed nine new C mechanism omissions')
    return [*adapter.mechanism_cases(), *added]


def control_marker(case):
    return case.get('expected_output_regex') or base.native_base.control_failure(case)


def format_command():
    return ['rustfmt', '--check', '--edition=2021', '--config',
            'reorder_modules=false,skip_children=true', *[ROOT/name for name in RUST_FILES]]


def native(output):
    before = snapshot()
    env, n = base.environment(), base.n
    n.OUT = output
    dependency_build = n.run(base.native_base.dependency_command(), env=env, timeout=900)
    dependency = base.native_base.dependency_identity(dependency_build)
    flags = base.native_base.dependency_flags(dependency)
    binary = output/'shared.exe'
    built = n.run(base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags), env=env, timeout=900)
    listed = n.run([binary, '--list'], env=env)
    ran = n.run([binary, '--test-threads=1'], env=env, timeout=900)
    names = base.native_base.executed_names(ran['output'])
    require(names == base.native_base.listed_names(listed['output'])
            and set(prior()['identities']).issubset(names)
            and sorted(set(names)-set(prior()['identities'])) == sorted(ADDED_RUST),
            'exact retained 1094 and reviewed new shared identities')
    value = dict(schema=SCHEMA+'.native', status='native_development_passed', source=before,
                 baseline=prior(), dependency_build=dependency_build, dependency=dependency,
                 shared=dict(build=built, listing=listed, run=ran, artifact=base.ref(binary)),
                 identities=names, added=sorted(ADDED_RUST), no_std=[], c_native=[], c_controls=[])
    for index, source in enumerate(base.native_base.NO_STD):
        dest = output/('no-std-'+str(index)+'.rlib')
        result = n.run(base.rust_command(ROOT/source, dest, flags if index < 2 else [], library=True),
                       env=env, timeout=900)
        value['no_std'].append(dict(build=result, artifact=base.ref(dest)))
    for name, source, marker in c_suites():
        dest = output/(name+'.exe')
        if name == 'entropy-sdk':
            for path, text in sdk_inputs(output).items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8', newline='')
                require(path.read_text('utf-8') == text, 'native entropy original header readback')
            built = n.run(sdk_command(output, dest), env=env)
        else:
            built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], env=env)
        require(re.fullmatch(marker+r'\r?\n?', ran['output']), 'C business suite '+name)
        value['c_native'].append(dict(name=name, marker=marker, build=built, run=ran,
            artifact=base.ref(dest), source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    for case, source in c_controls():
        dest = output/('without-'+case['name']+'.exe')
        built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], expected=1, env=env)
        require(re.fullmatch(control_marker(case), ran['output']), 'compiled designated C failure '+case['name'])
        value['c_controls'].append(dict(case=case, build=built, run=ran, artifact=base.ref(dest),
            source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
        '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'], env=env, timeout=1800)
    value['formatting'] = n.run(format_command(), env=env)
    value['diff_check'] = n.run(['git', '-c', 'core.safecrlf=false', '-c', 'core.whitespace=cr-at-eol',
        'diff', '--check'], env=env)
    require(before == snapshot(), 'native source unchanged')
    audit_native(value, before)
    save(output/'native.json', value)
    print('CLI_DNS_ENTROPY_NATIVE_OK shared='+str(len(names))+' retained=1094 added='+str(len(ADDED_RUST))
          +' no_std=3 c_suites='+str(len(value['c_native']))+' c_controls='+str(len(value['c_controls'])), flush=True)


def audit_native(value, source):
    require(value['schema'] == SCHEMA+'.native' and value['status'] == 'native_development_passed'
            and value['source'] == source and value['baseline'] == prior(), 'native current source and prior')
    shared = value['shared']
    names = base.native_base.executed_names(shared['run']['output'])
    require(names == value['identities'] == base.native_base.listed_names(shared['listing']['output'])
            and set(prior()['identities']).issubset(names)
            and value['added'] == sorted(ADDED_RUST) == sorted(set(names)-set(prior()['identities'])),
            'native exact retained and added identities')
    identity = base.native_base.dependency_identity(value['dependency_build'])
    require(identity == value['dependency'], 'actual pinned native dependency')
    flags = base.native_base.dependency_flags(identity)
    binary = ROOT/shared['artifact']['path']
    require(shared['artifact'] == base.ref(binary)
            and shared['build']['command'] == list(map(str, base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags)))
            and shared['run']['command'] == [str(binary), '--test-threads=1']
            and shared['listing']['command'] == [str(binary), '--list']
            and all(shared[k]['exit'] == 0 for k in ['build', 'run', 'listing'])
            and f'{len(names)} passed; 0 failed; 0 ignored;' in shared['run']['output'], 'strict complete shared harness')
    require(len(value['no_std']) == 3, 'three no_std builds')
    for index, record in enumerate(value['no_std']):
        dest = ROOT/record['artifact']['path']
        require(record['artifact'] == base.ref(dest) and record['build']['exit'] == 0
                and record['build']['command'] == list(map(str, base.rust_command(
                    ROOT/base.native_base.NO_STD[index], dest, flags if index < 2 else [], library=True))),
                'strict no_std source command and artifact')
    suites, controls = c_suites(), c_controls()
    require(len(c_adapter().c_sources()) == 11 and len(c_adapter().mechanism_cases()) == 25
            and len(value['c_native']) == len(suites) and len(value['c_controls']) == len(controls),
            'retained C suites controls and precise increment')
    for record, (name, text, marker) in zip(value['c_native'], suites):
        dest = ROOT/record['artifact']['path']
        expected_command = sdk_command(dest.parent, dest) if name == 'entropy-sdk' else base.native_base.c_command(base.rx.ZIG, dest)
        if name == 'entropy-sdk':
            require(all(path.read_text('utf-8') == text for path, text in sdk_inputs(dest.parent).items()),
                    'exact original SDK37 headers and tests')
        require(record['name'] == name and record['marker'] == marker
                and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and re.fullmatch(marker+r'\r?\n?', record['run']['output'])
                and record['build']['exit'] == record['run']['exit'] == 0
                and record['build']['command'] == list(map(str, expected_command))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled C business source command and artifact')
    for record, (case, text) in zip(value['c_controls'], controls):
        dest = ROOT/record['artifact']['path']
        require(record['case'] == case and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and record['build']['exit'] == 0 and record['run']['exit'] == 1
                and re.fullmatch(control_marker(case), record['run']['output'])
                and record['build']['command'] == list(map(str, base.native_base.c_command(base.rx.ZIG, dest)))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled designated C mechanism failure')
    require(value['formatting']['exit'] == 0
            and value['formatting']['command'] == list(map(str, format_command())), 'scoped strict Rust formatting')
    require(value['clippy']['exit'] == value['diff_check']['exit'] == 0
            and value['clippy']['command'] == list(map(str, ['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings']))
            and value['diff_check']['command'] == ['git', '-c', 'core.safecrlf=false', '-c',
                'core.whitespace=cr-at-eol', 'diff', '--check'], 'strict Clippy and diff commands')


def entropy_archive(directory):
    """Reconstruct the original immutable boot archive without a disk write."""
    files = [('bin/prog', directory/'app/x86_64-unknown-none/release/elara-user-fixture', 0o111)]
    files += [('bin/'+name, directory/'users'/name, 0o111) for name in
        ['linked', 'interpreted', 'sdk', 'kthreads', 'exec_threads', 'shell', 'completion', 'net_entropy']]
    files += [('lib/'+name, directory/'users'/name, 0o111) for name in
        ['ld-elara.so', 'life.so', 'plugin.so', 'libsample.so', 'libsecond.so', 'libthird.so', 'libfourth.so']]
    entries = [(name, path.read_bytes(), mode) for name, path, mode in files]
    entries.append(('home/input', b'disk-input!\n', 0o444))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, payload, mode in entries:
            member = tarfile.TarInfo(name)
            member.size, member.mode, member.mtime = len(payload), mode, 0
            archive.addfile(member, io.BytesIO(payload))
    return stream.getvalue()


def entropy_controls(value):
    """Replay all eleven historic mutations; do not trust a claimed count."""
    import entropy_acceptance as entropy
    changes = [
        ('source', lambda x: x['source']['code'].update(sha256='0'*64)),
        ('strength_claim', lambda x: x.update(physical_entropy_strength_proven=True)),
        ('tls_claim', lambda x: x.update(tls_https_proven=True)),
        ('boot_count', lambda x: x.update(complete_boots=99)),
        ('missing_boot', lambda x: x['results'].pop()),
        ('cpu', lambda x: x['results'][1].update(cpu='max')),
        ('feature', lambda x: x['results'][0].update(features=['entropy-probe'])),
        ('source_marker', lambda x: x['results'][3]['result'].update(stdout=
            x['results'][3]['result']['stdout'].replace('ENTROPY_USER_SEED_PROVENANCE', 'REMOVED'))),
        ('partial_words', lambda x: x['results'][2]['result'].update(stdout=
            x['results'][2]['result']['stdout'].replace('words=1', 'words=0'))),
        ('kernel_hash', lambda x: x['results'][0]['kernel'].update(sha256='0'*64)),
        ('host_network', lambda x: x.update(host_network_modified=True)),
    ]
    rejected = []
    for name, action in changes:
        candidate = copy.deepcopy(value)
        action(candidate)
        require(candidate != value, 'effective historic entropy mutation '+name)
        try:
            entropy.validate(candidate)
        except (RuntimeError, ValueError, KeyError, IndexError, TypeError):
            rejected.append(name)
        else:
            raise AssertionError('historic entropy mutation accepted '+name)
    return rejected


def entropy_validate(value, directory):
    import entropy_acceptance as entropy
    require(value['kind'] == 'ring3' and value['complete_boots'] == 4, 'four original independent entropy boots')
    # The historic entropy schema uses paths relative to ROOT/target, unlike
    # current stage records. Its original validator alone allows other batches.
    for entry in value['results']:
        destination = directory/entry['name']
        require(destination.parent == directory and entry['name'] in
                ['unapproved', 'unsupported', 'partial', 'approved'], 'original entropy branch root')
        for key in ['kernel', 'app']:
            name = entry[key]['path']
            relative = Path(name)
            require(not relative.is_absolute() and '..' not in relative.parts
                    and relative.as_posix() == name
                    and (ROOT/'target'/relative).resolve().is_relative_to(directory.resolve()),
                    'fresh original entropy stage owns its artifacts')
        command = entry['result']['command']
        require(command.count('-kernel') == 1
                and Path(command[command.index('-kernel')+1]).resolve()
                    == (ROOT/'target'/entry['kernel']['path']).resolve(),
                'original entropy boot uses its exact kernel artifact')
        disk = destination/'swap.raw'
        require(command.count('-drive') == 1 and command[command.index('-drive')+1]
                == f'file={disk},format=raw,if=ide,index=0,cache=writeback',
                'original entropy boot uses its exact current-batch disk')
        archive = entropy_archive(destination)
        require(len(archive) <= 1024*1024 and disk.stat().st_size == 16*1024*1024
                and hashlib.sha256(archive).hexdigest() == entry['boot_archive_sha256']
                and (ROOT/'target'/entry['app']['path']).resolve()
                    == (destination/'users/net_entropy').resolve(),
                'actual entropy client and original immutable archive identity')
        with disk.open('rb') as handle:
            handle.seek(1024*1024)
            require(handle.read(len(archive)) == archive, 'booted disk contains the exact rebuilt entropy archive')
    entropy.validate(value)


def guest_module():
    import cli_dns_entropy_acceptance
    return cli_dns_entropy_acceptance


def validate(value, output):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'formal bounded DNS entropy milestone')
    require(value['source'] == snapshot() and value['prior'] == prior(), 'formal current source and exact prior')
    require(value['freeze'] == frozen(output), 'formal original-byte freeze')
    require(value['not_verified'] == LIMITS and type(value['windows_network_changes']) is int
            and value['windows_network_changes'] == 0 and type(value['public_acceptance_connections']) is int
            and value['public_acceptance_connections'] == 0, 'precise private host boundary and limitations')
    for label in ['native', 'guest', 'entropy']:
        previous.stage_owned(value[label], output/label, label)
    audit_native(value['native'], value['source'])
    subset(value['guest']['source'], value['source'])
    guest = guest_module()
    guest.validate(value['guest'])
    require(value['guest']['guest_boots'] == 13 and value['guest']['replay_controls'] == guest.tamper(value['guest']),
            'thirteen real DNS entropy boots and guest receipt rejection')
    entropy_validate(value['entropy'], output/'entropy')
    subset(value['entropy']['source']['code'], value['source'])
    require(value['counts'] == dict(shared=1094+len(ADDED_RUST), retained=1094, added=len(ADDED_RUST),
        no_std=3, c_suites=len(c_suites()), c_controls=len(c_controls()), entropy_sdk_cases=37,
        guest_boots=17, network_guest_boots=13, original_entropy_boots=4, fresh_boots_on_replay=0),
        'precise current batch counts')
    for label, filename in [('native', 'native.json'), ('guest', 'guest.json'), ('entropy', 'ring3.json')]:
        require(value[label] == read(output/label/filename), 'exact durable '+label+' stage record')
    entropy_tamper = read(output/'entropy/tamper.json')
    require(entropy_tamper == dict(schema=1, status='verified', receipt='ring3.json',
            receipt_sha256=sha(output/'entropy/ring3.json'), source=value['entropy']['source'],
            tamper_rejected=entropy_controls(value['entropy'])), 'original eleven entropy mutations replay exactly')
    require(value['artifacts'] == artifacts(output), 'complete current-batch artifact manifest')


def receipt_controls(value, output):
    changes = [
        ('unfinished', lambda x: x.update(status='development_passed')),
        ('source', lambda x: x['source'].update(sha256='0'*64)),
        ('prior', lambda x: x['prior'].update(sha256='0'*64)),
        ('archive', lambda x: x['freeze']['archive'].update(sha256='0'*64)),
        ('host-change', lambda x: x.update(windows_network_changes=1)),
        ('public-claim', lambda x: x.update(public_acceptance_connections=1)),
        ('new-test', lambda x: x['native']['added'].pop()),
        ('missing-c-control', lambda x: x['native']['c_controls'].pop()),
        ('compile-failure', lambda x: x['native']['shared']['build'].update(exit=1)),
        ('missing-network-boot', lambda x: x['guest'].update(guest_boots=12)),
        ('missing-entropy-boot', lambda x: x['entropy'].update(complete_boots=3)),
        ('foreign-entropy-artifact', lambda x: x['entropy']['results'][0]['kernel'].update(
            path='network-cli-vfs-denied-mainline-2026-12-05-r1/native/shared.exe')),
        ('different-boot-kernel', lambda x: x['entropy']['results'][0]['result']['command'].__setitem__(
            x['entropy']['results'][0]['result']['command'].index('-kernel')+1,
            str(output/'guest/kernel.bin'))),
        ('different-boot-disk', lambda x: x['entropy']['results'][0]['result']['command'].__setitem__(
            x['entropy']['results'][0]['result']['command'].index('-drive')+1,
            'file='+str(output/'guest/swap.raw')+',format=raw,if=ide,index=0,cache=writeback')),
        ('counts', lambda x: x['counts'].update(guest_boots=18)),
        ('manifest', lambda x: x['artifacts'].pop(next(iter(x['artifacts'])))),
    ]
    rejected = []
    for name, action in changes:
        candidate = copy.deepcopy(value)
        action(candidate)
        try:
            validate(candidate, output)
        except (AssertionError, RuntimeError, ValueError, KeyError, IndexError, TypeError) as error:
            rejected.append(dict(name=name, rejected=str(error)))
        else:
            raise AssertionError('accepted forged formal DNS entropy receipt '+name)
    return rejected


def formal(stage, output, receipt):
    freeze_record = frozen(output)
    require(receipt and receipt.resolve().parent == (ROOT/'docs').resolve(), 'formal receipt in docs')
    if stage == 'aggregate':
        require(not receipt.exists(), 'new formal receipt only')
        value = dict(schema=SCHEMA, status='milestone_passed', source=freeze_record['source'], prior=prior(),
            freeze=freeze_record, windows_network_changes=0, public_acceptance_connections=0, not_verified=LIMITS,
            native=read(output/'native/native.json'), guest=read(output/'guest/guest.json'),
            entropy=read(output/'entropy/ring3.json'), artifacts=artifacts(output),
            counts=dict(shared=1094+len(ADDED_RUST), retained=1094, added=len(ADDED_RUST), no_std=3,
                c_suites=len(c_suites()), c_controls=len(c_controls()), entropy_sdk_cases=37,
                guest_boots=17, network_guest_boots=13, original_entropy_boots=4, fresh_boots_on_replay=0))
        validate(value, output)
        value['receipt_controls'] = receipt_controls(value, output)
        save(receipt, value)
    else:
        require(receipt.is_file(), 'existing formal receipt')
        value = read(receipt)
    validate(value, output)
    require(value['receipt_controls'] == receipt_controls(value, output), 'formal receipt rejection replay')
    print('CLI_DNS_ENTROPY_MAINLINE_OK shared='+str(value['counts']['shared'])
          +' retained=1094 added='+str(len(ADDED_RUST))
          +' guest_boots=17 network=13 entropy=4 fresh_boots=0 windows_network_changes=0', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['freeze', 'native', 'guest', 'entropy', 'aggregate', 'verify'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    output = base.owned(args.output)
    build_cache.checked_cache(build_cache.CACHE_ROOT)
    if args.stage == 'freeze':
        freeze(output)
        return
    frozen(output)
    if args.stage in ['aggregate', 'verify']:
        formal(args.stage, output, args.receipt)
        return
    destination = output/args.stage
    require(not destination.exists(), 'fresh execution stage')
    if args.stage == 'native':
        destination.mkdir()
        native(destination)
    elif args.stage == 'entropy':
        subprocess.run([sys.executable, '-X', 'utf8', '-B', '-u', str(ROOT/'tools/network/entropy_acceptance.py'),
            'ring3', '--output', str(destination)], cwd=ROOT, env=base.environment(), check=True)
        subprocess.run([sys.executable, '-X', 'utf8', '-B', '-u', str(ROOT/'tools/network/entropy_acceptance.py'),
            'tamper', '--output', str(destination)], cwd=ROOT, env=base.environment(), check=True)
    else:
        guest_module().run(destination)
    frozen(output)
    print('CLI_DNS_ENTROPY_STAGE_OK stage='+args.stage, flush=True)


if __name__ == '__main__':
    main()
