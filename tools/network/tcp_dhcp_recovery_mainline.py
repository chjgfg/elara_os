"""Join exact-source native and Ring3 TCP DHCP recovery evidence, or replay it."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
import build_cache
import tcp_ipv4_retirement_acceptance as native

ROOT, require = native.ROOT, native.runner.require
SCHEMA = 'elara.tcp-dhcp-recovery-mainline.v1'
BASE = 'a48b93a242a23375256fc82cba3a54f38c8aad96'
LIMITS = ['public Internet reachability', 'TLS/HTTPS', 'Ring3 IPv6 sibling survival',
          'independent service supervision', 'lease persistence', 'complete network subsystem']


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    require(path.is_file(), 'saved evidence exists: ' + str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def owned(path):
    path = path.resolve()
    require(path.is_relative_to((ROOT/'target').resolve()) and path.is_file(), 'actual target evidence')
    return path


def ref(path):
    path = owned(path)
    return dict(path=path.relative_to(ROOT).as_posix(), sha256=sha(path))


def deref(value):
    require(set(value) == {'path', 'sha256'}, 'exact evidence reference')
    path = owned(ROOT/value['path'])
    require(sha(path) == value['sha256'], 'actual evidence SHA: ' + value['path'])
    return path


def option(command, flag):
    values = [command[i+1] for i, word in enumerate(command[:-1]) if word == flag]
    require(len(values) == 1, 'one exact command option: ' + flag)
    return values[0]


def native_guard(value, source):
    require(value['status'] == 'native_development_passed' and value['source'] == source,
            'native passed on exactly the frozen current source')
    require(value['windows_network_changes'] == value['public_connections'] == value['tcp_recovery_guest_boots'] == 0,
            'native claims only in-process evidence')
    blob = subprocess.check_output(['git', 'show', BASE+':'+native.BASELINE_RECEIPT], cwd=ROOT)
    prior_receipt = json.loads(blob.decode('utf-8'))
    baseline = dict(commit=BASE, receipt=native.BASELINE_RECEIPT,
                    receipt_sha256=hashlib.sha256(blob).hexdigest(),
                    identities=prior_receipt['native']['shared']['identities'],
                    cargo={file: prior_receipt['source']['entries'][file]
                           for file in ('Cargo.toml', 'Cargo.lock')})
    require(baseline['commit'] == BASE and value['baseline'] == baseline, 'exact committed 1017-test baseline')
    names = native.names(value['native_run'])
    prior = baseline['identities']
    require(names == value['identities'] and len(names) == 1027 and set(prior).issubset(names),
            '1027 unique actual shared executions retain all 1017 delivered identities')
    require(value['retained_baseline'] == prior and value['added_identities'] == sorted(set(names)-set(prior))
            and len(value['added_identities']) == 10, 'ten exact additional identities')
    build, ran = value['native_build'], value['native_run']
    require(re.search(r'test result: ok\. 1027 passed; 0 failed; 0 ignored;', ran['output']), 'whole shared run passed')
    require(build['exit'] == ran['exit'] == 0 and build['command'][0] == 'rustc'
            and '--test' in build['command'] and option(build['command'], '-D') == 'warnings'
            and str(ROOT/'src/network_runtime/harness.rs') in build['command'], 'strict current shared build')
    binary = owned(Path(option(build['command'], '-o')))
    require(ran['command'] == [str(binary), '--test-threads=1'], 'one exact unfiltered shared executable')
    dependency, flags = native.protocol_dependency(Path(value['dependency']['path']))
    require(dependency == value['dependency'], 'exact delivered frozen protocol dependency')
    require(option(build['command'], '--extern') == option(flags, '--extern')
            and option(build['command'], '-L') == option(flags, '-L'), 'shared build consumes pinned dependency flags')
    outputs = [ref(binary)]
    require(len(value['no_std']) == 3, 'three exact no_std libraries')
    for stage, file in zip(value['no_std'], ['src/network/standalone.rs', 'src/network_runtime/harness.rs',
                                            'src/user_runtime/harness.rs']):
        command = stage['command']
        require(stage['exit'] == 0 and command[0] == 'rustc' and '--crate-type=lib' in command
                and '--test' not in command and option(command, '-D') == 'warnings'
                and str(ROOT/file) in command, 'strict original no_std source: ' + file)
        require(option(command, '--extern') == option(flags, '--extern')
                and option(command, '-L') == option(flags, '-L'), 'no_std consumes the pinned protocol dependency')
        outputs.append(ref(Path(option(command, '-o'))))
    tree = native.retirement.sources()
    tree.update({path.relative_to(ROOT).as_posix(): path.read_text(encoding='utf-8')
                 for path in (ROOT/'tests').rglob('*.rs')})
    expected = native.cases()
    require(len(value['controls']) == len(expected) == 8, 'six new and two legacy necessary-mechanism failures')
    for control, case in zip(value['controls'], expected):
        name, file, scope, old, new, identity, assertion = case
        changed = dict(tree)
        changed[file] = native.retirement.mutation(changed[file], scope, old, new)
        actual_source = native.retirement.inline(changed, focused=False)
        require(control['mutated_source_sha256'] == hashlib.sha256(actual_source.encode()).hexdigest(),
                'exact isolated mechanism omission on current complete shared source')
        require((control['name'], control['file'], control['guard'], control['assertion'])
                == (name, file, identity, assertion), 'exact control and business assertion')
        build, ran = control['build'], control['run']
        command = build['command']
        require(build['exit'] == 0 and command[0] == 'rustc' and '--test' in command and '-' in command
                and option(command, '-D') == 'warnings' and '-A' not in command,
                'control strictly compiles before failing without warning exemptions')
        require(option(command, '--extern') == option(flags, '--extern')
                and option(command, '-L') == option(flags, '-L'), 'necessary control consumes pinned protocol dependency')
        binary = owned(Path(option(command, '-o')))
        require(ran['command'] == [str(binary), identity, '--exact', '--nocapture'] and ran['exit'] == 101
                and assertion in ran['output'] and '0 passed; 1 failed' in ran['output']
                and 'panicked at' in ran['output'] and f'test {identity} ... FAILED' in ran['output'],
                'specified business failure rather than compilation or another error')
        outputs.append(ref(binary))
    require(value['formatting']['exit'] == 0 and value['formatting']['command']
            == ['rustfmt', '--check', '--edition=2021', '--config', 'reorder_modules=false,skip_children=true',
                *[str(ROOT/file) for file in native.SCOPED]], 'all changed Rust sources strictly formatted')
    require(value['clippy']['exit'] == 0 and value['clippy']['command']
            == ['cargo', 'clippy', '--offline', '--locked', '--all-targets', '--target-dir',
                str(build_cache.CACHE_ROOT/'native'), '--', '-D', 'warnings'], 'strict shared D-drive cache Clippy')
    require(value['diff_check']['exit'] == 0 and value['diff_check']['command']
            == ['git', '-c', 'core.whitespace=cr-at-eol', 'diff', '--check'], 'CRLF-aware exact whitespace check')
    return outputs


def guard(value, *, replay):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed' and value['base'] == BASE,
            'exact completed TCP4 milestone schema')
    require(value['source'] == native.snapshot(), 'entire current source including C/H, tools and documented scope')
    require(value['limits'] == LIMITS and value['windows_network_changes'] == value['public_connections'] == 0,
            'precise capability boundary and host isolation')
    require(value['counts'] == dict(shared=1027, retained=1017, added=10, no_std=3, native_controls=8,
                                    positive_guest_boots=4, necessary_guest_failures=1), 'exact milestone counts')
    native_path, guest_path = deref(value['native']), deref(value['guest'])
    outputs = native_guard(read(native_path), value['source'])
    require(value['native_artifacts'] == outputs, 'native executable/library SHA identities')
    for item in outputs:
        deref(item)
    guest = read(guest_path)
    # The guest replay independently checks its own full source set, raw UART,
    # backend bytes, exact features, original boot gates and designated failure.
    entries = value['source']['entries']
    require(guest['source']['entries'] == {key: digest for key, digest in entries.items()
                                         if key not in native.DOCS}, 'native and guest used the same complete executable source')
    if replay:
        native.runner.run([sys.executable, '-X', 'utf8', '-B', '-u',
                           ROOT/'tools/network/tcp_dhcp_recovery_acceptance.py',
                           '--verify-receipt', guest_path], env=native.runner.environment(), timeout=1800)
    return True


def controls(value):
    variants = []
    for name, key, replacement in [('unfinished', 'status', 'running'), ('wrong-baseline', 'base', '0'*40),
                                  ('false-public', 'public_connections', 1),
                                  ('host-configuration', 'windows_network_changes', 1),
                                  ('false-ipv6-claim', 'limits', LIMITS[1:])]:
        changed = copy.deepcopy(value); changed[key] = replacement; variants.append((name, changed))
    for key in value['counts']:
        changed = copy.deepcopy(value); changed['counts'][key] += 1; variants.append(('count-'+key, changed))
    changed = copy.deepcopy(value); changed['source']['sha256'] = '0'*64; variants.append(('source', changed))
    for key in ('native', 'guest'):
        changed = copy.deepcopy(value); changed[key]['sha256'] = '0'*64; variants.append((key+'-sha', changed))
    changed = copy.deepcopy(value); changed['native_artifacts'][0]['sha256'] = '0'*64
    variants.append(('executable-sha', changed))
    rejected = []
    for name, changed in variants:
        try:
            guard(changed, replay=False)
        except AssertionError:
            rejected.append(name)
        else:
            raise AssertionError('accepted corrupted milestone evidence: ' + name)
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-receipt', type=Path)
    parser.add_argument('--guest-receipt', type=Path)
    parser.add_argument('--write-receipt', type=Path)
    parser.add_argument('--verify-receipt', type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        require(not any((args.native_receipt, args.guest_receipt, args.write_receipt)), 'read-only verification mode')
        value = read(args.verify_receipt.resolve())
        guard(value, replay=True)
        require(value['receipt_controls'] == controls(value), 'all recorded receipt controls replayed')
    else:
        require(all((args.native_receipt, args.guest_receipt, args.write_receipt)), 'two actual receipts and one formal output')
        source = native.snapshot()
        native_path = owned(args.native_receipt.resolve())
        value = dict(schema=SCHEMA, status='milestone_passed', base=BASE, source=source, limits=LIMITS,
                     windows_network_changes=0, public_connections=0, native=ref(native_path),
                     guest=ref(args.guest_receipt.resolve()), native_artifacts=native_guard(read(native_path), source),
                     counts=dict(shared=1027, retained=1017, added=10, no_std=3, native_controls=8,
                                 positive_guest_boots=4, necessary_guest_failures=1))
        guard(value, replay=True)
        value['receipt_controls'] = controls(value)
        destination = args.write_receipt.resolve()
        require(destination.parent == (ROOT/'docs').resolve() and not destination.exists(), 'new formal documentation receipt')
        destination.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8', newline='\n')
        require(read(destination) == value and native.snapshot() == source, 'formal JSON round trip and unchanged source')
    print('TCP_DHCP_RECOVERY_MAINLINE_OK shared=1027 retained=1017 added=10 no_std=3 native_controls=8 '
          'positive_guest_boots=4 necessary_guest_failures=1 receipt_controls=' + str(len(value['receipt_controls']))
          + ' fresh_boots=0 windows_network_changes=0', flush=True)


if __name__ == '__main__':
    main()
