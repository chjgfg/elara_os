"""Accept only native Cargo debug-profile savings; no network capability claim."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'AGENTS.md').is_file())
sys.path.insert(0, str(ROOT / 'tools/network'))
import build_cache as cache
import user_dns_records as records
import nss_edns_mainline as integrated

KEYS = ('CARGO_TARGET_DIR', 'CARGO_INCREMENTAL', 'TEMP', 'TMP', 'TMPDIR',
        'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR',
        'CARGO_PROFILE_DEV_DEBUG', 'CARGO_PROFILE_TEST_DEBUG')
SOURCES = ('build_cache.py', 'user_dns_records.py', 'nss_edns_mainline.py')
RECEIPT = ROOT / 'docs/network-native-cache-profile-acceptance-2026-12-06.json'
PACKAGE = 'elara-network-cache-profile-check'
SCHEMA = 'elara.native-cache-profile.v1'
LIMITS = ['Only native_environment and user_dns_records dev/test environment paths',
          'Guest/release, direct rustc/Zig and existing artifact sizes are unchanged',
          'No new network capability, guest/public acceptance, cleanup or measured GiB saving',
          'No Windows network configuration changes or public connections']
FIXTURE = {
    'Cargo.toml': '[package]\nname = "' + PACKAGE + '"\nversion = "0.0.0"\n'
                  'edition = "2021"\n[workspace]\n[lib]\npath = "lib.rs"\n'
                  '[profile.dev]\ndebug = 2\n[profile.test]\ndebug = 2\n',
    'Cargo.lock': 'version = 4\n\n[[package]]\nname = "' + PACKAGE + '"\n'
                  'version = "0.0.0"\n',
    'lib.rs': 'pub fn value() -> u8 { 7 }\n#[cfg(test)]\nmod tests {\n'
              '    #[test]\n    fn profile_contract() {\n'
              '        assert_eq!(super::value(), 7);\n    }\n}\n',
}


def require(ok, gate):
    """Fail closed at a named acceptance gate."""
    if not ok:
        raise AssertionError(gate)


def sha(raw):
    """Hash exact bytes, including raw command output."""
    return hashlib.sha256(raw).hexdigest()


def denied(call, gate):
    """Prove a designated common acceptance assertion actually fails."""
    try:
        call()
    except AssertionError:
        return gate
    raise AssertionError('necessary-gate-did-not-fail:' + gate)


def ref(path, *, preserve_name=False):
    """Hash exact bytes, retaining Cargo's dispatch name when requested."""
    path = (Path(os.path.abspath(path)) if preserve_name
            else Path(path).resolve(strict=True))
    require(path.is_file(), 'existing-regular-file')
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def save(path, value):
    """Write exclusively and read back every byte before continuing."""
    raw = value if isinstance(value, bytes) else (
        json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode()
    with path.open('xb') as stream:
        require(stream.write(raw) == len(raw), 'complete-exclusive-write')
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == raw, 'exclusive-write-byte-roundtrip')


def function(module, name, transform, **overrides):
    """Compile only a copied function AST; never alter a production module."""
    tree = ast.parse(Path(module.__file__).read_bytes())
    node, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    transform(node)
    scope = dict(vars(module), **overrides)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])),
                 '<in-memory-profile-control>', 'exec'), scope)
    return scope[name]


def contract():
    """Check the live chain and three necessary in-memory mechanism omissions."""
    before = dict(os.environ)
    root = cache.checked_cache(cache.CACHE_ROOT)
    native, temporary = root / 'native', root / 'native/tmp'
    require(native.is_dir() and temporary.is_dir(), 'existing-native-and-tmp')
    expected = dict(before, CARGO_TARGET_DIR=str(native), CARGO_INCREMENTAL='0',
                    CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0')
    require(cache.native_environment(before, root) == expected, 'helper-exact-parent-preservation')
    expected.update({k: str(temporary) for k in ('TEMP', 'TMP', 'TMPDIR')})
    expected.update({k: str(native) for k in ('ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR')})
    require(records.environment(root) == integrated.environment() == expected, 'live-nine-field-bridge')
    seeded = dict(before, CARGO_PROFILE_DEV_DEBUG='2', CARGO_PROFILE_TEST_DEBUG='2')
    proxy_os = SimpleNamespace(environ=seeded)
    def clone(helper, bypass=False):
        def change(node):
            calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute) and n.func.attr == 'native_environment']
            require(len(calls) == 1, 'one-live-bridge-helper-call')
            if bypass:
                calls[0].func = ast.Name(id='dict', ctx=ast.Load())
                calls[0].args, calls[0].keywords = [ast.Attribute(value=ast.Name(id='os', ctx=ast.Load()), attr='environ', ctx=ast.Load())], []
        return function(records, 'environment', change, os=proxy_os,
                        build_cache=SimpleNamespace(**(vars(cache) | {'native_environment': helper})))
    def zero(actual):
        require(all(actual.get(k) == '0' for k in KEYS[-2:]), 'both-debug-profiles-zero')
    zero(clone(cache.native_environment)(root))
    controls = []
    for key in KEYS[-2:]:
        def omit(node):
            hits = [n for n in ast.walk(node) if isinstance(n, ast.Call)
                    and any(k.arg == key for k in n.keywords)]
            require(len(hits) == 1, 'one-helper-keyword:' + key)
            hits[0].keywords = [k for k in hits[0].keywords if k.arg != key]
        mutant = function(cache, 'native_environment', omit)
        actual = clone(mutant)(root)
        require(actual[key] == '2', 'specific-omission-reached:' + key)
        controls.append(denied(lambda: zero(actual), 'omit-' + key))
    actual = clone(cache.native_environment, True)(root)
    require(all(actual[k] == '2' for k in KEYS[-2:]), 'bridge-bypass-reached')
    controls.append(denied(lambda: zero(actual), 'bridge-bypass-native-environment'))
    for wrong in (ROOT, ROOT / 'target', native):
        denied(lambda: cache.checked_cache(wrong), 'reject-outside-cache-root:' + str(wrong))
    require(dict(os.environ) == before, 'parent-environment-unchanged')
    return dict(environment={k: expected[k] for k in KEYS},
                controls=controls,
                rejected_roots=list(map(str, (ROOT, ROOT / 'target', native))),
                parent_sha256=sha(json.dumps(before, sort_keys=True).encode()))


def capture(argv, output, name, env, cwd):
    """Record a real command before judging its result; no shell or retry."""
    done = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=300)
    save(output / (name + '.log'), done.stdout)
    value = dict(argv=argv, cwd=str(cwd), environment={k: env[k] for k in KEYS},
                 exit_code=done.returncode, log=ref(output / (name + '.log')))
    save(output / (name + '.json'), value)
    return value


def artifact(command, test):
    """Parse original Cargo JSON and demand a real debug-zero fixture artifact."""
    require(command['exit_code'] == 0, 'successful-cargo-command')
    messages = [json.loads(line) for line in Path(command['log']['path']).read_text(encoding='utf-8').splitlines() if line.startswith('{')]
    artifacts = [m for m in messages if m.get('reason') == 'compiler-artifact']
    require(artifacts and all(m['target']['name'] == PACKAGE.replace('-', '_') for m in artifacts), 'only-fixture-compiled')
    require(all(m['profile']['debuginfo'] == 0 and type(m['profile']['test']) is bool for m in artifacts), 'all-real-fixture-artifacts-debug-zero')
    selected, = [m for m in artifacts if m['profile']['test'] is test]
    require(selected['profile']['debuginfo'] == 0 and selected['profile']['test'] is test, 'actual-cargo-debug-zero-and-test-profile')
    require(any(m.get('reason') == 'build-finished' and m.get('success') is True for m in messages), 'cargo-build-finished-success')
    return selected


def validate(value, output):
    """Independently re-read sources, fixtures, commands, artifacts and gates."""
    require(value['schema'] == SCHEMA and value['status'] == 'native_build_profile_passed', 'build-profile-only-receipt')
    require(value['limits'] == LIMITS, 'only-two-native-environment-paths-claimed')
    require(value['sources'] == [ref(ROOT / 'tools/network' / n) for n in SOURCES], 'three-production-source-sha')
    require(value['script'] == ref(ROOT / 'tools/network/build_cache_profile_acceptance.py'), 'installed-script-sha')
    require(value['cargo'] == ref(value['cargo']['path'], preserve_name=True), 'cargo-executable-sha')
    current = contract()
    # Each invocation proves its own parent is unchanged. Independent processes
    # may start with different unrelated environment values.
    require(set(value['contract']) == set(current) and all(
        value['contract'][k] == current[k]
        for k in ('environment', 'controls', 'rejected_roots')),
        'fresh-environment-and-mechanism-gates')
    parent = value['contract']['parent_sha256']
    require(isinstance(parent, str) and len(parent) == 64
            and all(c in '0123456789abcdef' for c in parent),
            'recorded-invocation-parent-environment-identity')
    require(value['rlib_before'] == value['rlib_after'] == ref(cache.CACHE_ROOT / 'native/debug/libelara_os.rlib'), 'fixed-root-rlib-unchanged')
    for name, content in FIXTURE.items():
        require((output / 'fixture' / name).read_bytes() == content.encode(), 'exact-no-dependency-fixture:' + name)
    commands = value['commands']
    require(len(commands) == 3, 'exactly-two-cargo-commands-and-one-test')
    for name, command in zip(('build', 'test', 'execute'), commands):
        require(json.loads((output / (name + '.json')).read_bytes()) == command and command['log'] == ref(output / (name + '.log')), 'original-command-record-and-raw-log')
    manifest = str(output / 'fixture/Cargo.toml')
    for index, mode in enumerate(('build', 'test')):
        command = commands[index]
        wanted = [value['cargo']['path'], mode, '--manifest-path', manifest,
                  '--offline', '--locked', '--message-format=json'] + (['--no-run'] if index else [])
        require(command['argv'] == wanted and command['cwd'] == str(output / 'fixture') and command['environment'] == value['contract']['environment'], 'exact-offline-fixture-cargo-invocation')
        selected = artifact(command, bool(index))
        require(Path(selected['manifest_path']).resolve() == Path(manifest) and Path(selected['target']['src_path']).resolve() == output / 'fixture/lib.rs', 'fixture-manifest-and-source-execution-path')
    executable = artifact(commands[1], True)['executable']
    require(executable and Path(executable).resolve().is_relative_to((cache.CACHE_ROOT / 'native/debug/deps').resolve()), 'test-executable-inside-existing-native-cache')
    require(commands[2]['argv'] == [executable, '--test-threads=1'] and commands[2]['exit_code'] == 0 and commands[2]['cwd'] == str(output / 'fixture') and commands[2]['environment'] == value['contract']['environment'], 'actual-fixture-test-execution')
    raw = Path(commands[2]['log']['path']).read_text(encoding='utf-8')
    require('test tests::profile_contract ... ok' in raw and 'test result: ok. 1 passed; 0 failed;' in raw, 'real-one-test-passed-output')
    files = [Path(p) for a in (artifact(commands[0], False), artifact(commands[1], True)) for p in a['filenames']]
    files += [output / n for n in ('inputs.json', 'build.log', 'build.json', 'test.log', 'test.json', 'execute.log', 'execute.json')]
    files += [output / 'fixture' / n for n in FIXTURE]
    require(value['artifacts'] == [ref(p) for p in files], 'complete-original-artifact-references')
    require(all(p.resolve().is_relative_to((cache.CACHE_ROOT / 'native').resolve()) for a in (artifact(commands[0], False), artifact(commands[1], True)) for p in map(Path, a['filenames'])), 'all-cargo-artifacts-in-original-cache')
    require(json.loads((output / 'inputs.json').read_bytes()) == {k: value[k] for k in ('sources', 'script', 'contract', 'cargo', 'rlib_before')}, 'pre-build-input-record-roundtrip')


def main():
    """Run once, or replay in a separate process without compiling or booting."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=('run', 'verify'))
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    require(output != (ROOT / 'target').resolve() and output.is_relative_to((ROOT / 'target').resolve()) and not output.is_relative_to(cache.CACHE_ROOT.resolve()), 'output-inside-target-outside-unique-cache')
    require(Path(__file__).resolve() == ROOT / 'tools/network/build_cache_profile_acceptance.py', 'run-reviewed-installed-script-only')
    if args.stage == 'verify':
        value = json.loads((output / 'acceptance.json').read_bytes())
        require(value['process_id'] != os.getpid(), 'independent-process-required')
        require(RECEIPT.read_bytes() == (output / 'acceptance.json').read_bytes(), 'formal-receipt-byte-roundtrip')
        validate(value, output)
        verified = dict(schema=SCHEMA, status='independent_build_profile_replay_passed', receipt=ref(RECEIPT), fresh_builds=0, fresh_guest_boots=0, limits=LIMITS)
        path = output / 'verification.json'
        if path.exists():
            expected = (json.dumps(verified, ensure_ascii=False, indent=2) + '\n').encode()
            require(path.read_bytes() == expected and json.loads(path.read_bytes()) == verified, 'existing-identical-verification-readonly-replay')
        else:
            save(path, verified)
    else:
        require(not RECEIPT.exists() and not output.exists(), 'exclusive-new-run-and-receipt')
        output.mkdir(parents=True)
        (output / 'fixture').mkdir()
        for name, content in FIXTURE.items():
            save(output / 'fixture' / name, content.encode())
        sources = [ref(ROOT / 'tools/network' / n) for n in SOURCES]
        script = ref(__file__)
        evidence = contract()
        env = integrated.environment()
        cargo = ref(shutil.which('cargo'), preserve_name=True)
        before = ref(cache.CACHE_ROOT / 'native/debug/libelara_os.rlib')
        save(output / 'inputs.json', dict(sources=sources, script=script, contract=evidence, cargo=cargo, rlib_before=before))
        commands = []
        for index, mode in enumerate(('build', 'test')):
            argv = [cargo['path'], mode, '--manifest-path', str(output / 'fixture/Cargo.toml'), '--offline', '--locked', '--message-format=json'] + (['--no-run'] if index else [])
            commands.append(capture(argv, output, mode, env, output / 'fixture'))
            artifact(commands[-1], bool(index))
        executable = artifact(commands[1], True)['executable']
        require(executable and Path(executable).resolve().is_relative_to((cache.CACHE_ROOT / 'native/debug/deps').resolve()), 'only-execute-generated-cache-test')
        commands.append(capture([executable, '--test-threads=1'], output, 'execute', env, output / 'fixture'))
        artifacts = [ref(p) for a in (artifact(commands[0], False), artifact(commands[1], True)) for p in a['filenames']]
        artifacts += [ref(output / n) for n in ('inputs.json', 'build.log', 'build.json', 'test.log', 'test.json', 'execute.log', 'execute.json')]
        artifacts += [ref(output / 'fixture' / n) for n in FIXTURE]
        value = dict(schema=SCHEMA, status='native_build_profile_passed', process_id=os.getpid(), contract=evidence, sources=sources, script=script, cargo=cargo, rlib_before=before, rlib_after=ref(cache.CACHE_ROOT / 'native/debug/libelara_os.rlib'), commands=commands, artifacts=artifacts, limits=LIMITS)
        validate(value, output)
        save(output / 'acceptance.json', value)
        save(RECEIPT, value)
        require(RECEIPT.read_bytes() == (output / 'acceptance.json').read_bytes(), 'formal-receipt-byte-roundtrip')
    print('NATIVE_CACHE_PROFILE_' + args.stage.upper() + '_OK', flush=True)


if __name__ == '__main__':
    main()
