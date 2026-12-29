"""Frozen, independent-increment matrix; never claims all of category 3.4.

Each lane executes current source, not historical development receipts. No
Windows configuration change, cleanup, commit or push is performed here.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
BASELINE = '8fc0e980f23ef7286d7c58c47a8f7887d72e78ec'
DEADLINE_BEFORE = '7fb2acbe807739164550a5754f1d6d29b00601fd'
OUTPUT_BEFORE = '023c84d60ae40027520ec8d78e6759dc7abe7802'
SUFFIXES = {'.rs', '.c', '.h', '.S', '.ld', '.py', '.toml', '.lock', '.md', '.json'}
META = {'docs/network.md', 'docs/network-resume.md'}
EXCLUDE_FILES = {'.gitattributes', 'AGENTS.md', 'README.md', 'docs/shell-scripting.md',
    'tests/script_cli.rs', 'src/network/tcp/channels/mod.rs',
    'docs/network-interactive.md', 'tools/network/interactive.py',
    'docs/network-https-ring3-acceptance-2026-12-11-r6.json'}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1048576), b''):
            h.update(block)
    return h.hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if json.loads(path.read_text(encoding='utf-8')) != value:
        raise AssertionError('JSON roundtrip: ' + str(path))


def inputs():
    paths = {ROOT / n for n in ['Cargo.toml', 'Cargo.lock', 'AGENTS.md',
        'docs/network-manual-config-foundation-contract.md']}
    for name in ['src', 'tests', 'tools/network', 'tools/user_runtime', '.cargo']:
        folder = ROOT / name
        if not folder.is_dir():
            continue
        paths.update(p for p in folder.rglob('*') if p.is_file() and p.suffix in SUFFIXES
                     and not {'target', '__pycache__', '.git'} & set(p.relative_to(ROOT).parts))
    paths.update((ROOT / 'docs').glob('*.json'))
    import netd_supervision_acceptance as netd
    import authenticated_time
    paths.update(ROOT / name for name in netd.source()['entries'])
    paths.update(ROOT / name for name in authenticated_time.lifecycle.source())
    paths = {p for p in paths if p.relative_to(ROOT).as_posix() not in META}
    return {p.relative_to(ROOT).as_posix(): dict(bytes=p.stat().st_size, sha256=digest(p))
            for p in sorted(paths)}


def ownership():
    changed = subprocess.check_output(['git', 'ls-files', '-m', '-o', '--exclude-standard'],
                                      cwd=ROOT, text=True).splitlines()
    owned, protected = [], {}
    for name in sorted(set(changed)):
        path = ROOT / name
        if (name in EXCLUDE_FILES or name.startswith('docs/examples/shell-lab/')
                or '__pycache__' in path.parts):
            if path.is_file():
                protected[name] = digest(path)
            continue
        if (name in META or name == 'docs/network-manual-config-foundation-contract.md'
                or name.startswith(('src/network/', 'src/network_runtime/', 'src/user_runtime/',
                                    'tests/service_manager/runtime/', 'tools/network/'))
                or name in {'src/service_manager/access.rs', 'src/service_manager/kernel.rs',
                            'tests/service_manager/runtime.rs'}):
            if not path.is_file():
                raise AssertionError('no unreviewed deleted input: ' + name)
            owned.append(name)
        else:
            raise AssertionError('unclassified workspace modification requires review: ' + name)
    return dict(files=owned, protected=protected)


def execute(out, name, command):
    command = list(map(str, command))
    print('FOUNDATION_COMMAND', name, subprocess.list2cmdline(command), flush=True)
    log = out / (name + '.log')
    temp = out / 'compiler-temp' / name
    temp.mkdir(parents=True)
    with log.open('x', encoding='utf-8', newline='') as handle:
        process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
                PYTHONUTF8='1', RUST_MIN_STACK='16777216', TEMP=str(temp), TMP=str(temp),
                TMPDIR=str(temp), ZIG_LOCAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-local'),
                ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-global')), text=True,
            encoding='utf-8', errors='replace', bufsize=1)
        try:
            for line in process.stdout:
                handle.write(line); handle.flush(); print(line, end='', flush=True)
            code = process.wait()
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.terminate(); process.wait()
    row = dict(name=name, command=command, exit_code=code,
               log=log.name, log_sha256=digest(log))
    save(out / (name + '-execution.json'), row)
    if code:
        raise RuntimeError('foundation step failed: ' + name)
    return row


def script(name, out, *extra):
    return [sys.executable, '-X', 'utf8', '-B', '-u', ROOT / 'tools/network' / (name + '.py'),
            '--out-dir', out, *extra]


def worker(kind, out):
    if kind == 'shared':
        import tls_provider_acceptance as native
        scope = json.loads((out / 'ownership.json').read_text(encoding='utf-8'))
        native.native(out / 'native', expected_tests=1432,
                      extra_rust=[n for n in scope['files'] if n.endswith('.rs')])
    elif kind == 'default':
        import default_boot
        default_boot.run(out / 'default-image', build_only=True)
        import manual_config_default_smoke
        manual_config_default_smoke.run(out / 'default-image', out / 'default-smoke')
    elif kind == 'regressions':
        import netd_supervision_acceptance as original
        original.regressions(out / 'regressions')
    else:
        raise ValueError('known worker required')


def matrix(out):
    py = [sys.executable, '-X', 'utf8', '-B', '-u', Path(__file__).resolve()]
    dependency = out / 'native/native.json'
    execute(out, 'shared', [*py, '--out-dir', out, '--worker', 'shared'])
    execute(out, 'focused', ['cargo', 'test', '--offline', '--locked', '--lib',
                             'manual_config', '--', '--nocapture'])
    controls = ['--dependency-receipt', dependency]
    lanes = [
        [('retirement', script('manual_config_controls', out / 'retirement', *controls)),
         ('service-controls', script('manual_config_service_controls', out / 'service-controls', *controls)),
         ('abi-controls', script('manual_config_abi_controls', out / 'abi-controls', *controls))],
        [('supervised-controls', script('manual_config_supervised_controls', out / 'supervised-controls', *controls)),
         ('file-controls', script('manual_config_file_controls', out / 'file-controls', *controls))],
        [('dns-sdk', script('manual_config_service_acceptance', out / 'dns-sdk')),
         ('control-sdk', script('manual_config_sdk_acceptance', out / 'control-sdk')),
         ('sdk-controls', script('manual_config_sdk_controls', out / 'sdk-controls')),
         ('cli', script('dhcp_control_acceptance', out / 'cli', '--native-only')),
         ('cli-controls', script('manual_config_cli_controls', out / 'cli-controls')),
         ('cli-build', script('manual_config_cli_build', out / 'cli-build', '--metadata-evidence', out / 'cli')),
         ('deadline', script('dhcp_deadline_acceptance', out / 'deadline', '--before-commit', DEADLINE_BEFORE)),
         ('output', script('output_record_acceptance', out / 'output', '--before-commit', OUTPUT_BEFORE)),
         ('netd', script('manual_config_netd_acceptance', out / 'netd')),
         ('netd-compat', script('net_service_acceptance', out / 'netd-compat')),
         ('request', script('manual_config_request_acceptance', out / 'request')),
         ('default', [*py, '--out-dir', out, '--worker', 'default']),
         ('regressions', [*py, '--out-dir', out, '--worker', 'regressions'])],
    ]
    def lane(steps):
        return [execute(out, name, command) for name, command in steps]
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(lane, steps) for steps in lanes]
        results = [job.result() for job in jobs]
    return results


def run(out):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('fresh target-only formal foundation directory')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    if head != BASELINE:
        raise AssertionError('explicit foundation baseline')
    out.mkdir(parents=True)
    save(out / 'ownership.json', ownership())
    frozen = inputs()
    save(out / 'inputs.json', frozen)
    with tarfile.open(out / 'frozen-inputs.tar.gz', 'w:gz') as archive:
        for name in frozen:
            archive.add(ROOT / name, arcname=name, recursive=False)
    state = dict(schema='elara.manual-config-foundation-results.v1', status='running',
        baseline=head, complete_category_3_4=False, complete_network_plan=False,
        manual_apply_ring3=False, windows_configuration_changes=0)
    save(out / 'formal.json', state)
    try:
        results = matrix(out)
        if inputs() != frozen:
            raise AssertionError('formal inputs changed during matrix')
        for name, value in json.loads((out / 'ownership.json').read_text(encoding='utf-8'))['protected'].items():
            if digest(ROOT / name) != value:
                raise AssertionError('protected workspace input changed: ' + name)
        state.update(status='results_passed', lanes=results)
        save(out / 'formal.json', state)
        files = {p.relative_to(out).as_posix(): dict(bytes=p.stat().st_size, sha256=digest(p))
                 for p in sorted(out.rglob('*')) if p.is_file()}
        save(out / 'inventory.json', files)
        print('MANUAL_FOUNDATION_RESULTS_OK rust_tests=1432 complete_category_3_4=false', flush=True)
    except BaseException as error:
        state.update(status='failed', error=repr(error))
        save(out / 'formal.json', state)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--worker', choices=['shared', 'default', 'regressions'])
    args = parser.parse_args()
    worker(args.worker, args.out_dir.resolve()) if args.worker else run(args.out_dir)
