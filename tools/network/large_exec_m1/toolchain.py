"""Pin actual compiler/tool executables; no compilation occurs in this module."""
from __future__ import annotations
import shutil
from common import *

FROZEN_ENV = 'ELARA_M1_FROZEN_TOOLS'
SYSTEM_TOOLS = ('ssh', 'scp', 'ssh-keygen')
RUST_TOOLS = ('rustc', 'rustdoc', 'cargo', 'rustfmt', 'clippy-driver', 'cargo-clippy')
PROJECT_TOOLS = {
    'zig': 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe',
    'qemu-system-x86_64': 'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe',
    'qemu-img': 'target/platform-tools/qemu-20260811/qemu-img.exe',
}


def identity(path):
    original = Path(path).absolute()
    need(original.is_file() and not original.is_symlink() and not original.is_junction(), 'actual-regular-tool-file')
    p = original.resolve(strict=True)
    need(p == original, 'actual-tool-real-path-no-redirection')
    raw = p.read_bytes()
    return dict(path=str(p), bytes=len(raw), sha256=sha(raw))


def current():
    launcher = shutil.which('rustup')
    need(launcher is not None, 'existing-Rustup-launcher')
    def query(*args):
        r = subprocess.run([launcher, *args], cwd=ROOT, capture_output=True, timeout=30)
        need(r.returncode == 0, 'readonly-Rustup-tool-resolution')
        return r.stdout.decode('utf-8').strip()
    active = query('show', 'active-toolchain')
    name = active.split()[0]
    need(name and name not in ('no', 'error:'), 'actual-active-Rust-toolchain')
    files = {tool: identity(query('which', tool)) for tool in RUST_TOOLS}
    bins = {str(Path(row['path']).parent) for row in files.values()}
    need(len(bins) == 1, 'one-real-Rust-toolchain-bin-directory')
    for tool, name_ in PROJECT_TOOLS.items():
        files[tool] = identity(source_path(name_))
    files['rustup'] = identity(launcher)
    for tool in SYSTEM_TOOLS:
        path = shutil.which(tool)
        need(path is not None, 'existing-original-system-tool:' + tool)
        files[tool] = identity(path)
    for tool in ('link', 'lld-link'):
        path = shutil.which(tool)
        if path is not None:
            files[tool] = identity(path)
    return dict(schema='elara.large-exec.toolchain.v1', active_toolchain=name, rust_bin=next(iter(bins)), files=files)


def validate(frozen):
    need(frozen == current(), 'exact-frozen-active-toolchain-and-executable-bytes')


def environment(frozen, env):
    validate(frozen)
    result = dict(env)
    result.update(RUSTUP_TOOLCHAIN=frozen['active_toolchain'], RUSTC=frozen['files']['rustc']['path'],
                  RUSTDOC=frozen['files']['rustdoc']['path'])
    result['PATH'] = frozen['rust_bin'] + os.pathsep + result.get('PATH', '')
    result[FROZEN_ENV] = json.dumps(frozen['files'], sort_keys=True, separators=(',', ':'))
    return result


def frozen_files(env):
    raw = env.get(FROZEN_ENV)
    need(isinstance(raw, str), 'explicit-frozen-tool-table')
    files = json.loads(raw)
    required = set(RUST_TOOLS) | set(PROJECT_TOOLS) | set(SYSTEM_TOOLS) | {'rustup'}
    need(isinstance(files, dict) and required <= set(files)
         and set(files) <= required | {'link', 'lld-link'}, 'exact-frozen-tool-table-roster')
    for name, row in files.items():
        need(isinstance(row, dict) and set(row) == {'path', 'bytes', 'sha256'}
             and isinstance(row['path'], str) and Path(row['path']).is_absolute()
             and isinstance(row['bytes'], int) and row['bytes'] > 0
             and isinstance(row['sha256'], str) and re.fullmatch('[0-9a-f]{64}', row['sha256']),
             'exact-frozen-tool-identity:' + name)
    need(env.get('RUSTC') == files['rustc']['path'] and env.get('RUSTDOC') == files['rustdoc']['path']
         and env.get('PATH', '').split(os.pathsep)[0] == str(Path(files['rustc']['path']).parent),
         'frozen-table-matches-explicit-compiler-environment')
    return files


def resolved(command, env):
    result = list(map(str, command))
    need(bool(result), 'nonempty-command')
    files = frozen_files(env)
    name = result[0]
    path = Path(name)
    if not path.is_absolute():
        need(name in files, 'only-frozen-bare-command:' + name)
        row = files[name]
        need(identity(row['path']) == row, 'unchanged-frozen-command-bytes:' + name)
        result[0] = row['path']
    else:
        actual = identity(path)
        key = path.stem.lower()
        if key in files:
            need(actual == files[key], 'absolute-tool-matches-frozen-identity:' + key)
        result[0] = actual['path']
    return result
