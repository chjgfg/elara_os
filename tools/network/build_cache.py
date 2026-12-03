"""Reuse the existing network Cargo cache, keeping only final build artifacts."""
from pathlib import Path
import shutil

CACHE_ROOT = Path('D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache')
FINAL_NAMES = {'kernel': 'elara-user-kernel', 'app': 'elara-user-fixture',
               'shell-contract': 'libelara_shell_contract_ffi.a'}


def checked_cache(path):
    selected = Path(path).resolve()
    if selected != CACHE_ROOT.resolve() or not selected.is_dir():
        raise AssertionError('select the existing shared network build cache')
    return selected


def native_environment(environment, cache_root):
    return dict(environment, CARGO_TARGET_DIR=str(checked_cache(cache_root) / 'native'),
                CARGO_INCREMENTAL='0')


def wrap_guest_capture(app, cache_root):
    root = checked_cache(cache_root)
    original = app.capture

    def capture(command, *positional, **keywords):
        command = list(command)
        mirror = None
        if str(command[0]) == 'cargo':
            if '--target-dir' not in command:
                raise AssertionError('explicit guest Cargo component required')
            at = command.index('--target-dir') + 1
            destination = Path(command[at])
            component = destination.name
            if component not in FINAL_NAMES:
                raise AssertionError('unexpected guest Cargo component ' + component)
            selected = root / component
            command[at] = selected
            relative = Path('x86_64-unknown-none/release') / FINAL_NAMES[component]
            mirror = selected / relative, destination / relative
        result = original(command, *positional, **keywords)
        if mirror and result['exit_code'] == 0:
            source, destination = mirror
            if not source.is_file():
                raise AssertionError('compiled final artifact missing')
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        return result

    app.capture = capture
    return app
