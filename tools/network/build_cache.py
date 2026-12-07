"""Reuse the existing network Cargo cache, keeping only final build artifacts."""
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import shutil
import time

CACHE_ROOT = Path('D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache')
FINAL_NAMES = {'kernel': 'elara-user-kernel', 'app': 'elara-user-fixture',
               'shell-contract': 'libelara_shell_contract_ffi.a'}
LOCK_TIMEOUT_SECONDS = 1800
LOCK_POLL_SECONDS = 0.1


def checked_cache(path):
    selected = Path(path).resolve()
    if selected != CACHE_ROOT.resolve() or not selected.is_dir():
        raise AssertionError('select the existing shared network build cache')
    return selected


def native_environment(environment, cache_root):
    return dict(environment, CARGO_TARGET_DIR=str(checked_cache(cache_root) / 'native'),
                CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0',
                CARGO_PROFILE_TEST_DEBUG='0')


def _lock_byte(handle, *, release=False):
    """Acquire or release the same nonblocking byte lock on each host."""
    handle.seek(0)
    if os.name == 'nt':
        import msvcrt
        mode = msvcrt.LK_UNLCK if release else msvcrt.LK_NBLCK
        msvcrt.locking(handle.fileno(), mode, 1)
    else:
        import fcntl
        mode = fcntl.LOCK_UN if release else fcntl.LOCK_EX | fcntl.LOCK_NB
        fcntl.flock(handle.fileno(), mode)


@contextmanager
def _guest_build_lock(root, timeout=LOCK_TIMEOUT_SECONDS):
    """Hold the existing cache across all Cargo checks and artifact copies."""
    root = checked_cache(root)
    path = root / '.guest-build.lock'
    if path.resolve().parent != root:
        raise AssertionError('guest build lock must remain in cache root')
    started = time.monotonic()
    announced = False
    next_notice = started
    with path.open('a+b', buffering=0) as handle:
        if os.fstat(handle.fileno()).st_size == 0:
            handle.write(b'\0')
        while True:
            try:
                _lock_byte(handle)
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN,
                                       errno.EDEADLK):
                    raise
                now = time.monotonic()
                if now >= next_notice:
                    print('NETWORK_GUEST_CACHE_LOCK_WAIT path=' + str(path)
                          + ' timeout_seconds=' + str(timeout), flush=True)
                    announced = True
                    next_notice = now + 10
                remaining = timeout - (now - started)
                if remaining <= 0:
                    raise TimeoutError('guest build cache lock timed out: '
                                       + str(path)) from error
                time.sleep(min(LOCK_POLL_SECONDS, remaining))
        try:
            if announced:
                print('NETWORK_GUEST_CACHE_LOCK_ACQUIRED path=' + str(path),
                      flush=True)
            yield
        finally:
            _lock_byte(handle, release=True)


def wrap_guest_capture(app, cache_root):
    """Serialize one complete build and mirror only actual Cargo builds."""
    root = checked_cache(cache_root)
    previous_root = getattr(app, '_network_guest_cache_root', None)
    if previous_root is not None:
        if previous_root != root:
            raise AssertionError('guest builder already uses another cache')
        return app
    original = app.capture
    original_build_kernel = app.build_kernel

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
            if len(command) > 1 and str(command[1]) == 'build':
                mirror = selected / relative, destination / relative
        result = original(command, *positional, **keywords)
        if mirror and result['exit_code'] == 0:
            source, destination = mirror
            if not source.is_file():
                raise AssertionError('compiled final artifact missing')
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        return result

    def build_kernel(*positional, **keywords):
        """Keep feature selection and final local images under one lock."""
        with _guest_build_lock(root):
            return original_build_kernel(*positional, **keywords)

    app.capture = capture
    app.build_kernel = build_kernel
    app._network_guest_cache_root = root
    return app
