"""Immutable command evidence and serialized existing-cache execution."""
from __future__ import annotations
from contextlib import contextmanager
import datetime
import threading
import time
from common import *
import toolchain

# Persist the whole effective environment without inheriting credentials or
# unrelated application settings. Compiler-specific additions are explicit at
# each call site and are also persisted verbatim. This changes no host setting.
INHERITED_ENV = frozenset(('SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'PATH',
    'PROCESSOR_ARCHITECTURE', 'PROCESSOR_ARCHITEW6432', 'NUMBER_OF_PROCESSORS',
    'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES',
    'PROGRAMFILES(X86)', 'PROGRAMW6432', 'HOMEDRIVE', 'HOMEPATH', 'HOME',
    'CARGO_HOME', 'RUSTUP_HOME', 'INCLUDE', 'LIB', 'LIBPATH', 'VCINSTALLDIR',
    'VCTOOLSINSTALLDIR', 'VCTOOLSVERSION', 'VSINSTALLDIR', 'WINDOWSSDKDIR',
    'WINDOWSSDKVERSION', 'UNIVERSALCRTSDKDIR', 'UCRTVERSION', 'VSCMD_VER',
    'VSCMD_ARG_TGT_ARCH', 'VSCMD_ARG_HOST_ARCH'))


def environment():
    helper = module('m1_current_cache_helpers', ROOT / 'tools/network/build_cache.py')
    need(helper.checked_cache(CACHE) == CACHE, 'sole-existing-network-cache')
    need((CACHE / '.guest-build.lock').is_file(), 'existing-shared-cache-lock')
    env = {key: value for key, value in os.environ.items() if key.upper() in INHERITED_ENV}
    for key in list(env):
        if (key in ('RUSTFLAGS', 'RUSTDOCFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS',
                   'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTC_WRAPPER',
                   'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER', 'RUST_BACKTRACE', 'RUST_LIB_BACKTRACE', 'ELARA_USER_ELF')
                or key.startswith('CARGO_TARGET_') and key.endswith('_RUSTFLAGS')):
            env.pop(key)
    env = helper.native_environment(env, CACHE)
    env.update(RUST_MIN_STACK='16777216', RUST_BACKTRACE='0', RUST_LIB_BACKTRACE='0',
               TEMP=str(CACHE / 'native/tmp'), TMP=str(CACHE / 'native/tmp'), TMPDIR=str(CACHE / 'native/tmp'),
               ZIG_GLOBAL_CACHE_DIR=str(CACHE / 'native/zig-global-cache'),
               ZIG_LOCAL_CACHE_DIR=str(CACHE / 'native/zig-local-cache'),
               ELARA_LARGE_ELF_PROBE=str(ROOT / 'target/network-tls-feasibility-20261203/probe.elf'))
    for key in ('CARGO_TARGET_DIR', 'TEMP', 'TMP', 'TMPDIR', 'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR'):
        p = owned(env[key])
        need(p.is_dir() and p.is_relative_to(CACHE), 'existing-cache-environment:' + key)
    return helper, env


def selected_environment(env):
    names = ('CARGO_TARGET_DIR', 'CARGO_INCREMENTAL', 'CARGO_PROFILE_DEV_DEBUG', 'CARGO_PROFILE_TEST_DEBUG',
             'TEMP', 'TMP', 'TMPDIR', 'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR', 'ELARA_LARGE_ELF_PROBE',
             'ELARA_USER_ELF', 'RUSTFLAGS', 'RUST_MIN_STACK', 'RUST_BACKTRACE', 'RUST_LIB_BACKTRACE')
    names += ('RUSTUP_TOOLCHAIN', 'RUSTC', 'RUSTDOC', 'PATH')
    names += ('RUSTC_WRAPPER', 'CC_x86_64_unknown_linux_gnu', 'AR_x86_64_unknown_linux_gnu',
              'CRATE_CC_NO_DEFAULTS', 'CFLAGS_x86_64_unknown_linux_gnu',
              'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER')
    return {k: env[k] for k in names if k in env}


def base_environment_contract(actual, frozen):
    need(isinstance(frozen, dict) and frozen
         and all(isinstance(k, str) and isinstance(v, str) for k, v in frozen.items())
         and actual == frozen, 'complete-frozen-base-environment')


def frozen_environment(frozen):
    helper, env = environment()
    env = toolchain.environment(frozen['toolchain'], env)
    base_environment_contract(env, frozen['base_environment'])
    return helper, env


def capture(directory, label, command, env, *, expected=0, stdin=None, timeout=1800):
    need(re.fullmatch('[a-zA-Z0-9_-]+', label), 'command-label')
    directory = owned(directory)
    command = toolchain.resolved(command, env)
    stdin_ref = None
    if stdin is not None:
        raw = stdin.encode('utf-8') if isinstance(stdin, str) else stdin
        write(directory / (label + '.stdin.rs'), raw)
        stdin_ref = ref(directory / (label + '.stdin.rs'))
    else:
        raw = None
    request = dict(schema='elara.large-exec.command.v1', command=command, cwd=str(ROOT), expected_exit=expected,
                   timeout_seconds=timeout, stdin=stdin_ref, environment=env, environment_sha256=sha(json.dumps(env, sort_keys=True).encode()),
                   selected_environment=selected_environment(env), started_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
    started = directory / (label + '-request.json')
    save(started, request)
    print('M1_COMMAND', subprocess.list2cmdline(command), flush=True)
    lines = []; expired = threading.Event(); child = None; code = None; failure = None
    def stop():
        expired.set()
        if child is not None and child.poll() is None:
            if os.name == 'nt':
                subprocess.run(['taskkill', '/PID', str(child.pid), '/T', '/F'], capture_output=True, timeout=30)
            else:
                child.kill()
    timer = threading.Timer(timeout, stop); now = time.monotonic()
    try:
        child = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.PIPE if raw is not None else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        timer.start()
        if raw is not None:
            def feed():
                try:
                    child.stdin.write(raw); child.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
            feeder = threading.Thread(target=feed, daemon=True); feeder.start()
        for line in iter(child.stdout.readline, b''):
            lines.append(line)
            print(line.decode('utf-8', 'replace'), end='', flush=True)
        code = child.wait()
        if raw is not None:
            feeder.join(timeout=5)
            need(not feeder.is_alive(), 'compiler-stdin-feeder-finished')
    except BaseException as error:
        failure = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        timer.cancel()
        if child is not None and child.poll() is None:
            stop(); code = child.wait()
        output = b''.join(lines); write(directory / (label + '.stdout.bin'), output)
        value = dict(schema='elara.large-exec.command-result.v1', request=ref(started), exit_code=code, timed_out=expired.is_set(),
                     failure=failure, stdout=ref(directory / (label + '.stdout.bin')), seconds=round(time.monotonic() - now, 3))
        save(directory / (label + '-result.json'), value)
    need(failure is None and not expired.is_set() and code == expected, 'actual-command-failure:' + label)
    return dict(reference=ref(directory / (label + '-result.json')), stdout=output.decode('utf-8', 'replace'),
                exit_code=code, timed_out=expired.is_set())


@contextmanager
def stage(output, name):
    import driver
    frozen, manifest, canonical = driver.gate(output, fresh_remote=True)
    path = output / name
    need(not path.exists(), 'stage-already-attempted-preserve-evidence:' + name)
    helper, env = frozen_environment(frozen)
    with helper._guest_build_lock(CACHE, timeout=0):
        need(driver.snapshot(manifest) == frozen['source'], 'same-source-under-existing-lock')
        path.mkdir()
        try:
            yield path, frozen, manifest, canonical, env
        except BaseException as error:
            save(path / 'failed.json', dict(status='failed_not_accepted', error=dict(type=type(error).__name__, message=str(error)),
                                          freeze=ref(output / 'freeze.json')))
            raise
        finally:
            need(driver.snapshot(manifest) == frozen['source'], 'stage-full-source-unchanged')
