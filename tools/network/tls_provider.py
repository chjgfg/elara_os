"""Pinned Mbed TLS freestanding provider probe; uses the established D: cache."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import re
import shutil
import sys
import tarfile
import time
import urllib.request
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / 'target/network-guest-build-cache'
BASE = CACHE / 'native/tls-provider'
VERSION = '4.1.2'
SHA256 = '392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126'
ARCHIVE = BASE / ('mbedtls-' + VERSION + '.tar.bz2')
UPSTREAM = BASE / ('upstream-' + VERSION) / ('mbedtls-' + VERSION)
ZIG = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
SDK = ROOT / 'src/user_runtime/sdk'
PLATFORM = SDK / 'tls'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def source_identity():
    files = [Path(__file__), ROOT / 'Cargo.toml', ROOT / 'Cargo.lock']
    # Include the actual builder/observer closure and the Shell contract sources.
    # interactive.py is an unrelated, unimported tool owned by another session.
    for name in ['src', 'tools']:
        files.extend(path for path in (ROOT / name).rglob('*')
                     if path.is_file() and 'target' not in path.relative_to(ROOT).parts
                     and '__pycache__' not in path.parts
                     and path.relative_to(ROOT).as_posix() != 'tools/network/interactive.py'
                     and path.suffix in {'.rs', '.c', '.h', '.S', '.ld', '.toml', '.lock', '.py'})
    return {path.relative_to(ROOT).as_posix(): digest(path) for path in sorted(set(files))}


def environment():
    env = os.environ.copy()
    temporary = BASE / 'compiler-temp'
    temporary.mkdir(exist_ok=True)
    for key in ['TEMP', 'TMP', 'TMPDIR']:
        env[key] = str(temporary)
    env['ZIG_LOCAL_CACHE_DIR'] = str(CACHE / 'zig-local')
    env['ZIG_GLOBAL_CACHE_DIR'] = str(CACHE / 'zig-global')
    return env


def run(command, expected=0):
    start = time.monotonic()
    result = subprocess.run(list(map(str, command)), cwd=ROOT, env=environment(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    output = result.stdout.decode('utf-8', errors='replace')
    if output:
        print(output, end='', flush=True)
    require(result.returncode == expected, 'provider command failed: ' + str(command))
    return dict(command=list(map(str, command)), exit_code=result.returncode,
                output=output, seconds=round(time.monotonic() - start, 3))


def upstream(fetch):
    require(CACHE.is_dir() and ZIG.is_file(), 'existing D: cache and Zig')
    BASE.mkdir(exist_ok=True)
    if not ARCHIVE.is_file():
        require(fetch, 'missing pinned archive; use --fetch for the official release')
        url = 'https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-' + VERSION + '/' + ARCHIVE.name
        data = urllib.request.urlopen(url, timeout=90).read()
        require(hashlib.sha256(data).hexdigest() == SHA256, 'release hash mismatch')
        ARCHIVE.write_bytes(data)
    require(digest(ARCHIVE) == SHA256, 'pinned release bytes changed')
    # Reuse only archive-identical source bytes. Do not patch upstream.
    with tarfile.open(ARCHIVE) as archive:
        members = archive.getmembers()
        for member in members:
            relative = Path(member.name)
            require(not relative.is_absolute() and '..' not in relative.parts
                    and not member.issym() and not member.islnk(), 'unsafe release member')
        if not UPSTREAM.is_dir():
            UPSTREAM.parent.mkdir(exist_ok=True)
            archive.extractall(UPSTREAM.parent, filter='data')
        for member in members:
            if member.isfile():
                path = UPSTREAM.parent / member.name
                require(path.is_file() and path.read_bytes() == archive.extractfile(member).read(),
                        'upstream file changed: ' + member.name)
    return dict(version=VERSION, archive_sha256=SHA256, archive_bytes=ARCHIVE.stat().st_size)


def flags():
    crypto = UPSTREAM / 'tf-psa-crypto'
    directories = [PLATFORM, UPSTREAM / 'include', UPSTREAM / 'library', crypto / 'include',
                   crypto / 'core', crypto / 'dispatch', crypto / 'extras', crypto / 'platform',
                   crypto / 'utilities', crypto / 'drivers/builtin/include',
                   crypto / 'drivers/builtin/src']
    return [ZIG, 'cc', '-target', 'x86_64-freestanding', '-std=c11', '-nostdlib',
            '-isystem', ZIG.parent / 'lib/libc/include/x86_64-linux-musl',
            '-isystem', ZIG.parent / 'lib/libc/include/generic-musl',
            '-ffreestanding', '-fno-stack-protector', '-fno-unwind-tables',
            '-fno-asynchronous-unwind-tables', '-mno-red-zone', '-Oz', '-g0',
            '-Wall', '-Wextra', '-Werror', '-fPIC', '-ffunction-sections',
            '-fdata-sections', '-fvisibility=hidden',
            '-DMBEDTLS_CONFIG_FILE="config.h"',
            '-DTF_PSA_CRYPTO_CONFIG_FILE="crypto_config.h"',
            *[part for directory in directories for part in ['-I', directory]]]


def build(fetch=False):
    before = source_identity()
    source = upstream(fetch)
    out = BASE / 'objects'
    out.mkdir(exist_ok=True)
    crypto = UPSTREAM / 'tf-psa-crypto'
    sources = sorted((UPSTREAM / 'library').glob('*.c'))
    for directory in ['core', 'dispatch', 'extras', 'platform', 'utilities', 'drivers/builtin/src']:
        sources += sorted((crypto / directory).glob('*.c'))
    common = flags()
    headers = {p.relative_to(SDK).as_posix(): digest(p) for p in sorted(SDK.rglob('*.h'))}
    configuration = hashlib.sha256(json.dumps(headers, sort_keys=True).encode()).hexdigest()
    identity = hashlib.sha256((SHA256 + configuration + str(common) + digest(ZIG)).encode()).hexdigest()

    def compile_one(item):
        index, path = item
        destination = out / (str(index) + '-' + path.stem + '.o')
        stamp = destination.with_suffix('.json')
        key = hashlib.sha256((identity + digest(path) + str(path)).encode()).hexdigest()
        if destination.is_file() and stamp.is_file():
            previous = json.loads(stamp.read_text(encoding='utf-8'))
            if previous['key'] == key and previous['object_sha256'] == digest(destination):
                return destination
        result = run([*common, '-c', path, '-o', destination])
        save(stamp, dict(key=key, object_sha256=digest(destination), result=result))
        print('TLS_COMPILED', index + 1, '/', len(sources), path.name, flush=True)
        return destination

    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(compile_one, item) for item in enumerate(sources)]
        try:
            objects = [item.result() for item in pending]
        except BaseException:
            for item in pending:
                item.cancel()
            raise
    library = BASE / 'libelara-mbedtls.a'
    archive = run([ZIG, 'ar', 'rcs', library, *objects])
    binary = BASE / 'tls_provider_probe.elf'
    result = run([*common, '-static', '-Wl,-e,_start,--gc-sections,-s,--build-id=none,-z,max-page-size=4096,--no-undefined',
                  '-Wl,-T,' + str(ROOT / 'src/user_runtime/apps/link.ld'),
                  SDK / 'start.S', SDK / 'runtime.c', SDK / 'threads.c', SDK / 'thread.S',
                  PLATFORM / 'platform.c', ROOT / 'src/user_runtime/apps/tls_provider_probe/mod.c',
                  library, '-o', binary])
    require(binary.stat().st_size <= 1024 * 1024, 'provider exceeds M1 single-image bound')
    require(source_identity() == before, 'provider source changed during build')
    save(BASE / 'build.json', dict(source=source, source_sha256=before, configuration_sha256=configuration,
         objects=len(objects), archive=archive, link=result,
         elf=dict(path=str(binary), bytes=binary.stat().st_size, sha256=digest(binary)),
         ring3_executed=False, authenticated_tls=False))
    print('TLS_PROVIDER_BUILD_OK', 'objects=' + str(len(objects)),
          'elf_bytes=' + str(binary.stat().st_size), flush=True)


def ring3(output, branch, cpu_profile='max', repeats=1, *, extra_features=(), probe=None):
    before = source_identity()
    import unified_irq_acceptance as unified
    import build_cache
    qemu = ROOT / 'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe'
    require(qemu.is_file(), 'existing QEMU required')
    require(output.is_relative_to((ROOT / 'target').resolve()) and not output.exists(),
            'fresh evidence directory under target required')
    output.mkdir(parents=True)
    app = unified.users(qemu, ZIG)
    app.snapshot = source_identity
    build_cache.wrap_guest_capture(app, CACHE)
    features = ['network-tls-provider-probe']
    extra, cpu = {
        'approved': (None, cpu_profile),
        'denied': ('network-tls-provider-denied-control', cpu_profile),
        'unapproved': ('entropy-unapproved-control', cpu_profile),
        'unsupported': ('entropy-unsupported-control', 'max,rdseed=off'),
        'partial': ('entropy-partial-control', 'max'),
    }[branch]
    if extra:
        features.append(extra)
    features.extend(extra_features)
    kernel = app.build_kernel(output=output, features=features)
    shutil.copyfile(probe or BASE / 'tls_provider_probe.elf', output / 'probe.elf')
    disk, original, _ = unified.disk(app, output)
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(original)) as old:
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as new:
            for member in old.getmembers():
                new.addfile(member, old.extractfile(member))
            payload = (output / 'probe.elf').read_bytes()
            member = tarfile.TarInfo('bin/tls_provider_probe')
            member.mode, member.size = 0o111, len(payload)
            new.addfile(member, io.BytesIO(payload))
    volume = stream.getvalue()
    require(len(volume) <= 1024 * 1024, 'original boot archive capacity')
    with disk.open('r+b') as handle:
        handle.seek(1024 * 1024)
        handle.write(volume)
    command = [qemu, '-machine', 'pc', '-accel', 'tcg', '-cpu', cpu,
               '-smp', '2', '-m', '20M',
               '-object', 'memory-backend-ram,id=mem0,size=10M',
               '-object', 'memory-backend-ram,id=mem1,size=10M',
               '-numa', 'node,nodeid=0,cpus=0,memdev=mem0',
               '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
               '-numa', 'dist,src=0,dst=1,val=21',
               '-drive', f'file={disk},format=raw,if=ide,index=0,cache=writeback',
               '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
               '-no-reboot', '-net', 'none',
               '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', kernel]
    def capture_boot(label):
        observed = []
        try:
            return app.capture_vm(command, expected=33, on_line=observed.append)
        except BaseException as error:
            save(output / ('failed-' + label + '.json'),
                 dict(branch=branch, features=features,
                      command=list(map(str, command)),
                      stdout=''.join(observed), error=str(error)))
            raise

    result = capture_boot('boot')
    save(output / 'boot.json', result)
    expected = [*app.SCENARIOS[:-1], 'ring3_mbedtls_provider_drbg_clienthello_reclaim',
                app.SCENARIOS[-1]]
    require(re.findall(r'^PASS (\S+)', result['stdout'], re.M) == expected,
            'complete original boot and provider scenario required')
    require('TLS_PROVIDER_RING3_RECLAIM_OK' in result['stdout']
            and 'USER_ACCEPTANCE_OK' in result['stdout']
            and not app.kernel_failed(result['stdout']), 'provider boot incomplete')
    require('DATA_CREATED' in result['stdout'], 'fresh durable volume')
    if repeats == 2:
        reboot = capture_boot('boot-2')
        save(output / 'boot-2.json', reboot)
        require(re.findall(r'^PASS (\S+)', reboot['stdout'], re.M) == expected,
                'same-disk reboot complete scenario roster')
        require('DATA_RETAINED' in reboot['stdout'] and 'DATA_CREATED' not in reboot['stdout']
                and 'USER_ACCEPTANCE_OK' in reboot['stdout']
                and not app.kernel_failed(reboot['stdout']), 'real warm reboot persistence')
    mode = 'fxsave-sse' if '-xsave' in cpu else 'xsave-avx'
    require('CONTEXT_MODE ' + mode in result['stdout'], 'actual CPU context path')
    require(source_identity() == before, 'guest source changed during build or execution')
    with disk.open('rb') as handle:
        handle.seek(1024 * 1024)
        require(handle.read(len(volume)) == volume, 'boot archive changed')
    save(output / 'development.json', dict(status='development_boot_passed',
         branch=branch, cpu=cpu, repeats=repeats, features=features,
         source_sha256=before, kernel_sha256=digest(kernel),
         elf_sha256=digest(output / 'probe.elf'), archive_bytes=len(volume),
         archive_sha256=hashlib.sha256(volume).hexdigest(),
         authenticated_tls=False, host_network_modified=False))
    print('TLS_PROVIDER_RING3_DEVELOPMENT_OK branch=' + branch, flush=True)


def native():
    """Same-source C boundary tests; model ABI calls, never claim hardware."""
    directory = BASE / 'native-sdk'
    (directory / 'entropy').mkdir(parents=True, exist_ok=True)
    (directory / 'tls').mkdir(exist_ok=True)
    abi = (SDK / 'elara.h').read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(abi.count(old) == 1, 'native ABI adaptation drift')
        abi = abi.replace(old, new, 1)
    (directory / 'elara.h').write_text(abi, encoding='utf-8')
    (directory / 'entropy/entropy.h').write_bytes((SDK / 'entropy/entropy.h').read_bytes())
    sources = {}
    for name in ['platform.c', 'platform.h', 'config.h', 'crypto_config.h', 'tests.c']:
        path = PLATFORM / name
        (directory / 'tls' / name).write_bytes(path.read_bytes())
        sources[name] = digest(path)
    common = flags()
    includes = common[common.index('-DMBEDTLS_CONFIG_FILE="config.h"'):]
    binary = BASE / 'platform-tests.exe'
    command = [ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-std=c11', '-O2',
                 '-Wall', '-Wextra', '-Werror', '-I', directory / 'tls', *includes,
                 directory / 'tls/tests.c', '-o', binary]
    built = run(command)
    result = run([binary])
    require('TLS_PLATFORM_NATIVE_OK cases=15 transport=modeled_only' in result['output'],
            'native boundary roster incomplete')
    original = (PLATFORM / 'platform.c').read_text(encoding='utf-8')
    mutations = [
        ('owner', 'platform.tid==el_gettid()', 'platform.tid!=0'),
        ('completion_deadline', 'if(el_ticks()>=platform.deadline){result=-EL_INTR;goto failed;}', ''),
        ('identity', 'info.generation!=platform.report.source.generation', 'info.generation==0'),
        ('call_limit', 'platform.report.calls>=4', 'platform.report.calls>=5'),
        ('free_zeroize', 'el_tls_zeroize(p,bytes);', '(void)bytes;'),
    ]
    controls = []
    try:
        for name, old, new in mutations:
            count = 2 if name == 'completion_deadline' else 1
            require(original.count(old) == count, 'mutation anchor drift: ' + name)
            if name == 'completion_deadline':
                # Keep the admission deadline; remove only the completion gate.
                before, after = original.rsplit(old, 1)
                changed = before + new + after
            else:
                changed = original.replace(old, new, 1)
            (directory / 'tls/platform.c').write_text(changed, encoding='utf-8')
            control_binary = BASE / ('platform-control-' + name + '.exe')
            control_command = [*command[:-1], control_binary]
            control_build = run(control_command)
            red = run([control_binary], expected=97)
            require('TLS_BOUNDARY_RED' in red['output'], 'business assertion not reached: ' + name)
            controls.append(dict(name=name, mutation_sha256=hashlib.sha256(changed.encode()).hexdigest(),
                                 build=control_build, run=red))
    finally:
        (directory / 'tls/platform.c').write_bytes((PLATFORM / 'platform.c').read_bytes())
    save(BASE / 'platform-native.json', dict(formal=False, source_sha256=sources,
         build=built, run=result, controls=controls, binary_sha256=digest(binary), hardware_entropy_proven=False))
    print('TLS_PLATFORM_NECESSITY_OK controls=' + str(len(controls)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--ring3', action='store_true')
    parser.add_argument('--native', action='store_true')
    parser.add_argument('--branch', choices=['approved', 'denied', 'unapproved', 'unsupported', 'partial'], default='approved')
    parser.add_argument('--output')
    parser.add_argument('--cpu', choices=['max', 'max,-avx,-avx2,-xsave'], default='max')
    parser.add_argument('--repeats', type=int, choices=[1, 2], default=1)
    arguments = parser.parse_args()
    build(arguments.fetch)
    if arguments.native:
        native()
    if arguments.ring3:
        require(arguments.output is not None, '--output required for Ring3 evidence')
        ring3((ROOT / arguments.output).resolve(), arguments.branch, arguments.cpu, arguments.repeats)
