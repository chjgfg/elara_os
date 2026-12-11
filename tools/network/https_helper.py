"""Build the bounded HTTPS exec helper and exercise its modeled boundary."""
from __future__ import annotations
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import tls_provider as provider
import tcp_port_profile

ROOT, SDK = provider.ROOT, provider.SDK
APP = ROOT / 'src/user_runtime/apps/net_https'


def native(output):
    directory = output / 'native'
    directory.mkdir()
    names = ['elara.h', 'tls/transport.h', 'tls/time.h', 'net/net.h', 'net/https/mod.h']
    for name in names:
        path = directory / 'sdk' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((SDK / name).read_bytes())
    header = directory / 'sdk/elara.h'
    raw = header.read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        provider.require(raw.count(old) == 1, 'LLP64 adaptation anchor')
        raw = raw.replace(old, new, 1)
    header.write_text(raw, encoding='utf-8', newline='\n')
    app = directory / 'apps/net_https'
    app.mkdir(parents=True)
    for name in ['mod.c', 'tests.c']:
        (app / name).write_bytes((APP / name).read_bytes())
    flags = provider.flags()
    includes = flags[flags.index('-DMBEDTLS_CONFIG_FILE="config.h"'):]
    binary = directory / 'helper-tests.exe'
    build = provider.run([provider.ZIG, 'cc', '-target', 'x86_64-windows-gnu',
        '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', *includes,
        app / 'tests.c', '-o', binary])
    run = provider.run([binary])
    provider.require('HTTPS_HELPER_NATIVE_OK' in run['output'], 'helper native roster')
    return dict(build=build, run=run, binary_sha256=provider.digest(binary))


def build(output, roots=None, diagnostics=False, single_port_control=False):
    provider.require((provider.BASE / 'libelara-mbedtls.a').is_file(), 'existing provider library')
    source_copy = output / 'fixture-src/user_runtime'
    sdk_copy = source_copy / 'sdk'
    app_copy = source_copy / 'apps/net_https'
    shutil.copytree(SDK, sdk_copy, ignore=shutil.ignore_patterns('__pycache__'))
    app_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(APP, app_copy)
    tls_copy = sdk_copy / 'tls'
    if roots is not None:
        (tls_copy / 'roots').rename(tls_copy / 'production-roots')
        shutil.copytree(roots, tls_copy / 'roots')
        provider.require((tls_copy / 'roots/root_store.h').read_bytes() ==
                         (roots / 'root_store.h').read_bytes(), 'fixture trust header copied beside verifier')
    fixture_header = (tls_copy / 'roots/root_store.h').read_bytes()
    if roots is not None:
        provider.require(b'#define EL_TLS_ROOT_COUNT 1U' in fixture_header, 'one-root fixture selected')
    binary = output / 'net_https.elf'
    flags = provider.flags()
    filtered = []
    at = 0
    while at < len(flags):
        if at + 1 < len(flags) and flags[at] == '-I':
            include = Path(flags[at + 1])
            if include == SDK / 'tls':
                filtered.extend(['-I', tls_copy])
                at += 2
                continue
        filtered.append(flags[at])
        at += 1
    diagnostic_flags = ['-DEL_NET_HTTPS_DIAGNOSTICS=1', '-DEL_NET_HTTPS_TRACE=1'] if diagnostics else []
    interval = tcp_port_profile.profile()
    first, last = interval['first'], interval['last']
    if single_port_control: last = first
    port_flags = ['-DEL_NET_HTTPS_TCP_PORT_FIRST='+str(first),
                  '-DEL_NET_HTTPS_TCP_PORT_LAST='+str(last)]
    result = provider.run([*filtered, *diagnostic_flags, *port_flags, '-I', tls_copy / 'roots', '-static',
        '-Wl,-e,_start,--gc-sections,-s,--build-id=none,-z,max-page-size=4096,--no-undefined',
        '-Wl,-T,' + str(ROOT / 'src/user_runtime/apps/link.ld'),
        sdk_copy / 'start.S', sdk_copy / 'runtime.c', sdk_copy / 'threads.c', sdk_copy / 'thread.S',
        tls_copy / 'platform.c', tls_copy / 'transport.c',
        tls_copy / 'roots/store.c', tls_copy / 'roots/verify.c',
        sdk_copy / 'net/http/mod.c', sdk_copy / 'net/diagnostic/mod.c',
        sdk_copy / 'net/https/mod.c',
        app_copy / 'mod.c',
        provider.BASE / 'libelara-mbedtls.a', '-o', binary])
    provider.require(binary.stat().st_size <= 1024 * 1024, 'M1 single image bound')
    return dict(link=result, bytes=binary.stat().st_size, sha256=provider.digest(binary),
                port_profile=interval, selected_ports=[first,last],
                root_header_sha256=hashlib.sha256(fixture_header).hexdigest(),
                fixture_root_count=1 if roots is not None else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    provider.require(output.is_relative_to((ROOT / 'target').resolve()), 'target output required')
    provider.require(not output.exists(), 'fresh output required')
    output.mkdir(parents=True)
    source = provider.source_identity()
    value = dict(schema='elara.https-helper.development.v1', status='development_passed',
                 source=source, native=native(output), elf=build(output),
                 actual_tls_handshake=False, ring3=False, public_https=False,
                 host_network_modified=False)
    provider.require(provider.source_identity() == source, 'source changed during checks')
    provider.save(output / 'development.json', value)
    provider.require(json.loads((output / 'development.json').read_text(encoding='utf-8')) == value,
                     'development receipt roundtrip')
    print('HTTPS_HELPER_BUILD_OK bytes=' + str(value['elf']['bytes']) +
          ' ring3=false public_https=false', flush=True)


if __name__ == '__main__':
    main()
