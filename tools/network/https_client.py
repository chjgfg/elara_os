"""Same-source HTTPS orchestration boundary checks; no TLS handshake claim."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import tls_provider as provider

ROOT, SDK = provider.ROOT, provider.SDK
require = provider.require


def native(output):
    output = output.resolve()
    require(output.is_relative_to((ROOT / 'target').resolve()), 'output must be under target')
    require(not output.exists(), 'fresh output required')
    output.mkdir(parents=True)
    source = provider.source_identity()
    directory = output / 'sdk'
    names = ['elara.h', 'entropy/entropy.h', 'tls/platform.h', 'tls/config.h',
             'tls/crypto_config.h', 'tls/time.h', 'tls/transport.h', 'tls/transport.c',
             'tls/roots/verify.h', 'tls/roots/store.h', 'tls/roots/root_store.h',
             'net/net.h', 'net/ports/ports.h', 'net/http/mod.c', 'net/https/mod.h', 'net/https/mod.c',
             'net/https/tests.c']
    for name in names:
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((SDK / name).read_bytes())
    abi = (directory / 'elara.h').read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(abi.count(old) == 1, 'Windows LLP64 adaptation anchor')
        abi = abi.replace(old, new, 1)
    (directory / 'elara.h').write_text(abi, encoding='utf-8')
    common = provider.flags()
    includes = common[common.index('-DMBEDTLS_CONFIG_FILE="config.h"'):]
    binary = output / 'https-tests.exe'
    command = [provider.ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-std=c11', '-O2',
               '-Wall', '-Wextra', '-Werror', '-I', directory / 'tls', *includes,
               directory / 'net/https/tests.c', '-o', binary]
    built = provider.run(command)
    result = provider.run([binary])
    require('HTTPS_NATIVE_OK cases=57 tls=scripted http=production transport=production'
            in result['output'], 'complete HTTPS orchestration roster')
    obj = output / 'https-client.o'
    freestanding = provider.run([*common, '-c', SDK / 'net/https/mod.c', '-o', obj])
    require(provider.source_identity() == source, 'source changed during acceptance')
    value = dict(schema='elara.https-sdk.orchestration-formal.v1',
                 scope='https-sdk-orchestration-boundary', status='formal_scope_passed',
                 source_sha256=source,
                 build=built, run=result, freestanding=freestanding,
                 binary_sha256=provider.digest(binary), object_sha256=provider.digest(obj),
                 tls_calls='scripted', actual_tls_handshake=False, ring3=False, public_https=False)
    provider.save(output / 'development.json', value)
    require(json.loads((output/'development.json').read_text(encoding='utf-8')) == value,
            'receipt JSON roundtrip')
    print('HTTPS_CLIENT_FORMAL_OK scope=sdk-orchestration cases=57 actual_tls_handshake=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    native(arguments.output)
