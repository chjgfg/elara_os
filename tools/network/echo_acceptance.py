"""Bounded Echo SDK and ping command native/ELF evidence. No host networking."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
import nic_acceptance as n
import user_net_cli_nss_acceptance as cli

ROOT = n.ROOT
SDK = ROOT / 'src/user_runtime/sdk'
APP = ROOT / 'src/user_runtime/apps/net_ping'
ECHO = SDK / 'net/echo'


def read(path):
    return path.read_text(encoding='utf-8')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checks(source):
    return source.replace('#include <assert.h>',
        '#include <stdlib.h>\n#include <stdio.h>\n'
        '#define assert(x) do { if (!(x)) { printf("ECHO_ASSERT %s\\n", #x); exit(1); } } while(0)')


def sdk_source(header=None):
    tests = checks(read(ECHO / 'native_tests.c'))
    return tests.replace('#include "echo.h"',
        (header or read(ECHO / 'echo.h')).replace('#include "../../elara.h"', ''))


def command_source(source=None):
    header = read(SDK / 'elara.h')
    header = header.replace('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;')
    header = header.replace('typedef long el_i64;', 'typedef long long el_i64;')
    start = header.index('static inline el_i64 el_call(')
    end = header.index('\n}', start) + 2
    call = header[start:end].split('{', 1)[0] + '{return mock_call(n,a,b,c);}'
    header = header[:start] + 'static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n' + call + header[end:]
    header = header.replace('static inline ', 'static inline __attribute__((unused)) ')
    interface = read(SDK / 'net/net.h').replace('#include "../elara.h"', '')
    echo = read(ECHO / 'echo.h').replace('#include "../../elara.h"', '')
    app = (source or read(APP / 'mod.c')).replace('#include "../../sdk/net/net.h"', '').replace(
        '#include "../../sdk/net/echo/echo.h"', '')
    return '\n'.join(['#include <stdint.h>', header, interface, echo, app, checks(read(APP / 'native_tests.c'))])


def execute(cc, output, name, source, expected=0):
    path = output / (name + '.exe')
    build = n.run([cc, '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                   '-x', 'c', '-', '-o', path], source=source, env=cli.environment())
    result = n.run([path], expected=expected, env=cli.environment())
    if expected:
        n.require('ECHO_ASSERT ' in result['output'], 'compiled control reaches a business assertion')
    return {'build': build, 'test': result, 'artifact_sha256': digest(path.read_bytes()),
            'source_sha256': digest(source.encode('utf-8'))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', type=Path, default=Path(shutil.which('gcc') or 'gcc'))
    parser.add_argument('--zig', type=Path, default=Path(
        'D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'))
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'target/network-echo-native-r2')
    args = parser.parse_args()
    output = args.output_dir.resolve()
    n.require(output.is_relative_to((ROOT / 'target').resolve()) and not output.exists(), 'fresh target-only output')
    n.require(args.zig.is_file() and args.cc.is_file(), 'existing host and target compilers')
    output.mkdir(parents=True)
    cli.OUT = cli.CACHE = output
    n.OUT = output
    env = cli.environment()
    for key in ['TMP','TEMP','ZIG_GLOBAL_CACHE_DIR','ZIG_LOCAL_CACHE_DIR']:
        Path(env[key]).mkdir(parents=True, exist_ok=True)
    evidence = {'schema': 'elara.network-echo-native.v1', 'status': 'native_development_passed',
                'fresh_boots': 0, 'ring3_proven': False, 'public_echo_proven': False,
                'windows_network_configuration_changed': False}
    evidence['sdk'] = execute(args.cc, output, 'sdk', sdk_source())
    evidence['command'] = execute(args.cc, output, 'ping', command_source())
    header = read(ECHO / 'echo.h')
    app = read(APP / 'mod.c')
    mutations = {
        'short-buffer': sdk_source(header.replace('capacity>EL_NET_ECHO_BYTES?1472:capacity+4', '1472')),
        'kernel-identifier': sdk_source(header.replace('packet[0]=0;', 'packet[0]=1;')),
        'payload-match': command_source(app.replace('if(scratch[i]!=payload[i])', 'if(0 && scratch[i]!=payload[i])')),
        'timeout-close': command_source(app.replace('el_close((el_u64)descriptor);return failed("timeout",28);', 'return failed("timeout",28);')),
    }
    evidence['controls'] = {name: execute(args.cc, output, 'control-' + name, source, 1) for name, source in mutations.items()}
    evidence['elf'] = cli.link_app(args.zig, SDK / 'runtime.c', 'ping',
                                   ['dns','resolver','nss'], [APP / 'mod.c'])
    sources = [ECHO / 'echo.h', ECHO / 'native_tests.c', APP / 'mod.c', APP / 'native_tests.c', Path(__file__)]
    evidence['sources'] = {path.relative_to(ROOT).as_posix(): digest(path.read_bytes()) for path in sources}
    path = output / 'acceptance.json'
    data = json.dumps(evidence, ensure_ascii=False, indent=2).encode('utf-8') + b'\n'
    with path.open('xb') as handle:
        handle.write(data);handle.flush();os.fsync(handle.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == evidence, 'native receipt roundtrip')
    print('NETWORK_ECHO_NATIVE_OK sdk=12 cli=26 controls=4 fresh_boots=0 sha256=' + digest(data), flush=True)


if __name__ == '__main__':
    main()
