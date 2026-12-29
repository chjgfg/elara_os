"""Desired-manual record codec: actual SDK, alias/roundtrip and compiled controls.

Development-only evidence; does not execute file I/O, netd or Ring3 Apply.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import compiler_memory
from manual_config_sdk_acceptance import native_source as sdk_source
from manual_config_service_acceptance import ROOT, execute


def native_source():
    source = sdk_source()
    if source.count('int main(void)') != 1:
        raise AssertionError('one original SDK contract')
    source = source.replace('int main(void)', 'static int sdk_contract_main(void)', 1)
    folder = ROOT / 'src/user_runtime/sdk/net/manual_config/request'
    parts = []
    for name, include in [('request.h', '#include "../manual_config.h"'),
                          ('mod.c', '#include "request.h"')]:
        text = (folder / name).read_text(encoding='utf-8')
        if text.count(include) != 1:
            raise AssertionError('actual request codec include: ' + name)
        parts.append(text.replace(include, '', 1))
    return '\n'.join([source, *parts, (folder / 'native_tests.c').read_text(encoding='utf-8')])


def save(path, value):
    path.write_text(json.dumps(value, indent=2), encoding='utf-8')
    if json.loads(path.read_text(encoding='utf-8')) != value:
        raise AssertionError('evidence JSON roundtrip')


def run(out):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('new owned target evidence directory')
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
    if not zig.is_file():
        raise FileNotFoundError(zig)
    out.mkdir(parents=True)
    original = native_source()
    records = []
    cases = [('positive', None, None, None),
        ('damage-checksum', 'request_hash(bytes)!=el_manual_word(bytes,184)',
         '(request_hash(bytes)!=el_manual_word(bytes,184)&&0)',
         'every damaged bit rejected without output mutation'),
        ('known-action', 'if(kind!=EL_MANUAL_REQUEST_APPLY&&kind!=EL_MANUAL_REQUEST_CLEAR)return',
         'if((kind!=EL_MANUAL_REQUEST_APPLY&&kind!=EL_MANUAL_REQUEST_CLEAR)&&0)return',
         'unknown action rejected with valid checksum'),
        ('clear-payload', 'if(kind==EL_MANUAL_REQUEST_CLEAR)for',
         'if(kind==EL_MANUAL_REQUEST_CLEAR&&0)for',
         'Clear cannot hide payload with valid checksum'),
        ('apply-semantic', 'kind==EL_MANUAL_REQUEST_APPLY&&!el_manual_config_valid(&config)',
         '(kind==EL_MANUAL_REQUEST_APPLY&&!el_manual_config_valid(&config)&&0)',
         'Apply still requires SDK semantic validation')]
    for name, old, new, assertion in cases:
        source = original
        if old:
            if source.count(old) != 1:
                raise AssertionError('unique actual record gate: ' + name)
            source = source.replace(old, new, 1)
        encoded = source.encode('utf-8')
        (out / (name + '.c')).write_bytes(encoded)
        binary = out / (name + '.exe')
        compiled = execute([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-O1', '-x', 'c', '-', '-o', binary], encoded)
        row = dict(name=name, compile=compiled, source_sha256=hashlib.sha256(encoded).hexdigest(),
                   expected_assertion=assertion)
        save(out / (name + '.json'), row)
        if compiled['exit_code']:
            raise AssertionError('strict compiled request codec: ' + name)
        tested = execute([binary])
        if old:
            proven = tested['exit_code'] == 1 and ('MANUAL_REQUEST_NATIVE_FAIL ' + assertion) in tested['stdout']
            if not proven:
                raise AssertionError('designated record refusal assertion: ' + name)
        else:
            match = re.search(r'MANUAL_REQUEST_NATIVE_OK checks=(\d+) ring3=false', tested['stdout'])
            if tested['exit_code'] or not match:
                raise AssertionError('all original SDK and new record checks')
            checks = int(match[1])
        row.update(test=tested, binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        save(out / (name + '.json'), row)
        records.append(row)
    sdk = ROOT / 'src/user_runtime/sdk'
    elf = out / 'request-probe.elf'
    probe = ('#include "request.h"\nint el_main(el_u64 argc,char **argv,char **env){'
             '(void)argc;(void)argv;(void)env;el_manual_request r;el_manual_config c;'
             'if(!el_manual_request_encode(&r,EL_MANUAL_REQUEST_CLEAR,0))return 1;'
             'return el_manual_request_decode(r.bytes,192,&c)==EL_MANUAL_REQUEST_CLEAR?0:1;}\n')
    linked = execute([*compiler_memory.flags(zig), sdk / 'start.S', sdk / 'runtime.c',
        sdk / 'threads.c', sdk / 'thread.S', sdk / 'net/manual_config/mod.c',
        sdk / 'net/manual_config/request/mod.c', '-I', sdk / 'net/manual_config/request',
        '-x', 'c', '-', '-o', elf], probe.encode('utf-8'))
    save(out / 'freestanding.json', linked)
    if linked['exit_code'] or elf.stat().st_size > 16384:
        raise AssertionError('actual freestanding record codec within original image gate')
    value = dict(schema='elara.manual-config-request-development.v1', formal_acceptance=False,
        ring3=False, file_io=False, checks=checks, controls=records, freestanding=linked,
        elf_bytes=elf.stat().st_size, elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
        windows_configuration_changes=0)
    save(out / 'request.json', value)
    print('MANUAL_REQUEST_DEVELOPMENT_OK checks=' + str(checks) +
          ' controls=4 freestanding=true ring3=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
