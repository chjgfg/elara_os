"""Actual desired-file SDK and syscall-boundary necessity checks (not Ring3)."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import compiler_memory
import manual_config_sdk_acceptance as sdk_tests
from manual_config_service_acceptance import ROOT, execute
import user_dns_pipeline_ring3_acceptance as loader
SDK = ROOT / 'src/user_runtime/sdk'
IO = SDK / 'net/manual_config/request/io'


def native_source():
    # Reuse the exact LP64 and raw-syscall adaptation of the original op15 SDK.
    actual = sdk_tests.native_source()
    fixture = (SDK / 'net/manual_config/native_tests.c').read_text(encoding='utf-8')
    assert actual.count(fixture) == 1
    actual = actual.replace(fixture, '', 1)
    for path, include in [
        (IO.parent / 'request.h', '#include "../manual_config.h"'),
        (IO.parent / 'mod.c', '#include "request.h"'),
        (IO / 'mod.h', '#include "../request.h"'),
        (IO / 'mod.c', '#include "mod.h"'),
    ]:
        source = path.read_text(encoding='utf-8')
        assert source.count(include) == 1, path
        actual += '\n' + source.replace(include, '', 1)
    return actual + '\n' + (IO / 'native_tests.c').read_text(encoding='utf-8')


def save(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2); handle.write('\n')
    assert json.loads(path.read_text(encoding='utf-8')) == value


def sources():
    paths = [Path(__file__), Path(sdk_tests.__file__), Path(compiler_memory.__file__),
             SDK / 'elara.h', SDK / 'net/manual_config/manual_config.h',
             SDK / 'net/manual_config/mod.c', IO.parent / 'request.h',
             IO.parent / 'mod.c', IO / 'mod.h', IO / 'mod.c', IO / 'native_tests.c']
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def run(out):
    out = out.resolve()
    assert out.is_relative_to(ROOT / 'target') and not out.exists()
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
    assert zig.is_file()
    out.mkdir(parents=True); temporary = out / 'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-global'))
    before = sources(); original = native_source(); records = []
    cases = [('positive', None, None, None),
        ('sync-required', 'el_i64 result=el_sync(state->fd);', 'el_i64 result=0;',
         'one complete synchronized write preserves valid old length until commit'),
        ('sync-wait', 'el_i64 result=el_sync(state->fd);\n    if(result==-EL_AGAIN)return EL_MANUAL_STORE_WAIT;',
         'el_i64 result=el_sync(state->fd);\n    if(result==-EL_AGAIN&&0)return EL_MANUAL_STORE_WAIT;',
         'sync Again retains typed pending bytes and handle'),
        ('terminal-quarantine', 'if(state->phase==EL_MANUAL_WRITE_FAILED)return EL_MANUAL_STORE_ERROR;',
         'if(state->phase==EL_MANUAL_WRITE_FAILED)state->phase=EL_MANUAL_WRITE_PREPARE;',
         'failed persistence is quarantined without repeated writes'),
        ('read-codec', 'if(el_manual_request_decode(record.bytes,EL_MANUAL_REQUEST_BYTES,&config)==EL_MANUAL_REQUEST_INVALID)',
         'if(el_manual_request_decode(record.bytes,EL_MANUAL_REQUEST_BYTES,&config)==EL_MANUAL_REQUEST_INVALID&&0)',
         'damaged disk record cannot become desired configuration'),
        ('read-close', 'if(closed)return file_result(EL_MANUAL_FILE_ERROR,closed);',
         'if(closed&&0)return file_result(EL_MANUAL_FILE_ERROR,closed);',
         'real I/O interruption and close failure are terminal not fallback')]
    for name, old, new, assertion in cases:
        source = original
        if old:
            assert source.count(old) == 1, name
            source = source.replace(old, new, 1)
        encoded = source.encode('utf-8'); (out / (name + '.c')).write_bytes(encoded)
        binary = out / (name + '.exe')
        build = execute([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                         '-O1', '-x', 'c', '-', '-o', binary], encoded)
        row = dict(name=name, compile=build, source_sha256=hashlib.sha256(encoded).hexdigest())
        save(out / (name + '-build.json'), row)
        assert build['exit_code'] == 0, name
        tested = execute([binary]); row.update(test=tested, expected_assertion=assertion,
            binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        save(out / (name + '.json'), row); records.append(row)
        if old:
            assert tested['exit_code'] == 1 and 'MANUAL_IO_NATIVE_FAIL ' + assertion in tested['stderr'], name
        else:
            match = re.search(r'MANUAL_IO_NATIVE_OK checks=(\d+) file_boundary=modeled ring3=false', tested['stdout'])
            assert tested['exit_code'] == 0 and match, 'all actual file SDK checks'
            checks = int(match[1])
    probe = ('#include "mod.h"\nint el_main(el_u64 argc,char **argv,char **env){'
        '(void)argc;(void)argv;(void)env;el_manual_request r;el_manual_writer w;'
        'if(!el_manual_request_encode(&r,EL_MANUAL_REQUEST_CLEAR,0)||!el_manual_writer_init(&w,&r))return 2;'
        'if(el_manual_writer_step(&w)!=EL_MANUAL_STORE_SAVED)return 78;'
        'return el_manual_request_read(&r).kind==EL_MANUAL_FILE_READY?0:78;}\n')
    elf = out / 'io-probe.elf'
    linked = execute([*compiler_memory.flags(zig), SDK / 'start.S', SDK / 'runtime.c',
        SDK / 'threads.c', SDK / 'thread.S', SDK / 'net/manual_config/mod.c',
        IO.parent / 'mod.c', IO / 'mod.c', '-I', IO, '-x', 'c', '-', '-o', elf], probe.encode('utf-8'))
    save(out / 'freestanding.json', linked); assert linked['exit_code'] == 0
    audit = loader.elf_audit(elf.read_bytes()); assert sources() == before
    value = dict(schema='elara.manual-request-io-development.v1', checks=checks,
        source=before, controls=records, freestanding=linked, elf=audit,
        file_syscalls_modeled=True, ring3=False, formal_acceptance=False, windows_configuration_changes=0)
    save(out / 'io.json', value)
    print('MANUAL_IO_DEVELOPMENT_OK checks=' + str(checks) + ' controls=5 elf_bytes='
          + str(audit['bytes']) + ' ring3=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
