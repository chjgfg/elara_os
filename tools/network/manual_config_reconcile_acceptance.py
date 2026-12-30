"""Actual desired/live reconciliation, old file contracts and refusal controls."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import compiler_memory
import manual_config_io_acceptance as file_io
from manual_config_service_acceptance import ROOT, execute
import user_dns_pipeline_ring3_acceptance as loader
SDK = file_io.SDK
MODULE = SDK / 'net/manual_config/request/reconcile'


def native_source():
    actual = file_io.native_source()
    fixture = (file_io.IO / 'native_tests.c').read_text(encoding='utf-8')
    assert actual.count(fixture) == 1
    assert fixture.count('static el_i64 mock_call(') == fixture.count('int main(void)') == 1
    fixture = fixture.replace('static el_i64 mock_call(', 'static el_i64 file_contract_call(', 1)
    fixture = fixture.replace('int main(void)', 'static int io_contract_main(void)', 1)
    actual = actual[:actual.rindex((file_io.IO / 'native_tests.c').read_text(encoding='utf-8'))] + fixture
    for name, include in [('mod.h', '#include "../request.h"'), ('mod.c', '#include "mod.h"')]:
        text = (MODULE / name).read_text(encoding='utf-8')
        assert text.count(include) == 1
        actual += '\n' + text.replace(include, '', 1)
    return actual + '\n' + (MODULE / 'native_tests.c').read_text(encoding='utf-8')


def sources():
    paths = [Path(__file__), MODULE / 'mod.h', MODULE / 'mod.c', MODULE / 'native_tests.c', Path(file_io.__file__)]
    return dict(file_io.sources(), **{p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths})


def run(out):
    out = out.resolve(); assert out.is_relative_to(ROOT / 'target') and not out.exists()
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'; assert zig.is_file()
    out.mkdir(parents=True); temporary = out / 'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-global'))
    before = sources(); original = native_source(); records = []
    cases = [('positive', None, None, None),
        ('idempotence', 'if(same&&state<2){\n        *out=*observed;', 'if(same&&state<2&&0){\n        *out=*observed;',
         'MANUAL_RECONCILE_NATIVE_FAIL identical live configuration never repeats Apply or Clear'),
        ('original-payload', 'if(state==2)for(unsigned i=0;i<160;i++)desired.bytes[i]=observed->bytes[96+i];',
         'if(state==2&&0)for(unsigned i=0;i<160;i++)desired.bytes[i]=observed->bytes[96+i];',
         'MANUAL_IO_NATIVE_FAIL pending original payload wins over superseding desired bytes'),
        ('superseded', 'if(superseded)return reconcile_result(EL_MANUAL_RECONCILE_SUPERSEDED,0);',
         'if(superseded&&0)return reconcile_result(EL_MANUAL_RECONCILE_SUPERSEDED,0);',
         'MANUAL_RECONCILE_NATIVE_FAIL superseded retirement never acknowledges the new desired configuration'),
        ('retirement', 'if(el_manual_word(reply.bytes,32)>=2)return',
         'if(el_manual_word(reply.bytes,32)>=2&&0)return',
         'MANUAL_RECONCILE_NATIVE_FAIL pending TCP retirement is never Applied or DHCP'),
        ('reply-identity', 'el_manual_word(reply.bytes,16)!=el_manual_word(observed->bytes,16)',
         '(el_manual_word(reply.bytes,16)!=el_manual_word(observed->bytes,16)&&0)',
         'MANUAL_RECONCILE_NATIVE_FAIL reply identity time and generation cannot reverse or publish malformed output'),
        ('reply-time', 'el_manual_word(reply.bytes,24)<el_manual_word(observed->bytes,24)',
         '(el_manual_word(reply.bytes,24)<el_manual_word(observed->bytes,24)&&0)',
         'MANUAL_RECONCILE_NATIVE_FAIL reply identity time and generation cannot reverse or publish malformed output'),
        ('reply-generation', 'el_manual_word(reply.bytes,48)<el_manual_word(observed->bytes,48)',
         '(el_manual_word(reply.bytes,48)<el_manual_word(observed->bytes,48)&&0)',
         'MANUAL_RECONCILE_NATIVE_FAIL reply identity time and generation cannot reverse or publish malformed output')]
    for name, old, new, assertion in cases:
        source = original
        if old:
            assert source.count(old) == 1, name
            source = source.replace(old, new, 1)
        encoded = source.encode('utf-8'); (out / (name + '.c')).write_bytes(encoded)
        binary = out / (name + '.exe')
        build = execute([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1', '-x', 'c', '-', '-o', binary], encoded)
        file_io.save(out / (name + '-build.json'), build); assert build['exit_code'] == 0, name
        tested = execute([binary])
        row = dict(name=name, compile=build, test=tested, expected_assertion=assertion,
            source_sha256=hashlib.sha256(encoded).hexdigest(), binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        file_io.save(out / (name + '.json'), row); records.append(row)
        if old:
            assert tested['exit_code'] == 1 and assertion in tested['stderr'], name
        else:
            match = re.search(r'MANUAL_RECONCILE_NATIVE_OK checks=(\d+) io_checks=(\d+) ring3=false', tested['stdout'])
            assert tested['exit_code'] == 0 and match
            checks, io_checks = map(int, match.groups())
    probe = ('#include "mod.h"\nint el_main(el_u64 argc,char **argv,char **env){'
        '(void)argc;(void)argv;(void)env;el_manual_request r;el_manual_status s,out;'
        'if(el_manual_control(EL_MANUAL_READ,0,&s))return 78;'
        'if(!el_manual_request_encode(&r,EL_MANUAL_REQUEST_CLEAR,0))return 2;'
        'return (int)el_manual_request_reconcile(&r,&s,&out).kind;}\n')
    elf = out / 'reconcile-probe.elf'
    linked = execute([*compiler_memory.flags(zig), SDK / 'start.S', SDK / 'runtime.c',
        SDK / 'threads.c', SDK / 'thread.S', SDK / 'net/manual_config/mod.c',
        MODULE.parent / 'mod.c', MODULE / 'mod.c', '-I', MODULE, '-x', 'c', '-', '-o', elf], probe.encode('utf-8'))
    file_io.save(out / 'freestanding.json', linked); assert linked['exit_code'] == 0
    audit = loader.elf_audit(elf.read_bytes()); assert before == sources()
    file_io.save(out / 'reconcile.json', dict(schema='elara.manual-request-reconcile-development.v1',
        source=before, checks=checks, io_checks=io_checks, controls=records, freestanding=linked, elf=audit,
        ring3=False, formal_acceptance=False, windows_configuration_changes=0))
    print('MANUAL_RECONCILE_DEVELOPMENT_OK checks=' + str(checks) + ' io_checks=' + str(io_checks)
          + ' controls=7 elf_bytes=' + str(audit['bytes']) + ' ring3=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
