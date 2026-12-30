"""Actual persisted netcfg CLI checks; raw syscalls modeled, not Ring3."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import compiler_memory
import dhcp_control_acceptance as dhcp
import manual_config_io_acceptance as io
from manual_config_service_acceptance import ROOT, execute
import user_dns_pipeline_ring3_acceptance as loader
APP = ROOT / 'src/user_runtime/apps/net_dhcp'
SDK = ROOT / 'src/user_runtime/sdk'


def native_source():
    actual = io.native_source()
    fixture = (io.IO / 'native_tests.c').read_text(encoding='utf-8')
    assert actual.count(fixture) == 1
    fixture = fixture.replace('static el_i64 mock_call(', 'static el_i64 io_mock_call(', 1)
    fixture = fixture.replace('int main(void){', 'static int io_test_main(void){', 1)
    fixture = re.sub(r'\brecord\(', 'io_record(', fixture)
    actual = actual.replace((io.IO / 'native_tests.c').read_text(encoding='utf-8'), fixture, 1)
    for path, include in [(SDK / 'net/dhcp/dhcp.h', '#include "../../elara.h"'),
                          (SDK / 'net/dhcp/mod.c', '#include "dhcp.h"')]:
        source = path.read_text(encoding='utf-8'); assert source.count(include) == 1
        actual += '\n' + source.replace(include, '', 1)
    command = dhcp.command_source()
    include = '#include "manual_request/mod.h"'; assert command.count(include) == 1
    implementation = (APP / 'manual_request/mod.h').read_text(encoding='utf-8')
    implementation = implementation.replace('#include "../../../sdk/net/manual_config/request/io/mod.h"', '', 1)
    actual += '\n#define EL_MANUAL_REQUEST_CLI 1\n' + command.replace(include, implementation, 1)
    return actual + '\n' + re.sub(r'\brecord\(', 'io_record(', (APP / 'manual_request/native_tests.c').read_text(encoding='utf-8'))


def sources():
    paths = [Path(__file__), Path(io.__file__), Path(dhcp.__file__),
             APP / 'mod.c', APP / 'manual_request/mod.h', APP / 'manual_request/native_tests.c',
             SDK / 'net/dhcp/dhcp.h', SDK / 'net/dhcp/mod.c',
             ROOT / 'src/script/contract/shell-exports.ld']
    return {**io.sources(), **{p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}


def build(out, zig, capture=execute):
    script = ROOT / 'src/script/contract/shell-exports.ld'; assert script.is_file()
    elf = out / 'netcfg.elf'
    linked = capture([*compiler_memory.flags(zig), '-DEL_MANUAL_REQUEST_CLI=1', '-Wl,--version-script=' + str(script),
        SDK / 'start.S', SDK / 'runtime.c', SDK / 'threads.c', SDK / 'thread.S', SDK / 'net/dhcp/mod.c',
        SDK / 'net/manual_config/mod.c', io.IO.parent / 'mod.c', io.IO / 'mod.c', APP / 'mod.c', '-o', elf])
    io.save(out / 'freestanding.json', linked); assert linked['exit_code'] == 0
    audit = loader.elf_audit(elf.read_bytes())
    return linked, audit


def run(out):
    out = out.resolve(); assert out.is_relative_to(ROOT / 'target') and not out.exists()
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'; assert zig.is_file()
    script = ROOT / 'src/script/contract/shell-exports.ld'; assert script.is_file()
    out.mkdir(parents=True); temporary = out / 'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-global'))
    before = sources(); original = native_source(); records = []
    cases = [('positive', None, None, None),
        ('sync-required', 'el_i64 result=el_sync(state->fd);', 'el_i64 result=0;',
         'MANUAL_IO_NATIVE_FAIL one complete synchronized write preserves valid old length until commit'),
        ('post-sync-deadline', 'if(now<previous||now>=deadline)return manual_request_failure(-EL_STALE);previous=now;\n        if(stored==',
         'if(now<previous)return manual_request_failure(-EL_STALE);previous=now;\n        if(stored==',
         'MANUAL_REQUEST_CLI_NATIVE_FAIL post-sync deadline checked before Saved output'),
        ('desired-label', '"    desired ","    desired-"', '"    active ","    desired-"',
         'MANUAL_REQUEST_CLI_NATIVE_FAIL status renders full desired payload without pretending live snapshot'),
        ('complete-parse', '!manual_cidr(&p,address,&bits)||*p||!el_manual_config_init',
         '!manual_cidr(&p,address,&bits)||!el_manual_config_init',
         'MANUAL_REQUEST_CLI_NATIVE_FAIL complete address parse precedes all file operations'),
        ('sleep-progress', 'if(now<=previous||now<wake||now>=deadline)', 'if(now<previous||now>=deadline)',
         'MANUAL_REQUEST_CLI_NATIVE_FAIL interrupted reversed early or overdue sleep is terminal uncertain state')]
    for name, old, new, assertion in cases:
        source = original
        if old:
            assert source.count(old) == 1, name
            source = source.replace(old, new, 1)
        encoded = source.encode('utf-8'); (out / (name + '.c')).write_bytes(encoded)
        binary = out / (name + '.exe')
        compiled = execute([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1', '-x', 'c', '-', '-o', binary], encoded)
        io.save(out / (name + '-build.json'), compiled); assert compiled['exit_code'] == 0, name
        tested = execute([binary]); row = dict(name=name, compile=compiled, test=tested, expected_assertion=assertion,
            source_sha256=hashlib.sha256(encoded).hexdigest(), binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        io.save(out / (name + '.json'), row); records.append(row)
        if old:
            assert tested['exit_code'] == 1 and assertion in tested['stderr'], name
        else:
            match = re.search(r'MANUAL_REQUEST_CLI_NATIVE_OK checks=(\d+) file_checks=(\d+) ring3=false', tested['stdout'])
            assert tested['exit_code'] == 0 and match, 'actual CLI positive'
            checks, file_checks = map(int, match.groups())
    linked, audit = build(out, zig)
    assert sources() == before
    value = dict(schema='elara.manual-request-cli-development.v1', checks=checks, file_checks=file_checks,
        sources=before, controls=records, freestanding=linked, elf=audit,
        ring3=False, formal_acceptance=False, windows_configuration_changes=0)
    io.save(out / 'cli.json', value)
    print('MANUAL_REQUEST_CLI_DEVELOPMENT_OK checks=' + str(checks) + ' file_checks=' + str(file_checks)
          + ' controls=5 elf_bytes=' + str(audit['bytes']) + ' ring3=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
