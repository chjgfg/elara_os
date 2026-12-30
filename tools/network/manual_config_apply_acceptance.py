"""Actual netd desired-file integration and necessity controls (not Ring3)."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import net_service_acceptance as service
import manual_config_apply_build as build
import manual_config_io_acceptance as io
from manual_config_service_acceptance import ROOT, execute
APP, SDK = build.APP, build.SDK


def native_source():
    actual = service.source()
    fixture = (APP / 'native_tests.c').read_text(encoding='utf-8')
    assert actual.count(fixture) == 1
    actual = actual.replace(fixture, (APP / 'manual_apply/native_tests.c').read_text(encoding='utf-8'), 1)
    parts = []
    for path, includes in [
        (SDK / 'net/manual_config/manual_config.h', ['#include "../../elara.h"']),
        (SDK / 'net/manual_config/mod.c', ['#include "manual_config.h"']),
        (SDK / 'net/manual_config/request/request.h', ['#include "../manual_config.h"']),
        (SDK / 'net/manual_config/request/mod.c', ['#include "request.h"']),
        (SDK / 'net/manual_config/request/io/mod.h', ['#include "../request.h"']),
        (SDK / 'net/manual_config/request/io/mod.c', ['#include "mod.h"']),
        (SDK / 'net/manual_config/request/reconcile/mod.h', ['#include "../request.h"']),
        (SDK / 'net/manual_config/request/reconcile/mod.c', ['#include "mod.h"']),
        (APP / 'manual_config/mod.h', ['#include "../../../sdk/net/manual_config/manual_config.h"']),
        (APP / 'manual_apply/mod.h', ['#include "../service.h"']),
        (APP / 'manual_apply/mod.c', ['#include "mod.h"', '#include "../../../sdk/net/manual_config/request/io/mod.h"',
            '#include "../../../sdk/net/manual_config/request/reconcile/mod.h"',
            '#include "../../../../service_manager/abi.h"', '#include "../manual_config/mod.h"'])]:
        text = path.read_text(encoding='utf-8')
        for include in includes:
            assert text.count(include) == 1, path
            text = text.replace(include, '', 1)
        parts.append(text)
    include = '#include "manual_apply/mod.h"'; assert actual.count(include) == 1
    return '#define EL_NETD_MANUAL_APPLY 1\n' + actual.replace(include, '\n'.join(parts), 1)


def sources():
    paths = [Path(__file__), Path(build.__file__)]
    return {**service.hashes(), **{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}


def run(out):
    out = out.resolve(); assert out.is_relative_to(ROOT / 'target') and not out.exists()
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'; assert zig.is_file()
    out.mkdir(parents=True); temporary=out / 'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary),TEMP=str(temporary),TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-global'))
    before=sources(); original=native_source(); rows=[]
    cases=[('positive',None,None,None),
        ('clear-idempotent-action', 'if(!inactive_clear)state->action=EL_DHCP_STATUS;', 'state->action=EL_DHCP_STATUS;',
         'Clear resumes original persisted DHCP machine only after fresh state'),
        ('hold', 'if(ownership==NETD_APPLY_HOLD){', 'if(ownership==NETD_APPLY_HOLD&&0){',
         'manual ownership and desired Apply suppress all DHCP calls'),
        ('file-wait', 'if(file.kind==EL_MANUAL_FILE_WAIT){state->mode=NETD_BUDGET_WAIT;return NETD_APPLY_WAIT;}',
         'if(file.kind==EL_MANUAL_FILE_WAIT&&0){state->mode=NETD_BUDGET_WAIT;return NETD_APPLY_WAIT;}',
         'desired read Wait cannot fall back or Ready'),
        ('clear-fresh-read', 'result.kind==EL_MANUAL_RECONCILE_DHCP&&inactive_clear?',
         'result.kind==EL_MANUAL_RECONCILE_DHCP?',
         'Clear completion requires fresh Read before any DHCP call'),
        ('file-deadline', 'if(netd_clock(state,el_ticks(),limited,deadline)!=NETD_CONTINUE)return NETD_APPLY_FINISH;\n    if(file.kind==',
         'if(netd_clock(state,el_ticks(),0,deadline)!=NETD_CONTINUE)return NETD_APPLY_FINISH;\n    if(file.kind==',
         'Read file and mutation each recheck original deadline before Ready or DHCP')]
    for name,old,new,assertion in cases:
        source=original
        if old:
            assert source.count(old)==1,name;source=source.replace(old,new,1)
        encoded=source.encode('utf-8');(out/(name+'.c')).write_bytes(encoded);binary=out/(name+'.exe')
        compiled=execute([zig,'cc','-std=c11','-O1','-Wall','-Wextra','-Werror','-x','c','-','-o',binary],encoded)
        io.save(out/(name+'-build.json'),compiled);assert compiled['exit_code']==0,name
        tested=execute([binary]);row=dict(name=name,compile=compiled,test=tested,expected_assertion=assertion,
            source_sha256=hashlib.sha256(encoded).hexdigest(),binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        io.save(out/(name+'.json'),row);rows.append(row)
        if old:assert tested['exit_code']==1 and 'NETD_MANUAL_APPLY_NATIVE_FAIL '+assertion in tested['stderr'],name
        else:
            match=re.search(r'NETD_MANUAL_APPLY_NATIVE_OK checks=(\d+) ring3=false file_boundary=modeled',tested['stdout'])
            assert tested['exit_code']==0 and match,'actual daemon positive';checks=int(match[1])
    elf=build.build(out,zig);assert sources()==before
    io.save(out/'netd.json',dict(schema='elara.netd-manual-apply-development.v1',sources=before,
        checks=checks,controls=rows,elf=elf,ring3=False,formal_acceptance=False,windows_configuration_changes=0))
    print('NETD_MANUAL_APPLY_DEVELOPMENT_OK checks='+str(checks)+' controls=5 ring3=false formal=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir)
