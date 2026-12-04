"""Native complete-record and real DNS entry status242 necessity evidence.

The syscall boundary and entry fault injections are native models. Complete
unchanged Ring3 acceptance boots are required separately for integration.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
sys.dont_write_bytecode = True
import build_cache
import nic_acceptance as n

ROOT = n.ROOT
BASE = '2f6b1ed6316bd7e6e1f9af0ee3e7e48661fb8733'
APP = 'src/user_runtime/apps/net_dns/mod.c'
STATUS_GUARD = 'return output_failed||record_size?242:status;'


def environment(cache_root=build_cache.CACHE_ROOT):
    root = build_cache.checked_cache(cache_root)
    native = root / 'native'
    temporary = native / 'tmp'
    n.require(native.is_dir() and native.resolve().parent == root
              and temporary.is_dir() and temporary.resolve().parent == native.resolve(),
              'existing native compiler cache and temporary directory inside original D cache')
    return dict(os.environ, CARGO_TARGET_DIR=str(native), CARGO_INCREMENTAL='0',
                TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary),
                ZIG_GLOBAL_CACHE_DIR=str(native), ZIG_LOCAL_CACHE_DIR=str(native))


def source_identity(source):
    raw=source.encode('utf-8')
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def compile_command(zig,exe,flags=()):
    return [str(Path(zig).resolve()),'cc','-std=c11','-Wall','-Wextra','-Werror','-O1',
            *flags,'-x','c','-','-o',str(Path(exe).resolve())]


def compile_native(zig,exe,source,env,flags=()):
    identity=source_identity(source)
    result=n.run(compile_command(zig,exe,flags),source=source,env=env)
    result['stdin']=identity
    return result


def exact_marker(output,marker):
    n.require(output.splitlines().count(marker)==1,'[exact-marker] unique complete designated output line: '+marker)


def validate_native(item,*,zig,exe,source,marker,expected,flags=()):
    identity=source_identity(source)
    n.require(item['source_sha256']==identity['sha256'] and item['build']['stdin']==identity,
              '[source-input] actual compiler stdin matches independently regenerated production source')
    n.require(item['build']['command']==compile_command(zig,exe,flags),
              '[build-command] exact strict compiler command from execution root')
    n.require(item['tests']['command']==[str(Path(exe).resolve())],
              '[test-command] exact executable produced by designated compile')
    n.require(item['build']['exit']==0 and item['tests']['exit']==expected,
              '[execution-exit] strict compiler and designated actual runtime exit')
    n.require(item['expected_marker']==marker,'[exact-marker] designated marker from current source')
    exact_marker(item['tests']['output'],marker)


def programs(app, legacy, runtime):
    n.require(app.count(STATUS_GUARD) == 1, 'one actual production DNS entry status guard')
    fixed = app[app.index('/* A syscall'):app.index('static int gate')]
    legacy = legacy[legacy.index('static void trace'):legacy.index('static int gate')]
    write_all = re.search(r'el_i64 el_write_all\([\s\S]*?\n}', runtime).group()
    prelude = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint64_t el_u64;
typedef int64_t el_i64;
static el_u64 output=1;
static unsigned writes,partial_records;
static int short_write;
static char captured[1024];
static unsigned captured_size;
static el_i64 el_write_wait(el_u64 h,const void *p,el_u64 n){
    const char *bytes=p;
    if(h!=1||!n||n>256||captured_size+n>sizeof(captured))return -5;
    writes++;
    if(bytes[n-1]!='\n'||memchr(bytes,'\n',(size_t)n-1))partial_records++;
    memcpy(captured+captured_size,p,(size_t)n);captured_size+=(unsigned)n;
    return (el_i64)n-(short_write?1:0);
}
static __attribute__((unused)) el_u64 el_strlen(const char *s){return (el_u64)strlen(s);}
'''
    tests = r'''
#define CHECK(x) do{if(!(x)){puts("DNS_RECORD_ASSERT " #x);return 1;}}while(0)
int main(void){
    CHECK(number("661")==661&&number("bad")==0);
    trace("RING3_USER_DNS_TCP_SENT bytes=");decimal(661);trace("\n");
    CHECK(writes==1&&partial_records==0);
    CHECK(captured_size==strlen("RING3_USER_DNS_TCP_SENT bytes=661\n")
          &&!memcmp(captured,"RING3_USER_DNS_TCP_SENT bytes=661\n",captured_size));
#ifdef RECORD_FIXED
    CHECK(!output_failed&&!record_size);
    writes=partial_records=captured_size=0;trace("");CHECK(!writes&&!record_size);
    trace("RING3_USER_DNS_RESULT code=");decimal(0);trace(" transport=");decimal(2);
    trace(" fallback=");decimal(1);trace(" udp=");decimal(1);
    trace(" tcp_read=");decimal(661);trace(" tcp_write=");decimal(33);trace("\n");
    CHECK(writes==1&&!partial_records&&!record_size&&!output_failed);
    writes=partial_records=captured_size=0;decimal(UINT64_MAX);trace("\n");
    CHECK(writes==1&&!partial_records&&captured_size==21
          &&!memcmp(captured,"18446744073709551615\n",21));
    char text[258];memset(text,'x',255);text[255]='\n';text[256]=0;
    writes=partial_records=captured_size=0;trace(text);
    CHECK(writes==1&&!partial_records&&!output_failed&&captured_size==256);
    memset(text,'x',256);text[256]='\n';text[257]=0;
    writes=partial_records=captured_size=0;trace(text);
    CHECK(!writes&&output_failed&&record_size==256);
    output_failed=0;record_size=0;short_write=1;trace("short\n");
    CHECK(writes==1&&output_failed&&!record_size);
    trace("after failure\n");CHECK(writes==1);
    output_failed=short_write=0;writes=captured_size=0;trace("unterminated");
    CHECK(!writes&&record_size==12);
    puts("DNS_RECORD_NATIVE_OK cases=9 syscall_boundary=modeled_only");
#endif
    return 0;
}
'''
    entry = app[app.index('int el_main('):]
    entry_tests = "\nstatic int scenario;\nstatic int el_equal(const char *a,const char *b){return !strcmp(a,b);}\n#define el_memcmp memcmp\nstatic int client(el_u64 ready,int deny){\n    (void)ready;(void)deny;\n    if(scenario==1)trace(\"unterminated\");\n    else if(scenario==2){short_write=1;trace(\"short\\n\");}\n    else if(scenario==3){char text[258];memset(text,'x',256);text[256]='\\n';text[257]=0;trace(text);}\n    else {trace(\"complete \");decimal(1);trace(\"\\n\");}\n    return 80;\n}\nstatic int server(el_u64 ready,int deny){return client(ready,deny);}\n"
    actual_tests = "\n#define CHECK(x) do{if(!(x)){puts(\"DNS_ENTRY_ASSERT \" #x);return 1;}}while(0)\nint main(void){\n    char *args[]={\"probe\",\"dns-user\",\"0\",\"3\",\"0\"};\n    char *env[]={\"ELARA_STDOUT=1\",0};\n    for(scenario=0;scenario<4;scenario++){\n        output_failed=record_size=short_write=writes=captured_size=0;\n        CHECK(el_main(5,args,env)==(scenario?242:80));\n    }\n    puts(\"DNS_ENTRY_NATIVE_OK cases=4 status242=production_entry\");return 0;\n}\n"
    record_runs = []
    for label, helpers, expected in [('fixed', fixed, 0), ('original-split-writes', legacy, 1)]:
        source = prelude + write_all + '\n' + helpers + '\n' + tests
        marker = ('DNS_RECORD_NATIVE_OK cases=9 syscall_boundary=modeled_only' if expected == 0
                  else 'DNS_RECORD_ASSERT writes==1&&partial_records==0')
        record_runs.append(dict(name=label, source=source, expected=expected,
                                flags=['-DRECORD_FIXED'] if expected == 0 else [], marker=marker))
    entry_runs = []
    for label, body, expected in [('fixed', entry, 0),
                                  ('removed-status242', entry.replace(STATUS_GUARD, 'return status;', 1), 1)]:
        source = prelude + write_all + '\n' + fixed + '\n' + entry_tests + '\n' + body + '\n' + actual_tests
        marker = ('DNS_ENTRY_NATIVE_OK cases=4 status242=production_entry' if expected == 0
                  else 'DNS_ENTRY_ASSERT el_main(5,args,env)==(scenario?242:80)')
        entry_runs.append(dict(name=label, source=source, expected=expected, flags=[], marker=marker))
    return dict(runs=record_runs, entry_runs=entry_runs)


def current_programs(legacy):
    return programs((ROOT / APP).read_text(encoding='utf-8'), legacy,
                    (ROOT / 'src/user_runtime/sdk/runtime.c').read_text(encoding='utf-8'))


def native(zig, output, *, env=None):
    actual = environment() if env is None else dict(env)
    output.mkdir(parents=True, exist_ok=True)
    old = n.run(['git', 'show', BASE + ':' + APP], env=actual)
    generated = current_programs(old['output'])
    results = {}
    for group, specifications in generated.items():
        runs = []
        for spec in specifications:
            prefix = 'entry-' if group == 'entry_runs' else ''
            exe = output / (prefix + spec['name'] + '.exe')
            build = compile_native(zig,exe,spec['source'],actual,spec['flags'])
            tests = n.run([str(exe.resolve())], expected=spec['expected'], env=actual)
            exact_marker(tests['output'],spec['marker'])
            runs.append(dict(name=spec['name'], source_sha256=hashlib.sha256(spec['source'].encode()).hexdigest(),
                             build=build, tests=tests, expected_marker=spec['marker']))
        results[group] = runs
    return dict(cases=9, controls=1, entry_cases=4, entry_controls=1,
                original_commit=BASE, original_source=old, **results,
                scope='native syscall-boundary and real-entry models; four complete guest boots required separately')


def validate(record,*,zig,output):
    output=Path(output).resolve()
    n.require(record['cases'] == 9 and record['controls'] == 1
              and record['entry_cases'] == 4 and record['entry_controls'] == 1,
              'exact nine record/four production-entry cases and two designated controls')
    n.require(record['original_commit'] == BASE and record['original_source']['exit'] == 0
              and record['original_source']['command']==['git','show',BASE+':'+APP],
              'original unchanged diagnostic implementation')
    legacy = subprocess.check_output(['git', 'show', BASE + ':' + APP], cwd=ROOT,
                                     text=True, encoding='utf-8')
    n.require(record['original_source']['output'] == legacy, 'actual immutable original Git source')
    generated = current_programs(legacy)
    for group, specifications in generated.items():
        actual = record[group]
        n.require(len(actual) == len(specifications) == 2
                  and [x['name'] for x in actual] == [x['name'] for x in specifications],
                  '[record-runs] exact ordered baseline and necessity counterexample: ' + group)
        for item, spec in zip(actual, specifications):
            prefix='entry-' if group=='entry_runs' else ''
            exe=output/(prefix+spec['name']+'.exe')
            validate_native(item,zig=zig,exe=exe,source=spec['source'],marker=spec['marker'],
                            expected=spec['expected'],flags=spec['flags'])
