"""Native syscall-boundary regression for complete private DNS diagnostic lines.

This models an unrelated kernel record between every user write, not real IRQ
timing. The unchanged old implementation must compile and fail the same guard.
"""
from __future__ import annotations
import hashlib
import re
import sys
sys.dont_write_bytecode = True
import nic_acceptance as n

ROOT = n.ROOT
BASE = '2f6b1ed6316bd7e6e1f9af0ee3e7e48661fb8733'
APP = 'src/user_runtime/apps/net_dns/mod.c'


def native(zig, output):
    output.mkdir(parents=True, exist_ok=True)
    app = (ROOT/APP).read_text(encoding='utf-8')
    fixed = app[app.index('/* A syscall'):app.index('static int gate')]
    old = n.run(['git', 'show', BASE+':'+APP], env=n.environment())
    legacy = old['output']
    legacy = legacy[legacy.index('static void trace'):legacy.index('static int gate')]
    runtime = (ROOT/'src/user_runtime/sdk/runtime.c').read_text(encoding='utf-8')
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
    results = []
    for label, helpers, expected in [('fixed', fixed, 0), ('original-split-writes', legacy, 1)]:
        program = prelude+write_all+'\n'+helpers+'\n'+tests
        flags = ['-DRECORD_FIXED'] if expected == 0 else []
        exe = output/(label+'.exe')
        build = n.run([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                       *flags, '-x', 'c', '-', '-o', exe], source=program, env=n.environment())
        run = n.run([exe], expected=expected, env=n.environment())
        marker = ('DNS_RECORD_NATIVE_OK cases=9 syscall_boundary=modeled_only' if expected == 0
                  else 'DNS_RECORD_ASSERT writes==1&&partial_records==0')
        n.require(marker in run['output'], 'exact syscall boundary guard: '+label)
        results.append(dict(name=label, source_sha256=hashlib.sha256(program.encode()).hexdigest(),
                            build=build, tests=run, expected_marker=marker))
    n.require('return output_failed||record_size?242:status;' in app, 'incomplete/failed records fail the real app')
    return dict(cases=9, controls=1, original_commit=BASE, original_source=old, runs=results,
                scope='native syscall-boundary model; four real guest boots required separately')
