"""Run complete production diag-admin and real SDK at a native syscall boundary.

This is native parser/ABI/retry evidence, not kernel, device or QEMU evidence.
Only the SDK's LP64 host types/literal and int 0x80 boundary are adapted.
Generated compiler inputs and binaries stay under a unique target directory.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / 'src/user_runtime/apps/diagnostics/admin.c'
SDK = ROOT / 'src/user_runtime/sdk/elara.h'
DIAG = ROOT / 'src/user_runtime/sdk/diagnostics/diagnostics.h'
BOUNDARY = '''static el_i64 fixture_call(el_u64,el_u64,el_u64,el_u64);
static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c) {
    return fixture_call(n,a,b,c);
}'''

FIXTURE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char *fixture_mode;
static unsigned fixture_busy,fixture_error,fixture_sleep_error;
static unsigned fixture_calls,fixture_ticks,fixture_sleeps,fixture_writes;
static unsigned fixture_bounds_attempts,fixture_clear_attempts;
static unsigned fixture_out_size,fixture_err_size;
static el_u64 fixture_now,fixture_short,fixture_fail_after;
static el_u64 fixture_requests[256][17],fixture_deadlines[256];
static el_i64 fixture_results[256];
static unsigned char fixture_out[8192],fixture_err[1024];
static int fixture_is(const char *s){return strcmp(fixture_mode,s)==0;}
static void fixture_put(unsigned char *p,el_u64 n,unsigned size){
    for(unsigned i=0;i<size;i++){p[i]=(unsigned char)n;n>>=8;}
}
static el_i64 fixture_diagnostic(el_u64 op,el_u64 *r,el_u64 bytes){
    if(fixture_calls>=256||bytes!=128||r[0]!=1){fputs("FIXTURE_ABI\n",stderr);exit(97);}
    unsigned call=fixture_calls++;
    fixture_requests[call][0]=op;memcpy(fixture_requests[call]+1,r,128);
    el_i64 result;
    if(op==EL_DIAG_TRACE_START){
        result=fixture_is("trace-error")?-(el_i64)fixture_error:41;
        if(fixture_is("trace-zero"))result=0;
    }else if(op==EL_DIAG_HISTORY){
        if(r[3]!=EL_DIAG_HISTORY_BOUNDS||r[5]!=256){fputs("FIXTURE_BOUNDS_ABI\n",stderr);exit(96);}
        if(fixture_is("bounds-error")||
           (fixture_is("bounds-busy")&&fixture_bounds_attempts++<fixture_busy))result=-(el_i64)fixture_error;
        else{
            unsigned char *out=(unsigned char *)r[4];memset(out,0,256);
            el_u64 latest=12,capacity=128,floor=1,generation=4,first=1;
            if(fixture_is("legacy")){generation=0;}
            if(fixture_is("wrapped")){latest=300;first=173;floor=150;}
            if(fixture_is("cleared")){floor=10;first=10;}
            if(fixture_is("empty")){latest=0;generation=0;}
            if(fixture_is("all-cleared")){floor=13;first=13;}
            if(fixture_is("bad-first"))first++;
            if(fixture_is("bad-floor-zero"))floor=0;
            if(fixture_is("bad-floor-high"))floor=14;
            if(fixture_is("bad-capacity"))capacity=0;
            if(fixture_is("bad-capacity-nonzero"))capacity=64;
            if(fixture_is("bad-generation"))generation=(el_u64)1<<63;
            if(fixture_is("bad-latest"))latest=(el_u64)1<<63;
            memcpy(out,"ELDS0001",8);fixture_put(out+8,fixture_is("bad-type")?10:11,8);
            fixture_put(out+16,first,8);fixture_put(out+24,latest,8);fixture_put(out+32,capacity,8);
            fixture_put(out+40,floor,8);fixture_put(out+48,generation,8);
            if(fixture_is("bad-reserved"))out[251]=1;
            if(fixture_is("bad-magic"))out[0]='X';
            fixture_put(out+252,el_diag_crc(out,252),4);
            if(fixture_is("bad-crc"))out[252]^=1;
            result=fixture_is("bounds-positive")?1:0;
        }
    }else if(op==EL_DIAG_STATS||op==EL_DIAG_SNAPSHOT){
        if(r[5]!=256){fputs("FIXTURE_METADATA_ABI\n",stderr);exit(95);}
        unsigned char *out=(unsigned char *)r[4];memset(out,0,256);memcpy(out,"ELDS0001",8);
        if(op==EL_DIAG_STATS){
            fixture_put(out+8,7,8);fixture_put(out+16,r[3],8);fixture_put(out+24,0x100+r[1],8);
            fixture_put(out+32,7,8);fixture_put(out+40,21,8);fixture_put(out+48,1,8);fixture_put(out+56,8,8);
            fixture_put(out+216,2,8);fixture_put(out+224,1,8);
            if(fixture_is("metadata-bad-depth"))fixture_put(out+208,3,8);
            if(fixture_is("metadata-bad-flags"))fixture_put(out+240,2048,8);
        }else if(!r[3]){
            fixture_put(out+8,8,8);fixture_put(out+16,100,8);fixture_put(out+120,101,8);
            fixture_put(out+128,fixture_is("metadata-bad-flags")?0:3,8);fixture_put(out+136,1,8);
            if(fixture_is("metadata-bad-time"))fixture_put(out+120,99,8);
        }else if(r[3]==1){
            fixture_put(out+8,9,8);fixture_put(out+16,1,8);fixture_put(out+24,9,8);fixture_put(out+40,1,8);
            fixture_put(out+48,2,8);fixture_put(out+56,3,8);fixture_put(out+160,110,8);
            fixture_put(out+168,109,8);fixture_put(out+176,3,8);
        }else{fixture_put(out+8,10,8);fixture_put(out+16,r[3],8);}
        fixture_put(out+252,el_diag_crc(out,252),4);if(fixture_is("metadata-bad-crc"))out[252]^=1;result=256;
    }else if(op==EL_DIAG_HISTORY_CLEAR){
        if(r[4]||r[5]){fputs("FIXTURE_CLEAR_ABI\n",stderr);exit(95);}
        if(fixture_is("clear-error")||fixture_is("clear-stale")||fixture_is("clear-permanent")||
           (fixture_is("clear-busy")&&fixture_clear_attempts++<fixture_busy))
            result=fixture_is("clear-stale")?-EL_DIAG_STALE:-(el_i64)fixture_error;
        else result=fixture_is("clear-zero")?0:(el_i64)(r[2]+1);
    }else{fputs("FIXTURE_OPERATION\n",stderr);exit(94);}
    fixture_results[call]=result;return result;
}
static el_i64 fixture_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==EL_DIAG_SYSCALL)return fixture_diagnostic(a,(el_u64 *)b,c);
    if(n==4){fixture_ticks++;return (el_i64)fixture_now;}
    if(n==26){
        if(fixture_sleeps>=256){fputs("FIXTURE_SLEEP_BOUND\n",stderr);exit(93);}
        fixture_deadlines[fixture_sleeps++]=a;
        if(fixture_sleep_error)return -(el_i64)fixture_sleep_error;
        fixture_now=a;return 0;
    }
    if(n==23){
        fixture_writes++;
        if(a!=1&&a!=2){fputs("FIXTURE_FD\n",stderr);exit(92);}
        if(fixture_is("write-zero"))return 0;
        if(fixture_is("write-over"))return (el_i64)c+1;
        unsigned char *out=a==2?fixture_err:fixture_out;
        unsigned *used=a==2?&fixture_err_size:&fixture_out_size;
        unsigned capacity=a==2?sizeof(fixture_err):sizeof(fixture_out);
        if(c>256){fputs("FIXTURE_WRITE_SIZE\n",stderr);exit(91);}
        if(a==1&&fixture_fail_after&&*used>=fixture_fail_after)return -5;
        if(fixture_short&&c>fixture_short)c=fixture_short;
        if(a==1&&fixture_fail_after&&c>fixture_fail_after-*used)c=fixture_fail_after-*used;
        if(c>capacity-*used){fputs("FIXTURE_OUTPUT_BOUND\n",stderr);exit(90);}
        memcpy(out+*used,(const void *)b,(size_t)c);*used+=(unsigned)c;return (el_i64)c;
    }
    fprintf(stderr,"FIXTURE_SYSCALL %llu\n",(unsigned long long)n);exit(89);
}
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
static void fixture_hex(const unsigned char *p,unsigned n){for(unsigned i=0;i<n;i++)printf("%02x",p[i]);}
int main(int argc,char **argv){
    if(argc<9)return 88;
    fixture_mode=argv[1];fixture_busy=(unsigned)strtoul(argv[2],0,10);
    fixture_error=(unsigned)strtoul(argv[3],0,10);fixture_sleep_error=(unsigned)strtoul(argv[4],0,10);
    fixture_now=(el_u64)strtoull(argv[5],0,10);fixture_short=(el_u64)strtoull(argv[6],0,10);
    fixture_fail_after=(el_u64)strtoull(argv[7],0,10);
    char *env[]={"ELARA_STDOUT=1","ELARA_STDERR=2",0};
    int result=el_main((el_u64)(argc-8),argv+8,env);
    printf("{\"exit\":%d,\"calls\":%u,\"ticks\":%u,\"sleeps\":%u,\"writes\":%u,\"deadlines\":[",
        result,fixture_calls,fixture_ticks,fixture_sleeps,fixture_writes);
    for(unsigned i=0;i<fixture_sleeps;i++)printf("%s%llu",i?",":"",(unsigned long long)fixture_deadlines[i]);
    printf("],\"requests\":[");
    for(unsigned i=0;i<fixture_calls;i++){
        printf("%s[",i?",":"");
        for(unsigned j=0;j<17;j++)printf("%s%llu",j?",":"",(unsigned long long)fixture_requests[i][j]);
        printf(",%lld]",(long long)fixture_results[i]);
    }
    printf("],\"stdout\":\"");fixture_hex(fixture_out,fixture_out_size);
    printf("\",\"stderr\":\"");fixture_hex(fixture_err,fixture_err_size);puts("\"}");return 0;
}
'''


def native_source(app, fixture=None):
    sdk = SDK.read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        if sdk.count(old) != 1:
            raise AssertionError('exact SDK LP64 type boundary changed')
        sdk = sdk.replace(old, new, 1)
    sdk, count = re.subn(r'static inline el_i64 el_call\(el_u64 n, el_u64 a, el_u64 b, el_u64 c\) \{.*?\n\}',
                        lambda _: BOUNDARY, sdk, flags=re.S)
    if count != 1:
        raise AssertionError('exact SDK syscall boundary changed')
    include = '#include "../../sdk/diagnostics/diagnostics.h"'
    if app.count(include) != 1:
        raise AssertionError('exact production SDK include changed')
    # Copy the actual diagnostics header so its LP64 all-ones constant remains
    # 64-bit under Windows LLP64 too; no diagnostic helper is reimplemented.
    diag = DIAG.read_text(encoding='utf-8').replace('#include "../elara.h"', '')
    diag = diag.replace('~0UL', '~(el_u64)0')
    return sdk + '\n' + diag + '\n' + app.replace(include, '', 1) + '\n' + (FIXTURE if fixture is None else fixture)


class AdminCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = APP.read_text(encoding='utf-8')
        cls.output = ROOT / 'target/diagnostics' / ('admin-cli-' + str(time.time_ns()))
        cls.output.mkdir(parents=True, exist_ok=False)
        compiler = shutil.which('gcc') or shutil.which('cc')
        if compiler:
            cls.compiler = [compiler]
        else:
            zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
            if not zig.is_file():
                raise FileNotFoundError('an existing native C compiler is required')
            cls.compiler = [str(zig), 'cc']
        cls.binary = cls.compile(cls.app, 'production')
        print('ADMIN_CLI_OUTPUT', cls.output, flush=True)

    @classmethod
    def compile(cls, app, label, fixture=None):
        source = cls.output / (label + '.c')
        binary = cls.output / (label + ('.exe' if os.name == 'nt' else ''))
        source.write_text(native_source(app, fixture), encoding='utf-8', newline='\n')
        result = subprocess.run([*cls.compiler, '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                                 '-Wno-unused-function', '-Wno-misleading-indentation', str(source), '-o', str(binary)],
                                capture_output=True, text=True, encoding='utf-8', timeout=180)
        if result.returncode:
            raise AssertionError('native CLI compile failed:\n' + result.stdout + result.stderr)
        return binary

    def run_cli(self, args, *, mode='ok', busy=2, error=16, sleep_error=0,
                ticks=100, short=0, fail_after=0, binary=None):
        result = subprocess.run([str(binary or self.binary), mode, str(busy), str(error), str(sleep_error),
                                 str(ticks), str(short), str(fail_after), 'diag-admin', *args],
                                capture_output=True, text=True, encoding='utf-8', timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        record = json.loads(result.stdout)
        for name in ('stdout', 'stderr'):
            record[name] = bytes.fromhex(record[name])
        return record

    def test_help_names_exact_controls_and_exit_codes(self):
        for args in ([], ['help'], ['--help']):
            result = self.run_cli(args, short=7)
            self.assertEqual((result['exit'], result['calls'], result['stderr']), (0, 0, b''))
            for text in (b'--task NS SLOT GEN PID TID', b'--generation N --through N', b'never expands through',
                         b'--cpu N', b'--every N', b'77 denied,130 interrupted.'):
                self.assertIn(text, result['stdout'])

    def test_trace_preserves_full_identity_and_all_filters(self):
        result = self.run_cli(['trace', 'start', '--task', '99', '0', '4294967295', '111', '222',
                               '--cpu', '1', '--kind', '4096', '--event', '77', '--module', '9', '--severity', '4',
                               '--from', '123', '--to', '789', '--domain', '2', '--every', '3'], short=7)
        self.assertEqual((result['exit'], result['calls'], result['sleeps']), (0, 1, 0))
        request = result['requests'][0]
        self.assertEqual(request, [5, 1, 1, 99, 4294967295 << 32, 111, 222, 13, 4096, 9, 4,
                                   123, 789, 2, 3, 0, 77, 41])
        self.assertEqual(result['stdout'], b'trace_session=41 namespace=99 slot=0 generation=4294967295 pid=111 tid=222\n')

    def test_freestanding_production_image_fits_original_loader_budget(self):
        for app in (APP, APP.with_name('admin-check.c')):
            with self.subTest(app=app.name):
                self.freestanding(app)

    def freestanding(self, app):
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        if not zig.is_file():
            self.skipTest('existing freestanding Zig toolchain is unavailable')
        sdk = SDK.parent
        name = 'diag-' + app.stem
        elf = self.output / (name + '.elf')
        command = [str(zig), 'cc', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                   '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                   '-mno-red-zone', '-Oz', '-g', '-Werror', '-Wall', '-Wextra', '-fPIC',
                   '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                   '-Wl,-e,_start,--gc-sections,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096',
                   str(sdk / 'start.S'), str(sdk / 'runtime.c'), str(sdk / 'threads.c'),
                   str(sdk / 'thread.S'), str(app), '-o', str(elf)]
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        image = bytearray(elf.read_bytes())
        offset = struct.unpack_from('<Q', image, 32)[0]
        count = struct.unpack_from('<H', image, 56)[0]
        segments = [struct.unpack_from('<IIQQQQQQ', image, offset + 56 * i) for i in range(count)]
        end = max([64, offset + 56 * count] + [start + size for kind, flags, start, va, pa, size, memory, align in segments if kind != 0])
        struct.pack_into('<Q', image, 40, 0)
        struct.pack_into('<HHH', image, 58, 0, 0, 0)
        (self.output / name).write_bytes(image[:end])
        self.assertLessEqual(end, 16 * 1024, 'unchanged production ELF loader capacity')
        print('ADMIN_FREESTANDING_NAME', name, 'BYTES', end, 'ELF_BYTES', elf.stat().st_size, flush=True)

    def test_trace_rejects_bad_identity_and_options_before_syscall(self):
        identity = ['--task', '9', '0', '1', '2', '3']
        invalid = [[], identity[:-1], identity + identity, identity + ['--own'], identity + ['--cpu', '1', '--cpu', '2'],
                   identity + ['--bogus', '1'], identity + ['--cpu'], identity + ['--every', '18446744073709551616']]
        for index, value in [(1, '0'), (2, '4294967296'), (3, '0'), (3, '4294967296'), (4, '0'), (5, '0'),
                             (1, '-1'), (1, '+1'), (1, ''), (1, '18446744073709551616')]:
            changed = identity.copy();changed[index] = value;invalid.append(changed)
        for tail in invalid:
            with self.subTest(tail=tail):
                r = self.run_cli(['trace', 'start', *tail])
                self.assertEqual((r['exit'], r['calls'], r['sleeps']), (2, 0, 0))

    def test_trace_errors_are_never_replayed(self):
        for error, exit_code in ((16, 1), (11, 1), (4, 130), (13, 77), (116, 1), (5, 1)):
            r = self.run_cli(['trace', 'start', '--task', '9', '1', '2', '3', '4'], mode='trace-error', error=error)
            self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (exit_code, 1, 0, 0))
            self.assertEqual(r['stderr'], f'diag-admin error={error}\n'.encode())
        r = self.run_cli(['trace', 'start', '--task', '9', '1', '2', '3', '4'], mode='trace-zero')
        self.assertEqual((r['exit'], r['calls'], r['stderr']), (1, 1, b'diag-admin error=5\n'))

    def test_irq_cpu_and_snapshot_consistency_metadata_are_visible(self):
        irq = self.run_cli(['stats', '--cpu', '1', '--hex'], short=7)
        self.assertEqual((irq['exit'], irq['calls']), (0, 1))
        self.assertEqual((irq['requests'][0][0], irq['requests'][0][2], irq['requests'][0][4]), (3, 1, 4))
        for text in (b'irq_cpu=1 ', b'domain=257 ', b'depth=0 ', b'max_depth=2 ', b'nested=1 ',
                     b'missing=0 ', b'flags=0 ', b'semantics=inclusive ', b'wire_hex=454c445330303031'):
            self.assertIn(text, irq['stdout'])
        snapshot = self.run_cli(['snapshot', '--hex'], short=7)
        self.assertEqual((snapshot['exit'], snapshot['calls']), (0, 3))
        for text in (b'snapshot_summary=1 begin_tick=100 end_tick=101 consistency_flags=3 missing=1 ',
                     b'snapshot_row=1 namespace=9 slot=0 generation=1 pid=2 tid=3 begin_tick=109 end_tick=110 ',
                     b'consistency=serialized-row,cross-row-nonatomic '):
            self.assertIn(text, snapshot['stdout'])
        self.assertEqual(snapshot['stdout'].count(b'wire_hex='), 2)

    def test_metadata_rejects_invalid_arguments_or_corrupt_frames(self):
        for args in (['stats'], ['stats', '--cpu', '65536'], ['stats', '--cpu', '1', '--cpu', '0'],
                     ['snapshot', '--cpu', '0'], ['snapshot', '--hex', '--hex']):
            r = self.run_cli(args)
            self.assertEqual((r['exit'], r['calls']), (2, 0))
        for args, modes in ((['stats', '--cpu', '0'], ['metadata-bad-depth', 'metadata-bad-flags', 'metadata-bad-crc']),
                            (['snapshot'], ['metadata-bad-time', 'metadata-bad-flags', 'metadata-bad-crc'])):
            for mode in modes:
                r = self.run_cli(args, mode=mode)
                self.assertEqual((r['exit'], r['calls'], r['stderr']), (1, 1, b'diag-admin error=5\n'))

    def test_default_clear_uses_one_exact_crc_checked_snapshot(self):
        for mode, generation, through in [('ok', 4, 12), ('legacy', 0, 12), ('wrapped', 4, 300),
                                          ('cleared', 4, 12), ('empty', 0, 0), ('all-cleared', 4, 12)]:
            with self.subTest(mode=mode):
                r = self.run_cli(['history', 'clear'], mode=mode, short=7)
                self.assertEqual((r['exit'], r['calls'], r['sleeps']), (0, 2, 0))
                self.assertEqual([q[0] for q in r['requests']], [19, 20])
                self.assertEqual(r['requests'][0][4], (1 << 64) - 1)
                self.assertEqual(r['requests'][1][3:7], [generation, through, 0, 0])
                self.assertEqual(r['stdout'], f'history_clear_generation={generation+1} previous_generation={generation} through={through}\n'.encode())

    def test_malformed_bounds_prevent_mutation(self):
        for mode in ('bad-first', 'bad-floor-zero', 'bad-floor-high', 'bad-capacity', 'bad-capacity-nonzero', 'bad-latest',
                     'bad-generation', 'bad-reserved', 'bad-type', 'bad-magic', 'bad-crc', 'bounds-positive'):
            with self.subTest(mode=mode):
                r = self.run_cli(['history', 'clear'], mode=mode)
                self.assertEqual((r['exit'], r['calls'], r['stdout']), (1, 1, b''))
                self.assertEqual(r['stderr'], b'diag-admin error=5\n')

    def test_explicit_pair_skips_bounds_and_accepts_initial_generation(self):
        for generation, through in [(0, 0), (17, 123), (44, (1 << 63) - 1)]:
            r = self.run_cli(['history', 'clear', '--through', str(through), '--generation', str(generation)])
            self.assertEqual((r['exit'], r['calls']), (0, 1))
            self.assertEqual(r['requests'][0][0:5], [20, 1, 0, generation, through])

    def test_clear_rejects_incomplete_duplicate_unknown_or_overflow_values(self):
        for tail in (['--generation', '4'], ['--through', '2'], ['--generation', '1', '--generation', '1'],
                     ['--generation', '1', '--through', '2', '--through', '3'], ['--bogus', '2'],
                     ['--generation', '18446744073709551616', '--through', '2'],
                     ['--generation', '1', '--through', '9223372036854775808'], ['--through', '-1']):
            with self.subTest(tail=tail):
                r = self.run_cli(['history', 'clear', *tail])
                self.assertEqual((r['exit'], r['calls']), (2, 0))

    def test_stale_does_not_refresh_snapshot_or_expand_through(self):
        r = self.run_cli(['history', 'clear'], mode='clear-stale')
        self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (1, 2, 0, 0))
        self.assertEqual(r['requests'][1][3:5], [4, 12])
        self.assertEqual(r['stderr'], b'diag-admin error=116\n')

    def test_retry_only_replays_identical_snapshot_and_clear_requests(self):
        for mode, op in [('bounds-busy', 19), ('clear-busy', 20)]:
            for error in (16, 11):
                r = self.run_cli(['history', 'clear'], mode=mode, error=error)
                self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (0, 4, 2, 2))
                replayed = [q[1:-1] for q in r['requests'] if q[0] == op]
                self.assertEqual(len(replayed), 3)
                self.assertTrue(all(q == replayed[0] for q in replayed))
                self.assertEqual(r['deadlines'], [101, 102])
        r = self.run_cli(['history', 'clear'], mode='clear-busy', busy=64)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (0, 66, 64))

    def test_retry_budget_has_no_66th_mutation_attempt(self):
        for error in (16, 11):
            r = self.run_cli(['history', 'clear'], mode='clear-permanent', error=error)
            self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (1, 66, 64, 64))
            mutations = [q for q in r['requests'] if q[0] == 20]
            self.assertEqual(len(mutations), 65)
            self.assertTrue(all(q[3:5] == [4, 12] for q in mutations))

    def test_sleep_failure_tick_overflow_and_nontransient_errors_do_not_replay(self):
        for error, exit_code in ((4, 130), (5, 1), (11, 1), (16, 1)):
            r = self.run_cli(['history', 'clear'], mode='clear-busy', sleep_error=error)
            self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (exit_code, 2, 1, 1))
        r = self.run_cli(['history', 'clear'], mode='clear-busy', ticks=(1 << 64) - 1)
        self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (1, 2, 1, 0))
        self.assertEqual(r['stderr'], b'diag-admin error=16\n')
        high = 1 << 63
        r = self.run_cli(['history', 'clear'], mode='clear-busy', busy=1, ticks=high)
        self.assertEqual((r['exit'], r['deadlines']), (0, [high + 1]))
        for mode in ('bounds-error', 'clear-error'):
            for error, exit_code in ((4, 130), (13, 77), (5, 1), (116, 1)):
                r = self.run_cli(['history', 'clear'], mode=mode, error=error)
                self.assertEqual((r['exit'], r['calls'], r['sleeps']), (exit_code, 1 if mode == 'bounds-error' else 2, 0))

    def test_zero_result_and_output_failures_are_reported(self):
        r = self.run_cli(['history', 'clear'], mode='clear-zero')
        self.assertEqual((r['exit'], r['calls'], r['stderr']), (1, 2, b'diag-admin error=5\n'))
        for args in (['help'], ['history', 'clear'], ['trace', 'start', '--task', '9', '0', '1', '2', '3']):
            for mode in ('write-zero', 'write-over'):
                r = self.run_cli(args, mode=mode)
                self.assertEqual((r['exit'], r['writes']), (1, 1))
            r = self.run_cli(args, short=7, fail_after=10)
            self.assertEqual((r['exit'], len(r['stdout'])), (1, 10))

    def test_compiled_snapshot_endpoint_mutation_breaks_literal_contract(self):
        old = 'through=latest;'
        self.assertEqual(self.app.count(old), 1)
        binary = self.compile(self.app.replace(old, 'through=latest+1;', 1), 'expanded-through')
        r = self.run_cli(['history', 'clear'], binary=binary)
        self.assertEqual(r['exit'], 0, 'control must compile and reach the actual syscall boundary')
        self.assertEqual(r['requests'][1][3:5], [4, 13])
        self.assertNotEqual(r['requests'][1][3:5], [4, 12], 'production endpoint assertion must reject the control')

    def test_compiled_floor_off_by_one_breaks_cleared_bounds_contract(self):
        old = 'if(earliest<floor)earliest=floor;'
        self.assertEqual(self.app.count(old), 1)
        binary = self.compile(self.app.replace(old, 'if(earliest<=floor)earliest=floor+1;', 1), 'floor-plus-one')
        r = self.run_cli(['history', 'clear'], mode='cleared', binary=binary)
        self.assertEqual((r['exit'], r['calls']), (1, 1))
        self.assertNotEqual(r['exit'], 0, 'production valid-cleared-bounds assertion must reject the control')


POLL_FIXTURE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char *fixture_mode;
static unsigned fixture_calls,fixture_bounds,fixture_events,fixture_sleeps,fixture_ticks,fixture_signals;
static unsigned fixture_logs,fixture_output_size;
static unsigned char fixture_output[2048];
static unsigned fixture_busy,fixture_error,fixture_pending_after,fixture_sleep_error;
static el_u64 fixture_now,fixture_pending,fixture_reads[8192];
static int fixture_is(const char *s){return strcmp(fixture_mode,s)==0;}
static void fixture_put(unsigned char *p,el_u64 n,unsigned size){
    for(unsigned i=0;i<size;i++){p[i]=(unsigned char)n;n>>=8;}
}
static void fixture_crc(unsigned char *p){fixture_put(p+252,el_diag_crc(p,252),4);}
static el_i64 fixture_diagnostic(el_u64 op,el_u64 *r,el_u64 bytes){
    if(op==EL_DIAG_LOG){
        if(bytes!=128||r[5]!=11||r[9]!=2||memcmp((void *)r[4],"late-marker",11)){fputs("FIXTURE_LOG_ABI\n",stderr);exit(92);}
        fixture_logs++;return 11;
    }
    if(op!=EL_DIAG_HISTORY||bytes!=128||r[0]!=1||r[5]!=256||r[8]!=65535||r[11]!=~(el_u64)0||r[13]!=1){
        fputs("FIXTURE_HISTORY_ABI\n",stderr);exit(97);
    }
    if(fixture_calls>=8192){fputs("FIXTURE_UNBOUNDED\n",stderr);exit(96);}
    fixture_calls++;
    if(fixture_is("backend-error"))return -(el_i64)fixture_error;
    if(fixture_calls<=fixture_busy||fixture_is("transient-calls")||fixture_is("transient-deadline"))
        return fixture_calls&1?-EL_BUSY:-EL_AGAIN;
    unsigned char *out=(unsigned char *)r[4];memset(out,0,256);
    if(r[3]==EL_DIAG_HISTORY_BOUNDS){
        fixture_bounds++;
        el_u64 latest=fixture_bounds==1?224:232,floor=181,generation=2;
        if(!strncmp(fixture_mode,"transfer-",9)){floor=1;generation=0;}
        if(fixture_is("pending-calls")||fixture_is("pending-deadline"))latest=180;
        if(fixture_is("duplicate"))latest=233;
        if(fixture_is("latest-backward")&&fixture_bounds>1)latest=223;
        if(fixture_is("cursor-overwritten")&&fixture_bounds>1)latest=353;
        if(fixture_is("changed-floor"))floor=182;
        if(fixture_is("changed-generation"))generation=3;
        el_u64 first=latest>=128?latest-127:1;if(first<floor)first=floor;
        memcpy(out,"ELDS0001",8);fixture_put(out+8,11,8);fixture_put(out+16,first,8);
        fixture_put(out+24,latest,8);fixture_put(out+32,128,8);
        fixture_put(out+40,floor,8);fixture_put(out+48,generation,8);
        if(fixture_is("bounds-first"))fixture_put(out+16,first+1,8);
        if(fixture_is("bounds-reserved"))out[251]=1;
        if(fixture_is("bounds-capacity"))fixture_put(out+32,64,8);
        fixture_crc(out);if(fixture_is("bounds-crc"))out[252]^=1;
        return fixture_is("bounds-positive")?1:0;
    }
    fixture_reads[fixture_events++]=r[3];
    memcpy(out,"ELDE",4);fixture_put(out+4,1,2);fixture_put(out+6,256,2);
    fixture_put(out+8,12,2);out[10]=2;out[11]=1;fixture_put(out+12,1,4);fixture_put(out+20,97,4);
    fixture_put(out+24,7,8);fixture_put(out+40,r[3],8);fixture_put(out+48,1,8);
    const char *text=(r[3]==232||(fixture_is("duplicate")&&r[3]==233))?"late-marker":"other";
    fixture_put(out+106,(el_u64)strlen(text),2);memcpy(out+144,text,strlen(text));
    if(r[3]==232){
        if(fixture_is("marker-source"))out[11]=2;
        if(fixture_is("marker-id"))fixture_put(out+12,2,4);
        if(fixture_is("marker-severity"))out[10]=3;
        if(fixture_is("marker-flags"))fixture_put(out+20,33,4);
    }
    fixture_crc(out);if(fixture_is("event-crc"))out[252]^=1;
    if(fixture_is("event-magic")){out[0]='X';fixture_crc(out);}
    return (el_i64)r[3]+(fixture_is("event-sequence")?1:0);
}
static el_i64 fixture_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==EL_DIAG_SYSCALL)return fixture_diagnostic(a,(el_u64 *)b,c);
    if(n==23){
        if((a!=1&&a!=2)||c>256||fixture_output_size+c>sizeof(fixture_output))return -5;
        if(c>17)c=17;memcpy(fixture_output+fixture_output_size,(void *)b,(size_t)c);fixture_output_size+=(unsigned)c;return (el_i64)c;
    }
    if(n==4){
        fixture_ticks++;
        return (el_i64)(fixture_now-(fixture_is("clock-backward")&&fixture_ticks>=3?1:0));
    }
    if(n==43){
        fixture_signals++;
        if(fixture_is("pending-error"))return -(el_i64)fixture_error;
        return fixture_signals>=fixture_pending_after?(el_i64)fixture_pending:0;
    }
    if(n==26){
        fixture_sleeps++;
        if(fixture_sleep_error)return -(el_i64)fixture_sleep_error;
        if(!strstr(fixture_mode,"-calls"))fixture_now=a;
        return 0;
    }
    fprintf(stderr,"FIXTURE_SYSCALL %llu\n",(unsigned long long)n);exit(95);
}
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
void *el_memcpy(void *a,const void *b,el_u64 n){return memcpy(a,b,(size_t)n);}
el_i64 el_fork(void){fputs("FIXTURE_UNEXPECTED_FORK\n",stderr);exit(93);}
__attribute__((noreturn)) void el_exit(int status){exit(status);}
int main(int argc,char **argv){
    if(argc!=8)return 94;
    fixture_mode=argv[1];fixture_error=(unsigned)strtoul(argv[2],0,10);
    fixture_busy=(unsigned)strtoul(argv[3],0,10);fixture_now=(el_u64)strtoull(argv[4],0,10);
    fixture_pending=(el_u64)strtoull(argv[5],0,10);fixture_pending_after=(unsigned)strtoul(argv[6],0,10);
    fixture_sleep_error=(unsigned)strtoul(argv[7],0,10);
    unsigned char bounds_wire[256]={0},event_wire[256]={0};el_u64 selected=0;
    el_i64 result;
    if(!strncmp(fixture_mode,"transfer-",9)){
        output=1;error_output=2;
        char *args[]={"diag-admin-check",fixture_is("transfer-read")?"history-read":"history-write",fixture_is("transfer-invalid")?"bad marker":"late-marker","96"};
        char *env[]={"ELARA_STDOUT=1","ELARA_STDERR=2",0};result=el_main(4,args,env);
    }else result=history_wait("late-marker",180,181,2,bounds_wire,event_wire,&selected);
    printf("{\"result\":%lld,\"calls\":%u,\"bounds\":%u,\"events\":%u,\"sleeps\":%u,\"ticks\":%u,\"signals\":%u,\"selected\":%llu,\"latest\":%llu,\"record_valid\":%d,\"reads\":[",
        (long long)result,fixture_calls,fixture_bounds,fixture_events,fixture_sleeps,fixture_ticks,fixture_signals,
        (unsigned long long)selected,(unsigned long long)el_diag_u64(bounds_wire+24),el_diag_valid(event_wire));
    for(unsigned i=0;i<fixture_events;i++)printf("%s%llu",i?",":"",(unsigned long long)fixture_reads[i]);
    printf("],\"logs\":%u,\"transfer_output\":\"",fixture_logs);
    for(unsigned i=0;i<fixture_output_size;i++)printf("%02x",fixture_output[i]);puts("\"}");return 0;
}
'''


class AdminCheckPollingTests(unittest.TestCase):
    """Execute production history_wait with only the real SDK syscall replaced."""

    @classmethod
    def setUpClass(cls):
        cls.app = APP.with_name('admin-check.c').read_text(encoding='utf-8')
        cls.output = ROOT / 'target/diagnostics' / ('admin-poll-' + str(time.time_ns()))
        cls.output.mkdir(parents=True, exist_ok=False)
        compiler = shutil.which('gcc') or shutil.which('cc')
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        if not compiler and not zig.is_file():
            raise FileNotFoundError('an existing native C compiler is required')
        cls.compiler = [compiler] if compiler else [str(zig), 'cc']
        cls.binary = AdminCliTests.compile.__func__(cls, cls.app, 'production', POLL_FIXTURE)
        print('ADMIN_POLL_OUTPUT', cls.output, flush=True)

    def poll(self, mode='delayed', *, error=5, busy=0, ticks=100, pending=0, pending_after=1, sleep_error=0, binary=None):
        command = [str(binary or self.binary), mode, str(error), str(busy), str(ticks), str(pending),
                   str(pending_after), str(sleep_error)]
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def assert_delayed(self, result):
        self.assertEqual((result['result'], result['selected'], result['bounds'], result['latest']), (1, 232, 2, 232))
        self.assertEqual((result['events'], result['record_valid']), (52, 1))
        self.assertEqual(result['reads'], list(range(181, 233)))

    def test_delayed_marker_advances_cursor_without_rescanning_old_snapshot(self):
        result = self.poll()
        self.assert_delayed(result)
        self.assertEqual((result['calls'], result['sleeps']), (54, 1))

    def test_busy_again_use_one_shared_budget_and_can_pass_sixty_four(self):
        result = self.poll(busy=70)
        self.assert_delayed(result)
        self.assertEqual((result['calls'], result['sleeps']), (124, 71))
        for mode, error in [('transient-calls', -7), ('transient-deadline', -110)]:
            result = self.poll(mode)
            self.assertEqual((result['result'], result['calls'], result['sleeps']), (error, 4096, 4096))
            self.assertEqual((result['bounds'], result['events']), (0, 0))

    def test_pending_deadline_and_call_exhaustion_are_independent(self):
        for mode, error in [('pending-calls', -7), ('pending-deadline', -110)]:
            result = self.poll(mode)
            self.assertEqual((result['result'], result['calls'], result['sleeps']), (error, 4096, 4096))
            self.assertEqual((result['bounds'], result['events'], result['selected']), (4096, 0, 0))

    def test_pending_cancel_signals_and_sigpending_errors_stop_at_shared_gate(self):
        for signal in (1, 2, 3, 15):
            result = self.poll(pending=1 << (signal - 1))
            self.assertEqual((result['result'], result['calls'], result['sleeps'], result['signals']), (-4, 0, 0, 1))
        result = self.poll(pending=1 << 14, pending_after=11)
        self.assertEqual((result['result'], result['calls'], result['selected']), (-4, 5, 0))
        self.assert_delayed(self.poll(pending=1 << 9))
        for error in (4, 5, 13, 38):
            result = self.poll('pending-error', error=error)
            self.assertEqual((result['result'], result['calls'], result['sleeps']), (-error, 0, 0))

    def test_sleep_and_backend_errors_are_never_retried(self):
        for error in (4, 5, 13, 38, 116):
            result = self.poll('backend-error', error=error)
            self.assertEqual((result['result'], result['calls'], result['sleeps']), (-error, 1, 0))
            result = self.poll(sleep_error=error)
            self.assertEqual((result['result'], result['calls'], result['sleeps']), (-error, 45, 1))

    def test_clock_regression_and_deadline_addition_overflow_fail(self):
        result = self.poll('clock-backward')
        self.assertEqual((result['result'], result['calls'], result['sleeps']), (-75, 1, 0))
        result = self.poll(ticks=(1 << 64) - 4096)
        self.assertEqual((result['result'], result['calls'], result['signals']), (-75, 0, 0))
        self.assert_delayed(self.poll(ticks=(1 << 64) - 4097))

    def test_bounds_changes_cursor_gap_and_corrupt_wire_fail_closed(self):
        for mode in ('changed-floor', 'changed-generation', 'latest-backward', 'cursor-overwritten'):
            with self.subTest(mode=mode):
                self.assertEqual(self.poll(mode)['result'], -116)
        for mode in ('bounds-first', 'bounds-reserved', 'bounds-capacity', 'bounds-crc', 'bounds-positive',
                     'event-crc', 'event-magic', 'event-sequence', 'marker-source', 'marker-id',
                     'marker-severity', 'marker-flags', 'duplicate'):
            with self.subTest(mode=mode):
                self.assertEqual(self.poll(mode)['result'], -5)

    def test_compiled_single_snapshot_control_breaks_delayed_marker_assertion(self):
        old = 'if(n!=HISTORY_PENDING)return n;'
        self.assertEqual(self.app.count(old), 1)
        changed = self.app.replace(old, 'if(n==HISTORY_PENDING)return n;' + old, 1)
        binary = AdminCliTests.compile.__func__(type(self), changed, 'single-snapshot-control', POLL_FIXTURE)
        result = self.poll(binary=binary)
        self.assertEqual((result['result'], result['bounds'], result['events'], result['selected']), (0, 1, 44, 0))
        with self.assertRaises(AssertionError):
            self.assert_delayed(result)

    def test_compiled_removed_signal_gate_breaks_cancel_assertion(self):
        old = 'if((el_u64)pending&mask)return -EL_INTR;'
        self.assertEqual(self.app.count(old), 1)
        changed = self.app.replace(old, '(void)mask;', 1)
        binary = AdminCliTests.compile.__func__(type(self), changed, 'ignored-pending-control', POLL_FIXTURE)
        result = self.poll(pending=1 << 14, binary=binary)
        self.assert_delayed(result)
        self.assertNotEqual(result['result'], -4, 'the cancellation assertion rejects the compiled control')

    def test_same_process_history_write_and_read_keep_full_wire_and_initial_scope(self):
        outputs = []
        for mode, logs in [('transfer-write', 1), ('transfer-read', 0)]:
            result = self.poll(mode)
            self.assertEqual((result['result'], result['logs'], result['bounds'], result['events']), (0, logs, 2, 128))
            text = bytes.fromhex(result['transfer_output']).decode('ascii')
            match = re.fullmatch(r'disk_sequence=232 hex=([0-9a-f]{512}) kind=12 text=late-marker\n', text)
            self.assertIsNotNone(match, text)
            self.assertEqual(bytes.fromhex(match[1])[144:155], b'late-marker')
            outputs.append(text)
        self.assertEqual(outputs[0], outputs[1])

    def test_same_process_history_sleep_failure_and_invalid_marker_stop_before_poll(self):
        result = self.poll('transfer-write', sleep_error=4)
        self.assertEqual((result['result'], result['logs'], result['bounds'], result['events']), (1, 1, 1, 0))
        self.assertIn(b'ADMIN_CHECK_FAIL stage=42 errno=4', bytes.fromhex(result['transfer_output']))
        result = self.poll('transfer-invalid')
        self.assertEqual((result['result'], result['logs'], result['calls'], result['sleeps']), (2, 0, 0, 0))


if __name__ == '__main__':
    unittest.main(verbosity=2)
