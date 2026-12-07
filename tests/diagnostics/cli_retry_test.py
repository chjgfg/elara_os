"""Execute the production diagnostic CLI with an intercepted syscall boundary.

Native fixture only: no kernel, QEMU, device, or persistent-media evidence. The
real SDK/header and complete CLI are compiled; only LP64 typedefs and int 0x80
are adapted for the host, as in the existing network SDK native controls.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / 'src/user_runtime/apps/diagnostics/main.c'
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
static unsigned fixture_diag_calls,fixture_tick_calls,fixture_sleeps,fixture_writes;
static unsigned fixture_busy_count,fixture_errno,fixture_sleep_errno;
static unsigned fixture_attempts[4097],fixture_pending,fixture_unchanged=1;
static el_u64 fixture_now,fixture_max_write,fixture_write_fail;
static el_u64 fixture_deadlines[512],fixture_requests[512][2];
static el_i64 fixture_results[512];
static el_u64 fixture_saved_request[16];
static unsigned char fixture_saved_output[256];
static unsigned char fixture_out[65536],fixture_err[4096];
static unsigned fixture_out_size,fixture_err_size;
static const char *fixture_mode;
static void fixture_put(unsigned char *p,el_u64 n,unsigned size) {
    for(unsigned i=0;i<size;i++){p[i]=(unsigned char)n;n>>=8;}
}
static void fixture_pending_save(const el_u64 *r) {
    memcpy(fixture_saved_request,r,128);
    memcpy(fixture_saved_output,(const void *)r[4],(size_t)r[5]);
    fixture_pending=1;
}
static el_i64 fixture_diagnostic(el_u64 op,el_u64 *r,el_u64 bytes) {
    if(fixture_diag_calls>=512){fputs("FIXTURE_CALL_BOUND\n",stderr);exit(98);}
    unsigned call=fixture_diag_calls++;
    fixture_requests[call][0]=op;fixture_requests[call][1]=r[3];
    if(bytes!=128||r[0]!=1||r[5]>256){fputs("FIXTURE_ABI\n",stderr);exit(97);}
    if(fixture_pending){
        if(memcmp(r,fixture_saved_request,128)||
           memcmp((const void *)r[4],fixture_saved_output,(size_t)r[5]))fixture_unchanged=0;
        fixture_pending=0;
    }
    el_i64 result=0;
    unsigned offset=(unsigned)(r[3]%4097);
    if(!strcmp(fixture_mode,"permanent")||
       (!strcmp(fixture_mode,"once")&&call==0)||
       (!strcmp(fixture_mode,"partial")&&r[3]==512))result=-(el_i64)fixture_errno;
    else if((!strcmp(fixture_mode,"transient")||
             (!strcmp(fixture_mode,"partial")&&r[3]==256))&&
            fixture_attempts[offset]++<fixture_busy_count)result=-(el_i64)fixture_errno;
    if(result<0){fixture_pending_save(r);fixture_results[call]=result;return result;}
    if(op==EL_DIAG_HISTORY&&!strcmp(fixture_mode,"history-roll")&&r[3]&&fixture_writes>8){
        fixture_results[call]=-EL_DIAG_STALE;return -EL_DIAG_STALE;
    }
    if(op==EL_DIAG_LOG||op==EL_DIAG_FREEZE){fixture_results[call]=0;return 0;}
    unsigned char *out=(unsigned char *)r[4];
    memset(out,0,(size_t)r[5]);
    if(op==EL_DIAG_STATS){
        memcpy(out,"ELDS0001",8);fixture_put(out+8,7,8);
        fixture_put(out+16,r[3],8);fixture_put(out+24,0x200+r[1],8);
        fixture_put(out+32,1,8);fixture_put(out+40,19,8);
        fixture_put(out+48,19,8);fixture_put(out+56,19,8);
        fixture_put(out+112,1,8);fixture_put(out+208,r[1],8);
        fixture_put(out+232,2,8);fixture_put(out+240,131073,8);
        fixture_put(out+252,el_diag_crc(out,252),4);result=256;
    }else if(op==EL_DIAG_PROFILE_REPORT){
        memcpy(out,"ELDS0001",8);fixture_put(out+8,6,8);
        el_u64 fields[]={1,2,3,0,1234,48,1};
        if(!strcmp(fixture_mode,"pmu-unavailable")){
            memset(fields,0,sizeof(fields));fields[3]=16;
        }
        for(unsigned i=0;i<7;i++)fixture_put(out+72+i*8,fields[i],8);
        fixture_put(out+252,el_diag_crc(out,252),4);result=256;
    }else if(op==EL_DIAG_CRASH_LIST){
        memcpy(out,"ELCDIAG1",8);fixture_put(out+16,7,8);fixture_put(out+24,8,8);
        fixture_put(out+32,1,8);fixture_put(out+48,4096,8);result=256;
    }else if(op==EL_DIAG_CRASH_READ){
        for(unsigned i=0;i<256;i++)out[i]=(unsigned char)((r[3]+i)*37+19);
        result=256;
    }else if(op==EL_DIAG_HISTORY&&r[3]==EL_DIAG_HISTORY_BOUNDS){
        memcpy(out,"ELDS0001",8);fixture_put(out+8,11,8);fixture_put(out+16,1,8);
        fixture_put(out+24,!strcmp(fixture_mode,"history-empty")?0:12,8);fixture_put(out+32,128,8);
        fixture_put(out+40,1,8);
        if(!strcmp(fixture_mode,"history-cleared")||!strcmp(fixture_mode,"history-clear-bad-first")){
            fixture_put(out+40,11,8);fixture_put(out+48,1,8);
            if(!strcmp(fixture_mode,"history-cleared"))fixture_put(out+16,11,8);
        }
        if(!strcmp(fixture_mode,"history-cleared-empty")){
            fixture_put(out+16,13,8);fixture_put(out+40,13,8);fixture_put(out+48,2,8);
        }
        if(!strcmp(fixture_mode,"history-bad-floor-zero"))fixture_put(out+40,0,8);
        if(!strcmp(fixture_mode,"history-bad-floor-high"))fixture_put(out+40,14,8);
        if(!strcmp(fixture_mode,"history-bad-generation"))fixture_put(out+48,0x8000000000000000ULL,8);
        if(!strcmp(fixture_mode,"history-bad-reserved-first"))out[56]=1;
        if(!strcmp(fixture_mode,"history-bad-reserved-last"))out[251]=1;
        if(!strcmp(fixture_mode,"history-bad-type"))fixture_put(out+8,10,8);
        if(!strcmp(fixture_mode,"history-bad-first"))fixture_put(out+16,2,8);
        if(!strcmp(fixture_mode,"history-bad-capacity"))fixture_put(out+32,0,8);
        fixture_put(out+252,el_diag_crc(out,252),4);
        if(!strcmp(fixture_mode,"history-bad-crc"))out[252]^=1;
        result=0;
    }else if(op==EL_DIAG_HISTORY||op==EL_DIAG_EVENTS||op==EL_DIAG_TRACE_EXPORT||op==EL_DIAG_FOLLOW){
        el_u64 sequence=r[3]?r[3]:11;
        if(op==EL_DIAG_HISTORY&&sequence>=13)result=-2;
        else{
            memcpy(out,"ELDE",4);fixture_put(out+4,1,2);fixture_put(out+6,256,2);
            fixture_put(out+8,12,2);fixture_put(out+40,sequence,8);
            fixture_put(out+48,1,8);fixture_put(out+106,1,2);out[144]='X';
            fixture_put(out+252,el_diag_crc(out,252),4);
            result=op==EL_DIAG_HISTORY?(el_i64)sequence:256;
        }
    }
    fixture_results[call]=result;return result;
}
static el_i64 fixture_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c) {
    if(n==EL_DIAG_SYSCALL)return fixture_diagnostic(a,(el_u64 *)b,c);
    if(n==4){fixture_tick_calls++;return (el_i64)fixture_now;}
    if(n==26){
        if(fixture_sleeps>=512){fputs("FIXTURE_SLEEP_BOUND\n",stderr);exit(96);}
        fixture_deadlines[fixture_sleeps++]=a;
        if(fixture_sleep_errno)return -(el_i64)fixture_sleep_errno;
        fixture_now=a;return 0;
    }
    if(n==23){
        fixture_writes++;
        unsigned char *out=a==2?fixture_err:fixture_out;
        unsigned *used=a==2?&fixture_err_size:&fixture_out_size;
        el_u64 capacity=a==2?sizeof(fixture_err):sizeof(fixture_out);
        if(a!=1&&a!=2){fputs("FIXTURE_FD\n",stderr);exit(95);}
        if(a==1&&fixture_write_fail&&*used>=fixture_write_fail)return -5;
        if(fixture_max_write&&c>fixture_max_write)c=fixture_max_write;
        if(a==1&&fixture_write_fail&&c>fixture_write_fail-*used)c=fixture_write_fail-*used;
        if(c>capacity-*used){fputs("FIXTURE_OUTPUT_BOUND\n",stderr);exit(94);}
        memcpy(out+*used,(const void *)b,(size_t)c);*used+=(unsigned)c;return (el_i64)c;
    }
    fprintf(stderr,"FIXTURE_UNEXPECTED_SYSCALL %llu\n",(unsigned long long)n);exit(93);
}
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
static void fixture_hex(const unsigned char *p,unsigned size){
    for(unsigned i=0;i<size;i++)printf("%02x",p[i]);
}
int main(int argc,char **argv){
    if(argc<10)return 92;
    fixture_mode=argv[1];fixture_busy_count=(unsigned)strtoul(argv[2],0,10);
    fixture_errno=(unsigned)strtoul(argv[3],0,10);fixture_sleep_errno=(unsigned)strtoul(argv[4],0,10);
    fixture_now=(el_u64)strtoull(argv[5],0,10);fixture_max_write=(el_u64)strtoull(argv[6],0,10);
    fixture_write_fail=(el_u64)strtoull(argv[7],0,10);
    char *env[]={"ELARA_STDOUT=1","ELARA_STDERR=2",0};
    int result=el_main((el_u64)(argc-8),argv+8,env);
    printf("{\"exit\":%d,\"calls\":%u,\"ticks\":%u,\"sleeps\":%u,\"writes\":%u,\"unchanged\":%u,\"deadlines\":[",
        result,fixture_diag_calls,fixture_tick_calls,fixture_sleeps,fixture_writes,fixture_unchanged);
    for(unsigned i=0;i<fixture_sleeps;i++)printf("%s%llu",i?",":"",(unsigned long long)fixture_deadlines[i]);
    printf("],\"requests\":[");
    for(unsigned i=0;i<fixture_diag_calls;i++)printf("%s[%llu,%llu,%lld]",i?",":"",
        (unsigned long long)fixture_requests[i][0],(unsigned long long)fixture_requests[i][1],
        (long long)fixture_results[i]);
    printf("],\"stdout\":\"");fixture_hex(fixture_out,fixture_out_size);
    printf("\",\"stderr\":\"");fixture_hex(fixture_err,fixture_err_size);puts("\"}");return 0;
}
'''


def native_source(app):
    """Preserve actual CLI/diagnostic header; intercept only original SDK ABI."""
    sdk = SDK.read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        if sdk.count(old) != 1:
            raise AssertionError('exact SDK LP64 typedef boundary changed')
        sdk = sdk.replace(old, new, 1)
    sdk, count = re.subn(r'static inline el_i64 el_call\(el_u64 n, el_u64 a, el_u64 b, el_u64 c\) \{.*?\n\}',
                        lambda _: BOUNDARY, sdk, flags=re.S)
    if count != 1:
        raise AssertionError('exact original syscall boundary changed')
    include = '#include "../../sdk/diagnostics/diagnostics.h"'
    if app.count(include) != 1:
        raise AssertionError('production diagnostic SDK include changed')
    app = app.replace(include, '#include "' + DIAG.as_posix() + '"', 1)
    return sdk + '\n' + app + '\n' + FIXTURE


class CliRetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = APP.read_text(encoding='utf-8')
        cls.output = ROOT / 'target/diagnostics' / ('cli-retry-' + str(time.time_ns()))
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

    @classmethod
    def compile(cls, app, label):
        source = cls.output / (label + '.c')
        binary = cls.output / (label + ('.exe' if os.name == 'nt' else ''))
        source.write_text(native_source(app), encoding='utf-8', newline='\n')
        command = [*cls.compiler, '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                   '-Wno-unused-function', '-Wno-misleading-indentation', str(source), '-o', str(binary)]
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=180)
        if result.returncode:
            raise AssertionError('native CLI fixture did not compile:\n' + result.stdout + result.stderr)
        return binary

    def run_cli(self, args, *, mode='transient', busy=2, error=16, sleep_error=0,
                ticks=100, short=0, fail_after=0, binary=None):
        command = [str(binary or self.binary), mode, str(busy), str(error), str(sleep_error),
                   str(ticks), str(short), str(fail_after), 'diag', *args]
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        record = json.loads(result.stdout)
        record['stdout'] = bytes.fromhex(record['stdout'])
        record['stderr'] = bytes.fromhex(record['stderr'])
        return record

    def test_help_lists_all_parser_options_and_preserves_output_semantics(self):
        options = set(re.findall(r'el_equal\(argv\[(?:i|1)\],"(--[a-z]+)"\)', self.app))
        self.assertEqual(len(options), 21)
        for argument in ('help', '--help'):
            with self.subTest(argument=argument):
                r = self.run_cli([argument], busy=0, short=17)
                self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (0, 0, 0, 0))
                self.assertEqual(r['stderr'], b'')
                output = r['stdout'].decode('ascii')
                self.assertTrue(options.issubset(set(re.findall(r'--[a-z]+', output))), output)
                for text in ('Filters: --cpu N --kind MASK --event N --module N --severity N --own --from N --to N --domain N.',
                             '256-byte ELDE v1 + CRC32C; crash 4096 bytes.',
                             'Follow requires --cpu; sleeps in Runtime; Ctrl-C cancels.',
                             'authorized parent Shell', 'source-domain ticks',
                             '--every: trace event attempts, profile per-CPU timer IRQs.',
                             'Exit: 0 success,1 operation/partial-I/O,2 usage,77 denied,130 interrupted.'):
                    self.assertIn(text, output)
                self.assertTrue(output.endswith('130 interrupted.\n'))

    def test_profile_pmu_transport_labels_all_hardware_fields_and_unavailable(self):
        names = ('pmu_supported', 'pmu_version', 'pmu_counters', 'pmu_reason_code',
                 'pmu_probe_instructions', 'pmu_counter_width', 'pmu_probe_cpu')
        for mode, values in [('transient', (1, 2, 3, 0, 1234, 48, 1)),
                             ('pmu-unavailable', (0, 0, 0, 16, 0, 0, 0))]:
            with self.subTest(mode=mode):
                result = self.run_cli(['profile', 'report', '--limit', '1'], mode=mode, busy=0, short=17)
                self.assertEqual(result['exit'], 0)
                text = result['stdout'].decode('ascii')
                for name, value in zip(names, values):
                    self.assertIn(name + '=' + str(value) + ' ', text)
                raw = self.run_cli(['profile', 'report', '--binary'], mode=mode, busy=0, short=17)
                self.assertEqual((raw['exit'], raw['calls'], len(raw['stdout'])), (0, 1, 256))
                self.assertEqual(raw['stdout'][:8], b'ELDS0001')
                for index, value in enumerate(values):
                    offset = 72 + index * 8
                    self.assertEqual(int.from_bytes(raw['stdout'][offset:offset + 8], 'little'), value)

    def test_stats_scans_all_thirteen_metrics_and_preserves_service_missing_flags(self):
        text = self.run_cli(['stats', '--cpu', '1'], busy=0, short=17)
        self.assertEqual((text['exit'], text['calls']), (0, 13))
        self.assertEqual([item[1] for item in text['requests']], list(range(13)))
        output = text['stdout'].decode('ascii')
        self.assertEqual(re.findall(r'^metric=([^ ]+)', output, re.M), [
            'runtime', 'wait', 'syscall', 'syscall_error', 'irq', 'io_queue',
            'io_complete', 'page_fault', 'reclaim', 'allocation_failure',
            'user_log', 'drop', 'sync_io_service'])
        for metric in ('syscall', 'syscall_error', 'sync_io_service'):
            self.assertIn('metric=' + metric + ' missing=2 flags=131073 ', output)
        raw = self.run_cli(['stats', '--cpu', '1', '--binary'], busy=0, short=19)
        self.assertEqual((raw['exit'], raw['calls'], len(raw['stdout'])), (0, 13, 13 * 256))
        for index in range(13):
            frame = raw['stdout'][256 * index:256 * (index + 1)]
            self.assertEqual(frame[:8], b'ELDS0001')
            self.assertEqual(int.from_bytes(frame[16:24], 'little'), index)
            self.assertEqual(int.from_bytes(frame[208:216], 'little'), 1)
            self.assertEqual(int.from_bytes(frame[232:240], 'little'), 2)
            self.assertEqual(int.from_bytes(frame[240:248], 'little'), 131073)

    def test_old_twelve_metric_scan_loses_sync_io_after_strict_compilation(self):
        gate = 'end=op==EL_DIAG_STATS?13:65'
        self.assertEqual(self.app.count(gate), 1)
        binary = self.compile(self.app.replace(gate, 'end=op==EL_DIAG_STATS?12:65', 1),
                              'without-sync-io-metric')
        result = self.run_cli(['stats', '--cpu', '1'], busy=0, binary=binary)
        self.assertEqual((result['exit'], result['calls']), (0, 12))
        self.assertNotIn(b'metric=sync_io_service ', result['stdout'])

    def test_busy_and_again_retry_real_list_read_clear_and_history(self):
        for error in (16, 11):
            for args, operations in [(['crash', 'list'], 1), (['crash', 'export', '--binary'], 16),
                                     (['crash', 'clear'], 1), (['history', '--binary', '--limit', '3'], 3)]:
                with self.subTest(error=error, args=args):
                    r = self.run_cli(args, error=error)
                    self.assertEqual(r['exit'], 0)
                    self.assertEqual(r['calls'], operations * 3)
                    self.assertEqual((r['sleeps'], r['ticks']), (operations * 2, operations * 2))
                    self.assertEqual(r['deadlines'], list(range(101, 101 + operations * 2)))
                    self.assertEqual(r['stderr'], b'')
                    self.assertEqual(r['unchanged'], 1)

    def test_last_permitted_attempt_succeeds_after_exactly_64_sleeps(self):
        r = self.run_cli(['crash', 'clear'], busy=64)
        self.assertEqual((r['exit'], r['calls'], r['sleeps'], r['ticks']), (0, 65, 64, 64))

    def test_each_new_history_sequence_gets_its_own_bounded_budget(self):
        r = self.run_cli(['history', '--binary', '--limit', '3'], busy=64)
        self.assertEqual((r['exit'], r['calls'], r['sleeps'], r['ticks']), (0, 195, 192, 192))
        self.assertEqual([offset for _, offset, result in r['requests'] if result > 0], [0, 12])
        self.assertEqual(len(r['stdout']), 512)
        self.assertEqual(r['unchanged'], 1)

    def test_history_output_batches_writes_without_hiding_a_real_stale(self):
        r = self.run_cli(['history', '--hex', '--limit', '3'], mode='history-roll', busy=0)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (0, 3, 0))
        self.assertEqual(r['stdout'].count(b'disk_sequence='), 2)
        self.assertLessEqual(r['writes'], 8)
        self.assertEqual(r['stderr'], b'')
        stale = self.run_cli(['history', '--limit', '3'], mode='once', error=116)
        self.assertEqual((stale['exit'], stale['calls'], stale['sleeps']), (1, 1, 0))
        self.assertEqual(stale['stderr'], b'diag error=116\n')

    def test_tail_selects_recent_fixed_endpoint_without_exporting_metadata(self):
        r = self.run_cli(['history', '--tail', '--limit', '6', '--binary'], busy=0)
        self.assertEqual((r['exit'], r['calls']), (0, 7))
        # The fixture ends at 12. Only six records 7..12, no bounds record.
        self.assertEqual([n for _, n, _ in r['requests']], [(1 << 64) - 1, *range(7, 13)])
        self.assertEqual(len(r['stdout']), 6 * 256)
        end = self.run_cli(['history', '--tail', '--limit', '64', '--binary'], busy=0)
        self.assertEqual((end['exit'], end['calls'], len(end['stdout'])), (0, 13, 12 * 256))
        self.assertEqual(end['requests'][-1][1], 12)

    def test_tail_empty_and_malformed_bounds_do_not_read_a_record(self):
        empty = self.run_cli(['history', '--tail'], mode='history-empty', busy=0)
        self.assertEqual((empty['exit'], empty['calls'], empty['stdout']), (0, 1, b''))
        for mode in ('history-bad-type', 'history-bad-first', 'history-bad-capacity', 'history-bad-crc',
                     'history-clear-bad-first', 'history-bad-floor-zero', 'history-bad-floor-high',
                     'history-bad-generation', 'history-bad-reserved-first', 'history-bad-reserved-last'):
            with self.subTest(mode=mode):
                r = self.run_cli(['history', '--tail'], mode=mode, busy=0)
                self.assertEqual((r['exit'], r['calls'], r['stdout']), (1, 1, b''))
                self.assertEqual(r['stderr'], b'diag error=5\n')

    def test_tail_clear_floor_retains_only_visible_records_and_handles_cleared_empty(self):
        visible = self.run_cli(['history', '--tail', '--limit', '64', '--binary'],
                               mode='history-cleared', busy=0, short=17)
        self.assertEqual((visible['exit'], visible['calls'], len(visible['stdout'])), (0, 3, 512))
        self.assertEqual([row[1] for row in visible['requests']], [(1 << 64)-1, 11, 12])
        self.assertEqual(visible['stderr'], b'')
        empty = self.run_cli(['history', '--tail', '--binary'], mode='history-cleared-empty', busy=0)
        self.assertEqual((empty['exit'], empty['calls'], empty['stdout'], empty['stderr']), (0, 1, b'', b''))

    def test_removing_tail_clear_floor_breaks_the_success_contract_after_compilation(self):
        gate = 'if(floor>retained)retained=floor;'
        self.assertEqual(self.app.count(gate), 1)
        binary = self.compile(self.app.replace(gate, '', 1), 'without-tail-clear-floor')
        result = self.run_cli(['history', '--tail', '--limit', '64', '--binary'],
                              mode='history-cleared', busy=0, binary=binary)
        self.assertEqual((result['exit'], result['calls'], result['stdout']), (1, 1, b''))
        self.assertEqual(result['stderr'], b'diag error=5\n')

    def test_tail_invalid_arguments_fail_before_querying_bounds(self):
        for args in (['history', '--tail', '--sequence', '1'], ['history', '--tail', '--tail'],
                     ['events', '--tail'], ['status', '--tail']):
            with self.subTest(args=args):
                r = self.run_cli(args, busy=0)
                self.assertEqual((r['exit'], r['calls']), (2, 0))

    def test_text_and_hex_output_failure_stops_before_the_next_follow_or_read(self):
        for args in (['events', '--cpu', '0', '--follow', '--limit', '3'],
                     ['events', '--cpu', '0', '--follow', '--hex', '--limit', '3'],
                     ['history', '--limit', '3'], ['crash', 'show']):
            with self.subTest(args=args):
                r = self.run_cli(args, busy=0, short=7, fail_after=10)
                self.assertEqual((r['exit'], r['calls'], len(r['stdout'])), (1, 1, 10))

    def test_unbatched_output_loses_history_in_the_same_rotation_fixture(self):
        old = '''__attribute__((noinline)) static int sayn(const void *s,el_u64 n){
    if(io_failed)return 0;const unsigned char *p=s;
    while(n){el_u64 bytes=sizeof(output_bytes)-output_used;if(bytes>n)bytes=n;
        for(el_u64 i=0;i<bytes;i++)output_bytes[output_used+i]=p[i];
        output_used+=bytes;p+=bytes;n-=bytes;if(output_used==sizeof(output_bytes)&&!flush_output())return 0;}return 1;
}'''
        self.assertEqual(self.app.count(old), 1)
        unbatched = '''__attribute__((noinline)) static int sayn(const void *s,el_u64 n){
    el_u64 done=0;while(done<n){el_u64 bytes=n-done;if(bytes>256)bytes=256;
        el_i64 k=el_write_wait(output,(const unsigned char *)s+done,bytes);
        if(k<=0){io_failed=1;return 0;}done+=(el_u64)k;}return 1;
}'''
        binary = self.compile(self.app.replace(old, unbatched, 1), 'without-output-batching')
        r = self.run_cli(['history', '--hex', '--limit', '3'], mode='history-roll', busy=0, binary=binary)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (1, 2, 0))
        self.assertEqual(r['stdout'].count(b'disk_sequence='), 1)
        self.assertEqual(r['stderr'], b'diag error=116\n')

    def test_permanent_busy_and_again_are_bounded_without_66th_attempt(self):
        for error in (16, 11):
            with self.subTest(error=error):
                r = self.run_cli(['crash', 'clear'], mode='permanent', error=error)
                self.assertEqual((r['exit'], r['calls'], r['sleeps'], r['ticks']), (1, 65, 64, 64))
                self.assertEqual(r['stderr'], f'diag error={error}\n'.encode())
                self.assertEqual(r['unchanged'], 1)

    def test_nontransient_errors_never_sleep_or_retry(self):
        # Cancellation is production EINTR=4. Errno125 is merely an unknown
        # negative errno transparency check, not an invented Canceled ABI.
        for error, exit_code in [(4, 130), (13, 77), (5, 1), (116, 1), (125, 1)]:
            with self.subTest(error=error):
                r = self.run_cli(['crash', 'list'], mode='once', error=error)
                self.assertEqual((r['exit'], r['calls'], r['sleeps'], r['ticks']), (exit_code, 1, 0, 0))

    def test_non_disk_log_and_freeze_are_not_replayed(self):
        for args in (['log', 'once-only'], ['freeze', '--cpu', '0']):
            for error in (16, 11):
                with self.subTest(args=args, error=error):
                    r = self.run_cli(args, mode='once', error=error)
                    self.assertEqual((r['exit'], r['calls'], r['sleeps'], r['ticks']), (1, 1, 0, 0))

    def test_sleep_failure_and_cancellation_are_propagated_without_replay(self):
        for error, exit_code in [(4, 130), (5, 1), (11, 1), (16, 1), (125, 1)]:
            with self.subTest(error=error):
                r = self.run_cli(['crash', 'list'], sleep_error=error)
                self.assertEqual((r['exit'], r['calls'], r['sleeps'], r['ticks']), (exit_code, 1, 1, 1))
                self.assertEqual(r['deadlines'], [101])
                if error != 4:
                    self.assertEqual(r['stderr'], f'diag error={error}\n'.encode())

    def test_unsigned_high_tick_is_not_misclassified_as_clock_error(self):
        now = 1 << 63
        r = self.run_cli(['crash', 'clear'], busy=1, ticks=now)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (0, 2, 1))
        self.assertEqual(r['deadlines'], [now + 1])

    def test_tick_overflow_returns_original_transient_errno_without_sleep(self):
        for error in (16, 11):
            with self.subTest(error=error):
                r = self.run_cli(['crash', 'clear'], busy=1, ticks=(1 << 64) - 1, error=error)
                self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (1, 1, 1, 0))
                self.assertEqual(r['stderr'], f'diag error={error}\n'.encode())

    def test_crash_export_offsets_are_not_repeated_by_retry_or_short_write(self):
        r = self.run_cli(['crash', 'export', '--binary'], short=17)
        self.assertEqual(r['exit'], 0)
        self.assertEqual(r['stdout'], bytes((i * 37 + 19) & 255 for i in range(4096)))
        successes = [offset for op, offset, result in r['requests'] if op == 13 and result == 256]
        self.assertEqual(successes, list(range(0, 4096, 256)))
        self.assertEqual([offset for _, offset, _ in r['requests']],
                         [offset for offset in range(0, 4096, 256) for _ in range(3)])
        self.assertEqual(r['unchanged'], 1)

    def test_partial_export_preserves_prefix_on_later_nontransient_error(self):
        r = self.run_cli(['crash', 'export', '--binary'], mode='partial', busy=1, error=5, short=19)
        self.assertEqual(r['exit'], 1)
        self.assertEqual(r['stdout'], bytes((i * 37 + 19) & 255 for i in range(256)))
        self.assertEqual(r['requests'], [[13, 0, 256], [13, 256, -5]])
        self.assertEqual(r['sleeps'], 0)

    def test_partial_stdout_failure_does_not_read_or_repeat_later_chunks(self):
        r = self.run_cli(['crash', 'export', '--binary'], busy=0, short=17, fail_after=300)
        self.assertEqual(r['exit'], 1)
        self.assertEqual(r['stdout'], bytes((i * 37 + 19) & 255 for i in range(300)))
        self.assertEqual(r['requests'], [[13, 0, 256], [13, 256, 256]])

    def test_events_and_trace_hex_retain_exact_binary_wire_and_text_fields(self):
        for args in (['events'], ['trace', 'export', '--session', '1']):
            with self.subTest(args=args):
                options = ['--cpu', '0', '--limit', '1']
                hexadecimal = self.run_cli([*args, *options, '--hex'], busy=0, short=17)
                binary = self.run_cli([*args, *options, '--binary'], busy=0, short=19)
                self.assertEqual((hexadecimal['exit'], binary['exit']), (0, 0))
                self.assertEqual(len(binary['stdout']), 256)
                self.assertTrue(binary['stdout'].startswith(b'ELDE'))
                matched = re.fullmatch(rb'event_hex=([0-9a-f]{512}) (.*)\n', hexadecimal['stdout'])
                self.assertIsNotNone(matched)
                self.assertEqual(bytes.fromhex(matched[1].decode()), binary['stdout'])
                self.assertIn(b'seq=11 ', matched[2])
                self.assertIn(b'text=X', matched[2])

    def test_hex_binary_conflict_and_unsupported_operations_fail_before_syscall(self):
        invalid = [
            ['events', '--hex', '--binary'],
            ['trace', 'export', '--hex', '--binary'],
            ['history', '--hex', '--binary'],
            ['status', '--hex'], ['crash', 'list', '--hex'], ['log', 'X', '--hex'],
        ]
        for args in invalid:
            with self.subTest(args=args):
                r = self.run_cli(args, busy=0)
                self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (2, 0, 0, 0))

    def test_removing_retry_gate_breaks_production_cli_success_assertion(self):
        pattern = r'__attribute__\(\(noinline\)\) static el_i64 diagnostic_call\([^\n]+\)\{.*?\n\}'
        changed, count = re.subn(pattern,
            '__attribute__((noinline)) static el_i64 diagnostic_call(el_u64 op,el_diag_request *r){return el_diag(op,r);}',
            self.app, count=1, flags=re.S)
        self.assertEqual(count, 1, 'unique production retry wrapper')
        binary = self.compile(changed, 'without-retry')
        r = self.run_cli(['crash', 'clear'], binary=binary)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (1, 1, 0))
        self.assertNotEqual(r['exit'], 0, 'compiled no-retry control must fail success contract')

    def test_removing_attempt_cap_breaks_bounded_contract_after_compilation(self):
        old = '||retry==64'
        self.assertEqual(self.app.count(old), 1, 'unique production attempt limit')
        binary = self.compile(self.app.replace(old, '||retry==128', 1), 'weakened-cap')
        r = self.run_cli(['crash', 'clear'], mode='permanent', binary=binary)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (1, 129, 128))
        self.assertNotEqual(r['calls'], 65, 'compiled weakened-cap control must fail bound contract')

    def test_removing_runtime_sleep_breaks_backoff_contract_after_compilation(self):
        old = 'el_sleep_until(now+1)'
        self.assertEqual(self.app.count(old), 1, 'unique production Runtime sleep')
        binary = self.compile(self.app.replace(old, '(el_i64)0', 1), 'without-sleep')
        r = self.run_cli(['crash', 'clear'], binary=binary)
        self.assertEqual((r['exit'], r['calls'], r['ticks'], r['sleeps']), (0, 3, 2, 0))
        self.assertNotEqual(r['sleeps'], 2, 'compiled no-sleep control must fail backoff contract')

    def test_removing_operation_whitelist_replays_log_and_breaks_contract(self):
        old = 'op!=EL_DIAG_HISTORY&&(op<EL_DIAG_CRASH_LIST||op>EL_DIAG_CRASH_CLEAR)'
        self.assertEqual(self.app.count(old), 1, 'unique production retry operation whitelist')
        binary = self.compile(self.app.replace(old, '0', 1), 'without-operation-whitelist')
        r = self.run_cli(['log', 'once-only'], mode='once', binary=binary)
        self.assertEqual((r['exit'], r['calls'], r['sleeps']), (0, 2, 1))
        self.assertNotEqual(r['calls'], 1, 'compiled no-whitelist control must fail no-replay contract')


if __name__ == '__main__':
    unittest.main(verbosity=2)
