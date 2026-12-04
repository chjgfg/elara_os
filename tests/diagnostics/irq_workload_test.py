"""Strict native necessity controls over the actual bounded Ring3 IRQ workload."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def function(source, name):
    found = re.search(r'(?m)^.*\b' + re.escape(name) + r'\([^;\n]*\)\s*\{', source)
    assert found, name
    begin, cursor, depth = found.start(), found.end(), 1
    while depth:
        depth += (source[cursor] == '{') - (source[cursor] == '}')
        cursor += 1
    return source[begin:cursor]


class IrqWorkloadTests(unittest.TestCase):
    def test_actual_helper_bounded_work_clock_cancellation_and_necessity(self):
        directory = ROOT / 'target/diagnostics' / ('irq-workload-native-' + str(time.time_ns()))
        directory.mkdir()
        production = ROOT / 'src/user_runtime/apps/diagnostics/checks.c'
        original = production.read_bytes()
        source = original.decode('utf-8').replace('\r\n', '\n')
        self.assertEqual(source.count('static unsigned production_irq_blocks;'), 1)
        helper = ('static volatile el_u64 production_irq_sink;\n'
                  'static unsigned production_irq_blocks;\n'
                  + function(source, 'production_irq_cancelled') + '\n'
                  + function(source, 'production_irq_workload'))
        workload = function(source, 'production_workload')
        self.assertIn('if(kind==8){production_expected_id=32;return production_irq_workload();}', workload)
        self.assertIn('if(kind==3){production_expected_id=1;el_i64 n=el_sleep_until(el_ticks()+5);', workload)
        header = (ROOT / 'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
        header = header.replace('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;')
        header = header.replace('typedef long el_i64;', 'typedef long long el_i64;')
        start, end = header.index('static inline el_i64 el_call('), header.index('static inline el_i64 el_read(')
        header = header[:start] + 'el_i64 el_call(el_u64,el_u64,el_u64,el_u64);\n' + header[end:]
        (directory / 'elara.h').write_text(header, encoding='utf-8')
        wrapper = r'''#include <stdio.h>
#include <stdlib.h>
#include "elara.h"
static int mode;static unsigned clocks,signals;
el_i64 el_call(el_u64 number,el_u64 a,el_u64 b,el_u64 c){
    (void)a;(void)b;(void)c;
    if(number==4){
        clocks++;if(clocks>257){puts("ASSERT_BLOCK_BOUND");exit(91);}
        if(mode==1)return 100;
        if(mode==2)return clocks==1?100:99;
        if(mode==3)return clocks==1?(el_i64)(~(el_u64)0-4):100;
        if(mode==4)return clocks==1?100:104+clocks;
        if(mode==6)return clocks==1?100:-1;
        return 99+clocks;
    }
    if(number==43){signals++;if(mode==4&&signals==2)return 1UL<<(EL_SIGINT-1);if(mode==5)return -13;return 0;}
    return -22;
}
HELPER
static el_u64 expected_work(el_u64 count){
    el_u64 multiply=6364136223846793005ULL,add=1,result=1;
    while(count){if(count&1)result=result*multiply+add;add*=multiply+1;multiply*=multiply;count>>=1;}return result;
}
int main(int argc,char **argv){
    if(argc!=2)return 2;mode=atoi(argv[1]);production_irq_blocks=256;el_i64 got=production_irq_workload();
    if(mode==0&&(got!=0||clocks!=6||signals!=10)){puts("ASSERT_PROGRESS");return 20;}
    if(mode==1&&(got!=-EL_AGAIN||clocks!=257||signals!=512)){puts("ASSERT_BLOCK_BOUND");return 21;}
    if(mode==2&&(got!=-75||clocks!=2)){puts("ASSERT_CLOCK_REVERSE");return 22;}
    if(mode==3&&(got!=-75||clocks!=1||signals)){puts("ASSERT_START_OVERFLOW");return 23;}
    if(mode==4&&(got!=-EL_INTR||clocks!=2||signals!=2)){puts("ASSERT_CANCEL_AT_DEADLINE");return 24;}
    if(mode==5&&(got!=-13||clocks!=1||signals!=1)){puts("ASSERT_CANCEL_READ_ERROR");return 25;}
    if(mode==6&&(got!=-75||clocks!=2)){puts("ASSERT_CLOCK_EXHAUSTED");return 26;}
    if((mode==0||mode==1)&&production_irq_sink!=expected_work((el_u64)(clocks-1)*1048576U)){puts("ASSERT_WORK_ITERATIONS");return 27;}
    printf("IRQ_WORKLOAD_OK mode=%d result=%lld clocks=%u signals=%u\n",mode,got,clocks,signals);return 0;
}
'''
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        self.assertTrue(zig.is_file(), 'existing tool only; no installation')
        commands = []

        def run(args):
            args = list(map(str, args))
            done = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding='utf-8', errors='replace', timeout=180)
            commands.append(dict(command=args, exit_code=done.returncode, stdout=done.stdout))
            return done

        def compile_case(name, text):
            path, binary = directory / (name + '.c'), directory / (name + '.exe')
            path.write_text(wrapper.replace('\nHELPER\n', '\n' + text + '\n', 1), encoding='utf-8')
            done = run([zig, 'cc', '-target', 'x86_64-windows-gnu', '-Oz', '-Wall', '-Wextra', '-Werror', path, '-o', binary])
            self.assertEqual(done.returncode, 0, done.stdout)
            return binary

        report = dict(schema='elara.diagnostics.irq-workload-native.v1', source_sha256=hashlib.sha256(original).hexdigest(),
                      commands=commands, scope='actual user helper, native mocked clocks/signals; not guest IRQ acceptance')
        try:
            positive = compile_case('positive', helper)
            for mode in range(7):
                done = run([positive, mode])
                self.assertEqual(done.returncode, 0, done.stdout)
                self.assertIn('IRQ_WORKLOAD_OK mode=' + str(mode), done.stdout)
            controls = [
                ('bound', 'production_irq_blocks--;', '(void)production_irq_blocks;', 1, 91, 'ASSERT_BLOCK_BOUND'),
                ('reverse', 'if(now<last||now==maximum)', 'if((void)last,now==maximum)', 2, 22, 'ASSERT_CLOCK_REVERSE'),
                ('overflow', 'if(start>maximum-5)return -75;', '', 3, 23, 'ASSERT_START_OVERFLOW'),
                ('cancel-mask', 'return (el_u64)pending&mask?-EL_INTR:0;', '(void)mask;return 0;', 4, 24, 'ASSERT_CANCEL_AT_DEADLINE'),
                ('cancel-read', 'if(pending<0)return pending;', '', 5, 25, 'ASSERT_CANCEL_READ_ERROR'),
                ('exhausted', 'if(now<last||now==maximum)', 'if(now<last)', 6, 26, 'ASSERT_CLOCK_EXHAUSTED'),
                ('real-work', 'iteration<1048576U', 'iteration<1U', 0, 27, 'ASSERT_WORK_ITERATIONS'),
            ]
            for name, old, new, mode, code, marker in controls:
                self.assertEqual(helper.count(old), 1, name)
                binary = compile_case(name, helper.replace(old, new, 1))
                done = run([binary, mode])
                self.assertEqual(done.returncode, code, done.stdout)
                self.assertIn(marker, done.stdout)
            self.assertEqual(production.read_bytes(), original)
            report['status'] = 'passed'
        except Exception as error:
            report.update(status='failed', error=dict(type=type(error).__name__, message=str(error)))
            raise
        finally:
            receipt = directory / 'receipt.json'
            receipt.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            self.assertEqual(json.loads(receipt.read_text(encoding='utf-8')), report)
            print('IRQ_WORKLOAD_NATIVE_' + report['status'].upper(), 'positive=7 necessity=7 strict_builds=8', receipt, flush=True)


    def test_actual_irq_transaction_requires_matching_event_and_one_shared_work_budget(self):
        directory = ROOT / 'target/diagnostics' / ('irq-transaction-native-' + str(time.time_ns()))
        directory.mkdir()
        production = ROOT / 'src/user_runtime/apps/diagnostics/checks.c'
        original = production.read_bytes()
        source = original.decode('utf-8').replace('\r\n', '\n')
        self.assertEqual(source.count('static unsigned production_irq_blocks;'), 1)
        header = (ROOT / 'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
        header = header.replace('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;')
        header = header.replace('typedef long el_i64;', 'typedef long long el_i64;')
        begin, end = header.index('static inline el_i64 el_call('), header.index('static inline el_i64 el_read(')
        header = header[:begin] + 'el_i64 el_call(el_u64,el_u64,el_u64,el_u64);\n' + header[end:]
        (directory / 'elara.h').write_text(header, encoding='utf-8')
        diag = (ROOT / 'src/user_runtime/sdk/diagnostics/diagnostics.h').read_text(encoding='utf-8')
        (directory / 'diagnostics.h').write_text(diag.replace('../elara.h', 'elara.h'), encoding='utf-8')
        names = ['production_failure', 'production_fault', 'production_same', 'production_matches',
                 'production_irq_cancelled', 'production_irq_workload', 'production_workload',
                 'production_cleanup', 'production_kind']
        actual = '\n'.join(function(source, name) for name in names)
        wrapper = r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "diagnostics.h"
typedef struct {el_u64 ns,slot,generation,pid,tid;} production_identity;
static production_identity production_subject_id={9,3,4,51,61},production_self={9,3,4,51,61};
static unsigned char production_subject_wire[256];
static el_u64 production_expected_id,production_expected_value,production_result,output=1;
static volatile el_u64 production_irq_sink;
static unsigned production_irq_blocks;
static int mode,rounds,window_clocks,blocks,yields,stops,emitted,failures,field,failure_stage;
static int wrong32,own240,own32;
static void rejected(const char *message,int code){puts(message);exit(code);}
#define REQUIRE(x) do{if(!(x))rejected("ASSERT_TRANSACTION_MOCK_ORDER",90);}while(0)
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
void *el_memcpy(void *a,const void *b,el_u64 n){return memcpy(a,b,(size_t)n);}
el_i64 el_fork(void){return -12;}
void el_exit(int status){(void)status;abort();}
void *el_malloc(el_u64 n){(void)n;return 0;}
el_i64 el_free(void *p){(void)p;return 0;}
el_i64 el_open(const char *p,el_u64 n,el_u64 flags){(void)p;(void)n;(void)flags;return -5;}
static void say(const char *text){
    if(!strcmp(text,"production_kind="))emitted++;
    if(!strcmp(text,"production_failure_kind="))failures++;
    field=!strcmp(text," stage=");
}
static void number(el_u64 n){if(field)failure_stage=(int)n;}
static void production_hex(const unsigned char *p){(void)p;}
static int production_subject(el_u64 pid){return pid==51;}
el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    (void)a;(void)b;(void)c;
    if(n==4){
        window_clocks++;
        if(window_clocks>1){blocks++;if(blocks>256)rejected("ASSERT_TRANSACTION_BLOCK_BUDGET",91);}
        el_i64 start=1000+rounds*10;
        if(mode==4&&window_clocks>1)return start-1;
        return start+(mode==6||window_clocks==1?0:5);
    }
    if(n==43)return mode==3?1UL<<(EL_SIGINT-1):0;
    if(n==9){yields++;return 0;}
    return -22;
}
static void put(unsigned char *p,el_u64 n){for(int i=0;i<8;i++){p[i]=(unsigned char)n;n>>=8;}}
static void checksum(unsigned char *p){unsigned n=el_diag_crc(p,252);for(int i=0;i<4;i++){p[252+i]=(unsigned char)n;n>>=8;}}
static void irq_record(unsigned char *p,el_u64 cpu){
    int genuine=mode==0&&rounds==3&&!cpu;el_u64 vector=cpu?240:32;
    memset(p,0,256);memcpy(p,"ELDE",4);p[4]=1;p[7]=1;p[8]=8;p[10]=2;p[12]=(unsigned char)vector;
    p[18]=(unsigned char)cpu;p[20]=97;put(p+24,7);put(p+32,(el_u64)(100+rounds));
    put(p+40,1);put(p+48,(el_u64)rounds);put(p+56,0x100+cpu);put(p+64,(el_u64)(1000+rounds));
    put(p+72,9);p[80]=3;p[84]=4;put(p+88,cpu||genuine?51:52);put(p+96,cpu||genuine?61:62);
    p[104]=1;put(p+112,vector);put(p+120,3);put(p+128,1);memset(p+208,0x42,32);checksum(p);
    if(cpu)own240++;else if(genuine)own32++;else wrong32++;
}
static el_i64 production_diag(el_u64 op,el_diag_request *r){
    unsigned char *p=(unsigned char *)r->words[4];
    if(op==EL_DIAG_TRACE_START){rounds++;window_clocks=0;REQUIRE(rounds<=257);return 100+rounds;}
    if(op==EL_DIAG_TRACE_STOP){REQUIRE(r->words[14]==(el_u64)(100+rounds));stops++;return mode==2?-5:0;}
    if(op==EL_DIAG_CLEAR)return rounds+1;
    if(op==EL_DIAG_FREEZE)return 0;
    memset(p,0,256);memcpy(p,"ELDS0001",8);
    if(op==EL_DIAG_STATUS){put(p+8,1);put(p+40,(el_u64)rounds);checksum(p);return 256;}
    REQUIRE(op==EL_DIAG_EVENTS&&r->words[1]<2);
    if(mode==5)return -5;
    if(!r->words[3]){irq_record(p,r->words[1]);return 256;}
    put(p+8,3);checksum(p);return 256;
}
ACTUAL
int main(int argc,char **argv){
    REQUIRE(argc==2);mode=atoi(argv[1]);(void)production_matches;
    el_i64 got=production_kind(8);
    if(mode==0&&(got||rounds!=3||blocks!=3||yields!=2||stops!=3||emitted!=1||failures||own32!=1||wrong32!=2||own240!=3||production_irq_blocks!=253))
        rejected("ASSERT_STRICT_MATCH_GATE",22);
    if(mode==1){
        if(!got||emitted)rejected("ASSERT_STRICT_MATCH_GATE",22);
        if(got!=-5||rounds!=256||blocks!=256||yields!=255||stops!=256||failures!=1||own32||production_irq_blocks)
            rejected("ASSERT_SHARED_BUDGET",21);
    }
    if(mode==2&&(got!=-5||rounds!=1||yields||stops!=1||emitted||failures!=1||production_irq_blocks!=255))
        rejected("ASSERT_CLEANUP_NO_RETRY",23);
    if(mode==3&&(got!=-EL_INTR||rounds!=1||blocks||yields||stops!=1||emitted||failure_stage!=4||production_irq_blocks!=255))
        rejected("ASSERT_NONRETRY_CANCEL",24);
    if(mode==4&&(got!=-75||rounds!=1||blocks!=1||yields||stops!=1||emitted||failure_stage!=4||production_irq_blocks!=255))
        rejected("ASSERT_NONRETRY_CLOCK",25);
    if(mode==5&&(got!=-5||rounds!=1||blocks!=1||yields||stops!=1||emitted||failure_stage!=6))
        rejected("ASSERT_NONRETRY_SCAN",26);
    if(mode==6&&(got!=-EL_AGAIN||rounds!=1||blocks!=256||yields||stops!=1||emitted||failure_stage!=4||production_irq_blocks))
        rejected("ASSERT_STALLED_CLOCK_BUDGET",27);
    printf("IRQ_TRANSACTION_OK mode=%d result=%lld rounds=%d blocks=%d remaining=%u yields=%d strict_self32=%d wrong32=%d own240=%d\n",
           mode,got,rounds,blocks,production_irq_blocks,yields,own32,wrong32,own240);return 0;
}
'''
        zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
        self.assertTrue(zig.is_file(), 'existing tool only; no installation')
        commands = []

        def run(args):
            args = list(map(str, args))
            done = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding='utf-8', errors='replace', timeout=180)
            commands.append(dict(command=args, exit_code=done.returncode, stdout=done.stdout))
            return done

        def compile_case(name, candidate):
            path, binary = directory / (name + '.c'), directory / (name + '.exe')
            path.write_text(wrapper.replace('\nACTUAL\n', '\n' + candidate + '\n', 1), encoding='utf-8')
            done = run([zig, 'cc', '-target', 'x86_64-windows-gnu', '-Oz', '-Wall', '-Wextra', '-Werror', path, '-o', binary])
            self.assertEqual(done.returncode, 0, done.stdout)
            return binary

        controls = [
            ('shared-predebit', 'production_irq_blocks--;', '(void)production_irq_blocks;', 1, 91, 'ASSERT_TRANSACTION_BLOCK_BUDGET'),
            ('retry-refill', 'retry:', 'retry:production_irq_blocks=256;', 1, 91, 'ASSERT_TRANSACTION_BLOCK_BUDGET'),
            ('remaining-budget', '&&!cleanup&&production_irq_blocks', '&&!cleanup', 1, 21, 'ASSERT_SHARED_BUDGET'),
            ('cleanup', '&&!cleanup&&production_irq_blocks', '&&production_irq_blocks', 2, 23, 'ASSERT_CLEANUP_NO_RETRY'),
            ('strict-match', 'production_matches(kind,b,session)&&!matched', '!matched', 0, 22, 'ASSERT_STRICT_MATCH_GATE'),
            ('retry-stage', 'kind==8&&stage==7', 'kind==8', 3, 24, 'ASSERT_NONRETRY_CANCEL'),
        ]
        report = dict(schema='elara.diagnostics.irq-transaction-native.v1', source_sha256=hashlib.sha256(original).hexdigest(),
                      commands=commands, scope='actual production transaction and strict matcher with mocked ABI; not guest IRQ acceptance')
        try:
            positive = compile_case('positive', actual)
            for mode in range(7):
                done = run([positive, mode])
                self.assertEqual(done.returncode, 0, done.stdout)
                self.assertIn('IRQ_TRANSACTION_OK mode=' + str(mode), done.stdout)
            for name, old, new, mode, code, marker in controls:
                self.assertEqual(actual.count(old), 1, name)
                binary = compile_case(name, actual.replace(old, new, 1))
                done = run([binary, mode])
                self.assertEqual(done.returncode, code, done.stdout)
                self.assertIn(marker, done.stdout)
            self.assertEqual(production.read_bytes(), original)
            report['status'] = 'passed'
        except Exception as error:
            report.update(status='failed', error=dict(type=type(error).__name__, message=str(error)))
            raise
        finally:
            receipt = directory / 'receipt.json'
            receipt.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
            self.assertEqual(json.loads(receipt.read_text(encoding='utf-8')), report)
            print('IRQ_TRANSACTION_NATIVE_' + report['status'].upper(), 'positive=7 necessity=6 strict_builds=7', receipt, flush=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
