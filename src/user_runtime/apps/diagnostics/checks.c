#include "../../sdk/diagnostics/diagnostics.h"
__attribute__((noinline)) static el_i64 diagnostic_call(el_u64 op,el_diag_request *r){return el_diag(op,r);}
#define el_diag diagnostic_call
static el_u64 output,error_output;
static int io_failed;
__attribute__((noinline)) static int sayn(const void *s,el_u64 n){
    el_u64 done=0;while(done<n){el_u64 bytes=n-done;if(bytes>256)bytes=256;el_i64 k=el_write_wait(output,(const char *)s+done,bytes);
        if(k<=0){io_failed=1;return 0;}done+=(el_u64)k;}return 1;
}
__attribute__((noinline)) static void say(const char *s){sayn(s,el_strlen(s));}
__attribute__((noinline)) static void number(el_u64 n){char b[21];int i=21;do{b[--i]=(char)('0'+n%10);n/=10;}while(n);sayn(b+i,(el_u64)(21-i));}
static int parse(const char *s,el_u64 *n){el_u64 v=0;if(!*s)return 0;while(*s){if(*s<'0'||*s>'9'||v>(~0UL-(el_u64)(*s-'0'))/10)return 0;v=v*10+(el_u64)(*s++-'0');}*n=v;return 1;}
static int fail(el_i64 e){el_u64 saved=output;output=error_output;say("diag error=");if(e<0)e=-e;number((el_u64)e);say("\n");output=saved;return e==13?77:1;}

/* The per-kind window retains real producer records, not synthesized markers. */
typedef struct {el_u64 ns,slot,generation,pid,tid;} production_identity;
static production_identity production_subject_id,production_self;
static unsigned char production_subject_wire[256];
static el_u64 production_expected_id,production_expected_value,production_result;
static el_i64 production_failure(el_u64 kind,el_u64 stage,el_i64 detail){
    say("production_failure_kind=");number(kind);say(" stage=");number(stage);say(" detail=");number((el_u64)detail);say("\n");return detail<0?detail:-5;
}
static void production_hex(const unsigned char *p){static const char h[]="0123456789abcdef";char line[512];for(int i=0;i<256;i++){line[i*2]=h[p[i]>>4];line[i*2+1]=h[p[i]&15];}sayn(line,sizeof(line));}
static el_i64 production_diag(el_u64 op,el_diag_request *r){for(int i=0;i<64;i++){el_i64 n=el_diag(op,r);if(n!=-EL_AGAIN)return n;el_yield();}return -EL_AGAIN;}
static int production_subject(el_u64 pid){
    unsigned char b[256];el_diag_request r;el_diag_init(&r,b,sizeof(b));
    for(el_u64 i=1;i<=64;i++){r.words[3]=i;if(production_diag(EL_DIAG_SNAPSHOT,&r)!=256||!el_diag_valid(b)||el_memcmp(b,"ELDS0001",8))return 0;
        if(el_diag_u64(b+8)==10)return 0;
        if(el_diag_u64(b+8)==9&&el_diag_u64(b+48)==pid){
            production_subject_id=(production_identity){el_diag_u64(b+24),el_diag_u64(b+32),el_diag_u64(b+40),pid,el_diag_u64(b+56)};
            if(!production_subject_id.ns||!production_subject_id.generation||!production_subject_id.tid)return 0;
            el_memcpy(production_subject_wire,b,256);return 1;
        }
    }return 0;
}
__attribute__((naked,noinline,noreturn)) static void production_fault(void){__asm__ volatile("ud2");}
static int production_same(const unsigned char *b){return el_diag_u64(b+72)==production_subject_id.ns&&el_diag_u32(b+80)==production_subject_id.slot&&el_diag_u32(b+84)==production_subject_id.generation&&el_diag_u64(b+88)==production_subject_id.pid&&el_diag_u64(b+96)==production_subject_id.tid;}
__attribute__((noinline)) static int production_matches(el_u64 kind,const unsigned char *b,el_u64 session){
    if(el_memcmp(b,"ELDE",4)||el_diag_u16(b+4)!=1||el_diag_u16(b+6)!=256||el_diag_u16(b+8)!=kind||el_diag_u32(b+12)!=production_expected_id||!el_diag_valid(b))return 0;
    unsigned flags=el_diag_u32(b+20);if((flags&96)!=96||(flags&256)||el_diag_u64(b+32)!=session||!el_diag_u64(b+40)||!el_diag_u64(b+48))return 0;
    if(b[11]!=(kind==12?1:0))return 0;
    if(kind==8){
        if(flags&1){if(!production_same(b))return 0;}else if(el_diag_u64(b+72)||el_diag_u64(b+80)||el_diag_u64(b+88)||el_diag_u64(b+96))return 0;
        el_u64 depth=el_diag_u64(b+128),missing=el_diag_u64(b+136);
        if(depth>16||(missing&~1023UL)||(!depth&&!missing))return 0;
        return el_diag_u64(b+112)==32&&(el_diag_u64(b+120)==0||el_diag_u64(b+120)==3)&&el_diag_u16(b+104)==1&&el_diag_u64(b+56)==0x100+el_diag_u16(b+18)&&el_diag_u64(b+64)>0;
    }
    if(!(flags&1)||!production_same(b))return 0;
    if(kind==5)return (flags&16)&&b[10]==4&&el_diag_u64(b+112)==(el_u64)production_fault&&el_diag_u64(b+120)==el_diag_u64(b+112)&&el_diag_u64(b+128)==0&&el_diag_u64(b+136)>0;
    if(el_diag_u16(b+16)!=1||el_diag_u16(b+104)!=3||el_diag_u64(b+56)!=production_subject_id.ns)return 0;
    if(kind==3)return el_diag_u64(b+112)==el_diag_u16(b+18)&&el_diag_u64(b+120)==production_subject_id.tid;
    if(kind==11&&b[10]!=3)return 0;
    if(kind==12&&el_diag_u16(b+106)!=17)return 0;
    return el_diag_u64(b+112)==production_expected_value;
}
static volatile el_u64 production_irq_sink;
static unsigned production_irq_blocks;
static el_i64 production_irq_cancelled(void){
    el_i64 pending=el_sigpending();if(pending<0)return pending;
    const el_u64 mask=(1UL<<(EL_SIGHUP-1))|(1UL<<(EL_SIGINT-1))|(1UL<<(EL_SIGQUIT-1))|(1UL<<(EL_SIGTERM-1));
    return (el_u64)pending&mask?-EL_INTR:0;
}
__attribute__((noinline)) static el_i64 production_irq_workload(void){
    const el_u64 maximum=~(el_u64)0;el_u64 start=el_ticks(),last=start;
    if(start>maximum-5)return -75;
    const el_u64 deadline=start+5;volatile el_u64 value=1;
    while(production_irq_blocks){production_irq_blocks--;
        el_i64 cancelled=production_irq_cancelled();if(cancelled)return cancelled;
        for(unsigned iteration=0;iteration<1048576U;iteration++)value=value*6364136223846793005ULL+1;
        production_irq_sink=value;
        el_u64 now=el_ticks();if(now<last||now==maximum)return -75;last=now;
        cancelled=production_irq_cancelled();if(cancelled)return cancelled;
        if(now>=deadline)return 0;
    }return -EL_AGAIN;
}
static el_i64 production_workload(el_u64 kind){
    production_expected_value=0;production_result=0;
    if(kind==2||kind==5){
        /* Snapshot a live child before allowing exit/off-CPU address-space reclaim. */
        production_expected_id=kind==2?3:6;el_u64 gate[2];el_i64 opened=el_pipe(gate);if(opened)return production_failure(kind,20,opened);
        el_i64 child=el_fork();if(child<0){el_close(gate[0]);el_close(gate[1]);return production_failure(kind,21,child);}
        if(child==0){
            if(el_close(gate[1]))el_exit(1);unsigned char token=0;el_i64 n=el_read_wait(gate[0],&token,1),closed=el_close(gate[0]);
            if(n!=1||token!=0xa7||closed)el_exit(1);if(kind==5)production_fault();el_exit(23);
        }
        el_i64 read_closed=el_close(gate[0]);int captured=production_subject((el_u64)child);
        /* Even a failed snapshot releases, closes and waits for the child. */
        unsigned char token=captured&&!read_closed?0xa7:0;el_i64 released=el_write_wait(gate[1],&token,1),write_closed=el_close(gate[1]);
        production_expected_value=kind==2?production_self.pid:0;
        el_i64 result=el_wait((el_u64)child);production_result=(el_u64)result;
        if(read_closed)return production_failure(kind,22,read_closed);if(!captured)return production_failure(kind,23,-5);
        if(released!=1)return production_failure(kind,24,released);if(write_closed)return production_failure(kind,25,write_closed);
        if(result!=(kind==2?23:0x100000006L))return production_failure(kind,26,result);return 0;
    }
    if(kind==3){production_expected_id=1;el_i64 n=el_sleep_until(el_ticks()+5);production_result=(el_u64)n;return n==0?0:-5;}
    if(kind==8){production_expected_id=32;return production_irq_workload();}
    if(kind==4){production_expected_id=10;production_expected_value=el_getpid();production_result=production_expected_value;return production_expected_value==production_self.pid?0:-5;}
    if(kind==6||kind==11){
        void *p=el_malloc(1);if(!p)return -12;*(volatile unsigned char *)p=0x5a;if(*(volatile unsigned char *)p!=0x5a)return -5;
        production_expected_id=kind==6?5:1;production_expected_value=kind==6?(el_u64)p:7;
        el_i64 result=kind==6?(el_i64)p:el_protect((el_u64)p,2);production_result=(el_u64)result;
        el_i64 closed=el_free(p);if(closed||result!=(kind==6?(el_i64)p:-13))return -5;return 0;
    }
    if(kind==7){production_expected_id=23;production_expected_value=1;el_i64 n=el_write_wait(output,"\n",1);production_result=(el_u64)n;return n==1?0:-5;}
    if(kind==9){production_expected_id=38;el_u64 pair[2];el_i64 n=el_pipe(pair);production_result=(el_u64)n;if(n)return n<0?n:-5;if(el_close(pair[0])||el_close(pair[1]))return -5;return 0;}
    if(kind==10){
        production_expected_id=11;el_i64 h=el_open("/home/input",11,EL_READ);if(h<0)return h;production_expected_value=(el_u64)h;
        char byte=0;el_i64 n=el_read_wait((el_u64)h,&byte,1);production_result=(el_u64)n;el_i64 closed=el_close((el_u64)h);return n==1&&byte=='d'&&closed==0?0:-5;
    }
    if(kind==12){production_expected_id=1;static const char text[]="production-events";el_diag_request r;el_diag_init(&r,(void *)text,17);r.words[9]=2;el_i64 n=production_diag(EL_DIAG_LOG,&r);production_result=(el_u64)n;return n==17?0:-5;}
    return -22;
}
static el_i64 production_cleanup(el_u64 session){
    unsigned char b[256];el_diag_request r;el_i64 error=0;
    for(el_u64 cpu=0;cpu<2;cpu++){el_diag_init(&r,b,sizeof(b));r.words[1]=cpu;if(production_diag(EL_DIAG_FREEZE,&r)!=0)error=-5;}
    el_diag_init(&r,b,sizeof(b));r.words[14]=session;if(production_diag(EL_DIAG_TRACE_STOP,&r)!=0)error=-5;return error;
}
static el_i64 production_kind(el_u64 kind){
    unsigned char b[256],found[256];el_diag_request r;production_irq_blocks=256;
retry:
    if(!production_subject(production_self.pid))return production_failure(kind,1,-5);
    el_diag_init(&r,b,sizeof(b));r.words[7]=1UL<<(kind-1);el_i64 started=production_diag(EL_DIAG_TRACE_START,&r);if(started<=0)return production_failure(kind,2,started);
    el_u64 session=(el_u64)started,stage=3;el_i64 error=0;int matched=0;
    for(el_u64 cpu=0;cpu<2&&!error;cpu++){
        el_diag_init(&r,b,sizeof(b));r.words[1]=cpu;
        if(production_diag(EL_DIAG_STATUS,&r)!=256||!el_diag_valid(b)||el_diag_u64(b+8)!=1){error=-5;break;}
        r.words[2]=el_diag_u64(b+40);if(production_diag(EL_DIAG_CLEAR,&r)<=0)error=-5;
    }
    if(!error){stage=4;error=production_workload(kind);}
    if(!error)stage=5;
    for(el_u64 cpu=0;cpu<2&&!error;cpu++){el_diag_init(&r,b,sizeof(b));r.words[1]=cpu;r.words[6]=1;if(production_diag(EL_DIAG_FREEZE,&r)!=0)error=-5;}
    if(!error)stage=6;
    for(el_u64 cpu=0;cpu<2&&!error;cpu++){
        el_diag_init(&r,b,sizeof(b));r.words[1]=cpu;r.words[7]=1UL<<(kind-1);
        for(int scan=0;scan<96;scan++){
            if(production_diag(EL_DIAG_EVENTS,&r)!=256||!el_diag_valid(b)){error=-5;break;}
            if(!el_memcmp(b,"ELDE",4)){
                if(production_matches(kind,b,session)&&!matched){el_memcpy(found,b,256);matched=1;}
                r.words[2]=el_diag_u64(b+48);r.words[3]=el_diag_u64(b+40)+1;
            }else if(!el_memcmp(b,"ELDS0001",8)){
                el_u64 type=el_diag_u64(b+8);if(type==3)break;if(type!=1&&type!=2&&type!=4){error=-5;break;}
                r.words[2]=el_diag_u64(b+24);r.words[3]=el_diag_u64(b+32);
            }else{error=-5;break;}
        }
    }
    if(!error&&!matched){stage=7;error=-5;}
    if(!error){say("production_kind=");number(kind);say(" coverage_hex=");production_hex(found);say(" subject_hex=");production_hex(production_subject_wire);
        say(" session=");number(session);say(" expected_id=");number(production_expected_id);say(" expected_value=");number(production_expected_value);say(" workload_result=");number(production_result);say("\n");}
    el_i64 cleanup=production_cleanup(session);
    if(kind==8&&stage==7&&!cleanup&&production_irq_blocks){el_yield();goto retry;}
    return error?production_failure(kind,stage,error):cleanup?production_failure(kind,8,cleanup):0;
}
static el_i64 production_metrics(void){
    /* Two runnable tasks use the original Runtime, without an affinity API. */
    el_i64 child=el_fork();if(child<0)return child;el_u64 cpus=0;
    for(unsigned attempt=0;attempt<64;attempt++){
        el_u64 cpu=el_getcpu();if(cpu>=2||el_close(~(el_u64)0)!=-9||el_write_wait(output,"\n",1)!=1){cpus=0;break;}
        cpus|=1UL<<cpu;el_yield();
    }
    if(!child)el_exit((int)cpus);el_i64 seen=el_wait((el_u64)child);
    if(!cpus||seen<1||seen>3||(cpus|(el_u64)seen)!=3)return -5;
    say("production_syscall_cpus=3 parent=");number(cpus);say(" child=");number((el_u64)seen);say(" bound=64\n");
    for(el_u64 cpu=0;cpu<2;cpu++){
        for(el_u64 index=0;index<3;index++){
            el_u64 metric=index==2?EL_DIAG_METRIC_SYNC_IO_SERVICE:3-index;
            unsigned char b[256];el_diag_request r;el_diag_init(&r,b,sizeof(b));r.words[1]=cpu;r.words[3]=metric;
            if(production_diag(EL_DIAG_STATS,&r)!=256||!el_diag_valid(b)||el_memcmp(b,"ELDS0001",8)||el_diag_u64(b+8)!=7||el_diag_u64(b+16)!=metric
               ||el_diag_u64(b+24)!=EL_DIAG_SYSCALL_CLOCK_BASE+cpu||!el_diag_u64(b+32)||!el_diag_u64(b+40)
               ||el_diag_u64(b+208)!=cpu
               ||(el_diag_u64(b+240)&~(el_u64)EL_DIAG_SYSCALL_FLAGS_ALL)!=EL_DIAG_SYSCALL_TIMING_HARDWARE_TSC
               ||(el_diag_u64(b+232)&&!(el_diag_u64(b+240)&EL_DIAG_SYSCALL_FLAGS_ALL)))return -5;
            el_u64 total=0;for(int i=0;i<16;i++)total+=el_diag_u64(b+80+i*8);if(total!=el_diag_u64(b+32))return -5;
            say("production_metric=");number(metric);say(" cpu=");number(cpu);say(" stats_hex=");production_hex(b);say("\n");
        }
    }return 0;
}
static int production_events(void){
    el_u64 pid=el_getpid(),tid=el_gettid();if(!production_subject(pid)||production_subject_id.tid!=tid)return fail(-5);production_self=production_subject_id;
    say("production_self_pid=");number(pid);say(" self_tid=");number(tid);say(" self_hex=");production_hex(production_subject_wire);say("\n");
    for(el_u64 kind=2;kind<=12;kind++){el_i64 n=production_kind(kind);if(n)return fail(n);}
    el_i64 metrics=production_metrics();if(metrics)return fail(metrics);
    say("DIAG_CHECK_EVENTS_OK kinds=11 first=2 last=12 source=real_workload device=uart irq=timer exception_clock=unavailable\n");return io_failed?1:0;
}

static el_i64 cancel_wait_blocked(el_u64 child){
    /* This child has no blocking operation except its uniquely filtered FOLLOW. */
    for(unsigned attempt=0;attempt<64;attempt++){
        if(!production_subject(child))return -5;
        if(el_diag_u64(production_subject_wire+64)==4&&el_diag_u64(production_subject_wire+120)==1){
            el_i64 n=el_interrupt(child);if(n!=-EL_AGAIN)return n;
        }
        el_i64 n=el_sleep_until(el_ticks()+1);if(n<0)return n;
    }return -EL_AGAIN;
}
static int cancel_failure(el_u64 child,el_u64 stage,el_i64 error){
    /* SIGKILL enters the original stopped/off-CPU lifecycle; wait proves reap. */
    el_i64 killed=el_kill(child,EL_SIGKILL),waited=el_wait(child);
    say("cancel_failure_stage=");number(stage);say(" cleanup_kill=");number((el_u64)killed);say(" cleanup_wait=");number((el_u64)waited);say("\n");
    if(killed&&killed!=-2)return fail(killed);if(waited<0&&!(killed==-2&&waited==-10))return fail(waited);return fail(error<0?error:-5);
}
static int check_cancel(void){
    unsigned char b[256];el_diag_request r;el_diag_init(&r,b,sizeof(b));
    el_i64 child=el_fork();if(child<0)return fail(child);
    if(child==0){r.words[7]=1UL<<11;r.words[15]=0xfffffffeUL;for(;;){el_i64 n=el_diag(EL_DIAG_FOLLOW,&r);if(n==-EL_INTR)return 0;if(n!=256||!el_diag_valid(b)||el_memcmp(b,"ELDS0001",8))return 1;r.words[2]=el_diag_u64(b+24);r.words[3]=el_diag_u64(b+32);}}
    el_i64 n=cancel_wait_blocked((el_u64)child);if(n)return cancel_failure((el_u64)child,1,n);
    n=el_wait((el_u64)child);if(n<0)return cancel_failure((el_u64)child,2,n);if(n)return fail(-5);
    say("DIAG_CHECK_CANCEL_OK follow=blocked interrupt=4 child_status=0\n");return io_failed?1:0;
}

static int check(const char *name){
    if(el_equal(name,"events"))return production_events();
    unsigned char b[256];el_diag_request r;el_diag_init(&r,b,sizeof(b));
    if(el_equal(name,"denied")){
        el_i64 k=el_diag(EL_DIAG_RESTRICT,&r);if(k<0)return fail(k);
        static const el_u64 denied[]={EL_DIAG_STATUS,EL_DIAG_LOG,EL_DIAG_EVENTS,EL_DIAG_STATS,
            EL_DIAG_SNAPSHOT,EL_DIAG_TRACE_START,EL_DIAG_TRACE_STOP,EL_DIAG_TRACE_SHOW,
            EL_DIAG_TRACE_EXPORT,EL_DIAG_PROFILE_START,EL_DIAG_PROFILE_STOP,EL_DIAG_PROFILE_REPORT,
            EL_DIAG_CRASH_LIST,EL_DIAG_CRASH_READ,EL_DIAG_CRASH_CLEAR,EL_DIAG_CLEAR,
            EL_DIAG_FREEZE,EL_DIAG_FOLLOW,EL_DIAG_HISTORY,EL_DIAG_HISTORY_CLEAR};
        for(el_u64 i=0;i<sizeof(denied)/sizeof(denied[0]);i++){
            el_i64 n=el_call(EL_DIAG_SYSCALL,denied[i],~0UL,EL_DIAG_REQUEST_BYTES);
            if(n!=-13)return fail(n<0?n:-5);
        }
        say("DIAG_CHECK_DENIED_OK operations=20 invalid_pointer=permission_first includes_history=1\n");return io_failed?1:0;
    }
    if(el_equal(name,"boundary")){
        r.words[4]=~0UL-127;if(el_diag(EL_DIAG_STATUS,&r)!=-14)return fail(-5);
        r.words[4]=(el_u64)b;r.words[5]=255;if(el_diag(EL_DIAG_STATUS,&r)!=-7)return fail(-5);
        r.words[5]=256;r.words[6]=8;if(el_diag(EL_DIAG_EVENTS,&r)!=-22)return fail(-5);
        el_diag_init(&r,b,sizeof(b));el_i64 n=el_diag(EL_DIAG_STATUS,&r);if(n!=256||!el_diag_valid(b))return fail(n<0?n:-5);
        say("DIAG_CHECK_BOUNDARY_OK overflow=14 undersize=7 invalid_flags=22 recovery=256\n");return io_failed?1:0;
    }
    if(el_equal(name,"cancel"))return check_cancel();
    if(el_equal(name,"shortwrite")){
        el_u64 pair[2];el_i64 n=el_pipe(pair);if(n<0)return fail(n);el_i64 child=el_fork();if(child<0)return fail(child);
        if(child==0){el_close(pair[0]);output=pair[1];unsigned char payload[769];for(int i=0;i<769;i++)payload[i]=(unsigned char)(i%251);int ok=sayn(payload,sizeof(payload));el_close(pair[1]);return ok?0:1;}
        el_close(pair[1]);el_u64 total=0;unsigned char chunk[17];
        while(total<769){n=el_read_wait(pair[0],chunk,sizeof(chunk));if(n<=0)return fail(n<0?n:-5);for(el_i64 i=0;i<n;i++)if(chunk[i]!=(unsigned char)((total+(el_u64)i)%251))return fail(-5);total+=(el_u64)n;}
        el_close(pair[0]);n=el_wait((el_u64)child);if(n!=0)return fail(n<0?n:-5);say("DIAG_CHECK_SHORTWRITE_OK export_bytes=769 pipe_capacity=512 read_chunk=17 child_status=0\n");return io_failed?1:0;
    }
    return 2;
}
int el_main(el_u64 argc,char **argv,char **env){
    for(el_u64 i=0;env[i];i++){const char *s=env[i];el_u64 *at=0;if(el_memcmp(s,"ELARA_STDOUT=",13)==0){at=&output;s+=13;}else if(el_memcmp(s,"ELARA_STDERR=",13)==0){at=&error_output;s+=13;}if(at&&!parse(s,at))return 2;}
    if(!error_output)error_output=output;if(!output)return 1;if(argc!=2)return 2;return check(argv[1]);
}
