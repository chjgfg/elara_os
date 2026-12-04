#include "../../sdk/diagnostics/diagnostics.h"
/* Real CPU work on two original Runtime threads. Only BSP PIT/vector 32 is
 * sampled; the remote reschedule IPI is never relabelled as a timer. */
enum { TARGET_TICKS=64, MAX_BLOCKS=256, BLOCK_ITERATIONS=1048576,
       CANCEL_INTERVAL=4096, MAX_WAITS=65536 };
_Static_assert(MAX_BLOCKS*BLOCK_ITERATIONS==268435456,
               "Preserve the finite per-thread integer-work ceiling");
_Static_assert((CANCEL_INTERVAL&(CANCEL_INTERVAL-1))==0,
               "Cancellation interval must be a power of two");
enum { PENDING, OK, CANCELLED, CLOCK_EXHAUSTED, BLOCK_LIMIT };
typedef struct { el_u64 end,blocks,cpus,checksum; int status; } result;
static el_u64 output,start_tick;
static unsigned cancelled,ready,gate;
static result results[2];
static void cancel(int number){__atomic_store_n(&cancelled,(unsigned)number,__ATOMIC_RELEASE);}
static int emit(const char *text){
    el_u64 size=el_strlen(text),done=0;
    while(done<size){el_i64 n=el_write_wait(output,text+done,size-done);
        if(n<=0)return 0;done+=(el_u64)n;}return 1;
}
static int number(el_u64 n){
    char text[21];int i=20;text[i]=0;
    do{text[--i]=(char)('0'+n%10);n/=10;}while(n);return emit(text+i);
}
static int field(const char *name,el_u64 value){return emit(name)&&number(value);}
static int parse(const char *text,el_u64 *value){
    el_u64 n=0;if(!*text)return 0;
    while(*text){if(*text<'0'||*text>'9'||n>(~0UL-(el_u64)(*text-'0'))/10)return 0;
        n=n*10+(el_u64)(*text++-'0');}*value=n;return 1;
}
static el_i64 control(el_u64 op,el_u64 cpu,el_u64 flags,el_u64 session){
    el_diag_request request;el_diag_init(&request,0,0);
    request.words[1]=cpu;request.words[6]=flags;request.words[14]=session;
    for(unsigned retry=0;;retry++){el_i64 n=el_diag(op,&request);
        if(n!=-EL_AGAIN||retry==64)return n;el_yield();}
}
static int thaw(void){
    el_i64 first=control(EL_DIAG_FREEZE,0,0,0);
    el_i64 second=control(EL_DIAG_FREEZE,1,0,0);
    return first==0&&second==0;
}
__attribute__((noinline)) static el_u64 diagnostics_sampling_work(el_u64 value){
    for(unsigned i=0;i<BLOCK_ITERATIONS;i++){
        if((i&(CANCEL_INTERVAL-1))==0
           &&__atomic_load_n(&cancelled,__ATOMIC_ACQUIRE))break;
        value^=value<<13;value^=value>>7;value^=value<<17;
    }return value;
}
static void burn(unsigned index){
    result *r=&results[index];r->end=start_tick;r->status=CLOCK_EXHAUSTED;
    el_u64 value=el_gettid()^1UL;
    if(start_tick>~0UL-TARGET_TICKS)return;
    el_u64 deadline=start_tick+TARGET_TICKS;r->status=BLOCK_LIMIT;
    while(r->blocks<MAX_BLOCKS){
        if(__atomic_load_n(&cancelled,__ATOMIC_ACQUIRE)){r->status=CANCELLED;break;}
        el_u64 cpu=el_getcpu();if(cpu>=2){r->status=CLOCK_EXHAUSTED;break;}
        r->cpus|=1UL<<cpu;value=diagnostics_sampling_work(value);
        if(__atomic_load_n(&cancelled,__ATOMIC_ACQUIRE)){r->status=CANCELLED;break;}
        r->blocks++;
        el_u64 now=el_ticks();
        if(now<r->end||now==~0UL){r->status=CLOCK_EXHAUSTED;break;}
        r->end=now;if(now>=deadline){r->status=OK;break;}
    }r->checksum=value;
}
static __attribute__((noreturn)) void worker(void *argument){
    (void)argument;__atomic_store_n(&ready,1,__ATOMIC_RELEASE);
    for(unsigned wait=0;wait<MAX_WAITS;wait++){
        unsigned state=__atomic_load_n(&gate,__ATOMIC_ACQUIRE);
        if(state==1){burn(1);el_kthread_exit(results[1].status==OK?0:1);}
        if(state==2||__atomic_load_n(&cancelled,__ATOMIC_ACQUIRE))el_kthread_exit(1);
        el_yield();
    }el_kthread_exit(1);
}
int el_main(el_u64 argc,char **argv,char **env){
    (void)argv;if(argc!=1)return 2;
    for(el_u64 i=0;env[i];i++)if(!el_memcmp(env[i],"ELARA_STDOUT=",13))
        if(!parse(env[i]+13,&output))return 2;
    if(!output)return 1;
    if(el_sigaction(EL_SIGINT,cancel)<0||el_sigaction(EL_SIGTERM,cancel)<0
       ||el_sigmask(1,(1UL<<(EL_SIGINT-1))|(1UL<<(EL_SIGTERM-1)))<0)return 1;
    el_i64 heap=el_info(0);if(heap<=0||(el_u64)heap>~0UL-0x5000)return 1;
    el_u64 stack=(el_u64)heap+4096;
    if(el_map(stack,4)!=(el_i64)stack)return 1;
    el_kthread_start request={(el_u64)worker,stack+0x4000-8,0,0};
    el_i64 child=el_kthread_create(&request);
    if(child<=0){el_unmap(stack);return 1;}
    el_u64 pid=el_getpid(),tid=el_gettid(),worker_tid=(el_u64)child,session=0;
    el_i64 stopped=-EL_INVALID,freeze0=-EL_INVALID,freeze1=-EL_INVALID;
    int begun=0;
    for(unsigned wait=0;wait<MAX_WAITS&&!__atomic_load_n(&ready,__ATOMIC_ACQUIRE);wait++)el_yield();
    if(__atomic_load_n(&ready,__ATOMIC_ACQUIRE)
       &&!__atomic_load_n(&cancelled,__ATOMIC_ACQUIRE)){
        begun=field("DIAG_SAMPLE_WORK_BEGIN pid=",pid)&&field(" tid=",tid)
            &&field(" worker_tid=",worker_tid)
            &&emit(" target_ticks=64 max_blocks=256 block_iterations=1048576 cancel_interval=4096\n");
        el_i64 started=begun?control(EL_DIAG_PROFILE_START,0,0,0):-EL_INVALID;
        if(started>0){
            session=(el_u64)started;start_tick=el_ticks();
            __atomic_store_n(&gate,1,__ATOMIC_RELEASE);burn(0);
            stopped=control(EL_DIAG_PROFILE_STOP,0,0,session);
            /* Preserve records before END output, join, and Shell exec churn. */
            freeze0=control(EL_DIAG_FREEZE,0,1,0);
            freeze1=control(EL_DIAG_FREEZE,1,1,0);
        }
    }
    if(!session)__atomic_store_n(&gate,2,__ATOMIC_RELEASE);
    if(session&&results[0].status!=OK)__atomic_store_n(&cancelled,1,__ATOMIC_RELEASE);
    el_i64 joined=el_kthread_join(worker_tid);
    if(joined<0){el_kthread_cancel(worker_tid);joined=el_kthread_join(worker_tid);}
    if(joined<0){
        if(session&&stopped!=0)control(EL_DIAG_PROFILE_STOP,0,0,session);
        thaw();return 1; /* Stack remains mapped until group exit stops worker. */
    }
    int reclaimed=joined>=0&&el_unmap(stack)==0;
    int complete=begun&&session&&stopped==0&&freeze0==0&&freeze1==0
        &&joined==0&&reclaimed&&results[0].status==OK&&results[1].status==OK
        &&(results[0].cpus|results[1].cpus)==3;
    int printed=field("DIAG_SAMPLE_WORK_END pid=",pid)&&field(" tid=",tid)
        &&field(" worker_tid=",worker_tid)&&field(" session=",session)
        &&field(" start=",start_tick)&&field(" end=",results[0].end)
        &&field(" worker_end=",results[1].end)&&field(" blocks=",results[0].blocks)
        &&field(" worker_blocks=",results[1].blocks)&&field(" cpus=",results[0].cpus)
        &&field(" worker_cpus=",results[1].cpus)
        &&field(" checksum=",results[0].checksum^results[1].checksum)
        &&emit(" status=")&&emit(complete?"ok":"failed")
        &&field(" stop=",(el_u64)stopped)&&field(" freeze0=",(el_u64)freeze0)
        &&field(" freeze1=",(el_u64)freeze1)&&field(" join=",(el_u64)joined)
        &&field(" reclaimed=",(el_u64)reclaimed)&&emit("\n");
    if(complete&&printed)return 0;
    if(session&&stopped!=0)control(EL_DIAG_PROFILE_STOP,0,0,session);
    thaw();return __atomic_load_n(&cancelled,__ATOMIC_ACQUIRE)?130:1;
}
