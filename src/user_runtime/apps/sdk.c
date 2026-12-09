#include "../sdk/elara.h"
__thread long thread_value=7;
static el_u64 output;
static unsigned avx;
static el_thread cycle_a,cycle_b;
static el_i64 worker(void *argument);
static int capacity_probe(void) {
    el_thread full[7],extra;el_i64 result;
    for(int i=0;i<7;i++)if(el_thread_create(&full[i],worker,(void *)1))return 133;
    if(el_thread_create(&extra,worker,(void *)1)!=-EL_AGAIN)return 134;
    for(int i=0;i<7;i++)if(el_thread_cancel(full[i])||el_thread_join(full[i],&result)||result!=-EL_INTR)return 135;
    return 0;
}
static el_i64 cycle_worker(void *which) {
    el_i64 result;
    if(which) {return el_thread_join(cycle_a,&result)==-EL_BUSY?33:105;}
    if(el_thread_join(cycle_b,&result)||result!=33)return 106;
    return 44;
}
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_i64 worker(void *argument) {
    el_u64 value=(el_u64)argument;unsigned mxcsr;
    if(thread_value!=7)return 101;
    thread_value=(long)value;
    __asm__ volatile("stmxcsr %0":"=m"(mxcsr));mxcsr=(mxcsr&~0x6000U)|((unsigned)value<<13);
    __asm__ volatile("ldmxcsr %0"::"m"(mxcsr));
    if(avx)__asm__ volatile("vmovq %0,%%xmm14;vinsertf128 $1,%%xmm14,%%ymm15,%%ymm15"::"r"(value):"xmm14","xmm15");
    if(value==2) {
        el_i64 child=el_fork();if(child<0)return 103;
        if(!child){if(capacity_probe())return 139;el_thread_yield();return thread_value==2?43:99;}
        if(el_wait((el_u64)child)!=43)return 104;
    }
    for(int i=0;i<100;i++) {
        el_thread_yield();unsigned actual;__asm__ volatile("stmxcsr %0":"=m"(actual));
        if(thread_value!=(long)value||(actual&0x6000)!=(mxcsr&0x6000))return 102;
        if(avx){el_u64 upper;__asm__ volatile("vextractf128 $1,%%ymm15,%%xmm14;vmovq %%xmm14,%0":"=r"(upper)::"xmm14");if(upper!=value)return 138;}
    }
    return (el_i64)value+20;
}
static int allocation_capacity_probe(void) {
    void *blocks[EL_SDK_MAX_LIVE_ALLOCATIONS];
    unsigned count=0;
    for(unsigned i=0;i<EL_SDK_MAX_LIVE_ALLOCATIONS;i++)blocks[i]=0;
    for(unsigned i=0;i<EL_SDK_MAX_LIVE_ALLOCATIONS;i++) {
        blocks[i]=el_calloc(1,1);
        if(!blocks[i]||((el_u64)blocks[i]&4095)||*(unsigned char *)blocks[i]) {
            while(count)el_free(blocks[--count]);
            trace("SDK_ALLOC_CAPACITY_FAIL stage=allocate\n");
            return 126;
        }
        count++;
        *(unsigned char *)blocks[i]=(unsigned char)(i+1);
    }
    if(el_malloc(1)) {
        while(count)el_free(blocks[--count]);
        trace("SDK_ALLOC_CAPACITY_FAIL stage=bound\n");
        return 127;
    }
    for(unsigned i=0;i<EL_SDK_MAX_LIVE_ALLOCATIONS;i++)
        if(*(unsigned char *)blocks[i]!=(unsigned char)(i+1)) {
            while(count)el_free(blocks[--count]);
            trace("SDK_ALLOC_CAPACITY_FAIL stage=retention\n");
            return 128;
        }
    for(unsigned i=EL_SDK_MAX_LIVE_ALLOCATIONS;i>0;i--)
        if(el_free(blocks[i-1])) {
            trace("SDK_ALLOC_CAPACITY_FAIL stage=release\n");
            return 129;
        }
    void *reused=el_calloc(1,1);
    if(!reused||*(unsigned char *)reused) {
        if(reused)el_free(reused);
        trace("SDK_ALLOC_CAPACITY_FAIL stage=reuse\n");
        return 130;
    }
    if(el_free(reused)) {
        trace("SDK_ALLOC_CAPACITY_FAIL stage=reuse_release\n");
        return 130;
    }
    trace("SDK_ALLOC_CAPACITY_OK slots=128\n");
    return 0;
}
static el_i64 open_retry(const char *path,el_u64 flags) {
    el_i64 fd;do{fd=el_open(path,el_strlen(path),flags);if(fd==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(fd==-EL_AGAIN);
    return fd;
}
static int restart_probe(void) {
    enum { Pass=37, WindowElapsed=201, Failure=122, Attempts=8, Polls=64 };
    for(unsigned attempt=0;attempt<Attempts;attempt++) {
        el_i64 child=el_fork();if(child<0)return 121;
        if(!child) {
            el_i64 slept=el_sleep_until(el_ticks()+10);
            if(slept==0)return WindowElapsed;
            if(slept!=-EL_INTR)return Failure;
            if(el_restart()!=0||el_restart()!=-EL_INVALID)return Failure;
            return Pass;
        }
        int accepted=0,window_elapsed=0;
        for(unsigned poll=0;poll<Polls;poll++) {
            el_i64 interrupted=el_interrupt((el_u64)child);
            if(interrupted==0){accepted=1;break;}
            if(interrupted!=-EL_AGAIN)break;
            el_i64 status=el_waitpid((el_u64)child,1);
            if(status>=0) {
                if(status==WindowElapsed){window_elapsed=1;break;}
                return 123; /* The nonnegative status already reaped the child. */
            }
            if(status!=-EL_AGAIN||el_call(9,0,0,0)!=0)break;
        }
        if(accepted)return el_wait((el_u64)child)==Pass?0:123;
        if(window_elapsed)continue;
        /* A concurrent exit may make kill return NotFound. Always perform the
         * original off-CPU wait before failing; no late status becomes success. */
        el_i64 killed=el_kill((el_u64)child,EL_SIGKILL);
        el_i64 waited=el_wait((el_u64)child);
        (void)killed;(void)waited;return 123;
    }
    return 123;
}
int el_main(el_u64 argc,char **argv,char **envp) {
    (void)argc;(void)argv;
    for(el_u64 i=0;envp[i];i++) {
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s)output=output*10+(el_u64)(*s++-'0');}
    }
    trace("SDK_BEGIN\n");
    {unsigned a,b,c,d;__asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));avx=(c&0x18000000U)==0x18000000U;}
    if(el_info(2)!=3||el_info(3)!=0||el_info(4)!=-EL_INVALID)return 110;
    char *p=el_calloc(8,1);if(!p||((el_u64)p&15))return 111;
    for(int i=0;i<8;i++)if(p[i])return 112;
    el_memcpy(p,"abcdefg",8);el_memmove(p+1,p,5);
    if(el_memcmp(p,"aabcdeg",7))return 113;
    char *q=el_realloc(p,8192);if(!q||el_memcmp(q,"aabcdeg",7))return 114;
    if(el_free(q+1)!=-EL_INVALID||el_calloc(~0UL,2)||el_realloc(q,~0UL))return 115;
    if(el_free(q)||el_free(q)!=-EL_INVALID||el_free(0))return 116;
    trace("SDK_ALLOC_OK\n");
    if(allocation_capacity_probe())return 131;
    thread_value=41;el_thread a,b,c;el_i64 result;
    if(el_thread_create(&a,worker,(void *)1)||el_thread_create(&b,worker,(void *)2))return 117;
    if(el_thread_join(a,&result)||result!=21||el_thread_join(b,&result)||result!=22||thread_value!=41)return 118;
    if(el_thread_join(a,&result)!=-EL_INVALID)return 119;
    if(el_thread_create(&c,worker,(void *)1)||el_thread_cancel(c)||el_thread_join(c,&result)||result!=-EL_INTR)return 120;
    if(capacity_probe())return 133;
    if(el_thread_create(&cycle_a,cycle_worker,0)||el_thread_create(&cycle_b,cycle_worker,(void *)1))return 136;
    el_thread_yield();
    if(el_thread_join(cycle_a,&result)||result!=44||el_thread_join(cycle_b,&result)!=-EL_INVALID)return 137;
    trace("SDK_THREADS_OK\n");
    int restarted=restart_probe();if(restarted)return restarted;
    trace("SDK_RESTART_OK\n");
    /* This file survives VM shutdown and a second independent kernel boot. */
    el_i64 fd=open_retry("/data/reboot",EL_READ|EL_WRITE|EL_CREATE|EL_EXCLUSIVE);
    const char value[]="durable-ring3";char bytes[sizeof(value)];
    if(fd==-17) {
        trace("DATA_RETAINED\n");
        fd=open_retry("/data/reboot",EL_READ);if(fd<0)return 124;
        if(el_read_wait((el_u64)fd,bytes,sizeof(bytes))!=sizeof(bytes)||el_memcmp(bytes,value,sizeof(value)))return 125;
    }else{
        trace("DATA_CREATED\n");
        if(fd<0)return 140+(int)(-fd);
        el_i64 written=el_write_wait((el_u64)fd,value,sizeof(value));
        if(written!=sizeof(value))return 170+(int)(-written);
    }
    if(el_close((el_u64)fd))return 127;
    fd=open_retry("/data/scratch",EL_READ|EL_WRITE|EL_CREATE|EL_TRUNCATE);if(fd<0)return 128;
    if(el_write_wait((el_u64)fd,"abcdef",6)!=6)return 129;
    el_i64 status;do{status=el_truncate((el_u64)fd,3);if(status==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(status==-EL_AGAIN);
    if(status)return 130;
    do{status=el_sync((el_u64)fd);if(status==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(status==-EL_AGAIN);
    if(status||el_seek((el_u64)fd,0,0)||el_read_wait((el_u64)fd,bytes,8)!=3||el_memcmp(bytes,"abc",3))return 131;
    if(el_close((el_u64)fd))return 132;
    trace("SDK_DATA_OK\n");
    return 61;
}
