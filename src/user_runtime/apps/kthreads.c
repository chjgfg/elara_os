#include "../sdk/elara.h"
static el_u64 output,process_id,heap;
static unsigned avx;
static el_u64 started,finished,progress;
static void trace(const char *s) {el_write_all(output,s,el_strlen(s));}
static __attribute__((noreturn)) void worker(void *arg) {
    el_u64 value=(el_u64)arg,tp;unsigned expected;
    __asm__ volatile("movq %%fs:0,%0":"=r"(tp));
    if(tp!=value||el_getpid()!=process_id||!el_gettid())el_kthread_exit(101);
    __atomic_fetch_or(&started,1UL<<(value-1),__ATOMIC_SEQ_CST);
    /* Three CPU-bound contexts on two CPUs: an IRQ rotation is necessary for
     * the third context to reach this barrier. The finite failure path lets a
     * gate-removal control hit a guest assertion rather than merely time out. */
    el_u64 spins=0;
    while(__atomic_load_n(&started,__ATOMIC_SEQ_CST)!=7&&spins<100000000UL)spins++;
    if(__atomic_load_n(&started,__ATOMIC_SEQ_CST)!=7)el_kthread_exit(106);
    expected=0x1f80U|((unsigned)value<<13);
    __asm__ volatile("ldmxcsr %0"::"m"(expected));
    if(avx)__asm__ volatile("vmovq %0,%%xmm14;vinsertf128 $1,%%xmm14,%%ymm15,%%ymm15"::"r"(value):"xmm14","xmm15");
    /* No syscall or yield in this CPU-bound region. The IRQ must preempt it. */
    for(el_u64 i=0;i<50000000UL;i++)__asm__ volatile("":::"memory");
    unsigned actual;__asm__ volatile("stmxcsr %0":"=m"(actual));
    if(actual!=expected)el_kthread_exit(102);
    if(avx){el_u64 upper;__asm__ volatile("vextractf128 $1,%%ymm15,%%xmm14;vmovq %%xmm14,%0":"=r"(upper)::"xmm14");if(upper!=value)el_kthread_exit(103);}
    __asm__ volatile("movq %%fs:0,%0":"=r"(tp));if(tp!=value)el_kthread_exit(104);
    __atomic_fetch_or(&finished,1UL<<(value-1),__ATOMIC_SEQ_CST);
    el_kthread_exit((int)value+20);
}
static __attribute__((noreturn)) void sleeper(void *arg) {
    (void)arg;
    __atomic_fetch_add(&progress,1,__ATOMIC_SEQ_CST);
    if(el_sleep_until(el_ticks()+3))el_kthread_exit(105);
    el_kthread_exit(31);
}
static __attribute__((noreturn)) void endless(void *arg) {
    __atomic_fetch_or(&started,(el_u64)arg,__ATOMIC_SEQ_CST);
    for(;;)__asm__ volatile("pause":::"memory");
}
static el_kthread_start request(el_u64 slot,void (*entry)(void *),el_u64 arg) {
    el_u64 base=heap+slot*0x8000;
    return (el_kthread_start){(el_u64)entry,base+0x5000-8,base+0x6000,arg};
}
int el_main(el_u64 argc,char **argv,char **envp) {
    (void)argc;(void)argv;
    for(el_u64 i=0;envp[i];i++){
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key)while(*s)output=output*10+(el_u64)(*s++-'0');
    }
    process_id=el_getpid();heap=(el_u64)el_info(0);
    {unsigned a,b,c,d;__asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));avx=(c&0x18000000U)==0x18000000U;}
    for(el_u64 i=0;i<7;i++){
        el_u64 base=heap+i*0x8000;
        if(el_map(base+4096,4)!=(el_i64)(base+4096)||el_map(base+0x6000,1)!=(el_i64)(base+0x6000))return 111;
        *(el_u64 *)(base+0x6000)=i+1;
    }
    el_kthread_start a=request(0,worker,1),b=request(1,worker,2),c=request(2,worker,3);
    el_i64 ta=el_kthread_create(&a),tb=el_kthread_create(&b),tc=el_kthread_create(&c);
    if(ta<=0||tb<=0||tc<=0||ta==tb||tb==tc||ta==tc)return 112;
    if(el_kthread_join((el_u64)ta)!=21||el_kthread_join((el_u64)tb)!=22||el_kthread_join((el_u64)tc)!=23)return 113;
    if(started!=7||finished!=7||el_kthread_join((el_u64)ta)!=-2)return 114;
    trace("KTHREAD_CPU_TLS_FP_OK\n");
    a=request(0,sleeper,0);b=request(1,sleeper,0);
    ta=el_kthread_create(&a);tb=el_kthread_create(&b);
    if(ta<=0||tb<=0||el_kthread_join((el_u64)ta)!=31||el_kthread_join((el_u64)tb)!=31||progress!=2)return 115;
    trace("KTHREAD_INDEPENDENT_SLEEP_OK\n");
    el_u64 ids[7];a=request(0,endless,1);
    for(el_u64 i=0;i<7;i++){
        a=request(i,endless,1);el_i64 id=el_kthread_create(&a);if(id<=0)return 116;ids[i]=(el_u64)id;
    }
    if(el_kthread_create(&a)!=-EL_AGAIN)return 117;
    for(el_u64 i=0;i<7;i++)if(el_kthread_cancel(ids[i])||el_kthread_join(ids[i])!=(el_i64)(unsigned)-EL_INTR)return 118;
    trace("KTHREAD_CAPACITY_CANCEL_JOIN_OK\n");
    el_i64 child=el_fork();if(child<0)return 119;
    if(!child){
        started=0;a=request(0,endless,1);b=request(1,endless,2);
        if(el_kthread_create(&a)<=0||el_kthread_create(&b)<=0)el_exit(120);
        while(__atomic_load_n(&started,__ATOMIC_SEQ_CST)!=3)el_yield();
        el_exit(43);
    }
    if(el_wait((el_u64)child)!=43)return 121;
    trace("KTHREAD_GROUP_EXIT_OK\n");
    return 75;
}
