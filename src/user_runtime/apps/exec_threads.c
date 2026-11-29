#include "../sdk/elara.h"
static el_u64 output,ready,progress,heap;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s)n=n*10+(el_u64)(*s++-'0');return n;}
static void setting(char *s,const char *key,el_u64 n){
    while(*key)*s++=*key++;
    char reversed[24];unsigned count=0;do{reversed[count++]=(char)('0'+n%10);n/=10;}while(n);
    while(count)*s++=reversed[--count];*s=0;
}
static const char *value(char **env,const char *key){
    for(el_u64 i=0;env[i];i++){const char *s=env[i],*k=key;while(*k&&*s==*k){s++;k++;}if(!*k)return s;}
    return "0";
}
static __attribute__((noreturn)) void replace(el_u64 mode,int again){
    el_i64 closed=el_open("/home/input",11,EL_READ|EL_CLOEXEC);if(closed<=0)el_exit(131);
    char strings[5][48];
    setting(strings[0],"ELARA_STDOUT=",output);setting(strings[1],"EXPECT_PID=",el_getpid());
    setting(strings[2],"EXPECT_TID=",el_gettid());setting(strings[3],"EXPECT_CLOSED=",(el_u64)closed);
    setting(strings[4],"EXEC_MODE=",mode);
    el_string env[5];for(unsigned i=0;i<5;i++)env[i]=(el_string){strings[i],el_strlen(strings[i])};
    const char *phase=again?"again":"after";
    el_string args[2]={{"exec_threads",12},{phase,el_strlen(phase)}};
    el_launch request={{"/bin/exec_threads",17},args,2,env,5,0,0};
    unsigned mxcsr=0x3f80;__asm__ volatile("ldmxcsr %0"::"m"(mxcsr));
    el_i64 result;
    do {result=el_exec(&request);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);} while(result==-EL_AGAIN);
    trace("MEXEC_UNEXPECTED_RETURN\n");el_exit((int)(140-result));
}
static __attribute__((noreturn)) void endless(void *arg){
    __atomic_fetch_or(&ready,(el_u64)arg,__ATOMIC_SEQ_CST);
    for(;;)__atomic_fetch_add(&progress,1,__ATOMIC_SEQ_CST);
}
static __attribute__((noreturn)) void exec_worker(void *arg){
    (void)arg;while(__atomic_load_n(&ready,__ATOMIC_SEQ_CST)!=3)el_yield();replace(2,0);
}
static __attribute__((noreturn)) void short_worker(void *arg){el_kthread_exit((int)(el_u64)arg);}
static el_i64 start(el_u64 slot,void (*entry)(void *),el_u64 argument){
    el_u64 base=heap+slot*0x8000;
    if(el_map(base,6)!=(el_i64)base)el_exit(132);
    *(el_u64 *)(base+0x5000)=0x12345678;
    el_kthread_start request={(el_u64)entry,base+0x5000-8,base+0x5000,argument};
    return el_kthread_create(&request);
}
static void wait_ready(el_u64 expected){
    el_u64 spins=0;while(__atomic_load_n(&ready,__ATOMIC_SEQ_CST)!=expected&&spins<200000000UL)spins++;
    if(__atomic_load_n(&ready,__ATOMIC_SEQ_CST)!=expected)el_exit(133);
}
int el_main(el_u64 argc,char **argv,char **envp){
    output=number(value(envp,"ELARA_STDOUT="));heap=(el_u64)el_info(0);
    if(argc==2&&(el_equal(argv[1],"after")||el_equal(argv[1],"again"))){
        el_u64 mode=number(value(envp,"EXEC_MODE="));char b;unsigned mxcsr;
        __asm__ volatile("stmxcsr %0":"=m"(mxcsr));
        if(el_getpid()!=number(value(envp,"EXPECT_PID="))||el_gettid()!=number(value(envp,"EXPECT_TID=")))return 134;
        if(el_info(1)!=0||mxcsr!=0x1f80)return 135;
        if(el_read(number(value(envp,"EXPECT_CLOSED=")),&b,1)!=-9)return 136;
        if(mode==2&&el_equal(argv[1],"after")){trace("MEXEC_NONLEADER_COMMIT_OK\n");replace(2,1);}
        if(mode==2){
            el_u64 ids[7];for(el_u64 i=0;i<7;i++){el_i64 id=start(i,short_worker,i+30);if(id<=0)return 137;ids[i]=(el_u64)id;}
            el_kthread_start full={(el_u64)short_worker,heap+0x5000-8,0,0};
            if(el_kthread_create(&full)!=-EL_AGAIN)return 138;
            for(el_u64 i=0;i<7;i++)if(el_kthread_join(ids[i])!=(el_i64)(i+30))return 139;
            trace("MEXEC_REEXEC_CAPACITY_OK\n");return 78;
        }
        trace("MEXEC_LEADER_COMMIT_OK\n");return 77;
    }
    el_i64 child=el_fork();if(child<0)return 141;
    if(!child){
        if(start(0,endless,1)<=0||start(1,endless,2)<=0)el_exit(142);
        wait_ready(3);
        el_launch bad={{"/missing",8},0,0,0,0,0,0};
        el_u64 previous=__atomic_load_n(&progress,__ATOMIC_SEQ_CST);
        if(el_exec(&bad)!=-2)el_exit(143);
        el_u64 spins=0;while(__atomic_load_n(&progress,__ATOMIC_SEQ_CST)==previous&&spins<200000000UL)spins++;
        if(__atomic_load_n(&progress,__ATOMIC_SEQ_CST)==previous)el_exit(144);
        trace("MEXEC_FAILED_LOAD_KEEPS_SIBLINGS_OK\n");replace(1,0);
    }
    el_i64 status=el_wait((el_u64)child);if(status!=77){char line[64];setting(line,"MEXEC_LEADER_STATUS=",(el_u64)status);trace(line);trace("\n");return 145;}
    child=el_fork();if(child<0)return 146;
    if(!child){
        if(start(0,endless,1)<=0||start(1,exec_worker,0)<=0)el_exit(147);
        __atomic_fetch_or(&ready,2,__ATOMIC_SEQ_CST);
        for(;;)__asm__ volatile("pause"::: "memory");
    }
    status=el_wait((el_u64)child);if(status!=78){char line[64];setting(line,"MEXEC_WORKER_STATUS=",(el_u64)status);trace(line);trace("\n");return 148;}
    trace("MEXEC_PARENT_CHILD_STATUS_OK\n");return 76;
}
