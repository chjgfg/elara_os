#include "abi.h"
#ifndef SERVICE_ROLE
#define SERVICE_ROLE 1
#endif
static volatile int stopped;
static void term(int signal){(void)signal;stopped=1;}
static int has(char **env,const char *value){for(;*env;env++)if(el_equal(*env,value))return 1;return 0;}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=2||!has(env,"SERVICE_ENV=explicit"))return 101;
    char cwd[256];if(el_getcwd(cwd,sizeof(cwd))<0||!el_equal(cwd,"/home"))return 102;
    if(el_info(0)<0||SERVICE_ROLE<1)return 103;
    el_i64 file=el_open("/home/input",11,EL_READ);if(file<0)return 104;
    el_u64 pipe[2];if(el_pipe(pipe)<0)return 105;
    if(el_map(0x40780000,1)<0)return 106;*(volatile el_u64*)0x40780000=SERVICE_ROLE;
    el_i64 generation=sm_call(8,0,0);if(generation<=0)return 107;
    if(sm_call(5,0,0)!=-13||sm_call(7,(el_u64)generation+1,0)!=-13)return 108;
    sm_status status;if(sm_query(0,&status)<0)return 109;
    if(el_equal(argv[1],"task"))return 0;
    int stubborn=el_equal(argv[1],"stubborn")||el_equal(argv[1],"late");
    if(el_sigaction(EL_SIGTERM,stubborn?(void(*)(int))1:term)<0)return 110;
    if(el_equal(argv[1],"late")){
        el_sleep_until(el_ticks()+15);
        if(sm_call(7,(el_u64)generation,0)!=-13)return 111;
        for(;;)el_sleep_until(el_ticks()+10);
    }
    if(sm_call(7,(el_u64)generation,0)!=3)return 112;
    if(el_equal(argv[1],"crash") && (generation&0xffffffffUL)<3){__builtin_trap();}
    if(el_equal(argv[1],"storm")){__builtin_trap();}
    if(el_equal(argv[1],"tree")||el_equal(argv[1],"orphan")){
        el_i64 child=el_fork();if(child<0)return 113;
        if(child==0){
            if(el_setpgid(el_getpid(),0)<0)return 114;
            if(el_sigaction(EL_SIGTERM,(void(*)(int))1)<0)return 115;
            el_i64 grandchild=el_fork();if(grandchild<0)return 116;
            if(grandchild>0)return 0;
            for(;;)el_sleep_until(el_ticks()+10);
        }
        if(el_equal(argv[1],"orphan"))return 0;
    }
    while(!stopped)el_sleep_until(el_ticks()+5);
    return 0;
}
