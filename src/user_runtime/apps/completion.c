#include "../sdk/elara.h"
extern volatile long life_state;
extern long life_call(void),life_ifunc(void);
static int initialized;
static volatile long signal_count;
static el_u64 output;
static void say(const char *s){if(el_write_all(output,s,el_strlen(s))!=(el_i64)el_strlen(s))__builtin_trap();}
__attribute__((constructor)) static void initialize(void){initialized=life_state==37&&life_call()==53;}
__attribute__((destructor(102))) static void finalize_second(void){say("PROGRAM_FINI_2\n");}
__attribute__((destructor(101))) static void finalize_first(void){say("PROGRAM_FINI_1\n");}
static void handler(int n){if(n!=EL_SIGUSR1)__builtin_trap();signal_count++;__asm__ volatile("pxor %%xmm0,%%xmm0":::"xmm0");}
static el_i64 private_tls(void *handle){long *p=el_dlsym((el_u64)handle,"plugin_tls");if(!p||*p!=29)return 1;*p=91;return *p==91?0:2;}
static el_i64 load_plugin(void){el_i64 h;do{h=el_dlopen("/lib/plugin.so");if(h==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(h==-EL_AGAIN);return h;}
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;for(el_u64 i=0;env[i];i++)if(el_memcmp(env[i],"ELARA_STDOUT=",13)==0){for(const char *p=env[i]+13;*p;p++)output=output*10+(el_u64)(*p-'0');}
    if(!output||!initialized||life_ifunc()!=53)return 101;
    say("IFUNC_CONSTRUCTOR_RING3_OK\n");
    for(int round=0;round<2;round++){
        el_i64 h=load_plugin();if(h<0)return 102;
        long *state=el_dlsym((el_u64)h,"plugin_state"),*tls=el_dlsym((el_u64)h,"plugin_tls"),*zero=el_dlsym((el_u64)h,"plugin_zero");
        el_u64 *out=el_dlsym((el_u64)h,"plugin_output");long (*fn)(void)=el_dlsym((el_u64)h,"plugin_function"),(*call)(void)=el_dlsym((el_u64)h,"plugin_call");
        if(!state||!tls||!zero||!out||!fn||!call||*state!=71||*tls!=29||*zero||fn()!=100||call()!=100)return 103;
        el_thread t;el_i64 result;if(el_thread_create(&t,private_tls,(void *)(el_u64)h)||el_thread_join(t,&result)||result||*tls!=29)return 104;
        *zero=7;if(fn()!=107)return 105;*out=output;
        if(el_dlopen("/lib/plugin.so")!=h||el_dlclose((el_u64)h)||!el_dlsym((el_u64)h,"plugin_call"))return 106;
        if(el_dlclose((el_u64)h)||el_dlsym((el_u64)h,"plugin_call"))return 107;
    }
    say("DLOPEN_DLSYM_TLS_REOPEN_RING3_OK\n");
    if(el_sigaction(EL_SIGUSR1,handler)<0||el_sigmask(0,1UL<<(EL_SIGUSR1-1))<0||el_kill(0,EL_SIGUSR1)||signal_count)return 108;
    if(!(el_sigpending()&(1UL<<(EL_SIGUSR1-1))))return 109;
    /* The handler intentionally destroys XMM0. A plain function call would
     * allow that; interrupt return must restore the interrupted machine state. */
    register el_u64 action __asm__("rax")=42;el_u64 restored;
    __asm__ volatile("mov $0x12345678,%%r12;movq %%r12,%%xmm0;int $0x80;movq %%xmm0,%1":"+a"(action),"=r"(restored):"D"(1UL),"S"(1UL<<(EL_SIGUSR1-1)),"d"(0UL):"r12","xmm0","memory","cc");
    if((el_i64)action<0||signal_count!=1)return 109;
    if(restored!=0x12345678)return 115;
    say("SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK\n");
    el_u64 pair[2];if(el_socketpair(pair))return 110;char bytes[4];
    if(el_write_wait(pair[0],"ping",4)!=4||el_read_wait(pair[1],bytes,4)!=4||el_memcmp(bytes,"ping",4))return 111;
    if(el_write_wait(pair[1],"pong",4)!=4||el_read_wait(pair[0],bytes,4)!=4||el_memcmp(bytes,"pong",4))return 112;
    el_close(pair[0]);if(el_read_wait(pair[1],bytes,1)!=0)return 113;el_close(pair[1]);
    say("SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK\n");return 79;
}
