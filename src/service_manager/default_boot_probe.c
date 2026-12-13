/* Acceptance-only program; never included in the default release volume. */
#include "../user_runtime/sdk/diagnostics/diagnostics.h"
#ifdef EL_BOOT_NETD_PROBE
#define el_main original_netd_main
#include "../user_runtime/apps/net_service/mod.c"
#undef el_main
int el_main(el_u64 argc,char **argv,char **env){
    unsigned char bytes[256];el_diag_request request;el_diag_init(&request,bytes,sizeof(bytes));
    if(el_diag(EL_DIAG_STATUS,&request)!=-13)return 76;
    if(sm_call(15,0,0)!=-13||sm_call(16,0,0)!=-13)return 75;
    return original_netd_main(argc,argv,env);
}
#else
#include "abi.h"
static el_u64 decimal(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return n;}
int el_main(el_u64 argc,char **argv,char **env){
    el_u64 output=0,time=0;
    for(;*env;env++){
        if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=decimal(*env+13);
        if(el_memcmp(*env,"ELARA_TLS_TIME=",15)==0)time=decimal(*env+15);
    }
    if(!output||!time)return 71;
    if(argc==2&&el_equal(argv[1],"kill")){
        el_write_all(output,"DEFAULT_PROBE_SELF_KILL\n",24);
        el_kill(el_getpid(),EL_SIGKILL);return 72;
    }
    unsigned char bytes[1024];el_diag_request request;el_diag_init(&request,bytes,256);
    if(el_diag(EL_DIAG_STATUS,&request)!=256)return 73;
    if(el_call(53,time,(el_u64)bytes,1024)!=-13)return 74;
    if(el_call(54,time,(el_u64)bytes,392)!=-13)return 75;
    if(el_call(53,~(el_u64)0,(el_u64)bytes,1024)!=-9)return 76;
    if(sm_call(15,0,0)!=-13||sm_call(16,0,0)!=-13)return 77;
    const char *ok="DEFAULT_PROBE_DENIED time_control=true console_controller=true diagnostics=allowed\n";
    if(el_write_all(output,ok,el_strlen(ok))!=(el_i64)el_strlen(ok))return 78;
    return 0;
}
#endif
