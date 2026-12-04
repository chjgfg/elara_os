#include "internal.h"
/* Small post-resolution worker. A successful exec retains Runtime and grants. */
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=8||!argv||!argv[0]||!el_equal(argv[0],"/lib/net-cli-result"))return 2;
    for(unsigned i=0;i<8;i++)if(!argv[i])return 2;if(!internal_target(argv))return 2;
    el_u64 ip=internal_decimal(argv[6]),deadline=internal_decimal(argv[7]),now=el_ticks(),out,err;
    el_string settings[2];if(!ip||ip>0xffffffffUL||!deadline||!internal_environment(env,settings,&out,&err))return 2;
    if(deadline<=now||deadline-now>8000)return internal_failure(err,"http",EL_NET_TIMEOUT);
    if(argv[3][0]=='0'){
        for(unsigned i=0;i<4;i++){char value[24];el_string part=internal_number(value,(ip>>(24-8*i))&255);if((i&&!internal_emit(out,"."))||el_write_all(out,part.data,part.size)!=(el_i64)part.size)return 23;}
        return internal_emit(out," ")&&internal_emit(out,argv[1])&&internal_emit(out,"\n")?0:23;
    }
    const char *path="/lib/net-http-dhcp";
    el_string args[7]={{path,el_strlen(path)},{argv[1],el_strlen(argv[1])},{argv[2],el_strlen(argv[2])},
        {argv[6],el_strlen(argv[6])},{argv[7],el_strlen(argv[7])},{argv[4],1},{argv[5],1}};
    const el_launch request={{path,el_strlen(path)},args,7,settings,2,0,0};
    for(;;){if(el_ticks()>=deadline)return internal_failure(err,"http",EL_NET_TIMEOUT);el_i64 status=el_exec(&request);
        if(status!=-EL_AGAIN)return internal_failure(err,"http",el_ticks()>=deadline?EL_NET_TIMEOUT:status==-13?EL_NET_PERMISSION:EL_NET_IO);
        if(el_sleep_until(el_ticks()+1))return internal_failure(err,"http",el_ticks()>=deadline?EL_NET_TIMEOUT:EL_NET_IO);}
}
