#include "../../sdk/net/ports/ports.h"
#ifndef EL_NET_HTTP_TCP_PORT_FIRST
#error trusted image must supply its original CLI TCP profile
#endif
#ifndef EL_NET_HTTP_TCP_PORT_LAST
#error trusted image must supply its original CLI TCP profile
#endif
/* Invoked only after three independent real CLI transfers in one boot.
 * No reset, new Service, runtime, grant, clock, or port reuse is involved. */
int el_main(el_u64 argc,char **argv,char **env){
    (void)argv;if(argc!=1)return 2;el_u64 output=0;unsigned found=0;
    for(;env&&*env;env++){
        const char *p=*env,*prefix="ELARA_STDOUT=";unsigned i=0;
        while(prefix[i]&&p[i]==prefix[i])i++;if(prefix[i])continue;
        if(found++)return 2;p+=i;if(!*p)return 2;
        while(*p){unsigned digit=(unsigned char)*p++-'0';
            if(digit>9||output>(~(el_u64)0-digit)/10)return 2;output=output*10+digit;}
    }
    if(found!=1||!output)return 2;
    el_tcp_port_connection used=el_tcp_connect_ports(EL_NET_HTTP_TCP_PORT_FIRST,
        EL_NET_HTTP_TCP_PORT_FIRST+2,0x0a000264,80,3,1);
    if(used.state!=EL_TCP_PORT_EXHAUSTED||used.handle!=-1||used.system_error!=-99)return 3;
    el_tcp_port_connection outside=el_tcp_connect_ports(EL_NET_HTTP_TCP_PORT_LAST,
        EL_NET_HTTP_TCP_PORT_LAST+1,0x0a000264,80,3,1);
    if(outside.state!=EL_TCP_PORT_FAILED||outside.handle!=-1||outside.system_error!=-13)return 4;
    const char text[]="TCP_PORT_REJECT_OK exhausted=99 outside=13 attempts=2\n";
    return el_write_all(output,text,sizeof(text)-1)==(el_i64)(sizeof(text)-1)?0:5;
}
