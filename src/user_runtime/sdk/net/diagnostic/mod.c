#include "diagnostic.h"
el_u64 el_net_diagnostic_word(const unsigned char *p,unsigned at){
    el_u64 n=0;for(unsigned i=0;i<8;i++)n|=(el_u64)p[at+i]<<(8*i);return n;
}
unsigned el_net_diagnostic_port(const unsigned char *p,unsigned at){return (unsigned)p[at]|((unsigned)p[at+1]<<8);}
static int diagnostic_zero(const unsigned char *p,unsigned size){for(unsigned i=0;i<size;i++)if(p[i])return 0;return 1;}
int el_net_diagnostic_valid(const el_net_diagnostic *snapshot){
    if(!snapshot)return 0;const unsigned char *b=snapshot->bytes;
    el_u64 count=el_net_diagnostic_word(b,16);
    if(el_net_diagnostic_word(b,0)!=1||el_net_diagnostic_word(b,8)!=EL_NET_DIAGNOSTIC_BYTES
       ||count>EL_NET_DIAGNOSTIC_MAX||el_net_diagnostic_word(b,24)!=EL_NET_DIAGNOSTIC_RECORD
       ||el_net_diagnostic_word(b,32)!=EL_NET_DIAGNOSTIC_MAX||el_net_diagnostic_word(b,40)!=4
       ||el_net_diagnostic_word(b,48)||el_net_diagnostic_word(b,56))return 0;
    for(unsigned i=0;i<EL_NET_DIAGNOSTIC_MAX;i++){
        const unsigned char *p=b+EL_NET_DIAGNOSTIC_HEADER+i*EL_NET_DIAGNOSTIC_RECORD;
        if(i>=count){if(!diagnostic_zero(p,EL_NET_DIAGNOSTIC_RECORD))return 0;continue;}
        el_u64 protocol=el_net_diagnostic_word(p,0),state=el_net_diagnostic_word(p,8),index=el_net_diagnostic_word(p,16);
        if((protocol!=1&&protocol!=2)||(protocol==1?state!=1:(state<3||state>11))
           ||!index||index>4||!el_net_diagnostic_port(p,32)||!el_net_diagnostic_port(p,34)||!diagnostic_zero(p+36,4))return 0;
        /* IPv4 bytes, including a real unconfigured 0.0.0.0 local address,
         * are rendered literally. Do not add authority or liveness policy. */
    }
    return diagnostic_zero(b+EL_NET_DIAGNOSTIC_HEADER+EL_NET_DIAGNOSTIC_MAX*EL_NET_DIAGNOSTIC_RECORD,
        EL_NET_DIAGNOSTIC_BYTES-EL_NET_DIAGNOSTIC_HEADER-EL_NET_DIAGNOSTIC_MAX*EL_NET_DIAGNOSTIC_RECORD);
}
el_i64 el_net_diagnostic_read(el_net_diagnostic *snapshot){
    if(!snapshot)return -EL_INVALID;
    el_u64 request[8]={1,(el_u64)snapshot,EL_NET_DIAGNOSTIC_BYTES,0,0,0,0,0};
    el_i64 result=el_call(49,13,(el_u64)request,sizeof(request));
    if(result<0)return result;
    return result==EL_NET_DIAGNOSTIC_BYTES&&el_net_diagnostic_valid(snapshot)?0:-EL_INVALID;
}
