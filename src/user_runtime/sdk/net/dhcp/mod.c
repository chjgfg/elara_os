#include "dhcp.h"
el_u64 el_dhcp_word(const unsigned char *b,unsigned at){el_u64 n=0;for(unsigned i=0;i<8;i++)n|=(el_u64)b[at+i]<<(8*i);return n;}
static int zero(const unsigned char *b,unsigned n){for(unsigned i=0;i<n;i++)if(b[i])return 0;return 1;}
static int record(const unsigned char *b){
    el_u64 present=el_dhcp_word(b,0);if(!present)return zero(b,80);
    if(present!=1||zero(b+8,4)||b[12]>32||b[13]>7||!zero(b+14,2)||!zero(b+64,16))return 0;
    for(unsigned bit=0;bit<3;bit++)if(!(b[13]&(1U<<bit))&&!zero(b+16+bit*4,4))return 0;
    el_u64 obtained=el_dhcp_word(b,32),renew=el_dhcp_word(b,40),rebind=el_dhcp_word(b,48),expires=el_dhcp_word(b,56);
    return !zero(b+28,4)&&obtained<renew&&renew<rebind&&rebind<expires;
}
int el_dhcp_valid(const el_dhcp_status *s){
    if(!s)return 0;const unsigned char *b=s->bytes;
    if(el_dhcp_word(b,0)!=1||el_dhcp_word(b,8)!=256||!el_dhcp_word(b,16)||el_dhcp_word(b,16)>4)return 0;
    el_u64 active=el_dhcp_word(b,32),phase=el_dhcp_word(b,40),failure=el_dhcp_word(b,80);
    if(!active)return zero(b+32,224);
    if(active!=1||phase<1||phase>10||!el_dhcp_word(b,48)||el_dhcp_word(b,48)>0xffffffffUL||el_dhcp_word(b,56)>8||el_dhcp_word(b,72)>5||failure>3||el_dhcp_word(b,88)>8)return 0;
    if((phase==10)!=(failure!=0)||!record(b+96)||!record(b+176))return 0;
    if(phase==4&&(el_dhcp_word(b,96)!=1||el_dhcp_word(b,176)))return 0;
    return 1;
}
el_i64 el_dhcp_control(unsigned action,el_dhcp_status *out){
    if(!out||action>EL_DHCP_POLL)return -EL_INVALID;
    el_u64 request[8]={1,action,(el_u64)out,EL_DHCP_BYTES,0,0,0,0};
    el_i64 result=el_call(49,8,(el_u64)request,sizeof(request));
    if(result<0)return result;
    return result==EL_DHCP_BYTES&&el_dhcp_valid(out)?0:-EL_INVALID;
}
el_i64 el_dhcp_start_preferred(el_u64 ipv4,el_dhcp_status *out){
    unsigned first=(unsigned)(ipv4>>24);
    if(!out||ipv4>0xffffffffUL||!first||first==127||first>=224)return -EL_INVALID;
    el_u64 request[8]={1,4,(el_u64)out,EL_DHCP_BYTES,ipv4,0,0,0};
    el_i64 result=el_call(49,8,(el_u64)request,sizeof(request));
    if(result<0)return result;
    return result==EL_DHCP_BYTES&&el_dhcp_valid(out)?0:-EL_INVALID;
}
