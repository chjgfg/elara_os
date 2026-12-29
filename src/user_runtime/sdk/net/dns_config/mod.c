#include "dns_config.h"
el_u64 el_dns_config_word(const unsigned char *b,unsigned at){el_u64 n=0;for(unsigned i=0;i<8;i++)n|=(el_u64)b[at+i]<<(8*i);return n;}
static int zero(const unsigned char *b,unsigned n){for(unsigned i=0;i<n;i++)if(b[i])return 0;return 1;}
static int unicast(const unsigned char *b){return b[0]&&b[0]<224&&!(b[0]==255&&b[1]==255&&b[2]==255&&b[3]==255);}
int el_dns_config_valid(const el_dns_config *s){
    if(!s)return 0;const unsigned char *b=s->bytes;
    if(el_dns_config_word(b,0)!=1||el_dns_config_word(b,8)!=128||!el_dns_config_word(b,16)||el_dns_config_word(b,16)>4)return 0;
    el_u64 state=el_dns_config_word(b,56),detail=el_dns_config_word(b,64);
    if(state==EL_DNS_READY){
        for(unsigned i=0;i<4;i++)if(!el_dns_config_word(b,24+i*8))return 0;
        if(detail>3||b[92]>32||!b[93]||b[93]>3||b[94]>EL_DNS_SOURCE_MANUAL||b[95]||!unicast(b+88))return 0;
        for(unsigned i=0;i<2;i++)if(b[93]&(1U<<i)){if(!unicast(b+80+i*4))return 0;}else if(!zero(b+80+i*4,4))return 0;
        if(b[94]==EL_DNS_SOURCE_MANUAL)return detail==0&&zero(b+96,32);
        el_u64 now=el_dns_config_word(b,72),obtained=el_dns_config_word(b,96),renew=el_dns_config_word(b,104),rebind=el_dns_config_word(b,112),expires=el_dns_config_word(b,120);
        return obtained<renew&&renew<rebind&&rebind<expires&&obtained<=now&&now<expires;
    }
    if(!zero(b+24,32)||!zero(b+80,48))return 0;
    if(state==EL_DNS_UNAVAILABLE)return detail==1||detail==2||(detail>=0x101&&detail<=0x10a)||(detail>=0x201&&detail<=0x205)||(detail>=0x301&&detail<=0x303);
    if(state==EL_DNS_BLOCKED)return detail>=1&&detail<=7;
    return (state==EL_DNS_STALE||state==EL_DNS_FOREIGN_SERVICE)&&detail==0;
}
int el_dns_config_identity(const el_dns_config *s,el_dns_identity *out){
    if(!out||!el_dns_config_valid(s)||el_dns_config_word(s->bytes,56)!=EL_DNS_READY)return 0;
    out->interface_index=el_dns_config_word(s->bytes,16);
    for(unsigned i=0;i<4;i++)out->words[i]=el_dns_config_word(s->bytes,24+i*8);return 1;
}
el_i64 el_dns_config_query(unsigned index,const el_dns_identity *expected,el_dns_config *out){
    if(!out||!index||index>4)return -EL_INVALID;
    el_u64 request[8]={1,index,0,0,0,0,(el_u64)out,EL_DNS_CONFIG_BYTES};
    if(expected){
        if(expected->interface_index!=index)return -EL_INVALID;
        request[1]|=expected->interface_index<<32;
        for(unsigned i=0;i<4;i++){if(!expected->words[i])return -EL_INVALID;request[2+i]=expected->words[i];}
    }
    el_i64 result=el_call(49,9,(el_u64)request,sizeof(request));
    if(result<0)return result;
    if(result!=EL_DNS_CONFIG_BYTES||!el_dns_config_valid(out)||el_dns_config_word(out->bytes,16)!=index)return -EL_INVALID;
    if(expected&&el_dns_config_word(out->bytes,56)==EL_DNS_READY)for(unsigned i=0;i<4;i++)if(el_dns_config_word(out->bytes,24+i*8)!=request[2+i])return -EL_INVALID;
    return 0;
}
