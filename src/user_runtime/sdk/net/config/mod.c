#include "config.h"
el_u64 el_net_config_word(const unsigned char *bytes,unsigned at){
    el_u64 value=0;for(unsigned i=0;i<8;i++)value|=(el_u64)bytes[at+i]<<(8*i);return value;
}
static int zero(const unsigned char *b,unsigned n){for(unsigned i=0;i<n;i++)if(b[i])return 0;return 1;}
int el_net_config_valid(const el_net_config *config){
    if(!config)return 0;const unsigned char *b=config->bytes;
    el_u64 count=el_net_config_word(b,8),routes=el_net_config_word(b,16);
    if(el_net_config_word(b,0)!=1||el_net_config_word(b,24)!=1024||!count||count>4||routes>8)return 0;
    for(unsigned i=0;i<4;i++){
        const unsigned char *p=b+32+i*96;if(i>=count){if(!zero(p,96))return 0;continue;}
        el_u64 index=el_net_config_word(p,0),link=el_net_config_word(p,8),mtu=el_net_config_word(p,24);
        if(!index||index>4||(link!=1&&link!=2)||el_net_config_word(p,16)>1||mtu<68||mtu>1500)return 0;
        for(unsigned j=0;j<i;j++)if(el_net_config_word(b+32+j*96,0)==index)return 0;
        if(!zero(p+38,2)||p[44]>32||p[45]>1||!zero(p+46,2)||p[64]>128||p[65]>4||p[66]>1||!zero(p+67,5)||!zero(p+88,8))return 0;
        if(p[45]==(unsigned)zero(p+40,4)||(!p[45]&&p[44]))return 0;
        if((!p[65]&&(!zero(p+48,16)||p[64]||p[66]))||(p[65]&&zero(p+48,16)))return 0;
        if(!p[66]&&!zero(p+72,16))return 0;
        if(link==1&&!zero(p+32,6))return 0;
    }
    for(unsigned i=0;i<8;i++){
        const unsigned char *p=b+416+i*48;if(i>=routes){if(!zero(p,48))return 0;continue;}
        el_u64 index=el_net_config_word(p,0);unsigned found=0;
        for(unsigned j=0;j<count;j++)found|=el_net_config_word(b+32+j*96,0)==index;
        if(!found||p[12]>32||p[13]>1||(!p[13]&&!zero(p+16,4))||!zero(p+20,28))return 0;
        unsigned host=32-p[12];el_u64 network=0;for(unsigned j=0;j<4;j++)network=(network<<8)|p[8+j];
        if(host&&(network&(((el_u64)1<<host)-1)))return 0;
    }
    return zero(b+800,224);
}
el_i64 el_net_config_read(el_net_config *out){
    if(!out)return -EL_INVALID;
    el_u64 request[8]={1,(el_u64)out,EL_NET_CONFIG_BYTES,0,0,0,0,0};
    el_i64 result=el_call(49,7,(el_u64)request,sizeof(request));
    if(result<0)return result;
    return result==EL_NET_CONFIG_BYTES&&el_net_config_valid(out)?0:-EL_INVALID;
}
