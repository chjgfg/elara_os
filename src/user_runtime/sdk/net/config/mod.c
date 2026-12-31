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

static int lifetime6(const unsigned char *p,unsigned kind,unsigned at,el_u64 now,int live){
    el_u64 until=el_net_config_word(p,at);
    return kind==2?!until:kind==1&&(!live||until>now);
}
static int address6_valid(const unsigned char *p,el_u64 now,unsigned slot){
    if(!p[48])return zero(p,64);
    if(zero(p,16)||p[0]==255||p[48]>7||p[49]>1||!zero(p+52,12))return 0;
    if(p[48]!=1&&p[48]!=4&&!zero(p+24,8))return 0;
    if(!slot)return zero(p+16,8)&&zero(p+32,16)&&p[49]&&p[50]==2&&p[51]==2;
    if(zero(p+16,8)||(p[49]&&p[48]!=5))return 0;
    if(!lifetime6(p,p[50],32,now,0)||!lifetime6(p,p[51],40,now,1))return 0;
    return p[51]==2||(p[50]==1&&el_net_config_word(p,32)<=el_net_config_word(p,40));
}
static int learned6_valid(const unsigned char *p,el_u64 now,int prefix_row){
    if(!lifetime6(p,p[24],16,now,1)||!zero(p+26,6))return 0;
    if(!prefix_row)return p[0]==0xfe&&(p[1]&0xc0)==0x80&&!p[25];
    if(p[25]>128)return 0;
    for(unsigned bit=p[25];bit<128;bit++)if(p[bit/8]&(128U>>(bit%8)))return 0;
    return 1;
}
static int neighbor6_valid(const unsigned char *p){
    unsigned state=p[16],phase=p[18];
    if(zero(p,16)||p[0]==255||!state||state>6||p[17]>1||phase>4||!zero(p+20,4)||!zero(p+38,10))return 0;
    if((state==1||state==5)!=(phase!=0)||(!phase&&p[19]))return 0;
    if(state!=2&&state!=4&&phase!=4&&!zero(p+24,8))return 0;
    if(state==1&&(p[17]||!zero(p+32,6)))return 0;
    return 1;
}
int el_net_status6_valid(const el_net_status6 *status,el_u64 index){
    if(!status||!index||index>EL_NET_CONFIG_INTERFACES)return 0;
    const unsigned char *b=status->bytes,*a=b+160;
    el_u64 now=el_net_config_word(b,24);
    if(el_net_config_word(b,0)!=1||el_net_config_word(b,8)!=EL_NET_CONFIG_BYTES||el_net_config_word(b,16)!=index)return 0;
    if(b[32]>1||b[33]>1||b[34]>1||b[35]>9||b[36]>5||b[37]>9||b[39]>2||b[40]>4||b[41]>8)return 0;
    if(b[42]>128||b[43]>1||!zero(b+44,4)||(b[37]!=6&&!zero(b+48,8)))return 0;
    if((!b[33]&&(b[37]||b[39]||b[40]))||(!b[34]&&b[41])||(b[37]<3&&b[38]))return 0;
    if(b[35]==9){if(!b[36]||zero(b+56,8)||zero(b+64,16))return 0;}
    else if(b[36]||!zero(b+56,24))return 0;
    if(b[43]==(unsigned)zero(b+80,16)||(!b[144]&&(b[42]||b[43])))return 0;
    if(!address6_valid(b+96,now,0)||!address6_valid(a,now,1))return 0;
    if((b[35]>=4&&b[35]<=8)!=(a[48]!=0))return 0;
    if(a[48]){
        unsigned preferred=a[50]==2||el_net_config_word(a,32)>now;
        unsigned state=a[48]<5?4:a[48]==5?(preferred?5:6):a[48]+1;
        if(b[35]!=state||!b[33]||b[144]!=5)return 0;
    }
    for(unsigned i=0;i<6;i++){
        const unsigned char *p=b+224+32*i;
        int used=i<2?i<b[39]:i-2<b[40];
        if(used?!learned6_valid(p,now,i>=2):!zero(p,32))return 0;
    }
    for(unsigned i=0;i<8;i++){
        const unsigned char *p=b+416+48*i;
        if(i<b[41]?!neighbor6_valid(p):!zero(p,48))return 0;
    }
    return zero(b+800,224);
}
el_i64 el_net_status6_read(el_net_status6 *out,el_u64 index){
    if(!out||!index||index>EL_NET_CONFIG_INTERFACES)return -EL_INVALID;
    el_u64 request[8]={1,(el_u64)out,EL_NET_CONFIG_BYTES,index,0,0,0,0};
    el_i64 result=el_call(49,16,(el_u64)request,sizeof(request));
    if(result<0)return result;
    return result==EL_NET_CONFIG_BYTES&&el_net_status6_valid(out,index)?0:-EL_INVALID;
}
