#include "manual_config.h"
el_u64 el_manual_word(const unsigned char *bytes,unsigned at){
    el_u64 value=0;for(unsigned i=0;i<8;i++)value|=(el_u64)bytes[at+i]<<(8*i);return value;
}
static void manual_put(unsigned char *bytes,unsigned at,el_u64 value){
    for(unsigned i=0;i<8;i++)bytes[at+i]=(unsigned char)(value>>(8*i));
}
static int manual_zero(const unsigned char *bytes,unsigned count){
    for(unsigned i=0;i<count;i++)if(bytes[i])return 0;return 1;
}
static int manual_equal(const unsigned char *a,const unsigned char *b,unsigned count){
    for(unsigned i=0;i<count;i++)if(a[i]!=b[i])return 0;return 1;
}
int el_manual_config_valid(const el_manual_config *config){
    if(!config)return 0;const unsigned char *b=config->bytes;
    if(el_manual_word(b,0)!=1||el_manual_word(b,8)!=160||b[20]>32||b[21]>3||!manual_zero(b+22,2))return 0;
    for(unsigned slot=0;slot<2;slot++)if(!(b[21]&(1U<<slot))&&!manual_zero(b+24+slot*4,4))return 0;
    for(unsigned slot=0;slot<8;slot++){
        const unsigned char *route=b+32+slot*16;
        if(!route[5]){if(!manual_zero(route,16))return 0;continue;}
        if((route[5]!=1&&route[5]!=3)||route[4]>32||!manual_zero(route+12,4)
           ||(!(route[5]&2)&&!manual_zero(route+8,4)))return 0;
    }
    return 1;
}
int el_manual_config_init(el_manual_config *out,const unsigned char address[4],unsigned prefix){
    if(!out||!address||prefix>32)return 0;
    el_manual_config next={{0}};manual_put(next.bytes,0,1);manual_put(next.bytes,8,160);
    for(unsigned i=0;i<4;i++)next.bytes[16+i]=address[i];next.bytes[20]=(unsigned char)prefix;*out=next;return 1;
}
int el_manual_config_dns(el_manual_config *config,unsigned slot,const unsigned char address[4]){
    if(!config||slot>1||!el_manual_config_valid(config))return 0;
    unsigned char copy[4]={0};if(address)for(unsigned i=0;i<4;i++)copy[i]=address[i];
    if(address)config->bytes[21]|=1U<<slot;else config->bytes[21]&=(unsigned char)~(1U<<slot);
    for(unsigned i=0;i<4;i++)config->bytes[24+slot*4+i]=copy[i];return 1;
}
int el_manual_config_route(el_manual_config *config,unsigned slot,const unsigned char network[4],
                           unsigned prefix,const unsigned char gateway[4],unsigned metric){
    if(!config||slot>=8||prefix>32||metric>65535||!el_manual_config_valid(config)
       ||(!network&&(prefix||gateway||metric)))return 0;
    unsigned char route[16]={0};
    if(network){
        for(unsigned i=0;i<4;i++)route[i]=network[i];route[4]=(unsigned char)prefix;route[5]=1;
        route[6]=(unsigned char)metric;route[7]=(unsigned char)(metric>>8);
        if(gateway){route[5]|=2;for(unsigned i=0;i<4;i++)route[8+i]=gateway[i];}
    }
    for(unsigned i=0;i<16;i++)config->bytes[32+slot*16+i]=route[i];return 1;
}
int el_manual_status_valid(const el_manual_status *status){
    if(!status)return 0;const unsigned char *b=status->bytes;
    el_u64 state=el_manual_word(b,32),progress=el_manual_word(b,40);
    if(el_manual_word(b,0)!=1||el_manual_word(b,8)!=256||!el_manual_word(b,16)||el_manual_word(b,16)>4
       ||state>3||progress>2||!manual_zero(b+56,40)||(state&&!el_manual_word(b,48)))return 0;
    if(progress==1&&state>1)return 0;if(progress==2&&state<2)return 0;
    if(state==0||state==3)return manual_zero(b+96,160);
    el_manual_config payload;for(unsigned i=0;i<160;i++)payload.bytes[i]=b[96+i];
    return el_manual_config_valid(&payload);
}
el_i64 el_manual_control(unsigned action,const el_manual_config *input,el_manual_status *output){
    if(!output||action>2||(action!=1&&input)||(action==1&&!el_manual_config_valid(input)))return -EL_INVALID;
    el_manual_config saved={{0}};if(input)saved=*input;
    el_u64 request[8]={1,action,(el_u64)output,256,action==1?(el_u64)&saved:0,action==1?160:0,0,0};
    el_i64 code=el_call(49,15,(el_u64)request,sizeof(request));
    if(code<0)return code;if(code!=256||!el_manual_status_valid(output))return -EL_INVALID;
    el_u64 state=el_manual_word(output->bytes,32),progress=el_manual_word(output->bytes,40);
    if(action==0)return progress==0?0:-EL_INVALID;
    if(action==1)return ((state==1&&progress==1)||(state==2&&progress==2))
        &&manual_equal(output->bytes+96,saved.bytes,160)?0:-EL_INVALID;
    return ((state==0&&progress==1)||(state==3&&progress==2))?0:-EL_INVALID;
}
