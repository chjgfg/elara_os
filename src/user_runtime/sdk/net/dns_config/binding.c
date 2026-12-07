#include "dns_binding.h"

el_u64 el_dns_binding_word(const unsigned char *b,unsigned at){
    el_u64 value=0;
    for(unsigned i=0;i<8;i++)value|=(el_u64)b[at+i]<<(8*i);
    return value;
}
static int binding_zero(const unsigned char *b,unsigned count){
    for(unsigned i=0;i<count;i++)if(b[i])return 0;
    return 1;
}
static int binding_unicast(const unsigned char *b){
    return b[0]&&b[0]<224&&!(b[0]==255&&b[1]==255&&b[2]==255&&b[3]==255);
}
static int negative_word(el_u64 value){return (el_i64)value<0;}
int el_dns_binding_valid(const el_dns_binding_snapshot *snapshot){
    if(!snapshot)return 0;
    const unsigned char *b=snapshot->bytes;
    if(el_dns_binding_word(b,0)!=1||el_dns_binding_word(b,8)!=EL_DNS_BINDING_STATUS_BYTES
       ||!el_dns_binding_word(b,16)||el_dns_binding_word(b,16)>4)return 0;
    for(unsigned i=0;i<4;i++)if(!el_dns_binding_word(b,24+i*8))return 0;
    el_u64 state=el_dns_binding_word(b,56),detail=el_dns_binding_word(b,64);
    if(state<EL_DNS_BINDING_READY||state>EL_DNS_BINDING_OPEN_FAILED)return 0;
    if(state==EL_DNS_BINDING_READY&&detail)return 0;
    if(state==EL_DNS_BINDING_UNAVAILABLE
       &&!(detail==1||detail==2||(detail>=0x101&&detail<=0x10a)
            ||(detail>=0x201&&detail<=0x204)||(detail>=0x301&&detail<=0x303)))return 0;
    if(state==EL_DNS_BINDING_BLOCKED&&(detail<1||detail>7))return 0;
    if((state==EL_DNS_BINDING_STALE||state==EL_DNS_BINDING_FOREIGN_SERVICE
       ||state==EL_DNS_BINDING_INTERFACE_MISMATCH||state==EL_DNS_BINDING_NO_SERVER)
       &&detail)return 0;
    if(state==EL_DNS_BINDING_OPEN_FAILED&&!negative_word(detail))return 0;
    el_u64 retirement=el_dns_binding_word(b,72),error=el_dns_binding_word(b,80);
    if(retirement>EL_DNS_BINDING_RETIRE_FAILED)return 0;
    if(retirement==EL_DNS_BINDING_RETIRE_FAILED){if(!negative_word(error))return 0;}
    else if(error)return 0;
    if(el_dns_binding_word(b,88)>1||!binding_unicast(b+96)||!binding_zero(b+100,28))return 0;
    return 1;
}
el_i64 el_dns_binding_open(const el_dns_binding_request *request){
    if(!request)return -EL_INVALID;
    const el_dns_identity *identity=&request->identity;
    if(!identity->interface_index||identity->interface_index>4
       ||request->dns_slot>1||!request->local_port||request->local_port>65535
       ||!request->rights||(request->rights&~3U)||request->cloexec>1)return -EL_INVALID;
    el_u64 words[8]={1,
        identity->interface_index|((el_u64)request->dns_slot<<8)
            |((el_u64)request->rights<<16)|((el_u64)request->cloexec<<18)
            |((el_u64)request->local_port<<32),
        identity->words[0],identity->words[1],identity->words[2],identity->words[3],0,0};
    for(unsigned i=0;i<4;i++)if(!identity->words[i])return -EL_INVALID;
    el_i64 result=el_call(49,10,(el_u64)words,sizeof(words));
    if(result<0)return result;
    return result>0?result:-EL_INVALID;
}
el_i64 el_dns_binding_status_query(el_u64 handle,el_dns_binding_snapshot *out){
    if(!handle||handle>(el_u64)0x7fffffffffffffffUL||!out)return -EL_INVALID;
    el_u64 words[8]={1,handle,(el_u64)out,EL_DNS_BINDING_STATUS_BYTES,0,0,0,0};
    el_i64 result=el_call(49,11,(el_u64)words,sizeof(words));
    if(result<0)return result;
    if(result!=EL_DNS_BINDING_STATUS_BYTES||!el_dns_binding_valid(out))return -EL_INVALID;
    return 0;
}
