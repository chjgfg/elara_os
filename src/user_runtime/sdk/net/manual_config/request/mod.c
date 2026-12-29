#include "request.h"
static void request_put(unsigned char *bytes,unsigned at,el_u64 value){
    for(unsigned i=0;i<8;i++)bytes[at+i]=(unsigned char)(value>>(8*i));
}
static el_u64 request_hash(const unsigned char *bytes){
    el_u64 value=0xcbf29ce484222325ULL;
    for(unsigned i=0;i<184;i++)value=(value^bytes[i])*0x100000001b3ULL;
    return value;
}
int el_manual_request_encode(el_manual_request *out,el_manual_request_kind kind,const el_manual_config *config){
    if(!out||(kind!=EL_MANUAL_REQUEST_APPLY&&kind!=EL_MANUAL_REQUEST_CLEAR)
       ||(kind==EL_MANUAL_REQUEST_CLEAR&&config)
       ||(kind==EL_MANUAL_REQUEST_APPLY&&!el_manual_config_valid(config)))return 0;
    el_manual_request next={{0}};const char magic[]="EMAN0001";
    for(unsigned i=0;i<8;i++)next.bytes[i]=(unsigned char)magic[i];
    request_put(next.bytes,8,192);request_put(next.bytes,16,kind);
    if(config)for(unsigned i=0;i<160;i++)next.bytes[24+i]=config->bytes[i];
    request_put(next.bytes,184,request_hash(next.bytes));*out=next;return 1;
}
el_manual_request_kind el_manual_request_decode(const unsigned char *bytes,el_u64 size,el_manual_config *out){
    if(!bytes||size!=192||!out)return EL_MANUAL_REQUEST_INVALID;
    const char magic[]="EMAN0001";
    for(unsigned i=0;i<8;i++)if(bytes[i]!=(unsigned char)magic[i])return EL_MANUAL_REQUEST_INVALID;
    if(el_manual_word(bytes,8)!=192||request_hash(bytes)!=el_manual_word(bytes,184))return EL_MANUAL_REQUEST_INVALID;
    el_u64 kind=el_manual_word(bytes,16);
    if(kind!=EL_MANUAL_REQUEST_APPLY&&kind!=EL_MANUAL_REQUEST_CLEAR)return EL_MANUAL_REQUEST_INVALID;
    el_manual_config config;
    for(unsigned i=0;i<160;i++)config.bytes[i]=bytes[24+i];
    if(kind==EL_MANUAL_REQUEST_APPLY&&!el_manual_config_valid(&config))return EL_MANUAL_REQUEST_INVALID;
    if(kind==EL_MANUAL_REQUEST_CLEAR)for(unsigned i=0;i<160;i++)if(config.bytes[i])return EL_MANUAL_REQUEST_INVALID;
    *out=config;return (el_manual_request_kind)kind;
}
