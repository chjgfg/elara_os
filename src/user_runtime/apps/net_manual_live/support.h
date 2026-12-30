#ifndef ELARA_MANUAL_LIVE_SUPPORT_H
#define ELARA_MANUAL_LIVE_SUPPORT_H
/* Bounded Ring3 observer. Only desired-file authority is used; never op15. */
#include "../../sdk/net/manual_config/request/io/mod.h"
#include "../../sdk/net/dns_config/dns_binding.h"
#include "../net_renewal/output.h"
static el_u64 output,deadline,last;
static renewal_output output_state;
static int pause_tick(void){
    el_u64 now=el_ticks();if(now<last||now>=deadline)return 0;last=now;
    if(el_sleep_until(now+1))return 0;
    el_u64 after=el_ticks();if(after<=now||after>=deadline)return 0;last=after;return 1;
}
static int emit(const char *s){return renewal_emit(&output_state,output,s,el_strlen(s))==RENEWAL_OUTPUT_OK;}
static int fail(unsigned code){
    char message[]="MANUAL_LIVE_ERROR code=000\n";
    message[23]=(char)('0'+code/100);message[24]=(char)('0'+code/10%10);message[25]=(char)('0'+code%10);
    emit(message);return (int)code;
}
static int store(unsigned action,unsigned address,unsigned metric){
    el_manual_config config;el_manual_request request;
    const unsigned char ip[4]={10,0,2,(unsigned char)address},dns[4]={10,0,2,3},zero[4]={0,0,0,0},gateway[4]={10,0,2,2};
    if(action==EL_MANUAL_REQUEST_APPLY&&(!el_manual_config_init(&config,ip,24)
       ||!el_manual_config_dns(&config,0,dns)||!el_manual_config_route(&config,7,zero,0,gateway,metric)))return 0;
    if(!el_manual_request_encode(&request,(el_manual_request_kind)action,action==EL_MANUAL_REQUEST_APPLY?&config:0))return 0;
    el_manual_writer writer;if(!el_manual_writer_init(&writer,&request))return 0;
    for(;;){
        el_manual_store_kind kind=el_manual_writer_step(&writer);
        if(kind==EL_MANUAL_STORE_SAVED)return 1;
        if(kind!=EL_MANUAL_STORE_WAIT||!pause_tick())return 0;
    }
}
static el_u64 ipword(const el_dns_config *config){
    el_u64 value=0;for(unsigned i=0;i<4;i++)value=(value<<8)|config->bytes[88+i];return value;
}
/* The runner must first establish and read back metric321 using original
 * netcfg/ip. This repeated initial write is idempotent, not its own proof
 * that an older same-address route has finished applying. */
static int ready(el_dns_identity *identity,const el_dns_identity *previous,unsigned address,unsigned source){
    for(;;){
        el_dns_config config;if(el_dns_config_query(1,0,&config))return 0;
        if(el_dns_config_word(config.bytes,56)==EL_DNS_READY&&ipword(&config)==0x0a000200+address
           &&config.bytes[94]==source&&el_dns_config_identity(&config,identity)
           &&(!previous||identity->words[3]!=previous->words[3]))return 1;
        if(!pause_tick())return 0;
    }
}
static int transfer(el_u64 handle,const char *request,const char *response){
    el_u64 sent=0,got=0,n=el_strlen(request),m=el_strlen(response);unsigned char data[64];
    while(sent<n){
        el_i64 count=el_tcp_send(handle,request+sent,n-sent,0);
        if(count>0){if((el_u64)count>n-sent)return 0;sent+=(el_u64)count;}
        else if(count!=-EL_AGAIN||!pause_tick())return 0;
    }
    while(got<m){
        el_i64 count=el_tcp_receive(handle,data,sizeof(data),0);
        if(count>0){if((el_u64)count>m-got||el_memcmp(data,response+got,(el_u64)count))return 0;got+=(el_u64)count;}
        else if(count!=-EL_AGAIN||!pause_tick())return 0;
    }
    return 1;
}
static int retired_tcp(el_u64 handle){
    unsigned char byte;
    return el_tcp_send(handle,"stale-must-not-send",19,0)==-9
        &&el_tcp_receive(handle,&byte,1,0)==-9&&el_tcp_shutdown_write(handle)==-9
        &&el_tcp_quiescence(handle)==-9;
}
static int retired_udp(el_u64 handle){
    unsigned char byte;el_dns_binding_snapshot status;
    el_i64 send=el_udp_send(handle,"stale-must-not-send",19,0),receive=el_udp_receive(handle,&byte,1,0);
    if(el_dns_binding_status_query(handle,&status)){emit("MANUAL_LIVE_UDP_STATUS_INVALID\n");return 0;}
    el_u64 state=el_dns_binding_word(status.bytes,56),detail=el_dns_binding_word(status.bytes,64),retirement=el_dns_binding_word(status.bytes,72);
    if(state==EL_DNS_BINDING_UNAVAILABLE&&detail==1)emit("MANUAL_LIVE_UDP_REASON unavailable_disabled\n");
    else if(state==EL_DNS_BINDING_STALE&&!detail)emit("MANUAL_LIVE_UDP_REASON stale\n");
    else emit("MANUAL_LIVE_UDP_REASON other\n");
    if(retirement==EL_DNS_BINDING_CLOSED)emit("MANUAL_LIVE_UDP_RETIREMENT closed\n");
    if(send==-EL_STALE&&receive==-EL_STALE)emit("MANUAL_LIVE_UDP_IO stale\n");
    /* A live TCP pool forces PendingManual before replacement publication.
     * refresh_bindings latches that first Disabled reason; it must not be
     * rewritten to Stale just because a later independent query is Ready. */
    return send==-EL_STALE&&receive==-EL_STALE&&state==EL_DNS_BINDING_UNAVAILABLE&&detail==1
        &&retirement==EL_DNS_BINDING_CLOSED;
}
static int dns_transfer(el_u64 handle,unsigned id){
    unsigned char query[]={0x5e,0,1,0,0,1,0,0,0,0,0,0,7,'f','i','x','t','u','r','e',5,'e','l','a','r','a',0,0,1,0,1};
    unsigned char reply[128];query[1]=(unsigned char)id;
    for(;;){el_i64 n=el_udp_send(handle,query,sizeof(query),0);if(n==(el_i64)sizeof(query))break;if(n!=-EL_AGAIN||!pause_tick())return 0;}
    for(;;){
        el_i64 n=el_udp_receive(handle,reply,sizeof(reply),0);
        if(n>0)return n==(el_i64)sizeof(query)+16&&reply[0]==0x5e&&reply[1]==id
            &&reply[2]==0x81&&reply[3]==0x80&&reply[n-4]==10&&reply[n-3]==0&&reply[n-2]==2&&reply[n-1]==80;
        if(n!=-EL_AGAIN||!pause_tick())return 0;
    }
}
#endif
