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
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=2)return 200;
    unsigned same=el_equal(argv[1],"same"),changed=el_equal(argv[1],"address"),clear=el_equal(argv[1],"clear");
    if(!same&&!changed&&!clear)return 201;
    for(unsigned i=0;env[i];i++){
        const char *s=env[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s>='0'&&*s<='9')output=output*10+(el_u64)(*s++-'0');if(*s)return 202;}
    }
    if(!output)return 203;last=el_ticks();if(last>~(el_u64)0-6000)return 204;
    deadline=last+5800;output_state=(renewal_output){last+6000,last,0,0,0};
    if(!store(EL_MANUAL_REQUEST_APPLY,42,321))return fail(205);
    el_dns_identity original,current;
    if(!ready(&original,0,42,EL_DNS_SOURCE_MANUAL))return fail(206);
    el_dns_binding_request request={original,0,53000,EL_READ|EL_WRITE,1};
    el_i64 udp=el_dns_binding_open(&request);if(udp<=0)return fail(207);
    el_dns_binding_snapshot binding;
    if(el_dns_binding_status_query((el_u64)udp,&binding)
       ||el_dns_binding_word(binding.bytes,56)!=EL_DNS_BINDING_READY
       ||el_dns_binding_word(binding.bytes,72)!=EL_DNS_BINDING_ACTIVE)return fail(208);
    if(!dns_transfer((el_u64)udp,1))return fail(227);
    el_i64 listener=el_tcp_listen_backlog(54001,1,EL_READ|EL_WRITE,1);
    if(listener<=0)return fail(209);
    el_socket_address peer;
    if(el_tcp_accept((el_u64)listener,&peer,EL_READ|EL_WRITE,1,0)!=-EL_AGAIN)return fail(210);
    el_i64 tcp=el_tcp_connect(54000,0x0a000250,80,EL_READ|EL_WRITE,1);
    if(tcp<=0||!transfer((el_u64)tcp,"manual-live-before","peer-live-before"))return fail(211);
    el_i64 duplicate=el_dup((el_u64)tcp,1);if(duplicate<=0)return fail(212);
    if(!emit("@@MANUAL_LIVE_HELD@@\n"))return 23;
    if(!store(clear?EL_MANUAL_REQUEST_CLEAR:EL_MANUAL_REQUEST_APPLY,changed?43:42,322))return fail(213);
    if(!ready(&current,&original,clear?15:changed?43:42,clear?EL_DNS_SOURCE_DHCP:EL_DNS_SOURCE_MANUAL))return fail(214);
    el_dns_config stale;
    if(el_dns_config_query(1,&original,&stale)||el_dns_config_word(stale.bytes,56)!=EL_DNS_STALE)return fail(215);
    if(!retired_tcp((el_u64)tcp))return fail(216);
    if(!retired_tcp((el_u64)duplicate))return fail(229);
    if(!retired_udp((el_u64)udp))return fail(230);
    if(el_tcp_accept((el_u64)listener,&peer,EL_READ|EL_WRITE,1,0)!=-9)return fail(217);
    /* A retired listener remains an owned handle until close, not a new grant. */
    if(el_close((el_u64)listener)||el_close((el_u64)tcp)||!retired_tcp((el_u64)duplicate))return fail(218);
    if(!emit("@@MANUAL_LIVE_REVOKED@@\n"))return 23;
    /* Original transport lifetime bitmap does not recycle a closed listener
     * port. Assert that cost, then use 54002 within the existing 54000..54015
     * default-console grant; never clear history or widen a kernel policy. */
    if(el_tcp_connect(54001,0x0a000250,80,EL_READ|EL_WRITE,1)!=-EL_INVALID)return fail(231);
    el_i64 fresh=el_tcp_connect(54002,0x0a000250,80,EL_READ|EL_WRITE,1);
    if(fresh<=0||!retired_tcp((el_u64)duplicate)||!transfer((el_u64)fresh,"manual-live-after","peer-live-after"))return fail(219);
    if(el_close((el_u64)udp))return fail(220);
    request.identity=current;udp=el_dns_binding_open(&request);if(udp<=0)return fail(221);
    if(el_dns_binding_status_query((el_u64)udp,&binding)||el_dns_binding_word(binding.bytes,56)!=EL_DNS_BINDING_READY)return fail(222);
    if(!dns_transfer((el_u64)udp,2))return fail(228);
    if(el_tcp_shutdown_write((el_u64)fresh))return fail(223);
    for(;;){unsigned char byte;el_i64 got=el_tcp_receive((el_u64)fresh,&byte,1,0);if(!got)break;if(got!=-EL_AGAIN||!pause_tick())return fail(224);}
    for(;;){el_i64 q=el_tcp_quiescence((el_u64)fresh);if(q==EL_TCP_FIN_ACKNOWLEDGED)break;if(q!=EL_TCP_PENDING||!pause_tick())return fail(225);}
    if(!retired_tcp((el_u64)duplicate)||el_close((el_u64)duplicate)||el_close((el_u64)fresh)||el_close((el_u64)udp))return fail(226);
    if(!emit("MANUAL_LIVE_ACCEPTANCE_OK\n"))return 23;
    return 0;
}
