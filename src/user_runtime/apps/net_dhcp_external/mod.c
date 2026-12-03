#include "../../sdk/net/dns_config/resolver/resolver.h"
#include "../../sdk/net/dns_config/dns_binding.h"

static el_u64 output;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static void number(el_u64 n){
    char digits[24],text[24]; unsigned length=0,at=0;
    do{digits[length++]=(char)('0'+n%10);n/=10;}while(n);
    while(length)text[at++]=digits[--length];
    el_write_all(output,text,at);
}
static el_u64 env_number(const char *s){
    el_u64 n=0;
    while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');
    return *s?0:n;
}

int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=3||!el_equal(argv[1],"external"))return 240;
    if(el_equal(argv[2],"1"))return 80;
    if(!el_equal(argv[2],"0"))return 241;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=env_number(*env+13);
    if(!output)return 242;
    trace("RING3_DHCP_DNS_START domain=www.baidu.com transport=dhcp-applied\n");
    el_dns_config config;
    el_u64 ready_deadline=el_ticks()+1500;
    for(;;){
        el_i64 query=el_dns_config_query(1,0,&config);
        if(query!=0){trace("RING3_DHCP_DNS_CONFIG_ERROR code=");number((el_u64)(query<0?-query:query));trace("\n");return 242;}
        if(el_dns_config_word(config.bytes,56)==EL_DNS_READY&&(config.bytes[93]&1U))break;
        if(el_ticks()>=ready_deadline){
            trace("RING3_DHCP_DNS_CONFIG_TIMEOUT state=");number(el_dns_config_word(config.bytes,56));
            trace(" detail=");number(el_dns_config_word(config.bytes,64));trace("\n");return 243;
        }
        if(el_sleep_until(el_ticks()+1)!=0)return 246;
    }
    trace("RING3_DHCP_DNS_CONFIG_READY\n");
    el_dns_lookup_request request={1,0,0x4453,3,"www.baidu.com",53000,0,100};
    request.deadline_ticks=el_ticks()+2000;
    el_dns_lookup_result result=el_dns_lookup_applied(&request);
    if(result.kind!=EL_DNS_LOOKUP_ADDRESS){
        trace("RING3_DHCP_DNS_LOOKUP_ERROR kind=");number(result.kind);trace(" stage=");number(result.stage);
        trace(" state=");number(result.config_state);trace(" detail=");number(result.config_detail);trace("\n");return 247;
    }
    trace("RING3_DHCP_DNS_LOOKUP_OK address=");
    number((result.address>>24)&255);trace(".");number((result.address>>16)&255);trace(".");
    number((result.address>>8)&255);trace(".");number(result.address&255);trace(" sends=");number(result.sends);trace("\n");
    if(el_dns_config_query(1,0,&config)!=0||!el_dns_config_identity(&config,&result.identity))return 244;
    el_dns_binding_request binding={result.identity,0,53001,EL_READ|EL_WRITE,1};
    el_i64 handle=el_dns_binding_open(&binding);
    if(handle<0){trace("RING3_DHCP_DNS_BIND_OPEN_ERROR code=");number((el_u64)(-handle));trace("\n");return 245;}
    trace("RING3_DHCP_DNS_BIND_OPEN_OK\n");
    el_u64 until=el_ticks()+1000;
    while(el_ticks()<until){if(el_sleep_until(el_ticks()+1)!=0)return 246;}
    el_dns_binding_snapshot status={{0}};
    el_i64 status_result=el_dns_binding_status_query((el_u64)handle,&status);
    if(status_result!=0
       ||el_dns_binding_word(status.bytes,56)!=EL_DNS_BINDING_UNAVAILABLE
       ||el_dns_binding_word(status.bytes,64)!=1
       ||el_dns_binding_word(status.bytes,72)!=EL_DNS_BINDING_CLOSED){
        trace("RING3_DHCP_DNS_REVOKE_ERROR code=");number((el_u64)(status_result<0?-status_result:status_result));
        trace(" state=");number(el_dns_binding_word(status.bytes,56));trace(" retirement=");number(el_dns_binding_word(status.bytes,72));trace("\n");return 247;
    }
    unsigned char packet[64];el_u64 packet_size=0;
    if(el_net_dns_query("www.baidu.com",0x4453,packet,sizeof(packet),&packet_size)!=EL_NET_OK)return 248;
    el_i64 sent=el_udp_send((el_u64)handle,packet,packet_size,0);
    if(sent!=-EL_STALE){trace("RING3_DHCP_DNS_SEND_AFTER_REVOKE=");number((el_u64)(sent<0?-sent:sent));trace("\n");return 249;}
    trace("RING3_DHCP_DNS_REVOKED state=unavailable detail=disabled retirement=closed send=stale\n");
    if(el_close((el_u64)handle)!=0)return 250;
    if(el_dns_binding_status_query((el_u64)handle,&status)!=-9)return 251;
    trace("RING3_DHCP_DNS_CLOSED_STATUS badhandle=true\n");
    trace("RING3_DHCP_DNS_ACCEPTANCE_OK\n");
    return 80;
}
