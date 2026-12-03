#include "../../sdk/net/nss/selected/selected.h"
/* Dedicated acceptance app; it uses production VFS/NSS and the bound resolver. */
static el_u64 output;
static unsigned char scratch[1024];
static el_net_nss_selected_config names;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 env_number(const char *s){
    el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=3)return 240;if(el_equal(argv[2],"1"))return 80;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=env_number(*env+13);
    if(!output)return 242;
    const el_net_nss_selected_transport transport={{0,53000,0,el_ticks()+2000,0x4453,EL_NET_DNS_UDP_ONLY},3,100};
    el_net_nss_selected_report report;
    if(el_net_nss_selected_load(&transport,&names,scratch,sizeof(scratch),&report)!=EL_NET_OK
       ||names.mode!=EL_NET_NSS_DHCP||names.interface_index!=1||names.dns_slot!=0
       ||report.sources.files_opened!=3)return 244;
    el_u64 ip=0;
    trace("NSS_SELECTED_CONFIG_OK static_resolv=unread\n");
    el_net_result resolved;
    for(;;){
        resolved=el_net_nss_selected_resolve_dhcp("www.baidu.com",&names,scratch,sizeof(scratch),&ip,&report);
        if(report.lookup.kind!=EL_DNS_LOOKUP_UNAVAILABLE)break;
        if(el_ticks()>=transport.dns.deadline||el_sleep_until(el_ticks()+1)!=0)return 243;
    }
    if(resolved!=EL_NET_OK||!report.lookup_attempted||report.sources.source!=EL_NET_NSS_DNS
       ||report.lookup.kind!=EL_DNS_LOOKUP_ADDRESS||report.lookup.retirement!=EL_DNS_CLOSED
       ||report.lookup.binding!=EL_DNS_SOCKET_APPLIED_PUBLICATION||report.lookup.address!=ip)return 247;
    char line[]="NSS_SELECTED_ADDRESS hex=00000000\n";
    for(unsigned i=0;i<8;i++)line[25+i]="0123456789abcdef"[(ip>>(28-4*i))&15];
    trace(line);
    el_u64 until=el_ticks()+1000;
    while(el_ticks()<until)if(el_sleep_until(el_ticks()+1)!=0)return 246;
    if(el_net_nss_selected_resolve_dhcp("www.baidu.com",&names,scratch,sizeof(scratch),&ip,&report)==EL_NET_OK
       ||report.lookup.kind!=EL_DNS_LOOKUP_UNAVAILABLE||report.lookup.sends||report.lookup.datagrams)return 251;
    trace("NSS_SELECTED_WITHDRAWN_OK no_send=true\n");return 80;
}
