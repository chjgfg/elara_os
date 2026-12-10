#include "../../sdk/net/nss/selected/selected.h"
#include "internal.h"
/* Private DHCP-only resolver. Arguments carry data, never socket authority. */
static unsigned char scratch[4096];
static el_net_nss_selected_config names;
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=8||!argv||!argv[0]||!el_equal(argv[0],EL_NET_CLI_HTTPS?"/lib/net-cli-dhcp-https":"/lib/net-cli-dhcp"))return 2;
    for(unsigned i=0;i<8;i++)if(!argv[i])return 2;
    if(!internal_target(argv)||!el_equal(argv[6],"0"))return 2;
    el_u64 deadline=internal_decimal(argv[7]),now=el_ticks(),out,err,entropy;
    unsigned secure=EL_NET_CLI_HTTPS&&argv[3][0]=='2';
    el_string settings[4];if(!deadline||!(secure?internal_https_environment(env,settings,&out,&err,&entropy):internal_dns_environment(env,settings,&out,&err,&entropy)))return 2;
    el_u64 budget=secure?EL_NET_CLI_HTTPS_DEADLINE_TICKS:EL_NET_CLI_HTTP_DEADLINE_TICKS;
    if(deadline<=now||deadline-now>budget)return internal_failure(err,"dns",EL_NET_TIMEOUT);
    const el_net_nss_selected_transport transport={{0,53000,0,deadline,0,EL_NET_DNS_UDP_ONLY},3,10};
    el_net_nss_selected_report report;el_u64 ip=0;
    el_net_result result=el_net_nss_selected_load_dhcp(&transport,&names,scratch,sizeof(scratch),&report);
    if(result==EL_NET_OK)result=el_ticks()>=deadline?EL_NET_TIMEOUT:el_net_nss_selected_resolve_dhcp_seeded(argv[1],&names,scratch,sizeof(scratch),&ip,&report,entropy);
    if(result==EL_NET_OK&&el_ticks()>=deadline)result=EL_NET_TIMEOUT;
    if(result!=EL_NET_OK)return internal_failure(err,"dns",result);
    char address[24];const char *path=secure?"/lib/net-cli-result-https":"/lib/net-cli-result";
    el_string args[8]={{path,el_strlen(path)}};
    for(unsigned i=1;i<8;i++)args[i]=(el_string){argv[i],el_strlen(argv[i])};args[6]=internal_number(address,ip);
    const el_launch request={{path,el_strlen(path)},args,8,settings,secure?4:2,0,0};
    for(;;){if(el_ticks()>=deadline)return internal_failure(err,"exec",EL_NET_TIMEOUT);el_i64 status=el_exec(&request);
        if(status!=-EL_AGAIN)return internal_failure(err,"exec",el_ticks()>=deadline?EL_NET_TIMEOUT:status==-13?EL_NET_PERMISSION:EL_NET_IO);
        if(el_sleep_until(el_ticks()+1))return internal_failure(err,"exec",el_ticks()>=deadline?EL_NET_TIMEOUT:EL_NET_IO);}
}
