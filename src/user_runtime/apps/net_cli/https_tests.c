/* Production fixed/DHCP exec chains; modeled NSS and final TLS helper only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
static unsigned checks,cases,opens,closes,loads,queries,execs,secure_calls,plain_calls;
static unsigned dhcp_mode,late,again,deny_helper;
static el_u64 tick,position;
static el_net_result dns_error;
static char captured[4096];static unsigned used;
static jmp_buf done;
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"HTTPS_CLI_RED line=%d %s\n",__LINE__,#x);exit(97);}}while(0)
#define CASE(x) do{cases++;CHECK(x);}while(0)
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
void *el_memcpy(void *a,const void *b,el_u64 n){return memcpy(a,b,(size_t)n);}
el_i64 el_write_all(el_u64 fd,const void *p,el_u64 n){CHECK(fd==11||fd==12);CHECK(used+n<sizeof(captured));memcpy(captured+used,p,(size_t)n);used+=(unsigned)n;captured[used]=0;return (el_i64)n;}
el_i64 el_open(const char *p,el_u64 n,el_u64 flags){CHECK(n==17&&!memcmp(p,"/etc/nss-dns.conf",17)&&flags==(EL_READ|EL_CLOEXEC));opens++;return 20;}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==4)return (el_i64)tick;
    if(n==26){CHECK(a==tick+1);tick=a;return 0;}
    if(n==0){CHECK(a==20);const char *s=dhcp_mode?"dhcp 1 0\n":"fixed\n";el_u64 size=strlen(s)-position;if(size>c)size=c;memcpy((void *)b,s+position,(size_t)size);position+=size;return (el_i64)size;}
    CHECK(n==8&&a==20);closes++;return 0;
}
el_net_result el_net_nss_load(const el_net_dns_config *t,el_net_nss_config *config,unsigned char *p,el_u64 cap,el_net_nss_report *r){
    CHECK(t->deadline==32100&&t->fallback==EL_NET_DNS_UDP_ONLY&&p&&cap==4096&&r);loads++;memset(config,0,sizeof(*config));return EL_NET_OK;
}
el_net_result el_net_nss_edns_resolve_udp_only_seeded(const char *host,const el_net_nss_config *config,const el_net_dns_edns *edns,unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_edns_report *r,el_u64 entropy){
    CHECK(!strcmp(host,"www.baidu.com")&&config&&edns->udp_payload==1232&&p&&cap==8192&&r&&entropy==13);queries++;*ip=0x01020304;if(late)tick=32100;return dns_error;
}
el_net_result el_net_nss_selected_load_dhcp(const el_net_nss_selected_transport *t,el_net_nss_selected_config *config,unsigned char *p,el_u64 cap,el_net_nss_selected_report *r){
    CHECK(t->dns.deadline==32100&&t->dns.fallback==EL_NET_DNS_UDP_ONLY&&p&&cap==4096&&r);loads++;memset(config,0,sizeof(*config));return EL_NET_OK;
}
el_net_result el_net_nss_selected_resolve_dhcp_seeded(const char *host,const el_net_nss_selected_config *config,unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r,el_u64 entropy){
    CHECK(!strcmp(host,"www.baidu.com")&&config&&p&&cap==4096&&r&&entropy==13);queries++;*ip=0x01020304;if(late)tick=32100;return dns_error;
}
el_i64 el_launch_call(el_u64 n,const el_launch *r){
    CHECK(n==18&&r&&!r->handles&&!r->handle_count&&r->argc<=8&&r->envc<=5);execs++;
    char *args[9]={0},*env[6]={0};
    for(unsigned i=0;i<r->argc;i++){args[i]=(char *)r->argv[i].data;CHECK(strlen(args[i])==r->argv[i].size);}
    for(unsigned i=0;i<r->envc;i++){env[i]=(char *)r->env[i].data;CHECK(strlen(env[i])==r->env[i].size);}
    CHECK(!strcmp(env[0],"ELARA_STDOUT=11")&&!strcmp(env[1],"ELARA_STDERR=12"));
    if(!strcmp(r->path.data,"/lib/net-cli-fixed-https")){
        CHECK(!dhcp_mode&&r->envc==5&&!strcmp(env[2],"ELARA_NET_DEADLINE=32100")&&!strcmp(env[3],"ELARA_ENTROPY=13")&&!strcmp(env[4],"ELARA_TLS_TIME=14"));
        int status=fixed_el_main(r->argc,args,env);longjmp(done,status+1);
    }
    if(!strcmp(r->path.data,"/lib/net-cli-dhcp-https")||!strcmp(r->path.data,"/lib/net-cli-result-https")){
        CHECK(dhcp_mode&&r->envc==4&&r->argc==8&&!strcmp(args[3],"2")&&!strcmp(args[7],"32100")&&!strcmp(env[2],"ELARA_ENTROPY=13")&&!strcmp(env[3],"ELARA_TLS_TIME=14"));
        int status=!strcmp(r->path.data,"/lib/net-cli-dhcp-https")?dhcp_el_main(r->argc,args,env):result_el_main(r->argc,args,env);longjmp(done,status+1);
    }
    if(strcmp(r->path.data,"/lib/net-https")){plain_calls++;CHECK(0);}
    CHECK(r->argc==6&&r->envc==4&&!strcmp(args[0],"/lib/net-https")&&!strcmp(args[1],"www.baidu.com")&&!strcmp(args[2],"/robots.txt")&&!strcmp(args[3],"16909060")&&!strcmp(args[4],"32100")&&(!strcmp(args[5],"0")||!strcmp(args[5],"1")));
    CHECK(!strcmp(env[2],"ELARA_ENTROPY=13")&&!strcmp(env[3],"ELARA_TLS_TIME=14"));
    secure_calls++;if(again){again--;return -EL_AGAIN;}if(deny_helper)return -13;longjmp(done,1);
}
static void reset(unsigned dhcp){dhcp_mode=dhcp;tick=100;position=0;used=0;captured[0]=0;opens=closes=loads=queries=execs=secure_calls=plain_calls=0;late=again=deny_helper=0;dns_error=EL_NET_OK;}
static int run(unsigned count,char **args,char **env){int status=setjmp(done);return status?status-1:dispatch_el_main(count,args,env);}
int main(void){
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12","ELARA_ENTROPY=13","ELARA_TLS_TIME=14",0};
    char *args[]={"/bin/curl","--http1.1","-i","https://www.baidu.com/robots.txt"};
    for(unsigned dhcp=0;dhcp<2;dhcp++){
        reset(dhcp);CASE(run(4,args,env)==0&&secure_calls==1&&loads==1&&queries==1&&!plain_calls&&opens==closes);
        reset(dhcp);again=2;CASE(run(4,args,env)==0&&secure_calls==3&&tick==102&&queries==1&&!plain_calls);
        reset(dhcp);deny_helper=1;CASE(run(4,args,env)==1&&secure_calls==1&&queries==1&&!plain_calls);
        reset(dhcp);late=1;CASE(run(4,args,env)==28&&!secure_calls&&!plain_calls&&queries==1);
        const el_net_result errors[]={EL_NET_PERMISSION,EL_NET_TIMEOUT,EL_NET_IO,EL_NET_NO_ADDRESS,EL_NET_TOO_BIG};
        for(unsigned i=0;i<5;i++){reset(dhcp);dns_error=errors[i];CASE(run(4,args,env)!=0&&queries==1&&!secure_calls&&!plain_calls);}
        const char *bad[]={"https://user@www.baidu.com/","https://www.baidu.com:443/","https://www.baidu.com/#fragment","https://www.baidu.com?query","https://bad..host/","https://www.baidu.com/\rInjected","https://www.baidu.com/?hello world","https://","http","h",""};
        for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){reset(dhcp);args[3]=(char *)bad[i];CASE(run(4,args,env)==2&&!opens&&!loads&&!queries&&!execs);}args[3]="https://www.baidu.com/robots.txt";
        for(unsigned i=2;i<4;i++){char *missing[]={env[0],env[1],env[i==2?3:2],0};reset(dhcp);CASE(run(4,args,missing)==1&&!opens&&!loads&&!queries&&!execs&&strstr(captured,i==2?"error=3":"error=13"));}
        for(unsigned i=2;i<4;i++){char *dup[]={env[0],env[1],env[2],env[3],env[i],0};reset(dhcp);CASE(run(4,args,dup)==2&&!opens&&!execs);}
    }
    const char *bad_tokens[]={"ELARA_ENTROPY=0","ELARA_ENTROPY=x","ELARA_ENTROPY=18446744073709551616","ELARA_TLS_TIME=0","ELARA_TLS_TIME=-1","ELARA_TLS_TIME=18446744073709551616"};
    for(unsigned i=0;i<6;i++){unsigned index=i<3?2:3;char *old=env[index];env[index]=(char *)bad_tokens[i];reset(0);CASE(run(4,args,env)==1&&!opens&&!execs);env[index]=old;}
    el_net_arguments parsed;char *plain[]={"curl","http://www.baidu.com/"},*secure[]={"curl","https://www.baidu.com/"};
    CASE(el_net_cli_arguments(2,plain,&parsed)&&parsed.command==EL_NET_COMMAND_HTTP);
    CASE(el_net_cli_arguments(2,secure,&parsed)&&parsed.command==EL_NET_COMMAND_HTTPS);
    printf("HTTPS_CLI_NATIVE_OK cases=%u checks=%u tls=modeled ring3=false public_https=false\n",cases,checks);return 0;
}
