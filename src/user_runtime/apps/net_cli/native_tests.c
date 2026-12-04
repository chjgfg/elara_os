/* Linked to the real command source; mocked SDK transport is not wire evidence. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setjmp.h>
#include <stddef.h>
_Static_assert(sizeof(((el_net_arguments *)0)->host)==255,"raw254 hostname and NUL need 255 bytes");
_Static_assert(offsetof(el_net_arguments,host)==12&&offsetof(el_net_arguments,path)==272&&sizeof(el_net_arguments)==280,"hostname capacity preserves x64 argument ABI");
static jmp_buf exec_result;
static unsigned dns_calls,http_calls,config_calls,cases,exec_calls,system_calls;
static const char *rootdot_expected_host="www.baidu.com";
static el_u64 modeled_tick=100;
static int short_write;
static el_net_result dns_error,http_error,config_error;
static char captured[16384];
static unsigned captured_size;
static void require(int yes,const char *why){if(!yes){fprintf(stderr,"NET_CLI_NATIVE_FAIL %s\n",why);exit(1);}}
#define CASE(yes,why) do{cases++;require(yes,why);}while(0)
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    system_calls++;(void)a;(void)b;(void)c;if(n==10)return 11;
    require(n==4,"command uses only clock and pid outside SDK");return (el_i64)modeled_tick;
}
el_i64 el_write_all(el_u64 fd,const void *p,el_u64 size){
    require(fd==11||fd==12,"inherited output handles");
    if(short_write)return size?(el_i64)size-1:0;
    require(size<sizeof(captured)-captured_size,"bounded captured output");
    memcpy(captured+captured_size,p,(size_t)size);captured_size+=(unsigned)size;captured[captured_size]=0;return (el_i64)size;
}
el_net_result el_net_nss_load(const el_net_dns_config *t,el_net_nss_config *c,unsigned char *p,el_u64 cap,el_net_nss_report *r){
    config_calls++;require(p&&cap==4096&&t->server==0&&t->udp_port==53000&&!t->tcp_port
        &&t->deadline==8100&&t->nonce==111&&t->fallback==EL_NET_DNS_UDP_ONLY,"fixed VFS owns peer and original UDP-only deadline");
    memset(c,0,sizeof(*c));memset(r,0,sizeof(*r));c->dns=*t;c->ready=config_error==EL_NET_OK;return config_error;
}
el_net_result el_net_nss_resolve_udp_only(const char *host,const el_net_nss_config *c,unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r){
    dns_calls++;require(config_calls==1&&c->ready&&p&&cap==8192&&r,"NSS follows successful fixed configuration load");
    require(strcmp(host,rootdot_expected_host)==0&&c->dns.deadline==8100,"exact user NSS host and original absolute deadline");
    *ip=0x01020304;return dns_error;
}
el_net_result el_net_http_get(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http_info *info){
    const char bytes[]="HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    http_calls++;require(strcmp(host,rootdot_expected_host)==0&&strcmp(path,"/robots.txt")==0,"actual user host/path");
    require(ip==0x01020304&&local==54000&&deadline==8100&&cap==8192,"DNS-derived peer, original limits, shared deadline");
    *used=sizeof(bytes)-1;memcpy(out,bytes,sizeof(bytes)-1);*info=(el_net_http_info){200,sizeof(bytes)-5,4,1};return http_error;
}
static int run(unsigned long argc,char **argv){
    char *env[]={"X","ELARA_STDOUT=11","ELARA_STDERR=12",0};
    captured_size=dns_calls=http_calls=config_calls=exec_calls=system_calls=0;captured[0]=0;
    int status=setjmp(exec_result);return status?status-1:el_main(argc,argv,env);
}
el_i64 el_launch_call(el_u64 number,const el_launch *request){
    exec_calls++;
    require(number==18&&request&&request->argc==7&&request->envc==2&&!request->handles&&!request->handle_count,"bounded exec preserves task authority");
    require(request->path.size==13&&!memcmp(request->path.data,"/lib/net-http",13),"fixed HTTP worker path");
    char *args[8]={0},*environment[3]={0};
    for(unsigned i=0;i<7;i++){args[i]=(char *)request->argv[i].data;require(strlen(args[i])==request->argv[i].size,"exact worker argument length");}
    for(unsigned i=0;i<2;i++){environment[i]=(char *)request->env[i].data;require(strlen(environment[i])==request->env[i].size,"exact worker environment length");}
    require(!strcmp(args[6],"0"),"default curl stays HTTP1.0");
    int status=http_worker_el_main(7,args,environment);longjmp(exec_result,status+1);
}
el_net_result el_net_http11_get(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,const el_net_http11_limits *limits,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http11_report *report){
    (void)host;(void)path;(void)ip;(void)local;(void)deadline;(void)limits;(void)out;(void)cap;(void)used;(void)report;
    require(0,"legacy CLI cannot silently select HTTP1.1");return EL_NET_INVALID;
}
el_net_result el_net_http_get_ports(const char *host,const char *path,el_u64 ip,el_u64 first,el_u64 last,el_u64 deadline,unsigned version,const el_net_http11_limits *limits,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http_ports_report *report){
    (void)limits;require(first==54000&&last==EL_NET_HTTP_TCP_PORT_LAST&&version==0,"explicit bounded candidates preserve default protocol");
    *report=(el_net_http_ports_report){0};report->selection=EL_NET_HTTP_PORT_CONNECTED;
    return el_net_http_get(host,path,ip,first,deadline,out,cap,used,&report->transfer.info.response);
}
static void rootdot_name(char out[256],unsigned last,int root){
    unsigned at=0;for(unsigned label=0;label<4;label++){if(label)out[at++]='.';for(unsigned i=0;i<(label==3?last:63);i++)out[at++]=(char)('A'+label);}if(root)out[at++]='.';out[at]=0;
}
static void rootdot_parser(const char *host){
    el_net_arguments parsed;char url[512];int size=snprintf(url,sizeof(url),"http://%s/robots.txt",host);require(size>0&&(size_t)size<sizeof(url),"rootdot bounded URL fixture");
    char *get[]={"/bin/getent","hosts",(char *)host},*curl[]={"/bin/curl",url},*flags[]={"/bin/curl","-i","--http1.1",url},*reverse[]={"/bin/curl","--http1.1","-i",url};
    CASE(el_net_cli_arguments(3,get,&parsed)&&parsed.command==EL_NET_COMMAND_HOSTS&&!parsed.include_headers&&!parsed.http11&&!parsed.path&&!strcmp(parsed.host,host),"rootdot getent parser preserves exact raw spelling");
    CASE(el_net_cli_arguments(2,curl,&parsed)&&parsed.command==EL_NET_COMMAND_HTTP&&!parsed.include_headers&&!parsed.http11&&!strcmp(parsed.host,host)&&!strcmp(parsed.path,"/robots.txt"),"rootdot HTTP1.0 parser preserves exact raw spelling");
    CASE(el_net_cli_arguments(4,flags,&parsed)&&parsed.command==EL_NET_COMMAND_HTTP&&parsed.include_headers&&parsed.http11&&!strcmp(parsed.host,host)&&!strcmp(parsed.path,"/robots.txt"),"rootdot HTTP1.1 parser preserves flags and raw spelling");
    CASE(el_net_cli_arguments(4,reverse,&parsed)&&parsed.include_headers&&parsed.http11&&!strcmp(parsed.host,host),"rootdot reverse options preserve raw spelling");
}
static void rootdot_boundary_cases(void){
    char plain[256],absolute[256],absolute254[256],no_root254[256],raw255[256],double_root[256],label64[66];rootdot_name(plain,61,0);rootdot_name(absolute,60,1);rootdot_name(absolute254,61,1);rootdot_name(no_root254,62,0);rootdot_name(raw255,62,1);memcpy(double_root,absolute254,255);double_root[254]='.';double_root[255]=0;memset(label64,'a',64);label64[64]='.';label64[65]=0;
    require(strlen(plain)==253&&strlen(absolute)==253&&strlen(absolute254)==254&&strlen(no_root254)==254&&strlen(raw255)==255&&strlen(double_root)==255,"rootdot exact length fixtures");
    const char *valid[]={"www.baidu.com","WWW.BAIDU.COM.","LOCAL.ELARA.","bad.host.",plain,absolute,absolute254};
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    for(unsigned i=0;i<sizeof(valid)/sizeof(*valid);i++){
        const char *host=valid[i];rootdot_parser(host);rootdot_expected_host=host;
        char *get[]={"/bin/getent","hosts",(char *)host},url[512],expected[512];snprintf(url,sizeof(url),"http://%s/robots.txt",host);snprintf(expected,sizeof(expected),"1.2.3.4 %s\n",host);char *curl[]={"/bin/curl",url};
        CASE(run(3,get)==0&&config_calls==1&&dns_calls==1&&!http_calls&&!exec_calls&&!strcmp(captured,expected),"rootdot actual getent retains original host spelling");
        CASE(run(2,curl)==0&&config_calls==1&&dns_calls==1&&http_calls==1&&exec_calls==1&&!strcmp(captured,"body"),"rootdot actual fixed curl reaches the original worker");
        char *args[]={"/lib/net-http",(char *)host,"/robots.txt","16909060","8100","0","0"};
        captured_size=dns_calls=http_calls=config_calls=exec_calls=system_calls=0;captured[0]=0;
        CASE(http_worker_el_main(7,args,env)==0&&!config_calls&&!dns_calls&&http_calls==1&&!exec_calls&&!strcmp(captured,"body"),"rootdot direct actual worker accepts the same host");
    }
    const char *bad[]={"",".",".a","a..","a..b","a-.","bad-.good.","-a.","bad host","bad#host",label64,no_root254,raw255,double_root};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){
        char *get[]={"/bin/getent","hosts",(char *)bad[i]},url[512];snprintf(url,sizeof(url),"http://%s/robots.txt",bad[i]);char *curl[]={"/bin/curl",url};el_net_arguments parsed;
        CASE(!el_net_cli_arguments(3,get,&parsed),"rootdot invalid getent parser rejects malformed labels and normalized254");
        CASE(!el_net_cli_arguments(2,curl,&parsed),"rootdot invalid curl parser rejects malformed labels and normalized254");
        CASE(run(3,get)==2&&!config_calls&&!dns_calls&&!http_calls&&!exec_calls&&!system_calls,"rootdot invalid getent has no configuration or network effects");
        CASE(run(2,curl)==2&&!config_calls&&!dns_calls&&!http_calls&&!exec_calls&&!system_calls,"rootdot invalid curl has no configuration or network effects");
        CASE(!http_worker_target(bad[i],"/robots.txt"),"rootdot direct worker target rejects malformed labels and normalized254");
        char *args[]={"/lib/net-http",(char *)bad[i],"/robots.txt","16909060","8100","0","0"};captured_size=dns_calls=http_calls=config_calls=exec_calls=system_calls=0;captured[0]=0;
        CASE(http_worker_el_main(7,args,env)==2&&!captured_size&&!config_calls&&!dns_calls&&!http_calls&&!exec_calls&&!system_calls,"rootdot direct actual worker rejects before all effects");
    }
    struct {unsigned char before;char host[255];unsigned char after;} guarded;memset(&guarded,0xa5,sizeof(guarded));
    CASE(cli_hostname(absolute254,254,guarded.host)&&guarded.before==0xa5&&guarded.after==0xa5&&guarded.host[254]==0&&!strcmp(guarded.host,absolute254),"rootdot raw254 parser writes exact spelling and bounded NUL");
    CASE(!cli_hostname(no_root254,254,guarded.host),"rootdot direct parser rejects normalized254 without a root dot");
    CASE(!cli_hostname(double_root,255,guarded.host),"rootdot direct parser rejects raw255");rootdot_expected_host="www.baidu.com";
}
int main(void){
    char *get[]={"/bin/getent","hosts","www.baidu.com"};
    char *curl[]={"/bin/curl","http://www.baidu.com/robots.txt"};
    char *head[]={"curl","-i","http://www.baidu.com/robots.txt"};
    CASE(run(3,get)==0&&config_calls==1&&dns_calls==1&&!http_calls&&strcmp(captured,"1.2.3.4 www.baidu.com\n")==0,"getent actual formatting and NSS call");
    CASE(run(2,curl)==0&&dns_calls==1&&http_calls==1&&strcmp(captured,"body")==0,"curl body only");
    CASE(run(3,head)==0&&strstr(captured,"HTTP/1.0 200 OK\r\n")&&strstr(captured,"\r\n\r\nbody"),"curl header inclusion");
    const char *bad[]={"https://www.baidu.com/","http://user@www.baidu.com/","http://www.baidu.com:81/","http://www.baidu.com/#fragment","http://-bad/","http://bad-/","http://a..b/","http://www.baidu.com/\rInjected","http://www.baidu.com/?hello world","http://www.baidu.com?query"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){char *args[]={"curl",(char *)bad[i]};CASE(run(2,args)==2&&!config_calls&&!dns_calls&&!http_calls,"unsupported or unsafe URL emits no config or network request");}
    dns_error=EL_NET_TIMEOUT;CASE(run(2,curl)==28&&dns_calls==1&&!http_calls,"DNS timeout preserves stage and prevents HTTP");dns_error=EL_NET_NO_ADDRESS;CASE(run(3,get)==6&&!http_calls,"getent no-address failure");dns_error=EL_NET_OK;
    http_error=EL_NET_TOO_BIG;CASE(run(2,curl)==63&&http_calls==1&&!strstr(captured,"HTTP/1.0"),"partial response not printed as success");http_error=EL_NET_OK;
    short_write=1;CASE(run(2,curl)==23,"output short-write status");short_write=0;
    char long_host[256];memset(long_host,'a',sizeof(long_host));long_host[255]=0;char *long_args[]={"getent","hosts",long_host};CASE(run(3,long_args)==2&&!config_calls&&!dns_calls,"bounded hostname");
    char *missing[]={"ELARA_STDOUT=18446744073709551616",0};CASE(el_main(2,curl,missing)==1,"overflowing inherited handle is rejected");
    const el_net_result errors[]={EL_NET_PERMISSION,EL_NET_IO,EL_NET_UNSUPPORTED,EL_NET_INVALID,EL_NET_TIMEOUT,EL_NET_TOO_BIG};
    for(unsigned i=0;i<sizeof(errors)/sizeof(errors[0]);i++){config_error=errors[i];int code=errors[i]==EL_NET_TIMEOUT?28:errors[i]==EL_NET_TOO_BIG?63:1;
        CASE(run(2,curl)==code&&config_calls==1&&!dns_calls&&!http_calls,"config failure cannot resolve or start HTTP");}
    config_error=EL_NET_OK;dns_error=EL_NET_PERMISSION;CASE(run(2,curl)==1&&!http_calls,"NSS permission failure prevents HTTP");
    dns_error=EL_NET_UNSUPPORTED;CASE(run(2,curl)==1&&!http_calls,"NSS unsupported result is not a downgrade");dns_error=EL_NET_OK;
    rootdot_boundary_cases();
    printf("NET_CLI_NATIVE_OK cases=%u transport=modeled_only nss_config=1\n",cases);return 0;
}
