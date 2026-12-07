/* Exact private worker with a modeled SDK boundary; not Ring3/wire evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned cases,calls,protocol;static el_u64 tick=100;
static char printed[16384];static el_u64 printed_size;
#define REQUIRE(x) do{if(!(x)){fprintf(stderr,"HTTP_WORKER_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{cases++;REQUIRE(x);}while(0)
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    (void)a;(void)b;(void)c;REQUIRE(call==4||call==10);return call==4?(el_i64)tick:11;
}
el_i64 el_launch_call(el_u64 call,const el_launch *request){(void)call;(void)request;REQUIRE(0);return -13;}
el_i64 el_write_all(el_u64 fd,const void *bytes,el_u64 size){
    REQUIRE(fd==11||fd==12);REQUIRE(printed_size+size<sizeof(printed));
    memcpy(printed+printed_size,bytes,(size_t)size);printed_size+=size;printed[printed_size]=0;return (el_i64)size;
}
el_net_result el_net_nss_load(const el_net_dns_config *a,el_net_nss_config *b,unsigned char *c,el_u64 d,el_net_nss_report *e){
    (void)a;(void)b;(void)c;(void)d;(void)e;REQUIRE(0);return EL_NET_INVALID;
}
el_net_result el_net_nss_resolve_udp_only(const char *a,const el_net_nss_config *b,unsigned char *c,el_u64 d,el_u64 *e,el_net_nss_report *f){
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;REQUIRE(0);return EL_NET_INVALID;
}
static el_net_result response_stub(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http_info *info){
    calls++;REQUIRE(!strcmp(host,"www.baidu.com")&&!strcmp(path,"/robots.txt")&&ip==0x01020304&&local==54000&&deadline==8100&&cap==8192);
    const char bytes[]="HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    if(tick>=deadline)return EL_NET_TIMEOUT;memcpy(out,bytes,sizeof(bytes)-1);*used=sizeof(bytes)-1;*info=(el_net_http_info){200,sizeof(bytes)-5,4,1};return EL_NET_OK;
}
el_net_result el_net_http_get(const char *h,const char *p,el_u64 ip,el_u64 local,el_u64 deadline,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http_info *info){
    protocol=0;return response_stub(h,p,ip,local,deadline,out,cap,used,info);
}
el_net_result el_net_http11_get(const char *h,const char *p,el_u64 ip,el_u64 local,el_u64 deadline,const el_net_http11_limits *limits,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http11_report *r){
    REQUIRE(limits->body_bytes==4096&&limits->chunk_bytes==4096&&limits->chunks==128&&limits->metadata_bytes==4096);
    protocol=1;*r=(el_net_http11_report){0};return response_stub(h,p,ip,local,deadline,out,cap,used,&r->info.response);
}
el_net_result el_net_http_get_ports(const char *h,const char *p,el_u64 ip,el_u64 first,el_u64 last,el_u64 deadline,unsigned version,const el_net_http11_limits *limits,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http_ports_report *r){
    REQUIRE(first==54000&&last==EL_NET_HTTP_TCP_PORT_LAST&&version<=1);
    *r=(el_net_http_ports_report){0};r->selection=EL_NET_HTTP_PORT_CONNECTED;
    return version?el_net_http11_get(h,p,ip,first,deadline,limits,out,cap,used,&r->transfer):
        el_net_http_get(h,p,ip,first,deadline,out,cap,used,&r->transfer.info.response);
}
static int run(el_u64 argc,char **args,char **env){calls=printed_size=0;printed[0]=0;return http_worker_el_main(argc,args,env);}
int main(void){
    char *args[]={"/lib/net-http","www.baidu.com","/robots.txt","16909060","8100","0","0",0};
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    CASE(run(7,args,env)==0&&calls==1&&protocol==0&&!strcmp(printed,"body"));
    args[6]="1";CASE(run(7,args,env)==0&&calls==1&&protocol==1&&!strcmp(printed,"body"));
    args[5]="1";CASE(run(7,args,env)==0&&calls==1&&strstr(printed,"HTTP/1.0 200 OK\r\n"));args[5]="0";
    for(unsigned argc=0;argc<9;argc++)if(argc!=7)CASE(run(argc,args,env)==2&&!calls);
    CASE(run(7,0,env)==2&&!calls);
    for(unsigned i=0;i<7;i++){char *before=args[i];args[i]=0;CASE(run(7,args,env)==2&&!calls);args[i]=before;}
    const struct {unsigned at;const char *value;} invalid[]={
        {0,"/lib/net-http11"},{0,"net-http"},{1,""},{1,"-bad"},{1,"bad-"},{1,"a..b"},
        {1,"a\rhost"},{1,"www.baidu.com:80"},{2,""},{2,"robots"},{2,"/#bad"},{2,"/bad path"},
        {2,"/\rInjected"},{3,"0"},{3,"4294967296"},{3,"-1"},{3,"+1"},{3,"1x"},
        {3,"18446744073709551616"},{3,"000000000000000000000"},{4,"0"},{4,"8101"},
        {4,"18446744073709551615"},{4,"18446744073709551616"},{5,"2"},{5,""},{6,"2"},{6,"--http1.1"},{6,""}};
    for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){
        unsigned at=invalid[i].at;char *before=args[at];args[at]=(char *)invalid[i].value;
        CASE(run(7,args,env)==2&&!calls);args[at]=before;}
    const char *bad_env[]={"X=1","ELARA_STDOUT=0","ELARA_STDOUT=-1","ELARA_STDOUT=18446744073709551616","ELARA_STDERR=0","ELARA_STDERR=12x"};
    for(unsigned i=0;i<sizeof(bad_env)/sizeof(bad_env[0]);i++){char *bad[]={env[0],env[1],(char *)bad_env[i],0};CASE(run(7,args,bad)==2&&!calls);}
    CASE(run(7,args,0)==2&&!calls);char *missing[]={env[0],0};CASE(run(7,args,missing)==2&&!calls);
    char *dupout[]={env[0],env[1],env[0],0};CASE(run(7,args,dupout)==2&&!calls);
    char *duperr[]={env[0],env[1],env[1],0};CASE(run(7,args,duperr)==2&&!calls);
    char host[255];memset(host,'a',sizeof(host));host[254]=0;args[1]=host;CASE(run(7,args,env)==2&&!calls);
    host[64]=0;CASE(run(7,args,env)==2&&!calls);args[1]="www.baidu.com";
    char path[1026];memset(path,'a',sizeof(path));path[0]='/';path[1025]=0;args[2]=path;CASE(run(7,args,env)==2&&!calls);args[2]="/robots.txt";
    tick=8100;CASE(run(7,args,env)==28&&calls==1&&strstr(printed,"net: http error=7\n"));tick=100;
    printf("HTTP_WORKER_NATIVE_OK cases=%u transport=modeled_only\n",cases);return 0;
}
