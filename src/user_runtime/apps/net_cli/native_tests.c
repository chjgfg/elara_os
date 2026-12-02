/* Linked to the real command source; mocked SDK transport is not wire evidence. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static unsigned dns_calls,http_calls;
static int short_write;
static el_net_result dns_error,http_error;
static char captured[16384];
static unsigned captured_size;
static void require(int yes,const char *why){if(!yes){fprintf(stderr,"NET_CLI_NATIVE_FAIL %s\n",why);exit(1);}}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    (void)a;(void)b;(void)c;require(n==4,"command uses only clock outside SDK");return 100;
}
el_i64 el_write_all(el_u64 fd,const void *p,el_u64 size){
    require(fd==11||fd==12,"inherited output handles");
    if(short_write)return size?(el_i64)size-1:0;
    require(size<sizeof(captured)-captured_size,"bounded captured output");
    memcpy(captured+captured_size,p,(size_t)size);captured_size+=(unsigned)size;captured[captured_size]=0;return (el_i64)size;
}
el_net_result el_net_resolve(const char *host,el_u64 server,el_u64 local,el_u64 deadline,el_u64 *ip){
    dns_calls++;require(strcmp(host,"www.baidu.com")==0,"exact user DNS host");
    require(server==0x0a000203&&local==53000&&deadline==8100,"original DNS endpoint and absolute deadline");
    *ip=0x01020304;return dns_error;
}
el_net_result el_net_http_get(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,unsigned char *out,el_u64 cap,el_u64 *used,el_net_http_info *info){
    const char bytes[]="HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    http_calls++;require(strcmp(host,"www.baidu.com")==0&&strcmp(path,"/robots.txt")==0,"actual user host/path");
    require(ip==0x01020304&&local==54000&&deadline==8100&&cap==8192,"DNS-derived peer, original limits, shared deadline");
    *used=sizeof(bytes)-1;memcpy(out,bytes,sizeof(bytes)-1);*info=(el_net_http_info){200,sizeof(bytes)-5,4,1};return http_error;
}
static int run(unsigned long argc,char **argv){
    char *env[]={"X","ELARA_STDOUT=11","ELARA_STDERR=12",0};
    captured_size=dns_calls=http_calls=0;captured[0]=0;return el_main(argc,argv,env);
}
int main(void){
    char *get[]={"/bin/getent","hosts","www.baidu.com"};
    char *curl[]={"/bin/curl","http://www.baidu.com/robots.txt"};
    char *head[]={"curl","-i","http://www.baidu.com/robots.txt"};
    require(run(3,get)==0&&dns_calls==1&&!http_calls&&strcmp(captured,"1.2.3.4 www.baidu.com\n")==0,"getent actual formatting and SDK call");
    require(run(2,curl)==0&&dns_calls==1&&http_calls==1&&strcmp(captured,"body")==0,"curl body only");
    require(run(3,head)==0&&strstr(captured,"HTTP/1.0 200 OK\r\n")&&strstr(captured,"\r\n\r\nbody"),"curl header inclusion");
    const char *bad[]={"https://www.baidu.com/","http://user@www.baidu.com/","http://www.baidu.com:81/","http://www.baidu.com/#fragment","http://-bad/","http://bad-/","http://a..b/","http://www.baidu.com/\rInjected","http://www.baidu.com/?hello world","http://www.baidu.com?query"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){char *args[]={"curl",(char *)bad[i]};require(run(2,args)==2&&!dns_calls&&!http_calls,"unsupported or unsafe URL emits no network request");}
    dns_error=EL_NET_TIMEOUT;require(run(2,curl)==28&&dns_calls==1&&!http_calls,"DNS timeout preserves stage and prevents HTTP");dns_error=EL_NET_NO_ADDRESS;require(run(3,get)==6&&!http_calls,"getent no-address failure");dns_error=EL_NET_OK;
    http_error=EL_NET_TOO_BIG;require(run(2,curl)==63&&http_calls==1&&!strstr(captured,"HTTP/1.0"),"partial response not printed as success");http_error=EL_NET_OK;
    short_write=1;require(run(2,curl)==23,"output short-write status");short_write=0;
    char long_host[256];memset(long_host,'a',sizeof(long_host));long_host[255]=0;char *long_args[]={"getent","hosts",long_host};require(run(3,long_args)==2&&!dns_calls,"bounded hostname");
    char *missing[]={"ELARA_STDOUT=18446744073709551616",0};require(el_main(2,curl,missing)==1,"overflowing inherited handle is rejected");
    puts("NET_CLI_NATIVE_OK cases=19 transport=modeled_only");return 0;
}
