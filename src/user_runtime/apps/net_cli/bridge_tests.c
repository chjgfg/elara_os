/* Production dispatcher/DHCP/result C; SDK lookup is modeled separately. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
static unsigned cases,checks,opens,reads,writes,closes,execs,loads,queries,http_calls,fixed_calls;
static unsigned denied,read_error,close_error,exec_again,short_output,late_close,late_load,late_query;
static unsigned result_again,http_again,result_attempts,http_attempts,sleep_error;
static el_i64 result_error,http_error;
static el_u64 tick,position,expected_deadline,last_write;
static const char *selection_text,*rootdot_host,*rootdot_path;
static unsigned rootdot_command,rootdot_headers,rootdot_http11;
static char captured[4096];static unsigned captured_size;
static el_net_result load_result,query_result;
static jmp_buf done;
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"CLI_BRIDGE_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{cases++;CHECK(x);}while(0)
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
void *el_memcpy(void *a,const void *b,el_u64 n){return memcpy(a,b,(size_t)n);}
el_i64 el_write_all(el_u64 handle,const void *p,el_u64 n){writes++;last_write=handle;CHECK(handle==11||handle==12);if(short_output)return n?(el_i64)n-1:0;CHECK(n<sizeof(captured)-captured_size);memcpy(captured+captured_size,p,(size_t)n);captured_size+=(unsigned)n;captured[captured_size]=0;return (el_i64)n;}
el_i64 el_open(const char *path,el_u64 n,el_u64 flags){opens++;CHECK(n==17&&!memcmp(path,"/etc/nss-dns.conf",17)&&flags==(EL_READ|EL_CLOEXEC));if(denied)return -13;return 20;}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==4)return (el_i64)tick;if(n==10)return 11;if(n==26){CHECK(a==tick+1);if(sleep_error)return -14;tick=a;return 0;}
    if(n==0){reads++;CHECK(a==20&&c&&c<=64);if(read_error)return -14;el_u64 size=strlen(selection_text)-position;if(size>c)size=c;if(size>7)size=7;memcpy((void *)b,selection_text+position,(size_t)size);position+=size;return (el_i64)size;}
    CHECK(n==8&&a==20);closes++;if(late_close)tick=expected_deadline;return close_error?-16:0;
}
el_net_result el_net_nss_selected_load_dhcp(const el_net_nss_selected_transport *t,el_net_nss_selected_config *config,unsigned char *p,el_u64 cap,el_net_nss_selected_report *report){
    loads++;CHECK(p&&cap==4096&&t->dns.deadline==expected_deadline&&t->dns.udp_port==53000&&t->dns.fallback==EL_NET_DNS_UDP_ONLY&&t->attempts==3&&t->retry_ticks==10);
    memset(config,0,sizeof(*config));memset(report,0,sizeof(*report));config->mode=EL_NET_NSS_DHCP;if(late_load)tick=expected_deadline;return load_result;
}
el_net_result el_net_nss_selected_resolve_dhcp_seeded(const char *host,const el_net_nss_selected_config *config,unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *report,el_u64 entropy){
    CHECK(entropy==0);
    queries++;if(rootdot_host)CHECK(config->mode==EL_NET_NSS_DHCP&&!strcmp(host,rootdot_host)&&p&&cap==4096&&report);
    else CHECK(config->mode==EL_NET_NSS_DHCP&&!strcmp(host,"www.baidu.com")&&p&&cap==4096&&report);*ip=0x01020304;if(late_query)tick=expected_deadline;return query_result;
}
el_i64 el_launch_call(el_u64 number,const el_launch *r){
    CHECK(number==18&&r&&!r->handles&&!r->handle_count);execs++;if(exec_again){exec_again--;return -EL_AGAIN;}
    if(!strcmp(r->path.data,"/lib/net-cli-result")){result_attempts++;if(result_again){result_again--;return -EL_AGAIN;}if(result_error)return result_error;}
    if(!strcmp(r->path.data,"/lib/net-http-dhcp")){http_attempts++;if(http_again){http_again--;return -EL_AGAIN;}if(http_error)return http_error;}
    char *args[9]={0},*settings[4]={0};CHECK(r->argc<=8&&r->envc<=3);
    for(unsigned i=0;i<r->argc;i++){args[i]=(char *)r->argv[i].data;CHECK(strlen(args[i])==r->argv[i].size);}
    for(unsigned i=0;i<r->envc;i++){settings[i]=(char *)r->env[i].data;CHECK(strlen(settings[i])==r->env[i].size);}
    CHECK(!strcmp(settings[0],"ELARA_STDOUT=11")&&!strcmp(settings[1],"ELARA_STDERR=12"));
    if(!strcmp(r->path.data,"/lib/net-cli-fixed")){fixed_calls++;CHECK(r->envc==3&&!strcmp(settings[2],"ELARA_NET_DEADLINE=8100")&&r->argc==3&&!strcmp(args[0],"/bin/getent"));longjmp(done,1);}
    if(!strcmp(r->path.data,"/lib/net-cli-dhcp")){CHECK(r->envc==2&&r->argc==8&&!strcmp(args[7],"8100"));if(rootdot_host)CHECK(!strcmp(args[1],rootdot_host)&&!strcmp(args[2],rootdot_path)&&args[3][0]==(char)('0'+rootdot_command)&&!args[3][1]&&args[4][0]==(char)('0'+rootdot_headers)&&!args[4][1]&&args[5][0]==(char)('0'+rootdot_http11)&&!args[5][1]);if(rootdot_host)CHECK(!strcmp(args[6],"0"));int status=dhcp_el_main(r->argc,args,settings);longjmp(done,status+1);}
    if(!strcmp(r->path.data,"/lib/net-cli-result")){CHECK(r->envc==2&&r->argc==8&&!strcmp(args[7],"8100"));if(rootdot_host)CHECK(!strcmp(args[1],rootdot_host)&&!strcmp(args[2],rootdot_path)&&args[3][0]==(char)('0'+rootdot_command)&&!args[3][1]&&args[4][0]==(char)('0'+rootdot_headers)&&!args[4][1]&&args[5][0]==(char)('0'+rootdot_http11)&&!args[5][1]);if(rootdot_host)CHECK(!strcmp(args[6],"16909060"));int status=result_el_main(r->argc,args,settings);longjmp(done,status+1);}
    if(rootdot_host)CHECK(!strcmp(r->path.data,"/lib/net-http-dhcp")&&r->envc==2&&r->argc==7&&!strcmp(args[0],"/lib/net-http-dhcp")&&!strcmp(args[1],rootdot_host)&&!strcmp(args[2],rootdot_path)&&!strcmp(args[3],"16909060")&&!strcmp(args[4],"8100")&&args[5][0]==(char)('0'+rootdot_headers)&&!args[5][1]&&args[6][0]==(char)('0'+rootdot_http11)&&!args[6][1]);
    else CHECK(!strcmp(r->path.data,"/lib/net-http-dhcp")&&r->envc==2&&r->argc==7&&!strcmp(args[0],"/lib/net-http-dhcp")&&!strcmp(args[1],"www.baidu.com")&&!strcmp(args[2],"/robots.txt")&&!strcmp(args[3],"16909060")&&!strcmp(args[4],"8100")&&!strcmp(args[5],"1")&&!strcmp(args[6],"1"));http_calls++;longjmp(done,1);
}
static void reset(void){
    rootdot_host=rootdot_path=0;rootdot_command=rootdot_headers=rootdot_http11=0;
    tick=100;expected_deadline=8100;selection_text="dhcp 1 0\n";position=last_write=0;captured_size=0;captured[0]=0;
    opens=reads=writes=closes=execs=loads=queries=http_calls=fixed_calls=0;denied=read_error=close_error=exec_again=short_output=late_close=late_load=late_query=0;load_result=query_result=EL_NET_OK;
    result_again=http_again=result_attempts=http_attempts=sleep_error=0;result_error=http_error=0;
}
static int public_run(unsigned argc,char **args,char **env){int status=setjmp(done);return status?status-1:dispatch_el_main(argc,args,env);}
static int run(unsigned argc,char **args){char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};return public_run(argc,args,env);}
static int helper(int result,char **args,char **env){int status=setjmp(done);return status?status-1:result?result_el_main(8,args,env):dhcp_el_main(8,args,env);}
static void rootdot_name(char out[256],unsigned last,int root){
    unsigned at=0;for(unsigned label=0;label<4;label++){if(label)out[at++]='.';for(unsigned i=0;i<(label==3?last:63);i++)out[at++]=(char)('A'+label);}if(root)out[at++]='.';out[at]=0;
}
static void rootdot_expect(const char *host,unsigned command,unsigned headers,unsigned http11){rootdot_host=host;rootdot_path=command?"/robots.txt":"/";rootdot_command=command;rootdot_headers=headers;rootdot_http11=http11;}
static void rootdot_bridge_cases(void){
    char plain[256],absolute[256],absolute254[256],no_root254[256],raw255[256],double_root[256],label64[66];rootdot_name(plain,61,0);rootdot_name(absolute,60,1);rootdot_name(absolute254,61,1);rootdot_name(no_root254,62,0);rootdot_name(raw255,62,1);memcpy(double_root,absolute254,255);double_root[254]='.';double_root[255]=0;
    memset(label64,'a',64);label64[64]='.';label64[65]=0;CHECK(strlen(plain)==253&&strlen(absolute)==253&&strlen(absolute254)==254&&strlen(no_root254)==254&&strlen(raw255)==255&&strlen(double_root)==255);
    const char *valid[]={"www.baidu.com","WWW.BAIDU.COM.","bad.host.",plain,absolute,absolute254};char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    for(unsigned i=0;i<sizeof(valid)/sizeof(*valid);i++){
        const char *host=valid[i];char expected[512],url[512];int count=snprintf(expected,sizeof(expected),"1.2.3.4 %s\n",host);CHECK(count>0&&(size_t)count<sizeof(expected));count=snprintf(url,sizeof(url),"http://%s/robots.txt",host);CHECK(count>0&&(size_t)count<sizeof(url));
        char *get[]={"/bin/getent","hosts",(char *)host},*curl[]={"/bin/curl","-i",url},*http11[]={"/bin/curl","--http1.1","-i",url};
        reset();rootdot_expect(host,0,0,0);CASE(run(3,get)==0&&loads==1&&queries==1&&!http_calls&&!fixed_calls&&opens==closes&&!strcmp(captured,expected));
        for(unsigned version=0;version<2;version++){reset();rootdot_expect(host,1,1,version);CASE(run(version?4:3,version?http11:curl)==0&&loads==1&&queries==1&&http_calls==1&&!fixed_calls&&http_attempts==1&&result_attempts==1&&tick==100);}
        char *private[]={"/lib/net-cli-dhcp",(char *)host,"/","0","0","0","0","8100"};
        reset();rootdot_expect(host,0,0,0);CASE(internal_target(private));CASE(helper(0,private,env)==0&&loads==1&&queries==1&&!http_calls&&!fixed_calls&&!strcmp(captured,expected));
        private[0]="/lib/net-cli-result";private[6]="16909060";reset();rootdot_expect(host,0,0,0);CASE(helper(1,private,env)==0&&!loads&&!queries&&!execs&&!strcmp(captured,expected));
        private[2]="/robots.txt";private[3]="1";private[4]="1";
        for(unsigned version=0;version<2;version++){private[5]=version?"1":"0";reset();rootdot_expect(host,1,1,version);CASE(helper(1,private,env)==0&&!loads&&!queries&&execs==1&&http_calls==1&&http_attempts==1&&tick==100);}
    }
    const char *bad[]={"",".",".a","a..","a..b","a-.","bad-.good.","-a.","bad host","bad#host",label64,no_root254,raw255,double_root};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){
        char *get[]={"/bin/getent","hosts",(char *)bad[i]},url[512];int count=snprintf(url,sizeof(url),"http://%s/robots.txt",bad[i]);CHECK(count>0&&(size_t)count<sizeof(url));char *curl[]={"/bin/curl","--http1.1","-i",url};
        for(unsigned fixed=0;fixed<2;fixed++)for(unsigned http=0;http<2;http++){reset();if(fixed)selection_text="fixed\n";CASE(run(http?4:3,http?curl:get)==2&&!opens&&!reads&&!closes&&!execs&&!loads&&!queries&&!http_calls&&!fixed_calls&&!http_attempts&&!result_attempts);}
        char *private[]={"/lib/net-cli-dhcp",(char *)bad[i],"/","0","0","0","0","8100"};reset();CASE(!internal_target(private));CASE(helper(0,private,env)==2&&!opens&&!reads&&!writes&&!closes&&!loads&&!queries&&!execs);
        private[0]="/lib/net-cli-result";private[6]="16909060";reset();CASE(helper(1,private,env)==2&&!opens&&!reads&&!writes&&!closes&&!loads&&!queries&&!execs);
    }
}
int main(void){
    char *hosts[]={"/bin/getent","hosts","www.baidu.com"},*curl[]={"/bin/curl","--http1.1","-i","http://www.baidu.com/robots.txt"};
    reset();CASE(run(3,hosts)==0&&loads==1&&queries==1&&!http_calls&&!fixed_calls&&opens==closes&&!strcmp(captured,"1.2.3.4 www.baidu.com\n"));
    reset();CASE(run(4,curl)==0&&loads==1&&queries==1&&http_calls==1&&!fixed_calls);
    reset();selection_text="fixed\r\n";CASE(run(3,hosts)==0&&fixed_calls==1&&!loads&&!queries);
    const char *bad[]={"","auto","fixed extra","dhcp","dhcp 0 0","dhcp 5 0","dhcp 1 2","dhcp 01 0","dhcp 1 00","fixed\nfixed","dhcp\n1 0","fixed #comment"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){reset();selection_text=bad[i];CASE(run(3,hosts)==1&&!execs&&!loads&&!queries&&opens==closes);}
    char edge[66];memset(edge,' ',65);memcpy(edge,"fixed",5);edge[64]=0;reset();selection_text=edge;CASE(run(3,hosts)==0&&fixed_calls==1);
    edge[64]=' ';edge[65]=0;reset();selection_text=edge;CASE(run(3,hosts)==1&&!execs&&!loads&&closes==1&&strstr(captured,"error=6"));
    reset();denied=1;CASE(run(3,hosts)==1&&!execs&&!closes&&strstr(captured,"error=10"));
    reset();read_error=1;CASE(run(3,hosts)==1&&!execs&&closes==1);
    reset();close_error=1;CASE(run(3,hosts)==1&&!execs&&closes==1);
    reset();late_close=1;CASE(run(3,hosts)==28&&!execs);
    reset();late_load=1;CASE(run(3,hosts)==28&&loads==1&&!queries&&strstr(captured,"net: dns error="));
    reset();late_query=1;CASE(run(4,curl)==28&&queries==1&&!http_calls&&strstr(captured,"net: dns error="));
    const el_net_result errors[]={EL_NET_PERMISSION,EL_NET_IO,EL_NET_INVALID,EL_NET_TIMEOUT,EL_NET_NO_ADDRESS,EL_NET_TOO_BIG,EL_NET_CANCELLED};
    for(unsigned i=0;i<sizeof(errors)/sizeof(*errors);i++){reset();query_result=errors[i];int expected=errors[i]==EL_NET_TIMEOUT?28:errors[i]==EL_NET_NO_ADDRESS?6:errors[i]==EL_NET_TOO_BIG?63:1;CASE(run(4,curl)==expected&&queries==1&&!http_calls&&!fixed_calls&&strstr(captured,"net: dns error="));}
    reset();exec_again=2;CASE(run(3,hosts)==0&&execs==4&&queries==1&&tick==102);
    reset();result_again=2;CASE(run(3,hosts)==0&&result_attempts==3&&queries==1&&tick==102);
    reset();http_again=2;CASE(run(4,curl)==0&&http_attempts==3&&queries==1&&tick==102);
    reset();query_result=EL_NET_PERMISSION;result_again=10000;CASE(run(4,curl)==1&&!result_attempts&&!http_attempts&&!fixed_calls&&!strcmp(captured,"net: dns error=10\n"));
    reset();result_error=-13;CASE(run(3,hosts)==1&&result_attempts==1&&!strcmp(captured,"net: exec error=10\n"));
    reset();result_error=-14;CASE(run(3,hosts)==1&&result_attempts==1&&!strcmp(captured,"net: exec error=8\n"));
    reset();http_error=-13;CASE(run(4,curl)==1&&http_attempts==1&&!strcmp(captured,"net: http error=10\n"));
    reset();http_error=-14;CASE(run(4,curl)==1&&http_attempts==1&&!strcmp(captured,"net: http error=8\n"));
    reset();result_again=10000;CASE(run(3,hosts)==28&&tick==8100&&result_attempts==8000&&!strcmp(captured,"net: exec error=7\n"));
    reset();http_again=10000;CASE(run(4,curl)==28&&tick==8100&&http_attempts==8000&&!strcmp(captured,"net: http error=7\n"));
    reset();http_again=1;sleep_error=1;CASE(run(4,curl)==1&&http_attempts==1&&!strcmp(captured,"net: http error=8\n"));
    char *private[]={"/lib/net-cli-dhcp","www.baidu.com","/","0","0","0","0","8100"};
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    reset();private[2]="/bad path";CASE(helper(0,private,env)==2&&loads==0&&queries==0&&execs==0);private[2]="/";
    const char *badhost[]={"","bad..host","-bad.host","bad-.host","bad.host..","bad host","bad#host"};
    for(unsigned i=0;i<sizeof(badhost)/sizeof(*badhost);i++){reset();private[1]=(char *)badhost[i];CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);}
    private[1]="www.baidu.com";const char *badpath[]={"","bad","/bad path","/bad#path","/bad\npath"};
    for(unsigned i=0;i<sizeof(badpath)/sizeof(*badpath);i++){reset();private[2]=(char *)badpath[i];CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);}
    private[2]="/";for(unsigned i=3;i<6;i++){reset();private[i]="2";CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);private[i]="0";}
    char hugehost[255],hugepath[1026];memset(hugehost,'a',254);hugehost[254]=0;memset(hugepath,'a',1025);hugepath[0]='/';hugepath[1025]=0;
    reset();private[1]=hugehost;CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);private[1]="www.baidu.com";
    reset();private[2]=hugepath;private[3]="1";CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);private[2]="/";private[3]="0";
    const char *badenv[]={"ELARA_STDERR=0","ELARA_STDERR=abc","ELARA_STDERR=18446744073709551616","ELARA_STDOUT=12","UNKNOWN=12"};
    for(unsigned i=0;i<sizeof(badenv)/sizeof(*badenv);i++){reset();env[1]=(char *)badenv[i];CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);}
    reset();env[1]=0;CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);env[1]="ELARA_STDERR=12";
    reset();private[7]="18446744073709551616";CASE(helper(0,private,env)==2&&!loads&&!queries&&!execs);private[7]="8100";
    const char *bad_stderr[]={"ELARA_STDERR=abc","ELARA_STDERR=0","ELARA_STDERR=","ELARA_STDERR=18446744073709551616"};
    for(unsigned i=0;i<sizeof(bad_stderr)/sizeof(*bad_stderr);i++){reset();selection_text="invalid";char *bad_env[]={"ELARA_STDOUT=11",(char *)bad_stderr[i],0};CASE(public_run(4,curl,bad_env)==2&&!opens&&!reads&&!writes&&!closes&&!execs&&!loads&&!queries&&!http_calls&&!fixed_calls&&!http_attempts&&!result_attempts);}
    reset();short_output=1;CASE(run(3,hosts)==23&&queries==1);
    reset();char *invalid[]={"/bin/curl","ftp://www.baidu.com/"};CASE(run(2,invalid)==2&&!opens&&!execs);
    reset();char *default_env[]={"ELARA_STDOUT=11",0};CASE(public_run(2,invalid,default_env)==2&&writes==1&&last_write==11&&!opens&&!reads&&!closes&&!execs&&!loads&&!queries&&!http_calls&&!fixed_calls&&strstr(captured,"usage:"));
    rootdot_bridge_cases();
    printf("NET_CLI_DHCP_BRIDGE_OK cases=%u checks=%u transport=modeled_only\n",cases,checks);return 0;
}
