/* Real command, fixed VFS NSS, DNS and HTTP over modeled syscalls only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stddef.h>
_Static_assert(sizeof(((el_net_nss_host *)0)->name)==255,"raw254 NSS name and NUL need 255 bytes");
_Static_assert(offsetof(el_net_nss_host,ipv4)==256&&sizeof(el_net_nss_host)==264,"hostname capacity preserves x64 NSS host ABI");
static jmp_buf exec_result;
static unsigned execs,exec_failure,exec_again,exec_sleeps,exec_deadline_sleep,exec_waiting;
static int exec_sleep_error;
#define MUST(x) do{if(!(x)){fprintf(stderr,"CLI_NSS_MODEL %s line=%d\n",#x,__LINE__);exit(2);}}while(0)
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"CLI_NSS_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{cases++;CHECK(x);}while(0)
enum {NORMAL,NX,DNS_DENY,DNS_LATE,TRUNCATED,BAD_DNS,HTTP_DENY,HTTP_LATE,CONFIG_LATE};
static const char *texts[3],*expected_host,*rootdot_http_host;
static unsigned char rootdot_query[272];static el_u64 rootdot_query_size;
static el_u64 positions[3],tick,expected_server,expected_ip,dns_size,http_at;
static unsigned mode,cases,checks,opened,closed_files,reads,deny_file,missing_file;
static unsigned udp_opens,dns_sends,dns_closed,tcp_opens,tcp_dns_opens,http_sends,http_closed;
static unsigned read_error,close_error,write_failure,short_output;
static unsigned char dns_reply[512],request[1536];static el_u64 request_size;
static char captured[16384];static el_u64 captured_size;
#ifdef EL_NET_CLI_HTTP11_TESTS
static const char http_reply[]="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n";
#else
static const char http_reply[]="HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nbody";
#endif
static unsigned be16(const unsigned char *p){return ((unsigned)p[0]<<8)|p[1];}
static void reset(unsigned which){
    execs=exec_failure=exec_again=exec_sleeps=exec_deadline_sleep=exec_waiting=0;exec_sleep_error=0;
    mode=which;tick=100;expected_server=0x0a090002;expected_ip=0x01020304;
    expected_host=rootdot_http_host="www.baidu.com";positions[0]=positions[1]=positions[2]=0;
    opened=closed_files=reads=deny_file=missing_file=udp_opens=dns_sends=dns_closed=0;
    tcp_opens=tcp_dns_opens=http_sends=http_closed=read_error=close_error=write_failure=short_output=0;
    rootdot_query_size=dns_size=http_at=request_size=captured_size=0;captured[0]=0;
    texts[0]="hosts: files dns\n";texts[1]="203.0.113.9 Local.Elara local-alias\n";
    texts[2]="nameserver 10.9.0.2\n";
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==18){
        const el_launch *launch=(const el_launch *)a;
        MUST(b==sizeof(*launch)&&!c&&launch->path.size==13&&!memcmp(launch->path.data,"/lib/net-http",13)
            &&launch->argc==7&&launch->envc==2&&!launch->handle_count&&!launch->handles&&dns_closed==udp_opens&&!tcp_opens);
        execs++;if(exec_failure)return -13;if(exec_again){exec_again--;exec_waiting=1;return -EL_AGAIN;}char *args[8]={0},*environment[3]={0};
        for(unsigned i=0;i<7;i++){args[i]=(char *)launch->argv[i].data;MUST(strlen(args[i])==launch->argv[i].size);}
        for(unsigned i=0;i<2;i++){environment[i]=(char *)launch->env[i].data;MUST(strlen(environment[i])==launch->env[i].size);}
        CHECK(!strcmp(args[1],rootdot_http_host));
        MUST(!strcmp(args[4],"8100"));
#ifdef EL_NET_CLI_HTTP11_TESTS
        MUST(!strcmp(args[6],"1"));
#else
        MUST(!strcmp(args[6],"0"));
#endif
        int code=http_worker_el_main(7,args,environment);longjmp(exec_result,code+1);
    }
    if(call==4)return (el_i64)tick;if(call==10)return 11;
    if(call==26){CHECK(a==tick+1);if(exec_waiting){exec_waiting=0;exec_sleeps++;if(exec_sleep_error)return exec_sleep_error;tick=exec_deadline_sleep?8100:a;}else tick=a;return 0;}
    if(call==23){CHECK(a==11||a==12);if(write_failure)return -14;
        if(short_output){if(c>1)c--;else return 0;}
        MUST(c<sizeof(captured)-captured_size);memcpy(captured+captured_size,(void *)b,(size_t)c);
        captured_size+=c;captured[captured_size]=0;return (el_i64)c;}
    if(call==48){el_namespace_request *r=(el_namespace_request *)a;
        if(r->path.size==13&&!memcmp(r->path.data,"/lib/net-http",13))
            MUST(b==sizeof(*r)&&!c&&r->operation==8&&r->path.size<r->capacity);
        else CHECK(b==sizeof(*r)&&!c&&r->operation==8&&r->path.size<r->capacity);
        memcpy(r->out,r->path.data,(size_t)r->path.size);return (el_i64)r->path.size;}
    if(call==11){CHECK(c==(EL_READ|EL_CLOEXEC));
        const char *names[]={"/etc/nsswitch.conf","/etc/hosts","/etc/resolv.conf"};unsigned file=0;
        while(file<3&&(strlen(names[file])!=b||memcmp((void *)a,names[file],(size_t)b)))file++;
        CHECK(file<3);if(deny_file==file+1)return -13;if(missing_file==file+1)return -2;opened++;return 20+file;}
    if(call==0){CHECK(c<=256&&a>=20&&a<=22);unsigned file=(unsigned)a-20;reads++;
        if(read_error)return -14;if(reads%3==1)return -EL_AGAIN;
        el_u64 size=strlen(texts[file])-positions[file];if(size>c)size=c;if(size>7)size=7;
        memcpy((void *)b,texts[file]+positions[file],(size_t)size);positions[file]+=size;return (el_i64)size;}
    if(call==8){if(a>=20&&a<=22){closed_files++;if(mode==CONFIG_LATE&&a==22)tick=8100;return close_error?-16:0;}
        CHECK(a==7||a==8);if(a==7)dns_closed++;else http_closed++;return 0;}
    MUST(call==49&&c==64);const el_u64 *r=(const el_u64 *)b;CHECK(!r[6]&&!r[7]);
    if(a==12){CHECK(r[0]==1&&r[1]==(54000UL|((el_u64)EL_NET_HTTP_TCP_PORT_LAST<<16))&&r[2]==expected_ip&&r[3]==80&&r[4]==3&&r[5]==1);tcp_opens++;
        if(mode==HTTP_LATE)tick=8100;return mode==HTTP_DENY?-13:8;}
    if(a==0){CHECK(r[4]==(EL_READ|EL_WRITE)&&r[5]==1);
        if(r[0]==1){
#ifdef EL_NET_CLI_UDP_ONLY_TESTS
            /* The direct configured resolver API does not load VFS files. */
            CHECK(r[1]==53000&&r[2]==expected_server&&r[3]==53);
#else
            CHECK(r[1]==53000&&r[2]==expected_server&&r[3]==53&&opened==3);
#endif
            udp_opens++;return mode==DNS_DENY?-13:7;}
        CHECK(r[0]==2);if(r[3]==53){tcp_dns_opens++;return -13;}
        CHECK(r[1]==54000&&r[2]==expected_ip&&r[3]==80);tcp_opens++;
        if(mode==HTTP_LATE)tick=8100;return mode==HTTP_DENY?-13:8;}
    if(a==3||a==5){MUST(r[0]==8&&!r[1]&&!r[2]&&!r[3]&&!r[4]&&!r[5]&&!http_closed);return a==3?0:EL_TCP_FIN_ACKNOWLEDGED;}
    CHECK(!r[3]&&!r[4]&&!r[5]&&r[2]>0&&r[2]<=EL_NET_TRANSFER_BYTES);
    unsigned char *p=(unsigned char *)r[1];el_u64 size=r[2];
    if(r[0]==7){CHECK(!dns_closed);
        if(a==1){dns_sends++;MUST(size<=sizeof(rootdot_query));memcpy(rootdot_query,p,(size_t)size);rootdot_query_size=size;unsigned char question[272];el_u64 used;
            MUST(el_net_dns_query(expected_host,111,question,sizeof(question),&used)==EL_NET_OK);
            CHECK(be16(p+10)==0&&size==used&&!memcmp(question,p,(size_t)used));
            memcpy(dns_reply,p,(size_t)size);dns_reply[2]=(unsigned char)(mode==TRUNCATED?0x83:0x81);
            dns_reply[3]=(unsigned char)(mode==NX?0x83:0x80);dns_size=size;
            if(mode!=NX&&mode!=TRUNCATED){const unsigned char rec[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,1,2,3,4};
                dns_reply[7]=1;memcpy(dns_reply+dns_size,rec,sizeof(rec));dns_size+=sizeof(rec);}
            if(mode==BAD_DNS)dns_reply[dns_size-5]=3;return (el_i64)size;}
        CHECK(a==2&&size==512);MUST(dns_size<=size);memcpy(p,dns_reply,(size_t)dns_size);
        if(mode==DNS_LATE)tick=8100;return (el_i64)dns_size;}
    CHECK(r[0]==8&&!http_closed);
    if(a==1){http_sends++;if(http_sends%3==1)return -EL_AGAIN;if(size>5)size=5;
        MUST(request_size+size<sizeof(request));memcpy(request+request_size,p,(size_t)size);request_size+=size;return (el_i64)size;}
    CHECK(a==2);request[request_size]=0;
#ifdef EL_NET_CLI_HTTP11_TESTS
    CHECK(strstr((char *)request,"GET /robots.txt HTTP/1.1\r\n")==(char *)request&&strstr((char *)request,rootdot_http_host));
#else
    CHECK(!strncmp((char *)request,"GET /robots.txt HTTP/1.0\r\n",26)&&strstr((char *)request,rootdot_http_host));
#endif
    char rootdot_expected[1536];
#ifdef EL_NET_CLI_HTTP11_TESTS
    const char *rootdot_version="1.1";
#else
    const char *rootdot_version="1.0";
#endif
    int rootdot_size=snprintf(rootdot_expected,sizeof(rootdot_expected),"GET /robots.txt HTTP/%s\r\nHost: %s\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n",rootdot_version,rootdot_http_host);
    MUST(rootdot_size>0&&(size_t)rootdot_size<sizeof(rootdot_expected));
    CHECK(request_size==(el_u64)rootdot_size&&!memcmp(request,rootdot_expected,(size_t)rootdot_size));
    if(size>11)size=11;if(size>sizeof(http_reply)-1-http_at)size=sizeof(http_reply)-1-http_at;
    memcpy(p,http_reply+http_at,(size_t)size);http_at+=size;return (el_i64)size;
}
static int run(int curl,int headers,const char *host){
    rootdot_http_host=host;
    char url[512];int count=snprintf(url,sizeof(url),"http://%s/robots.txt",host);MUST(count>0&&(size_t)count<sizeof(url));
    char *get[]={"/bin/getent","hosts",(char *)host};char *http[]={"/bin/curl",url};
    char *with_headers[]={"/bin/curl","-i",url};
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    int code=setjmp(exec_result);return code?code-1:el_main(curl?(headers?3:2):3,curl?(headers?with_headers:http):get,env);
}
#ifndef EL_NET_CLI_UDP_ONLY_TESTS
/* This oracle encodes declared ASCII fixtures independently of the SDK. */
static el_u64 rootdot_question(const char *canonical,unsigned char out[272]){
    memset(out,0,12);out[1]=111;out[2]=1;out[5]=1;el_u64 at=12;
    for(const char *part=canonical;*part;){
        const char *end=part;while(*end&&*end!='.')end++;size_t size=(size_t)(end-part);MUST(size&&size<=63&&at+size+6<=272);out[at++]=(unsigned char)size;
        for(size_t i=0;i<size;i++){MUST((part[i]>='a'&&part[i]<='z')||(part[i]>='0'&&part[i]<='9')||part[i]=='-');out[at++]=(unsigned char)part[i];}part=*end?end+1:end;
    }
    out[at++]=0;out[at++]=0;out[at++]=1;out[at++]=0;out[at++]=1;return at;
}
static void rootdot_check_query(const char *canonical){
    unsigned char expected[272];el_u64 size=rootdot_question(canonical,expected);
    CASE(rootdot_query_size==size&&!memcmp(rootdot_query,expected,(size_t)size));
}
static void rootdot_long(char raw[256],char canonical[256],unsigned last,int root){
    unsigned at=0;for(unsigned label=0;label<4;label++){if(label)raw[at]=canonical[at]='.',at++;for(unsigned i=0;i<(label==3?last:63);i++){raw[at]=(char)('A'+label);canonical[at++]=(char)('a'+label);}}canonical[at]=0;if(root)raw[at++]='.';raw[at]=0;
}
static int rootdot_run(int curl,int headers,const char *host){
    rootdot_http_host=host;char url[512];int size=snprintf(url,sizeof(url),"http://%s/robots.txt",host);MUST(size>0&&(size_t)size<sizeof(url));
    char *get[]={"/bin/getent","hosts",(char *)host};
#ifdef EL_NET_CLI_HTTP11_TESTS
    char *http[]={"/bin/curl","--http1.1",url},*with_headers[]={"/bin/curl","-i","--http1.1",url};el_u64 count=headers?4:3;
#else
    char *http[]={"/bin/curl",url},*with_headers[]={"/bin/curl","-i",url};el_u64 count=headers?3:2;
#endif
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};int code=setjmp(exec_result);return code?code-1:el_main(curl?count:3,curl?(headers?with_headers:http):get,env);
}
static void rootdot_sdk_cases(const char *raw254,const char *canonical,const char *no_root254,const char *raw255,const char *double_root,const char *label64){
    struct {unsigned char before;unsigned char bytes[1536];unsigned char after;} guarded,saved;
    const char *valid[]={"WWW.BAIDU.COM.",raw254};const char *bad[]={no_root254,raw255,double_root,"",".",".a","a..","a..b","a-","a-.","bad-.good.","-a.",label64};
    for(unsigned version=0;version<2;version++){
        for(unsigned i=0;i<sizeof(valid)/sizeof(*valid);i++){
            memset(&guarded,0xa5,sizeof(guarded));el_u64 used=0xfeed;char expected[1536];int size=snprintf(expected,sizeof(expected),"GET /robots.txt HTTP/1.%u\r\nHost: %s\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n",version,valid[i]);MUST(size>0&&(size_t)size<sizeof(expected));
            reset(NORMAL);el_net_result result=version?el_net_http11_request(valid[i],"/robots.txt",guarded.bytes,sizeof(guarded.bytes),&used):el_net_http_request(valid[i],"/robots.txt",guarded.bytes,sizeof(guarded.bytes),&used);
            CASE(result==EL_NET_OK&&used==(el_u64)size&&!memcmp(guarded.bytes,expected,(size_t)size)&&guarded.before==0xa5&&guarded.after==0xa5&&guarded.bytes[used]==0xa5&&!opened&&!udp_opens&&!tcp_opens&&!execs);
        }
        for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){
            memset(&guarded,0xa5,sizeof(guarded));saved=guarded;el_u64 used=0xfeed;reset(NORMAL);
            el_net_result result=version?el_net_http11_request(bad[i],"/robots.txt",guarded.bytes,sizeof(guarded.bytes),&used):el_net_http_request(bad[i],"/robots.txt",guarded.bytes,sizeof(guarded.bytes),&used);
            CASE(result==EL_NET_INVALID&&used==0xfeed&&!memcmp(&guarded,&saved,sizeof(guarded))&&!opened&&!udp_opens&&!tcp_opens&&!execs);
        }
    }
    struct {unsigned char before[8];el_net_nss_config value;unsigned char after[8];} config;memset(&config,0xa5,sizeof(config));
    char hosts[512];int size=snprintf(hosts,sizeof(hosts),"1.2.3.4 %s\n",raw254);MUST(size>0&&(size_t)size<sizeof(hosts));reset(NORMAL);texts[0]="hosts: files\n";texts[1]=hosts;
    el_net_dns_config input={0,53000,0,8100,111,EL_NET_DNS_UDP_ONLY};el_net_nss_report report;unsigned char scratch[8192];el_u64 ip=0;
    CASE(el_net_nss_load(&input,&config.value,scratch,4096,&report)==EL_NET_OK&&config.value.names==1&&!strcmp(config.value.hosts[0].name,canonical)&&config.value.hosts[0].name[253]==0&&config.value.hosts[0].name[254]==0&&config.value.hosts[0].ipv4==0x01020304&&config.before[0]==0xa5&&config.before[7]==0xa5&&config.after[0]==0xa5&&config.after[7]==0xa5);
    reset(NORMAL);CASE(el_net_nss_resolve_udp_only(raw254,&config.value,scratch,sizeof(scratch),&ip,&report)==EL_NET_OK&&ip==0x01020304&&report.source==EL_NET_NSS_FILES&&!opened&&!reads&&!udp_opens&&!tcp_opens&&!execs);
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){
        reset(NORMAL);ip=0xfeed;CASE(el_net_nss_resolve_udp_only(bad[i],&config.value,scratch,sizeof(scratch),&ip,&report)==EL_NET_INVALID&&ip==0xfeed&&!opened&&!reads&&!udp_opens&&!dns_sends&&!tcp_opens&&!execs);
    }
}
static void rootdot_chain_cases(void){
    reset(NORMAL);texts[0]="hosts: files\n";CASE(rootdot_run(0,0,"LOCAL.ELARA.")==0&&opened==2&&closed_files==2&&!udp_opens&&!tcp_opens&&!execs&&!strcmp(captured,"203.0.113.9 LOCAL.ELARA.\n"));
    reset(NORMAL);expected_ip=0xcb007109;CASE(rootdot_run(1,0,"LOCAL.ELARA.")==0&&!udp_opens&&tcp_opens==1&&http_closed==1&&!strcmp(captured,"body"));
    char plain[256],plain_key[256],absolute[256],absolute_key[256],absolute254[256],key254[256],no_root254[256],raw255[256],unused_key[256],double_root[256],label64[66];
    rootdot_long(plain,plain_key,61,0);rootdot_long(absolute,absolute_key,60,1);rootdot_long(absolute254,key254,61,1);rootdot_long(no_root254,unused_key,62,0);rootdot_long(raw255,unused_key,62,1);memcpy(double_root,absolute254,255);double_root[254]='.';double_root[255]=0;
    memset(label64,'a',64);label64[64]='.';label64[65]=0;MUST(strlen(plain)==253&&strlen(absolute)==253&&strlen(absolute254)==254&&strlen(no_root254)==254&&strlen(raw255)==255&&strlen(double_root)==255);
    const char *raw[]={"WWW.BAIDU.COM.",plain,absolute,absolute254},*canonical[]={"www.baidu.com",plain_key,absolute_key,key254};
    rootdot_sdk_cases(absolute254,key254,no_root254,raw255,double_root,label64);
    for(unsigned i=0;i<sizeof(raw)/sizeof(*raw);i++){
        unsigned char expected[272],encoded[272];el_u64 size=rootdot_question(canonical[i],expected),used=0;
        CASE(el_net_dns_query(raw[i],111,encoded,sizeof(encoded),&used)==EL_NET_OK&&used==size&&!memcmp(encoded,expected,(size_t)size));
        CASE(i!=3||(size==271&&used==271&&expected[12]==63&&expected[76]==63&&expected[140]==63&&expected[204]==61&&expected[266]==0));
        char output[512];int count=snprintf(output,sizeof(output),"1.2.3.4 %s\n",raw[i]);MUST(count>0&&(size_t)count<sizeof(output));
        reset(NORMAL);expected_host=canonical[i];CASE(rootdot_run(0,0,raw[i])==0&&opened==3&&closed_files==3&&udp_opens==1&&dns_sends==1&&dns_closed==1&&!tcp_opens&&!execs&&!strcmp(captured,output));rootdot_check_query(canonical[i]);
        reset(NORMAL);expected_host=canonical[i];CASE(rootdot_run(1,0,raw[i])==0&&udp_opens==1&&dns_closed==1&&tcp_opens==1&&http_closed==1&&execs==1&&!strcmp(captured,"body"));rootdot_check_query(canonical[i]);
        reset(NORMAL);expected_host=canonical[i];CASE(rootdot_run(1,1,raw[i])==0&&udp_opens==1&&dns_closed==1&&tcp_opens==1&&http_closed==1&&execs==1&&strstr(captured,"\r\n\r\nbody")&&!strstr(captured,"2\r\nbo"));rootdot_check_query(canonical[i]);
    }
    const char *bad[]={"",".",".a","a..","a..b","a-.","bad-.good.",label64,no_root254,raw255,double_root};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++)for(int curl=0;curl<2;curl++){
        reset(NORMAL);CASE(rootdot_run(curl,0,bad[i])==2&&!opened&&!closed_files&&!reads&&!udp_opens&&!dns_sends&&!dns_closed&&!tcp_opens&&!tcp_dns_opens&&!http_sends&&!http_closed&&!execs);
    }
}
#endif
#ifdef EL_NET_CLI_HTTP11_TESTS
static int run_http11(el_u64 count,char **args,char **env){
    int code=setjmp(exec_result);return code?code-1:el_main(count,args,env);
}
#define el_main run_http11
#endif
int main(void){
#ifdef EL_NET_CLI_HTTP11_TESTS
    (void)run;char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    char *http[]={"/bin/curl","--http1.1","http://www.baidu.com/robots.txt"};
    char *headers[]={"/bin/curl","--http1.1","-i","http://www.baidu.com/robots.txt"};
    char *reverse[]={"/bin/curl","-i","--http1.1","http://www.baidu.com/robots.txt"};
    reset(NORMAL);CASE(el_main(3,http,env)==0&&execs==1&&opened==3&&closed_files==3&&udp_opens==1&&dns_closed==1&&tcp_opens==1&&http_closed==1&&!strcmp(captured,"body"));
    reset(NORMAL);CASE(el_main(4,headers,env)==0&&strstr(captured,"Transfer-Encoding: chunked\r\n")&&strstr(captured,"\r\n\r\nbody")&&!strstr(captured,"2\r\nbo"));
    reset(NORMAL);CASE(el_main(4,reverse,env)==0&&strstr(captured,"\r\n\r\nbody"));
    for(unsigned file=1;file<=3;file++){reset(NORMAL);deny_file=file;CASE(el_main(3,http,env)==1&&!udp_opens&&!tcp_opens);}
    reset(DNS_DENY);CASE(el_main(3,http,env)==1&&udp_opens==1&&!tcp_opens);
    reset(DNS_LATE);CASE(el_main(3,http,env)==28&&!tcp_opens);
    reset(HTTP_DENY);CASE(el_main(3,http,env)==1&&tcp_opens==1&&!http_sends);
    reset(HTTP_LATE);CASE(el_main(3,http,env)==28&&http_closed==1&&!http_sends);
    reset(CONFIG_LATE);CASE(el_main(3,http,env)==28&&!udp_opens&&!tcp_opens);
    reset(NORMAL);write_failure=1;CASE(el_main(3,http,env)==23&&http_closed==1);
    reset(NORMAL);char *duplicate[]={"curl","--http1.1","--http1.1","http://www.baidu.com/robots.txt"};
    CASE(el_main(4,duplicate,env)==2&&!opened&&!udp_opens&&!tcp_opens);
    reset(NORMAL);char *tls[]={"curl","--http1.1","ftp://www.baidu.com/robots.txt"};
    CASE(el_main(3,tls,env)==2&&!opened&&!udp_opens&&!tcp_opens);
    reset(NORMAL);exec_failure=1;CASE(el_main(3,http,env)==1&&execs==1&&dns_closed==1&&!tcp_opens&&strstr(captured,"net: http error=10\n"));
    reset(NORMAL);exec_again=2;CASE(el_main(3,http,env)==0&&execs==3&&exec_sleeps==2&&tcp_opens==1&&!strcmp(captured,"body"));
    reset(NORMAL);exec_again=2;exec_deadline_sleep=1;CASE(el_main(3,http,env)==28&&execs==1&&!tcp_opens);
    reset(NORMAL);exec_again=2;exec_sleep_error=-EL_INTR;CASE(el_main(3,http,env)==1&&execs==1&&exec_sleeps==1&&!tcp_opens);
    rootdot_chain_cases();
    printf("HTTP11_CLI_NSS_OK cases=%u checks=%u transport=modeled_only\n",cases,checks);return 0;
#elif defined(EL_NET_CLI_UDP_ONLY_TESTS)
    (void)run;reset(NORMAL);
    el_net_dns_config input={0,53000,0,8100,111,EL_NET_DNS_UDP_ONLY};
    el_net_nss_config config;el_net_nss_report report;el_net_dns_report direct;
    unsigned char scratch[8192];el_u64 ip=0;
    CASE(el_net_nss_load(&input,&config,scratch,4096,&report)==EL_NET_OK);
    config.dns.fallback=EL_NET_DNS_TCP_ON_TC;config.dns.tcp_port=54001;
    CASE(el_net_nss_resolve_udp_only("local.elara",&config,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_INVALID&&!udp_opens&&!tcp_opens&&!tcp_dns_opens&&report.source==EL_NET_NSS_NONE);
    CASE(el_net_nss_resolve_udp_only("203.0.113.10",&config,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_INVALID&&!udp_opens&&!tcp_opens&&!tcp_dns_opens);
    CASE(el_net_nss_resolve_udp_only("www.baidu.com",&config,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_INVALID&&!udp_opens&&!tcp_opens&&!tcp_dns_opens);
    CASE(el_net_resolve_udp_only_config("www.baidu.com",&config.dns,scratch,sizeof(scratch),&ip,&direct)
        ==EL_NET_INVALID&&!udp_opens&&!tcp_dns_opens&&direct.transport==EL_NET_DNS_NONE);
    CASE(el_net_resolve_udp_only_config("www.baidu.com",0,scratch,sizeof(scratch),&ip,&direct)
        ==EL_NET_INVALID&&!udp_opens);
    CASE(el_net_resolve_udp_only_config("www.baidu.com",&config.dns,scratch,sizeof(scratch),&ip,0)
        ==EL_NET_INVALID&&!udp_opens);
    CASE(el_net_nss_resolve_udp_only("local.elara",0,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_INVALID&&!udp_opens);
    CASE(el_net_nss_resolve_udp_only("local.elara",&config,scratch,sizeof(scratch),&ip,0)
        ==EL_NET_INVALID&&!udp_opens);
    config.dns.fallback=EL_NET_DNS_UDP_ONLY;
    CASE(el_net_nss_resolve_udp_only("local.elara",&config,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_OK&&ip==0xcb007109&&!udp_opens&&!tcp_opens&&report.source==EL_NET_NSS_FILES);
    CASE(el_net_nss_resolve_udp_only("203.0.113.10",&config,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_OK&&ip==0xcb00710a&&!udp_opens&&!tcp_opens&&report.source==EL_NET_NSS_LITERAL);
    CASE(el_net_nss_resolve_udp_only("www.baidu.com",&config,scratch,sizeof(scratch),&ip,&report)
        ==EL_NET_OK&&ip==0x01020304&&udp_opens==1&&!tcp_opens&&!tcp_dns_opens&&report.source==EL_NET_NSS_DNS);
    reset(TRUNCATED);config.dns.deadline=8100;
    CASE(el_net_resolve_udp_only_config("www.baidu.com",&config.dns,scratch,sizeof(scratch),&ip,&direct)
        ==EL_NET_TRUNCATED&&udp_opens==1&&!tcp_opens&&!tcp_dns_opens&&!direct.fallback_attempted&&dns_closed==1);
    reset(NORMAL);config.dns.deadline=tick;
    CASE(el_net_resolve_udp_only_config("www.baidu.com",&config.dns,scratch,sizeof(scratch),&ip,&direct)
        ==EL_NET_TIMEOUT&&!udp_opens);
    reset(NORMAL);config.dns.deadline=8100;
    CASE(el_net_resolve_udp_only_config("www.baidu.com",&config.dns,scratch,511,&ip,&direct)
        ==EL_NET_INVALID&&!udp_opens);
    CASE(el_net_resolve_udp_only_config("www.baidu.com",&config.dns,scratch,65536,&ip,&direct)
        ==EL_NET_INVALID&&!udp_opens);
    printf("UDP_ONLY_RESTRICTION_OK cases=%u transport=modeled_only\n",cases);return 0;
#else
    reset(NORMAL);CASE(run(0,0,"www.baidu.com")==0&&opened==3&&closed_files==3&&udp_opens==1&&dns_sends==1&&dns_closed==1&&!tcp_opens&&!strcmp(captured,"1.2.3.4 www.baidu.com\n"));
    reset(NORMAL);expected_server=0x0a080003;texts[2]="nameserver 10.8.0.3\n";CASE(run(0,0,"www.baidu.com")==0&&udp_opens==1);
    reset(NORMAL);CASE(run(0,0,"LOCAL.ELARA")==0&&!udp_opens&&!tcp_opens&&!strcmp(captured,"203.0.113.9 LOCAL.ELARA\n"));
    reset(NORMAL);CASE(run(0,0,"203.0.113.10")==0&&!udp_opens&&!tcp_opens&&!strcmp(captured,"203.0.113.10 203.0.113.10\n"));
    reset(NORMAL);CASE(run(0,0,"local-alias")==0&&!udp_opens&&!tcp_opens);
    reset(NORMAL);CASE(run(1,0,"www.baidu.com")==0&&udp_opens==1&&tcp_opens==1&&http_closed==1&&!strcmp(captured,"body"));
    reset(NORMAL);CASE(run(1,1,"www.baidu.com")==0&&!strcmp(captured,http_reply));
    reset(NORMAL);expected_ip=0xcb007109;expected_host="local.elara";CASE(run(1,0,"local.elara")==0&&!udp_opens&&tcp_opens==1&&!strcmp(captured,"body"));
    reset(NORMAL);expected_ip=0xcb00710a;expected_host="203.0.113.10";CASE(run(1,0,"203.0.113.10")==0&&!udp_opens&&tcp_opens==1);
    for(unsigned file=1;file<=3;file++){reset(NORMAL);deny_file=file;
        CASE(run(1,0,"www.baidu.com")==1&&!udp_opens&&!tcp_opens&&opened==file-1&&closed_files==file-1&&strstr(captured,"net: dns error=10\n"));
        reset(NORMAL);missing_file=file;CASE(run(0,0,"203.0.113.10")==1&&!udp_opens&&!tcp_opens);}
    reset(NORMAL);deny_file=3;CASE(run(0,0,"local.elara")==1&&!udp_opens&&!tcp_opens);
    reset(NORMAL);read_error=1;CASE(run(1,0,"www.baidu.com")==1&&closed_files==1&&!udp_opens&&!tcp_opens);
    reset(NORMAL);close_error=1;CASE(run(1,0,"www.baidu.com")==1&&closed_files==1&&!udp_opens&&!tcp_opens);
    reset(NORMAL);texts[0]="hosts: files\n";deny_file=3;CASE(run(0,0,"local.elara")==0&&opened==2&&!udp_opens&&!tcp_opens);
    reset(NORMAL);texts[0]="hosts: files\n";CASE(run(1,0,"www.baidu.com")==6&&!udp_opens&&!tcp_opens);
    reset(NORMAL);texts[0]="hosts: files mdns\n";CASE(run(1,0,"www.baidu.com")==1&&!udp_opens&&!tcp_opens);
    reset(NORMAL);texts[2]="nameserver 10.9.0.2\noptions edns0\n";CASE(run(1,0,"www.baidu.com")==1&&!udp_opens&&!tcp_opens);
    reset(NORMAL);texts[2]="nameserver 10.9.0.2\nnameserver 10.9.0.3\n";CASE(run(1,0,"www.baidu.com")==1&&!udp_opens&&!tcp_opens);
    reset(NX);CASE(run(1,0,"www.baidu.com")==6&&udp_opens==1&&!tcp_opens);
    reset(NX);texts[0]="hosts: dns files\n";expected_host="local.elara";CASE(run(0,0,"local.elara")==0&&udp_opens==1&&!tcp_opens&&strstr(captured,"203.0.113.9"));
    reset(DNS_DENY);texts[0]="hosts: dns files\n";expected_host="local.elara";CASE(run(1,0,"local.elara")==1&&udp_opens==1&&!dns_sends&&!tcp_opens&&strstr(captured,"net: dns error=10\n"));
    reset(DNS_LATE);CASE(run(1,0,"www.baidu.com")==28&&udp_opens==1&&!tcp_opens);
    reset(TRUNCATED);CASE(run(1,0,"www.baidu.com")==1&&udp_opens==1&&!tcp_dns_opens&&!tcp_opens);
    reset(BAD_DNS);CASE(run(1,0,"www.baidu.com")==1&&udp_opens==1&&!tcp_opens);
    reset(HTTP_DENY);CASE(run(1,0,"www.baidu.com")==1&&tcp_opens==1&&!http_sends);
    reset(HTTP_LATE);CASE(run(1,0,"www.baidu.com")==28&&tcp_opens==1&&!http_sends&&http_closed==1);
    reset(CONFIG_LATE);CASE(run(0,0,"local.elara")==28&&!udp_opens&&!tcp_opens);
    reset(NORMAL);write_failure=1;CASE(run(1,0,"www.baidu.com")==23&&tcp_opens==1);
    reset(NORMAL);short_output=1;CASE(run(1,0,"www.baidu.com")==23&&captured_size==3);
    reset(NORMAL);expected_host="www.youtube.com";CASE(run(0,0,"WWW.YOUTUBE.COM")==0&&udp_opens==1);
    reset(NORMAL);char *bad[]={"/bin/curl","ftp://www.baidu.com/"};char *env[]={"ELARA_STDOUT=11",0};
    CASE(el_main(2,bad,env)==2&&!opened&&!udp_opens&&!tcp_opens);
    rootdot_chain_cases();
    printf("NET_CLI_NSS_CHAIN_OK cases=%u checks=%u transport=modeled_only edns_default=0\n",cases,checks);return 0;
#endif
}
