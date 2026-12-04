#include "../../sdk/net/net.h"
#ifndef EL_NET_HTTP_EXECUTABLE
#define EL_NET_HTTP_EXECUTABLE "/lib/net-http"
#endif
#ifndef EL_NET_HTTP_TCP_PORT_FIRST
#define EL_NET_HTTP_TCP_PORT_FIRST 54000
#endif
#ifndef EL_NET_HTTP_TCP_PORT_LAST
#define EL_NET_HTTP_TCP_PORT_LAST EL_NET_HTTP_TCP_PORT_FIRST
#endif
_Static_assert(EL_NET_HTTP_TCP_PORT_FIRST>0&&EL_NET_HTTP_TCP_PORT_FIRST<=EL_NET_HTTP_TCP_PORT_LAST
    &&EL_NET_HTTP_TCP_PORT_LAST<=65535&&EL_NET_HTTP_TCP_PORT_LAST-EL_NET_HTTP_TCP_PORT_FIRST<32,
    "trusted TCP candidate interval must contain 1..32 nonzero ports");
/* Trusted image construction may choose a wider explicit candidate interval;
 * the default still fits the original one-port grant. Arguments confer none. */
/* Private exec worker. The frontend already resolved NSS; these arguments
 * carry data, never authority. Direct invocation still needs syscall49 grants. */
static unsigned char response[8192];
static int equal(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int decimal(const char *p,el_u64 *out){
    if(!p||!*p)return 0;el_u64 n=0;unsigned count=0;
    while(*p){unsigned digit=(unsigned char)*p++-'0';if(++count>20||digit>9||n>(~(el_u64)0-digit)/10)return 0;n=n*10+digit;}*out=n;return 1;
}
static int target(const char *host,const char *path){
    el_u64 label=0,n=0;if(!host||!path||*path!='/')return 0;
    for(;host[n];n++){unsigned c=(unsigned char)host[n];if(n==254)return 0;
        if(c=='.'){if(!label||label>63||host[n-1]=='-')return 0;if(!host[n+1])break;label=0;}
        else{if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||(c=='-'&&label)))return 0;label++;}}
    if(n>253||!label||label>63||host[n-1]=='-')return 0;
    for(n=0;path[n];n++){unsigned c=(unsigned char)path[n];if(n==1024||c<=32||c>=127||c=='#')return 0;}return 1;
}
static int emit(el_u64 fd,const void *p,el_u64 n){return el_write_all(fd,p,n)==(el_i64)n;}
int el_main(el_u64 argc,char **argv,char **env){
    el_u64 ip=0,deadline=0,output=0,error_output=0;unsigned out_count=0,err_count=0;
    if(argc!=7||!argv)return 2;for(unsigned i=0;i<7;i++)if(!argv[i])return 2;
    if(!equal(argv[0],EL_NET_HTTP_EXECUTABLE)||(!equal(argv[6],"0")&&!equal(argv[6],"1"))||!target(argv[1],argv[2])
       ||!decimal(argv[3],&ip)||!ip||ip>0xffffffffUL||!decimal(argv[4],&deadline)||!deadline
       ||(!equal(argv[5],"0")&&!equal(argv[5],"1")))return 2;
    for(;env&&*env;env++){
        const char *p=*env,*out="ELARA_STDOUT=",*err="ELARA_STDERR=";unsigned i=0;
        while(out[i]&&p[i]==out[i])i++;
        if(!out[i]){if(out_count++||!decimal(p+i,&output)||!output)return 2;continue;}
        i=0;while(err[i]&&p[i]==err[i])i++;
        if(!err[i]){if(err_count++||!decimal(p+i,&error_output)||!error_output)return 2;continue;}
        return 2;
    }
    if(out_count!=1||err_count!=1)return 2;
    el_u64 now=el_ticks();if(deadline>now&&deadline-now>8000)return 2;
    const el_net_http11_limits limits={4096,4096,128,4096};el_net_http_ports_report report;el_u64 used=0;
    el_net_http_info info={0,0,0,0};el_net_result r;
    if(equal(argv[6],"1")){
        r=el_net_http_get_ports(argv[1],argv[2],ip,EL_NET_HTTP_TCP_PORT_FIRST,EL_NET_HTTP_TCP_PORT_LAST,deadline,1,&limits,response,sizeof(response),&used,&report);
    }else r=el_net_http_get_ports(argv[1],argv[2],ip,EL_NET_HTTP_TCP_PORT_FIRST,EL_NET_HTTP_TCP_PORT_LAST,deadline,0,&limits,response,sizeof(response),&used,&report);
    info=report.transfer.info.response;
    if(r!=EL_NET_OK){
        char digits[2];el_u64 n=0;if(r>=10)digits[n++]=(char)('0'+r/10);digits[n++]=(char)('0'+r%10);
        emit(error_output,"net: ",5);emit(error_output,"http",4);emit(error_output," error=",7);
        emit(error_output,digits,n);emit(error_output,"\n",1);return r==EL_NET_TIMEOUT?28:r==EL_NET_TOO_BIG?63:1;
    }
    el_u64 begin=equal(argv[5],"1")?0:info.header_bytes;
    return begin<=used&&emit(output,response+begin,used-begin)?0:23;
}
