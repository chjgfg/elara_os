#include "../../sdk/net/net.h"
#ifndef EL_NET_TEST_HOST
#define EL_NET_TEST_HOST "www.baidu.com"
#endif
static el_u64 output;
static unsigned char response[8192];
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static void decimal(el_u64 n){
    char digits[24],text[24];unsigned length=0,at=0;
    do{digits[length++]=(char)('0'+n%10);n/=10;}while(n);
    while(length)text[at++]=digits[--length];
    el_write_all(output,text,at);
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=3||!el_equal(argv[1],"external"))return 240;
    if(el_equal(argv[2],"1"))return 80;
    if(!el_equal(argv[2],"0"))return 241;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=number(*env+13);
    if(!output)return 242;
    trace("RING3_NET_START host=");trace(EL_NET_TEST_HOST);trace(" transport=elara_syscall49\n");
    el_u64 ip=0;
    el_net_result result=el_net_resolve(EL_NET_TEST_HOST,0x0a000203,53000,el_ticks()+2000,&ip);
    if(result!=EL_NET_OK){trace("RING3_NET_DNS_ERROR code=");decimal(result);trace("\n");return 243;}
    trace("RING3_NET_DNS_OK host=");trace(EL_NET_TEST_HOST);trace(" ipv4=");
    for(unsigned i=0;i<4;i++){if(i)trace(".");decimal((ip>>(24-i*8))&255);}trace("\n");
    el_u64 used=0;el_net_http_info info={0,0,0,0};
    result=el_net_http_get(EL_NET_TEST_HOST,"/robots.txt",ip,54000,el_ticks()+6000,response,sizeof(response),&used,&info);
    if(result!=EL_NET_OK){trace("RING3_NET_HTTP_ERROR code=");decimal(result);trace(" received=");decimal(used);trace("\n");return 244;}
    trace("RING3_NET_HTTP_OK status=");decimal(info.status);trace(" header=");decimal(info.header_bytes);
    trace(" body=");decimal(info.content_bytes);trace("\n");
    if(info.status<200||info.status>=400)return 245;
    trace("RING3_NET_EXTERNAL_OK host=");trace(EL_NET_TEST_HOST);trace(" path=/robots.txt\n");return 80;
}
