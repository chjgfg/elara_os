#include "../../sdk/net/net.h"
#include "arguments.h"
/* Real fork/exec commands. Transport and limits are the original user NET SDK. */
static unsigned char response[8192];
static el_net_nss_config names;
static el_u64 output,error_output;
static int prefix(const char *text,const char *key){while(*key)if(*text++!=*key++)return 0;return 1;}
static el_u64 decimal_value(const char *text){
    el_u64 value=0;if(!*text)return 0;
    while(*text){unsigned digit=(unsigned)(*text++-'0');if(digit>9||value>(~(el_u64)0-digit)/10)return 0;value=value*10+digit;}return value;
}
static int emit(el_u64 handle,const char *text){el_u64 n=el_strlen(text);return el_write_all(handle,text,n)==(el_i64)n;}
static int number(el_u64 handle,el_u64 n){
    char reverse[24],text[24];unsigned size=0,at=0;
    do{reverse[size++]=(char)('0'+n%10);n/=10;}while(n);while(size)text[at++]=reverse[--size];
    return el_write_all(handle,text,at)==(el_i64)at;
}
static int address(el_u64 ip){
    for(unsigned i=0;i<4;i++){if(i&&!emit(output,"."))return 0;if(!number(output,(ip>>(24-8*i))&255))return 0;}return 1;
}
static int failed(const char *stage,el_net_result result){
    emit(error_output,"net: ");emit(error_output,stage);emit(error_output," error=");number(error_output,(el_u64)result);emit(error_output,"\n");
    return result==EL_NET_TIMEOUT?28:result==EL_NET_NO_ADDRESS?6:result==EL_NET_TOO_BIG?63:1;
}
int el_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;
    for(;env&&*env;env++){
        if(prefix(*env,"ELARA_STDOUT="))output=decimal_value(*env+13);
        if(prefix(*env,"ELARA_STDERR="))error_output=decimal_value(*env+13);
    }
    if(!output)return 1;if(!error_output)error_output=output;
    el_net_arguments args;
    if(!el_net_cli_arguments(argc,argv,&args)){
        emit(error_output,"usage: /bin/getent hosts NAME | /bin/curl [-i] http://NAME/PATH\nHTTP only; HTTPS/TLS is unavailable.\n");return 2;
    }
    el_u64 deadline=el_ticks()+8000,ip=0;
    const el_net_dns_config transport={0,53000,0,deadline,
        (unsigned)((el_ticks()^el_getpid())&65535),EL_NET_DNS_UDP_ONLY};
    el_net_nss_report report;
    el_net_result result=el_net_nss_load(&transport,&names,response,4096,&report);
    if(result!=EL_NET_OK)return failed("dns",result);
    if(el_ticks()>=deadline)return failed("dns",EL_NET_TIMEOUT);
    result=el_net_nss_resolve_udp_only(args.host,&names,response,sizeof(response),&ip,&report);
    if(result!=EL_NET_OK)return failed("dns",result);
    if(args.command==EL_NET_COMMAND_HOSTS){
        if(!address(ip)||!emit(output," ")||!emit(output,args.host)||!emit(output,"\n"))return 23;return 0;
    }
    el_u64 used=0;el_net_http_info info={0,0,0,0};
    result=el_net_http_get(args.host,args.path,ip,54000,deadline,response,sizeof(response),&used,&info);
    if(result!=EL_NET_OK)return failed("http",result);
    el_u64 begin=args.include_headers?0:info.header_bytes;
    if(begin>used||el_write_all(output,response+begin,used-begin)!=(el_i64)(used-begin))return 23;
    return 0;
}
