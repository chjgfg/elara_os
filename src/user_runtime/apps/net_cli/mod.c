#include "../../sdk/net/net.h"
#include "arguments.h"
#ifndef EL_NET_CLI_HTTPS
#define EL_NET_CLI_HTTPS 0
#endif
#define EL_NET_CLI_HTTP_DEADLINE_TICKS 8000UL
#define EL_NET_CLI_HTTPS_DEADLINE_TICKS 32000UL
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
static el_string launch_number(char *p,const char *prefix_text,el_u64 n){
    char reverse[24];unsigned size=0;el_u64 at=0;
    while(*prefix_text)p[at++]=*prefix_text++;
    do{reverse[size++]=(char)('0'+n%10);n/=10;}while(n);
    while(size)p[at++]=reverse[--size];p[at]=0;return (el_string){p,at};
}
static int http_exec(const el_net_arguments *args,el_u64 ip,el_u64 deadline,el_u64 entropy,el_u64 time){
    char peer[24],end[24],out[40],err[40],seed[40],clock[40];
    unsigned secure=EL_NET_CLI_HTTPS&&args->command==EL_NET_COMMAND_HTTPS;
    const char *program=secure?"/lib/net-https":"/lib/net-http";
    el_string argv[]={
        {program,el_strlen(program)},{args->host,el_strlen(args->host)},
        {args->path,el_strlen(args->path)},launch_number(peer,"",ip),
        launch_number(end,"",deadline),{args->include_headers?"1":"0",1},{args->http11?"1":"0",1},
    };
    el_string env[]={launch_number(out,"ELARA_STDOUT=",output),launch_number(err,"ELARA_STDERR=",error_output),
        launch_number(seed,"ELARA_ENTROPY=",entropy),launch_number(clock,"ELARA_TLS_TIME=",time)};
    const el_launch request={{program,el_strlen(program)},argv,secure?6:7,env,secure?4:2,0,0};
    for(;;){
        if(el_ticks()>=deadline)return failed("http",EL_NET_TIMEOUT);
        el_i64 status=el_exec(&request);
        if(status!=-EL_AGAIN)return failed("http",el_ticks()>=deadline?EL_NET_TIMEOUT:status==-13?EL_NET_PERMISSION:EL_NET_IO);
        el_u64 now=el_ticks();if(now>=deadline)return failed("http",EL_NET_TIMEOUT);
        if(el_sleep_until(now+1))return failed("http",el_ticks()>=deadline?EL_NET_TIMEOUT:EL_NET_IO);
    }
}
int el_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;
    el_u64 inherited_deadline=0,entropy=0,time=0;unsigned deadline_count=0,entropy_count=0,time_count=0;
    for(;env&&*env;env++){
        if(prefix(*env,"ELARA_STDOUT="))output=decimal_value(*env+13);
        if(prefix(*env,"ELARA_STDERR="))error_output=decimal_value(*env+13);
        if(prefix(*env,"ELARA_NET_DEADLINE=")){inherited_deadline=decimal_value(*env+19);deadline_count++;if(!inherited_deadline)return 2;}
        if(prefix(*env,"ELARA_ENTROPY=")){if(entropy_count++)return 2;entropy=decimal_value(*env+14);}
        if(EL_NET_CLI_HTTPS&&prefix(*env,"ELARA_TLS_TIME=")){if(time_count++)return 2;time=decimal_value(*env+15);}
    }
    if(!output)return 1;if(!error_output)error_output=output;
    el_net_arguments args;
    if(!el_net_cli_arguments(argc,argv,&args)){
        emit(error_output,"usage: /bin/getent hosts NAME | /bin/curl [--http1.1] [-i] http[s]://NAME/PATH\n");return 2;
    }
    if(args.command==EL_NET_COMMAND_HTTPS){
        if(!EL_NET_CLI_HTTPS)return 2;
        if(!entropy){emit(error_output,"net: https error=3\n");return 1;}
        if(!time){emit(error_output,"net: https error=13\n");return 1;}
    }
    el_u64 now=el_ticks();
    if(deadline_count>1)return 2;
    unsigned secure=EL_NET_CLI_HTTPS&&args.command==EL_NET_COMMAND_HTTPS;
    el_u64 budget=secure?EL_NET_CLI_HTTPS_DEADLINE_TICKS:EL_NET_CLI_HTTP_DEADLINE_TICKS;
    el_u64 deadline=inherited_deadline?inherited_deadline:now+budget,ip=0;
    if(deadline<=now||deadline-now>budget)return 28;
    const el_net_dns_config transport={0,53000,0,deadline,0,EL_NET_DNS_UDP_ONLY};
    const el_net_dns_edns edns={1232,0};
    el_net_nss_edns_report report;
    el_net_result result=el_net_nss_load(&transport,&names,response,4096,&report.transport);
    if(result!=EL_NET_OK)return failed("dns",result);
    if(el_ticks()>=deadline)return failed("dns",EL_NET_TIMEOUT);
    result=el_net_nss_edns_resolve_udp_only_seeded(args.host,&names,&edns,response,sizeof(response),&ip,&report,entropy);
    if(result!=EL_NET_OK)return failed("dns",result);
    if(args.command==EL_NET_COMMAND_HOSTS){
        if(!address(ip)||!emit(output," ")||!emit(output,args.host)||!emit(output,"\n"))return 23;return 0;
    }
    return http_exec(&args,ip,deadline,entropy,time);
}
