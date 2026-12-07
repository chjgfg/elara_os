#include "../../sdk/net/net.h"
#include "../../sdk/net/echo/echo.h"
/* Small real Shell command: bounded NSS, one Echo, one absolute deadline. */
static unsigned char scratch[4096];
static el_net_nss_config names;
static el_u64 output,error_output;
static int equal(const char *a,const char *b){while(*a && *a==*b){a++;b++;}return *a==*b;}
static int prefix(const char *text,const char *key){while(*key)if(*text++!=*key++)return 0;return 1;}
static el_u64 decimal(const char *text){
    el_u64 value=0;if(!*text)return 0;
    while(*text){unsigned digit=(unsigned)(*text++-'0');if(digit>9||value>(~(el_u64)0-digit)/10)return 0;value=value*10+digit;}
    return value;
}
static int emit(el_u64 handle,const char *text){el_u64 n=el_strlen(text);return el_write_all(handle,text,n)==(el_i64)n;}
static int number(el_u64 handle,el_u64 n){
    char reverse[24],text[24];unsigned size=0,at=0;
    do{reverse[size++]=(char)('0'+n%10);n/=10;}while(n);
    while(size)text[at++]=reverse[--size];
    return el_write_all(handle,text,at)==(el_i64)at;
}
static int address(el_u64 ip){
    for(unsigned i=0;i<4;i++){if(i&&!emit(output,"."))return 0;if(!number(output,(ip>>(24-8*i))&255))return 0;}
    return 1;
}
static int hostname(const char *name){
    unsigned total=0,label=0;char previous=0;
    for(;name && *name;name++){
        unsigned char c=(unsigned char)*name;if(++total>253)return 0;
        if(c=='.'){if(!label || previous=='-')return 0;label=0;}
        else{if(!((c>='a' && c<='z')||(c>='A' && c<='Z')||(c>='0' && c<='9')||c=='-'))return 0;
            if((!label && c=='-') || ++label>63)return 0;}
        previous=(char)c;
    }
    return label && previous!='-';
}
static int failed(const char *text,int status){emit(error_output,"ping: ");emit(error_output,text);emit(error_output,"\n");return status;}
int el_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;
    for(;env && *env;env++){
        if(prefix(*env,"ELARA_STDOUT="))output=decimal(*env+13);
        if(prefix(*env,"ELARA_STDERR="))error_output=decimal(*env+13);
    }
    if(!output)return 1;
    if(!error_output)error_output=output;
    if(argc!=4 || !argv || !argv[0] || !(equal(argv[0],"/bin/ping")||equal(argv[0],"ping"))
        || !argv[1] || !argv[2] || !equal(argv[1],"-c") || !equal(argv[2],"1") || !hostname(argv[3]))
        return failed("usage: /bin/ping -c 1 NAME",2);
    el_u64 begin=el_ticks(),deadline=begin+8000,ip=0;
    if(deadline<begin)return failed("deadline overflow",1);
    const el_net_dns_config transport={0,53000,0,deadline,(unsigned)(begin^el_getpid())&65535,EL_NET_DNS_UDP_ONLY};
    el_net_nss_report report;
    el_net_result resolved=el_net_nss_load(&transport,&names,scratch,sizeof(scratch),&report);
    if(resolved!=EL_NET_OK)return failed("NSS configuration unavailable",1);
    if(el_ticks()>=deadline)return failed("timeout",28);
    resolved=el_net_nss_resolve_udp_only(argv[3],&names,scratch,sizeof(scratch),&ip,&report);
    if(resolved!=EL_NET_OK)return failed(resolved==EL_NET_TIMEOUT?"timeout":"name resolution failed",resolved==EL_NET_TIMEOUT?28:1);
    if(el_ticks()>=deadline)return failed("timeout",28);
    el_i64 descriptor=el_icmp4_open(ip,EL_READ|EL_WRITE,1);
    if(descriptor<0)return failed("ICMP capability denied or unavailable",1);
    const unsigned char payload[]={ 'E','l','a','r','a',' ','I','C','M','P',' ','E','c','h','o','!' };
    el_i64 result;
    do{
        if(el_ticks()>=deadline){el_close((el_u64)descriptor);return failed("timeout",28);}
        result=el_icmp4_send((el_u64)descriptor,1,payload,sizeof(payload),0);
        if(result==-EL_AGAIN)el_yield();
    }while(result==-EL_AGAIN);
    if(result!=(el_i64)sizeof(payload)){el_close((el_u64)descriptor);return failed("Echo send failed",1);}
    unsigned short identifier=0,sequence=0;
    do{
        if(el_ticks()>=deadline){el_close((el_u64)descriptor);return failed("timeout",28);}
        result=el_icmp4_receive((el_u64)descriptor,&identifier,&sequence,scratch,sizeof(payload),0);
        if(result==-EL_AGAIN)el_yield();
    }while(result==-EL_AGAIN);
    el_i64 closed=el_close((el_u64)descriptor);
    if(el_ticks()>=deadline)return failed("timeout",28);
    if(result!=(el_i64)sizeof(payload) || !identifier || sequence!=1)return failed("Echo receive failed",1);
    for(el_u64 i=0;i<sizeof(payload);i++)if(scratch[i]!=payload[i])return failed("Echo payload mismatch",1);
    if(closed<0)return failed("close failed",1);
    if(!emit(output,"PING ") || !emit(output,argv[3]) || !emit(output," (") || !address(ip) || !emit(output,")\n")
        || !number(output,sizeof(payload)) || !emit(output," bytes from ") || !address(ip) || !emit(output,": icmp_seq=1 elapsed_ticks=")
        || !number(output,el_ticks()-begin) || !emit(output,"\n1 packets transmitted, 1 received\n"))return 23;
    return 0;
}
