#ifndef ELARA_NET_CLI_INTERNAL_H
#define ELARA_NET_CLI_INTERNAL_H
#include "../../sdk/net/net.h"
#ifndef EL_NET_CLI_HTTPS
#define EL_NET_CLI_HTTPS 0
#endif
#define EL_NET_CLI_HTTP_DEADLINE_TICKS 8000UL
#define EL_NET_CLI_HTTPS_DEADLINE_TICKS 32000UL
static __attribute__((noinline)) el_u64 internal_decimal(const char *p){el_u64 n=0;if(!p||!*p)return 0;while(*p){unsigned d=(unsigned)(*p++-'0');if(d>9||n>1844674407370955161UL||(n==1844674407370955161UL&&d>5))return 0;n=n*10+d;}return n;}
static inline int internal_prefix(const char *p,const char *key){while(*key)if(*p++!=*key++)return 0;return 1;}
static inline int internal_emit(el_u64 fd,const char *p){el_u64 n=el_strlen(p);return el_write_all(fd,p,n)==(el_i64)n;}
static inline el_string internal_number(char *p,el_u64 n){unsigned at=23;p[at]=0;do{p[--at]=(char)('0'+n%10);n/=10;}while(n);return (el_string){p+at,23-at};}
static __attribute__((noinline)) int internal_failure(el_u64 fd,const char *stage,el_net_result result){
    const char *label=stage[0]=='d'?"net: dns error=":stage[0]=='h'?"net: http error=":"net: exec error=";
    char value[3];unsigned used=0;if(result>=10)value[used++]='1';value[used++]=(char)('0'+result%10);value[used++]='\n';
    if(!internal_emit(fd,label)||el_write_all(fd,value,used)!=(el_i64)used)return 23;
    return result==EL_NET_TIMEOUT?28:result==EL_NET_NO_ADDRESS?6:result==EL_NET_TOO_BIG?63:1;
}
static inline int internal_streams(char **env,el_string settings[2],el_u64 *out,el_u64 *err){
    if(!env||!env[0]||!env[1])return 0;
    unsigned swap=internal_prefix(env[0],"ELARA_STDERR=");const char *a=env[swap],*b=env[1-swap];
    if(!internal_prefix(a,"ELARA_STDOUT=")||!internal_prefix(b,"ELARA_STDERR="))return 0;
    *out=internal_decimal(a+13);*err=internal_decimal(b+13);
    settings[0]=(el_string){a,el_strlen(a)};settings[1]=(el_string){b,el_strlen(b)};return *out&&*err;
}
static inline int internal_environment(char **env,el_string settings[2],el_u64 *out,el_u64 *err){
    return env&&env[0]&&env[1]&&!env[2]&&internal_streams(env,settings,out,err);
}
/* DHCP alone accepts one optional entropy handle after the exact two stream
 * settings. Result/HTTP retain internal_environment's original two-entry gate. */
static inline int internal_dns_environment(char **env,el_string settings[2],el_u64 *out,el_u64 *err,el_u64 *entropy){
    if(!env||!env[0]||!env[1])return 0;*entropy=0;
    if(env[2]){if(env[3]||!internal_prefix(env[2],"ELARA_ENTROPY="))return 0;*entropy=internal_decimal(env[2]+14);}
    return internal_streams(env,settings,out,err);
}
/* HTTPS retains both numeric tokens across DNS/result exec. They grant no
 * authority; syscall capability checks remain mandatory in the TLS helper. */
static inline int internal_https_environment(char **env,el_string settings[4],el_u64 *out,el_u64 *err,el_u64 *entropy){
    if(!env||!env[0]||!env[1]||!env[2]||!env[3]||env[4]||
       !internal_prefix(env[2],"ELARA_ENTROPY=")||!internal_prefix(env[3],"ELARA_TLS_TIME=")||
       !internal_streams(env,settings,out,err))return 0;
    *entropy=internal_decimal(env[2]+14);
    if(!*entropy||!internal_decimal(env[3]+15))return 0;
    for(unsigned i=2;i<4;i++)settings[i]=(el_string){env[i],el_strlen(env[i])};
    return 1;
}
static inline int internal_target(char **argv){
#if EL_NET_CLI_HTTPS
    if((argv[3][0]<'0'||argv[3][0]>'2')||argv[3][1])return 0;
    for(unsigned i=4;i<6;i++)if((argv[i][0]!='0'&&argv[i][0]!='1')||argv[i][1])return 0;
#else
    for(unsigned i=3;i<6;i++)if((argv[i][0]!='0'&&argv[i][0]!='1')||argv[i][1])return 0;
#endif
    const char *host=argv[1],*path=argv[2];unsigned n=0;
    while(n<255&&host[n])n++;if(!n||n>254||*path!='/')return 0;
    /* Reuse the production DNS encoder's complete label checks, without I/O. */
    unsigned char query[272];el_u64 used;if(el_net_dns_query(host,0,query,sizeof(query),&used)!=EL_NET_OK)return 0;
    for(n=0;path[n];n++){unsigned c=(unsigned char)path[n];if(n==1024||c<=32||c>=127||c=='#')return 0;}
    return (EL_NET_CLI_HTTPS?argv[3][0]!='0':argv[3][0]=='1')||(el_equal(path,"/")&&argv[4][0]=='0'&&argv[5][0]=='0');
}
#endif
