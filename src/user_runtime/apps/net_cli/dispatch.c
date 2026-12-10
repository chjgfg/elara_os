#include "../../sdk/net/net.h"
#include "arguments.h"
#define EL_NET_CLI_HTTP_DEADLINE_TICKS 8000UL
#define EL_NET_CLI_HTTPS_DEADLINE_TICKS 32000UL
/* Public /bin entry. It selects an immutable image policy and carries one deadline. */
static unsigned char selector[64];
static el_u64 output,error_output;
static int prefix(const char *text,const char *key){while(*key)if(*text++!=*key++)return 0;return 1;}
static el_u64 decimal(const char *text){
    el_u64 n=0;if(!*text)return 0;while(*text){unsigned d=(unsigned)(*text++-'0');if(d>9||n>(~(el_u64)0-d)/10)return 0;n=n*10+d;}return n;
}
static int emit(el_u64 fd,const char *text){el_u64 n=el_strlen(text);return el_write_all(fd,text,n)==(el_i64)n;}
static int number(el_u64 fd,el_u64 n){
    char rev[24],text[24];unsigned used=0,at=0;do{rev[used++]=(char)('0'+n%10);n/=10;}while(n);
    while(used)text[at++]=rev[--used];return el_write_all(fd,text,at)==(el_i64)at;
}
static int failed(const char *stage,el_net_result result){
    emit(error_output,"net: ");emit(error_output,stage);emit(error_output," error=");number(error_output,(el_u64)result);emit(error_output,"\n");
    return result==EL_NET_TIMEOUT?28:1;
}
static el_string number_env(char *buf,const char *key,el_u64 n){
    char rev[24];unsigned used=0;el_u64 at=0;while(*key)buf[at++]=*key++;
    do{rev[used++]=(char)('0'+n%10);n/=10;}while(n);while(used)buf[at++]=rev[--used];buf[at]=0;
    return (el_string){buf,at};
}
static int space(unsigned char c){return c==' '||c=='\t';}
static int selector_mode(el_u64 size){
    if(size&&selector[size-1]=='\n'){size--;if(size&&selector[size-1]=='\r')size--;}
    el_u64 first=0,last=size;while(first<last&&space(selector[first]))first++;while(last>first&&space(selector[last-1]))last--;
    if(last-first==5&&!el_memcmp(selector+first,"fixed",5))return 1;
    if(last-first<8||el_memcmp(selector+first,"dhcp",4)||!space(selector[first+4]))return 0;
    el_u64 at=first+4;while(at<last&&space(selector[at]))at++;
    if(at==last||selector[at]<'1'||selector[at]>'4')return 0;at++;
    if(at==last||!space(selector[at]))return 0;while(at<last&&space(selector[at]))at++;
    if(at==last||selector[at]<'0'||selector[at]>'1')return 0;at++;return at==last?2:0;
}
static int read_selector(el_u64 deadline,int *mode){
    el_i64 fd;for(;;){if(el_ticks()>=deadline)return EL_NET_TIMEOUT;fd=el_open("/etc/nss-dns.conf",17,EL_READ|EL_CLOEXEC);
        if(fd!=-EL_AGAIN)break;if(el_sleep_until(el_ticks()+1))return EL_NET_IO;}
    if(fd<0)return fd==-13?EL_NET_PERMISSION:EL_NET_IO;el_u64 used=0;el_net_result result=EL_NET_OK;
    for(;;){if(el_ticks()>=deadline){result=EL_NET_TIMEOUT;break;}
        unsigned char extra;el_u64 cap=sizeof(selector)-used;if(cap>256)cap=256;
        el_i64 got=el_read((el_u64)fd,cap?selector+used:&extra,cap?cap:1);
        if(got==0)break;if(got==-EL_AGAIN){if(el_sleep_until(el_ticks()+1)){result=EL_NET_IO;break;}continue;}
        if(got<0){result=got==-13?EL_NET_PERMISSION:EL_NET_IO;break;}if(!cap||(el_u64)got>cap){result=EL_NET_TOO_BIG;break;}used+=(el_u64)got;
    }
    if(el_close((el_u64)fd)!=0)result=EL_NET_IO;if(result!=EL_NET_OK)return result;
    *mode=selector_mode(used);return *mode?EL_NET_OK:EL_NET_INVALID;
}
int el_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;unsigned out_count=0,err_count=0;
    const char *entropy_env=0,*time_env=0;
    for(;env&&*env;env++){
        if(prefix(*env,"ELARA_STDOUT=")){if(out_count++)return 2;output=decimal(*env+13);}
        else if(prefix(*env,"ELARA_STDERR=")){if(err_count++)return 2;error_output=decimal(*env+13);if(!error_output)return 2;}
        else if(prefix(*env,"ELARA_ENTROPY=")){if(entropy_env)return 2;entropy_env=*env;}
        else if(prefix(*env,"ELARA_TLS_TIME=")){if(time_env)return 2;time_env=*env;}
    }
    if(out_count!=1||!output)return 1;if(err_count>1)return 2;if(!error_output)error_output=output;
    el_net_arguments parsed;if(!el_net_cli_arguments(argc,argv,&parsed)){emit(error_output,"usage: /bin/getent hosts NAME | /bin/curl [--http1.1] [-i] http[s]://NAME/PATH\n");return 2;}
    if(parsed.command==EL_NET_COMMAND_HTTPS){
        if(!entropy_env||!decimal(entropy_env+14)){emit(error_output,"net: https error=3\n");return 1;}
        if(!time_env||!decimal(time_env+15)){emit(error_output,"net: https error=13\n");return 1;}
    }
    el_u64 now=el_ticks();
    el_u64 budget=parsed.command==EL_NET_COMMAND_HTTPS?EL_NET_CLI_HTTPS_DEADLINE_TICKS:EL_NET_CLI_HTTP_DEADLINE_TICKS;
    el_u64 deadline=now+budget;if(deadline<now)return failed("dns",EL_NET_INVALID);
    int mode=0;el_net_result result=(el_net_result)read_selector(deadline,&mode);if(result!=EL_NET_OK)return failed("dns",result);
    if(el_ticks()>=deadline)return failed("dns",EL_NET_TIMEOUT);
    char deadline_env[48],out_env[40],err_env[40];
    el_string arguments[8];for(el_u64 i=0;i<argc;i++)arguments[i]=(el_string){argv[i],el_strlen(argv[i])};
    el_string settings[5]={number_env(out_env,"ELARA_STDOUT=",output),number_env(err_env,"ELARA_STDERR=",error_output),number_env(deadline_env,"ELARA_NET_DEADLINE=",deadline)};
    const char *path=mode==1?"/lib/net-cli-fixed":"/lib/net-cli-dhcp";
    if(parsed.command==EL_NET_COMMAND_HTTPS)path=mode==1?"/lib/net-cli-fixed-https":"/lib/net-cli-dhcp-https";
    el_u64 count=argc,settings_count=3;
    if(mode==2){
        el_string selected[8]={{path,el_strlen(path)},{parsed.host,el_strlen(parsed.host)},
            {parsed.path?parsed.path:"/",parsed.path?el_strlen(parsed.path):1},
            {parsed.command==EL_NET_COMMAND_HTTPS?"2":parsed.command==EL_NET_COMMAND_HTTP?"1":"0",1},{parsed.include_headers?"1":"0",1},
            {parsed.http11?"1":"0",1},{"0",1},{deadline_env+19,el_strlen(deadline_env+19)}};
        for(unsigned i=0;i<8;i++)arguments[i]=selected[i];count=8;settings_count=2;
    }
    /* A numeric environment value carries data, never capability authority. */
    if(entropy_env)settings[settings_count++]=(el_string){entropy_env,el_strlen(entropy_env)};
    if(parsed.command==EL_NET_COMMAND_HTTPS)settings[settings_count++]=(el_string){time_env,el_strlen(time_env)};
    const el_launch request={{path,el_strlen(path)},arguments,count,settings,settings_count,0,0};
    for(;;){if(el_ticks()>=deadline)return failed("exec",EL_NET_TIMEOUT);el_i64 status=el_exec(&request);
        if(status!=-EL_AGAIN)return status<0?failed("exec",status==-13?EL_NET_PERMISSION:EL_NET_IO):(int)status;
        if(el_sleep_until(el_ticks()+1))return failed("exec",el_ticks()>=deadline?EL_NET_TIMEOUT:EL_NET_IO);}
}
