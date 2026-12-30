#include "../../sdk/net/dhcp/dhcp.h"
#include "../../sdk/net/manual_config/manual_config.h"
/* A real freestanding client. Service milliseconds never come from user input.
 * acquire uses the original Runtime tick deadline only for waiting. */
static el_dhcp_status snapshot;
static el_u64 output,error_output;
/* One bounded line is one original write. A partial/failed write is terminal:
 * appending its tail could splice a NIC diagnostic into this record. */
static char record_bytes[256];
static el_u64 record_fd,record_size;
static int record_failed;
static int append(el_u64 fd,const char *s,el_u64 size){
    if(record_failed)return 0;
    if(record_size&&record_fd!=fd){record_failed=1;return 0;}
    record_fd=fd;
    for(el_u64 i=0;i<size;i++){
        if(record_size==sizeof(record_bytes)){record_failed=1;return 0;}
        record_bytes[record_size++]=s[i];
        if(s[i]=='\n'){
            if(el_write(fd,record_bytes,record_size)!=(el_i64)record_size){record_failed=1;return 0;}
            record_size=0;
        }
    }return 1;
}
static int emit(el_u64 fd,const char *s){return append(fd,s,el_strlen(s));}
static int number(el_u64 fd,el_u64 v){char digits[24],out[24];unsigned n=0,at=0;do{digits[n++]=(char)('0'+v%10);v/=10;}while(v);while(n)out[at++]=digits[--n];return append(fd,out,at);}
static int prefix(const char *s,const char *p){while(*p)if(*s++!=*p++)return 0;return 1;}
static el_u64 decimal(const char *s){el_u64 n=0;if(!*s)return 0;while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||n>(~(el_u64)0-d)/10)return 0;n=n*10+d;}return n;}
static int ipv4(const unsigned char *p){for(unsigned i=0;i<4;i++){if(i&&!emit(output,"."))return 0;if(!number(output,p[i]))return 0;}return 1;}
static int error(el_i64 result){return emit(error_output,"netcfg: DHCP error=")&&number(error_output,0-(el_u64)result)&&emit(error_output,"\n");}
static int show(void){
    const unsigned char *b=snapshot.bytes;el_u64 phase=el_dhcp_word(b,40);
    static const char *phases[]={"disabled","selecting","requesting","probing","bound","renewing","rebinding","declining","backoff","apply-blocked","failed"};
    if(!emit(output,"net")||!number(output,el_dhcp_word(b,16))||!emit(output," dhcp ")||!emit(output,phases[phase])||!emit(output," now_ms=")||!number(output,el_dhcp_word(b,24)))return 0;
    if(el_dhcp_word(b,32)&&(!emit(output," xid=")||!number(output,el_dhcp_word(b,48))||!emit(output," transmissions=")||!number(output,el_dhcp_word(b,56))||!emit(output," next_ms=")||!number(output,el_dhcp_word(b,64))||!emit(output," loss=")||!number(output,el_dhcp_word(b,72))||!emit(output," failure=")||!number(output,el_dhcp_word(b,80))||!emit(output," progress=")||!number(output,el_dhcp_word(b,88))))return 0;
    if(!emit(output,"\n"))return 0;
    for(unsigned i=0;i<2;i++){
        const unsigned char *p=b+96+i*80;if(!el_dhcp_word(p,0))continue;
        if(!emit(output,i?"    candidate ":"    lease ")||!ipv4(p+8)||!emit(output,"/")||!number(output,p[12])||!emit(output," server ")||!ipv4(p+28)||!emit(output," expires_ms=")||!number(output,el_dhcp_word(p,56))||!emit(output,"\n"))return 0;
        for(unsigned dns=0;dns<2;dns++)if(p[13]&(2U<<dns)){if(!emit(output,"    dns-candidate ")||!ipv4(p+20+dns*4)||!emit(output," (NSS unchanged)\n"))return 0;}
    }return 1;
}
static int acquire(el_u64 timeout){
    el_u64 now=el_ticks();if(now>~(el_u64)0-timeout){emit(error_output,"netcfg: deadline overflow\n");return 1;}el_u64 deadline=now+timeout,previous=now;
    unsigned action=EL_DHCP_STATUS;
    for(;;){
        now=el_ticks();if(now<previous){emit(error_output,"netcfg: clock reversed\n");return 1;}previous=now;
        if(now>=deadline){emit(error_output,"netcfg: DHCP acquire timed out\n");return 1;}
        el_i64 result=el_dhcp_control(action,&snapshot);
        /* A control reply may arrive after a scheduling delay. Bound is not
         * success until the original absolute tick deadline is checked again. */
        now=el_ticks();if(now<previous){emit(error_output,"netcfg: clock reversed\n");return 1;}previous=now;
        if(now>=deadline){emit(error_output,"netcfg: DHCP acquire timed out\n");return 1;}
        if(result==0){
            if(el_dhcp_word(snapshot.bytes,40)==4&&el_dhcp_word(snapshot.bytes,96)==1)return show()?0:23;
            if(el_dhcp_word(snapshot.bytes,80)){show();return 1;}
            action=el_dhcp_word(snapshot.bytes,32)?EL_DHCP_POLL:EL_DHCP_START;
        }else if(result==-EL_INTR)return 130;
        else if(result!=-EL_AGAIN&&!(action==EL_DHCP_START&&result==-EL_BUSY)){error(result);return 1;}
        else if(result==-EL_BUSY)action=EL_DHCP_STATUS;
        now=el_ticks();if(now<previous){emit(error_output,"netcfg: clock reversed\n");return 1;}previous=now;
        if(now>=deadline){emit(error_output,"netcfg: DHCP acquire timed out\n");return 1;}
        el_u64 wake=deadline-now>10?now+10:deadline;el_i64 slept=el_sleep_until(wake);
        if(slept==-EL_INTR)return 130;if(slept<0){error(slept);return 1;}
    }
}
/* Manual control is a single transaction, never a DHCP fallback or a retry
 * loop. Pending retirement is observable and has its own exit status. */
static int manual_uint(const char **text,unsigned limit,unsigned *value){
    const char *p=*text;unsigned n=0;if(*p<'0'||*p>'9')return 0;
    do{unsigned d=(unsigned)(*p++-'0');if(d>limit||n>(limit-d)/10)return 0;n=n*10+d;}while(*p>='0'&&*p<='9');
    *text=p;*value=n;return 1;
}
static int manual_ip(const char **text,unsigned char address[4]){
    const char *p=*text;unsigned n;
    for(unsigned i=0;i<4;i++){if(!manual_uint(&p,255,&n))return 0;address[i]=(unsigned char)n;if(i<3&&*p++!='.')return 0;}
    *text=p;return 1;
}
static int manual_cidr(const char **text,unsigned char address[4],unsigned *bits){
    const char *p=*text;if(!manual_ip(&p,address)||*p++!='/'||!manual_uint(&p,32,bits))return 0;*text=p;return 1;
}
static int manual_parse(el_u64 argc,char **argv,el_manual_config *config){
    if(argc<4||argc>14)return 0;const char *p=argv[3];unsigned char address[4];unsigned bits,dns_seen=0,routes_seen=0;
    if(!manual_cidr(&p,address,&bits)||*p||!el_manual_config_init(config,address,bits))return 0;
    for(el_u64 i=4;i<argc;i++){
        p=argv[i];
        if(prefix(p,"dns=")||prefix(p,"dns2=")){
            unsigned slot=prefix(p,"dns=")?0:1;p+=slot?5:4;
            if(dns_seen&(1U<<slot))return 0;dns_seen|=1U<<slot;
            if(el_equal(p,"-")){if(!el_manual_config_dns(config,slot,0))return 0;}
            else if(!manual_ip(&p,address)||*p||!el_manual_config_dns(config,slot,address))return 0;
        }else if(prefix(p,"route=")){
            p+=6;unsigned slot,metric;unsigned char network[4],gateway[4];const unsigned char *via=gateway;
            if(!manual_uint(&p,7,&slot)||*p++!=','||(routes_seen&(1U<<slot))
               ||!manual_cidr(&p,network,&bits)||*p++!=',')return 0;
            routes_seen|=1U<<slot;
            if(*p=='-'){p++;via=0;}else if(!manual_ip(&p,gateway))return 0;
            if(*p++!=','||!manual_uint(&p,65535,&metric)||*p
               ||!el_manual_config_route(config,slot,network,bits,via,metric))return 0;
        }else return 0;
    }return 1;
}
static int manual_lines(const unsigned char *c,const char *kind,const char *tag){
    if(!emit(output,kind)||!ipv4(c+16)||!emit(output,"/")||!number(output,c[20])||!emit(output,"\n"))return 0;
    if(!c[21]&&(!emit(output,tag)||!emit(output,"dns none (no DHCP fallback)\n")))return 0;
    for(unsigned i=0;i<2;i++)if(c[21]&(1U<<i)){
        if(!emit(output,tag)||!emit(output,"dns")||!number(output,i)||!emit(output," ")||!ipv4(c+24+i*4)||!emit(output,"\n"))return 0;
    }
    for(unsigned i=0;i<8;i++){const unsigned char *r=c+32+i*16;if(!r[5])continue;
        if(!emit(output,tag)||!emit(output,"route")||!number(output,i)||!emit(output," ")||!ipv4(r)||!emit(output,"/")||!number(output,r[4])||!emit(output," via "))return 0;
        if(r[5]&2){if(!ipv4(r+8))return 0;}else if(!emit(output,"-"))return 0;
        if(!emit(output," metric=")||!number(output,(unsigned)r[6]+((unsigned)r[7]<<8))||!emit(output,"\n"))return 0;
    }return 1;
}
#ifndef EL_MANUAL_REQUEST_CLI
static int manual_show(const el_manual_status *status){
    const unsigned char *b=status->bytes;el_u64 state=el_manual_word(b,32);
    static const char *states[]={"inactive","applied","retiring-apply","retiring-clear"};
    if(!emit(output,"net")||!number(output,el_manual_word(b,16))||!emit(output," manual ")||!emit(output,states[state])
       ||!emit(output," now_ms=")||!number(output,el_manual_word(b,24))||!emit(output," generation=")||!number(output,el_manual_word(b,48))||!emit(output,"\n"))return 0;
    if(state>=2&&!emit(output,"    pending: original TCP worker must retire; retry identical request\n"))return 0;
    if(state!=1&&state!=2)return 1;
    const unsigned char *c=b+96;const char *kind=state==1?"    active ":"    requested ",*tag=state==1?"    ":"    requested-";
    return manual_lines(c,kind,tag);
}
static int manual_command(el_u64 argc,char **argv){
    unsigned action;el_manual_config config;el_manual_status status;
    if(argc==3&&el_equal(argv[2],"status"))action=EL_MANUAL_READ;
    else if(argc==3&&el_equal(argv[2],"clear"))action=EL_MANUAL_CLEAR;
    else if(argc>=4&&el_equal(argv[2],"apply")&&manual_parse(argc,argv,&config))action=EL_MANUAL_APPLY;
    else{emit(error_output,"usage: netcfg manual status|clear|apply ADDRESS/PREFIX [dns=IP|-] [dns2=IP|-] [route=SLOT,NET/PREFIX,VIA|-,METRIC]...\n");return 2;}
    el_i64 result=el_manual_control(action,action==EL_MANUAL_APPLY?&config:0,&status);
    if(result<0){if(result==-EL_INTR)return 130;emit(error_output,"netcfg: manual error=");number(error_output,0-(el_u64)result);emit(error_output,"\n");return 1;}
    if(!manual_show(&status))return 23;
    return el_manual_word(status.bytes,32)>=2?75:0;
}
#endif
#ifdef EL_MANUAL_REQUEST_CLI
#include "manual_request/mod.h"
#endif
static int command_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;int got_out=0,got_err=0;
    for(;env&&*env;env++){if(prefix(*env,"ELARA_STDOUT=")){if(got_out++)return 1;output=decimal(*env+13);}if(prefix(*env,"ELARA_STDERR=")){if(got_err++)return 1;error_output=decimal(*env+13);}}
    if(!output||(got_err&&!error_output))return 1;if(!error_output)error_output=output;
    if(argc>=2&&el_equal(argv[1],"manual")){
#ifdef EL_MANUAL_REQUEST_CLI
        return manual_request_command(argc,argv);
#else
        return manual_command(argc,argv);
#endif
    }
    if(argc<3||argc>4||!el_equal(argv[1],"dhcp")){emit(error_output,"usage: netcfg dhcp status|start|stop|poll|acquire [timeout_ticks]\n");return 2;}
    int action=el_equal(argv[2],"status")?EL_DHCP_STATUS:el_equal(argv[2],"start")?EL_DHCP_START:el_equal(argv[2],"stop")?EL_DHCP_STOP:el_equal(argv[2],"poll")?EL_DHCP_POLL:-1;
    if(el_equal(argv[2],"acquire")){el_u64 timeout=argc==4?decimal(argv[3]):6000;if(!timeout||timeout>30000){emit(error_output,"netcfg: timeout_ticks must be 1..30000\n");return 2;}return acquire(timeout);}
    if(action<0||argc!=3){emit(error_output,"usage: netcfg dhcp status|start|stop|poll|acquire [timeout_ticks]\n");return 2;}
    el_i64 result=el_dhcp_control((unsigned)action,&snapshot);if(result<0){error(result);return result==-EL_INTR?130:1;}return show()?0:23;
}
int el_main(el_u64 argc,char **argv,char **env){
    record_fd=record_size=0;record_failed=0;
    int result=command_main(argc,argv,env);
    return record_failed||record_size?23:result;
}
