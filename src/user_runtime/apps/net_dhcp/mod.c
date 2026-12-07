#include "../../sdk/net/dhcp/dhcp.h"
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
static int command_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;int got_out=0,got_err=0;
    for(;env&&*env;env++){if(prefix(*env,"ELARA_STDOUT=")){if(got_out++)return 1;output=decimal(*env+13);}if(prefix(*env,"ELARA_STDERR=")){if(got_err++)return 1;error_output=decimal(*env+13);}}
    if(!output||(got_err&&!error_output))return 1;if(!error_output)error_output=output;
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
