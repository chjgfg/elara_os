/* Real Ring3 client; DHCP is driven only by the separate production netd. */
#include "../../sdk/net/dns_config/dns_config.h"
#include "../net_renewal/output.h"
/* Existing TCP ABI maps a retired backend to Errno::BadHandle (9). */
enum { TCP_RETIRED_ERRNO=9 };
static el_u64 output,daemon,deadline;
static renewal_output output_state;
static char line[384];static unsigned used;
static void trace(const char *s){while(*s){if(used==sizeof(line))el_exit(23);line[used++]=*s;if(*s++=='\n'){if(renewal_emit(&output_state,output,line,used)!=RENEWAL_OUTPUT_OK)el_exit(23);used=0;}}}
static void number(el_u64 v){char b[24];unsigned n=sizeof(b)-1;b[n]=0;do{b[--n]=(char)('0'+v%10);v/=10;}while(v);trace(b+n);}
static int fail(unsigned code){trace("TCP_RECOVERY_ERROR code=");number(code);trace(" tick=");number(el_ticks());trace("\n");if(daemon)el_wait(daemon);return (int)code;}
static int pause(void){return el_ticks()<deadline&&!el_sleep_until(el_ticks()+1);}
static el_u64 address(const el_dns_config *c){el_u64 v=0;for(unsigned i=0;i<4;i++)v=(v<<8)|c->bytes[88+i];return v;}
static int transfer(el_u64 handle,const char *request,const char *response){
    el_u64 sent=0,received=0,n=el_strlen(request),m=el_strlen(response);unsigned char data[64];
    while(sent<n){el_i64 value=el_tcp_send(handle,request+sent,n-sent,0);if(value>0){if((el_u64)value>n-sent)return 0;sent+=(el_u64)value;}else if(value!=-EL_AGAIN||!pause())return 0;}
    while(received<m){el_i64 value=el_tcp_receive(handle,data,sizeof(data),0);if(value>0){if((el_u64)value>m-received||el_memcmp(data,response+received,(el_u64)value))return 0;received+=(el_u64)value;}else if(value!=-EL_AGAIN||!pause())return 0;}
    return 1;
}
static int tcp_retired(el_u64 h){unsigned char byte=0;return el_tcp_send(h,"stale-must-not-send",19,0)==-TCP_RETIRED_ERRNO&&el_tcp_receive(h,&byte,1,0)==-TCP_RETIRED_ERRNO&&el_tcp_shutdown_write(h)==-TCP_RETIRED_ERRNO&&el_tcp_quiescence(h)==-TCP_RETIRED_ERRNO;}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=2)return 200;
    int loss=el_equal(argv[1],"nak-same")||el_equal(argv[1],"nak-change")?2:el_equal(argv[1],"expiry-same")||el_equal(argv[1],"expiry-change")?1:0;
    int changed=el_equal(argv[1],"nak-change")||el_equal(argv[1],"expiry-change");if(!loss)return 201;
    for(unsigned i=0;env[i];i++)if(el_memcmp(env[i],"ELARA_STDOUT=",13)==0){const char *p=env[i]+13;while(*p>='0'&&*p<='9')output=output*10+(el_u64)(*p++-'0');if(*p)return 202;}
    if(!output)return 203;el_u64 anchor=el_ticks();if(anchor>~(el_u64)0-2500)return 204;
    deadline=anchor+2100;output_state=(renewal_output){anchor+2500,anchor,0,0,0};
    char output_env[48]="ELARA_STDOUT=";char digits[24];unsigned n=0,at=13;el_u64 value=output;do{digits[n++]=(char)('0'+value%10);value/=10;}while(value);while(n)output_env[at++]=digits[--n];output_env[at]=0;
    el_string args[3]={{"netd",4},{"--for-ticks",11},{"2300",4}},settings[1]={{output_env,el_strlen(output_env)}};el_u64 handles[1]={output};
    el_launch launch={{"/bin/netd",9},args,3,settings,1,handles,1};el_i64 child=el_spawn(&launch);if(child<=0)return fail(205);daemon=(el_u64)child;
    trace("TCP_RECOVERY_START scenario=");trace(argv[1]);trace(" child=");number(daemon);trace("\n");
    el_dns_config config;el_dns_identity original,current;el_i64 old=-1;unsigned acquired=0,withdrawn=0,recovered=0;
    for(;;){
        if(el_ticks()>=deadline)return fail(206);if(el_dns_config_query(1,0,&config))return fail(207);
        el_u64 state=el_dns_config_word(config.bytes,56),detail=el_dns_config_word(config.bytes,64);
        if(state==EL_DNS_READY){
            if(!el_dns_config_identity(&config,&current))return fail(208);
            if(!acquired){
                original=current;old=el_tcp_connect(54000,0x0a000250,80,EL_READ|EL_WRITE,1);if(old<=0)return fail(209);
                if(!transfer((el_u64)old,"tcp-before-loss","peer-before-loss"))return fail(210);acquired=1;
                if(address(&config)!=0x0a00020f)return fail(222);
                trace("TCP_RECOVERY_INITIAL generation=");number(original.words[3]);trace(" address=");number(address(&config));trace(" obtained=");number(el_dns_config_word(config.bytes,96));trace(" renew=");number(el_dns_config_word(config.bytes,104));trace(" rebind=");number(el_dns_config_word(config.bytes,112));trace(" expires=");number(el_dns_config_word(config.bytes,120));trace("\n");
            }else if(current.words[3]!=original.words[3]){
                if(!withdrawn||!tcp_retired((el_u64)old))return fail(211);if(address(&config)!=(changed?0x0a000210:0x0a00020f))return fail(223);
                el_dns_config retired;if(el_dns_config_query(1,&original,&retired)||el_dns_config_word(retired.bytes,56)!=EL_DNS_STALE)return fail(212);
                el_i64 fresh=el_tcp_connect(54001,0x0a000250,80,EL_READ|EL_WRITE,1);if(fresh<=0)return fail(213);
                if(!tcp_retired((el_u64)old)||!transfer((el_u64)fresh,"tcp-after-recovery","peer-after-recovery"))return fail(214);
                if(el_tcp_shutdown_write((el_u64)fresh))return fail(215);
                for(;;){unsigned char byte;el_i64 got=el_tcp_receive((el_u64)fresh,&byte,1,0);if(got==0)break;if(got!=-EL_AGAIN||!pause())return fail(216);}
                for(;;){el_i64 q=el_tcp_quiescence((el_u64)fresh);if(q==EL_TCP_FIN_ACKNOWLEDGED)break;if(q!=EL_TCP_PENDING||!pause())return fail(217);}
                if(!tcp_retired((el_u64)old)||el_close((el_u64)fresh)||el_close((el_u64)old))return fail(218);
                trace("TCP_RECOVERY_RECOVERED generation=");number(current.words[3]);trace(" changed=");number((el_u64)changed);trace(" old_send=bad-handle old_receive=bad-handle old_shutdown=bad-handle old_quiescence=bad-handle new_stream=fin-acknowledged\n");recovered=1;break;
            }
        }else if(acquired&&!withdrawn){
            if(state!=EL_DNS_UNAVAILABLE||detail!=(el_u64)(0x200+loss)||!tcp_retired((el_u64)old))return fail(219);
            trace("TCP_RECOVERY_WITHDRAWN detail=");number(detail);trace(" tick=");number(el_ticks());trace(" old_send=bad-handle old_receive=bad-handle\n");withdrawn=1;
        }
        if(!pause())return fail(el_ticks()>=deadline?206:220);
    }
    if(!recovered||el_wait(daemon))return fail(221);
    trace("TCP_RECOVERY_ACCEPTANCE_OK scenario=");trace(argv[1]);trace("\n");return 0;
}
