/* Real Ring3 acceptance client. The production netd stays a separate process. */
#include "../../sdk/net/dhcp/dhcp.h"
#include "../../sdk/net/dns_config/resolver/resolver.h"
#include "output.h"
static el_u64 output;
static el_u64 daemon;
static renewal_output output_state;
static char line[384];static unsigned used;
static void output_abort(void){if(daemon)el_wait(daemon);el_exit(23);}
static void trace(const char *s){while(*s){if(used==sizeof(line))output_abort();line[used++]=*s;if(*s++=='\n'){if(renewal_emit(&output_state,output,line,used)!=RENEWAL_OUTPUT_OK)output_abort();used=0;}}}
static void number(el_u64 value){char b[24];unsigned n=sizeof(b)-1;b[n]=0;do{b[--n]=(char)('0'+value%10);value/=10;}while(value);trace(b+n);}
static int fail(unsigned code){trace("NETD_RENEWAL_ERROR code=");number(code);trace(" tick=");number(el_ticks());trace("\n");if(daemon)el_wait(daemon);return (int)code;}
static void setting(char *p,const char *key,el_u64 value){while(*key)*p++=*key++;char b[24];unsigned n=0;do{b[n++]=(char)('0'+value%10);value/=10;}while(value);while(n)*p++=b[--n];*p=0;}
static int same(const el_dns_identity *a,const el_dns_identity *b){return a->interface_index==b->interface_index&&el_memcmp(a->words,b->words,sizeof(a->words))==0;}
static int lookup(const char *host,unsigned nonce){
    el_dns_lookup_request request={1,0,nonce,3,host,53000,el_ticks()+300,50};
    el_dns_lookup_result result=el_dns_lookup_applied(&request);
    if(result.kind!=EL_DNS_LOOKUP_ADDRESS){trace("NETD_RENEWAL_LOOKUP_ERROR kind=");number(result.kind);trace(" stage=");number(result.stage);trace("\n");return 0;}
    trace("NETD_RENEWAL_LOOKUP host=");trace(host);trace(" server=");number(result.server);trace(" address=");number(result.address);trace("\n");return 1;
}
static int stale(el_u64 handle){
    el_dns_binding_snapshot status;
    if(el_dns_binding_status_query(handle,&status))return 0;
    if(el_dns_binding_word(status.bytes,56)==EL_DNS_BINDING_READY||el_dns_binding_word(status.bytes,72)!=EL_DNS_BINDING_CLOSED)return 0;
    unsigned char packet[64];el_u64 count=0;
    if(el_net_dns_query("www.baidu.com",0x7272,packet,sizeof(packet),&count)!=EL_NET_OK)return 0;
    return el_udp_send(handle,packet,count,0)==-EL_STALE;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=2)return 200;
    int loss=el_equal(argv[1],"nak")?2:el_equal(argv[1],"expiry")?1:0;
    if(!loss&&!el_equal(argv[1],"t1")&&!el_equal(argv[1],"t2"))return 201;
    for(unsigned i=0;env[i];i++)if(el_memcmp(env[i],"ELARA_STDOUT=",13)==0){const char *p=env[i]+13;while(*p>='0'&&*p<='9')output=output*10+(el_u64)(*p++-'0');if(*p)return 202;}
    if(!output)return 203;
    el_u64 anchor=el_ticks();if(anchor>~(el_u64)0-2400)return 220;
    output_state=(renewal_output){anchor+2400,anchor,0,0,0};
    char output_env[48];setting(output_env,"ELARA_STDOUT=",output);
    el_string args[3]={{"netd",4},{"--for-ticks",11},{"2300",4}};
    el_string settings[1]={{output_env,el_strlen(output_env)}};
    el_u64 handles[1]={output};
    el_launch launch={{"/bin/netd",9},args,3,settings,1,handles,1};
    el_i64 child=el_spawn(&launch);if(child<=0)return fail(204);
    daemon=(el_u64)child;
    trace("NETD_RENEWAL_START scenario=");trace(argv[1]);trace(" child=");number((el_u64)child);trace("\n");
    el_dns_config config;el_dns_identity original,current;el_i64 handle=-1;
    el_u64 deadline=anchor+2100;unsigned acquired=0,withdrawn=0,recovered=0;
    for(;;){
        if(el_ticks()>=deadline)return fail(205);
        if(el_dns_config_query(1,0,&config))return fail(206);
        el_u64 state=el_dns_config_word(config.bytes,56),detail=el_dns_config_word(config.bytes,64);
        if(state==EL_DNS_READY){
            if(!el_dns_config_identity(&config,&current))return fail(207);
            if(!acquired){
                original=current;acquired=1;
                if(!lookup("www.baidu.com",0x7270))return fail(208);
                el_dns_binding_request binding={original,0,53001,EL_READ|EL_WRITE,1};
                handle=el_dns_binding_open(&binding);if(handle<=0)return fail(209);
                trace("NETD_RENEWAL_INITIAL generation=");number(original.words[3]);trace(" obtained=");number(el_dns_config_word(config.bytes,96));trace(" renew=");number(el_dns_config_word(config.bytes,104));trace(" rebind=");number(el_dns_config_word(config.bytes,112));trace(" expires=");number(el_dns_config_word(config.bytes,120));trace("\n");
            }else if(!same(&original,&current)){
                if(loss&&!withdrawn)return fail(210);
                if(!stale((el_u64)handle))return fail(211);
                el_dns_config old;if(el_dns_config_query(1,&original,&old)||el_dns_config_word(old.bytes,56)!=EL_DNS_STALE)return fail(212);
                if(!lookup("www.youtube.com",0x7271))return fail(213);
                if(!stale((el_u64)handle))return fail(214);
                trace("NETD_RENEWAL_RECOVERED generation=");number(current.words[3]);trace(" obtained=");number(el_dns_config_word(config.bytes,96));trace(" old_send=stale old_retirement=closed\n");recovered=1;break;
            }
        }else if(acquired&&!withdrawn){
            if(!loss||state!=EL_DNS_UNAVAILABLE||detail!=(el_u64)(0x200+loss))return fail(215);
            if(!stale((el_u64)handle))return fail(216);
            trace("NETD_RENEWAL_WITHDRAWN detail=");number(detail);trace(" tick=");number(el_ticks());trace(" old_send=stale old_retirement=closed\n");withdrawn=1;
        }
        if(el_sleep_until(el_ticks()+1))return fail(217);
    }
    if(!recovered||el_close((el_u64)handle))return fail(218);
    if(el_wait((el_u64)child)!=0)return fail(219);
    trace("NETD_RENEWAL_OUTPUT again=");number(output_state.again);trace(" partial=");number(output_state.partial);trace("\n");
    trace("NETD_RENEWAL_ACCEPTANCE_OK scenario=");trace(argv[1]);trace("\n");return 0;
}
