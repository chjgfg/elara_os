/* Production default_boot.h compiled below; only external boundaries modeled. */
static el_u64 entropy=2,time_source=3,time_control=4;
static unsigned char time_packet[1472],time_scratch[1024];
static el_net_nss_selected_config time_sources;
static el_net_nss_selected_report time_report;
static struct {
    el_u64 now,expires,generation;
    int configured,dns_failure,open_failure,begin_failure,verify_failure;
    int send_again,receive_again,short_send,receive_error,close_failure;
    unsigned opens,closes,begins,completes,sends,receives,dns,shells,waits,stops;
} model;
static char log_bytes[8192];static unsigned log_used,checks;
static void check(int ok,const char *why){checks++;if(!ok){printf("DEFAULT_BOOT_NATIVE_FAIL %s\n",why);exit(1);}}
static void print(const char *p){unsigned n=(unsigned)strlen(p);check(log_used+n<sizeof(log_bytes),"bounded model log");memcpy(log_bytes+log_used,p,n+1);log_used+=n;}
static void number(el_u64 n){char text[32];snprintf(text,sizeof(text),"%llu",n);print(text);}
static void fail(const char *why){printf("DEFAULT_BOOT_POLICY_FATAL %s\n",why);exit(2);}
void *el_memset(void *p,int c,el_u64 n){return memset(p,c,(size_t)n);}
int el_memcmp(const void *a,const void *b,el_u64 n){return memcmp(a,b,(size_t)n);}
static el_i64 network_shell_start(void){model.shells++;return 10+model.shells;}
static void wait_phase(el_u64 index,el_u64 phase){sm_status s;check(index==0&&phase==SM_STOPPED,"original netd stop wait");check(!sm_query(index,&s)&&s.phase==phase,"stopped service observed");}
static void word(unsigned char *p,unsigned at,el_u64 value){for(unsigned i=0;i<8;i++)p[at+i]=(unsigned char)(value>>(8*i));}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)model.now;
    if(call==8){check(a==20,"close current socket only");model.closes++;return model.close_failure?-5:0;}
    if(call==10)return 1;
    if(call==26){check(a>model.now,"bounded future sleep");model.now=a;return 0;}
    if(call==46){check(a==1,"init regains foreground");return 0;}
    if(call==52){check(a==time_source&&c==160,"time read authority and width");if(model.now>=model.expires)return model.expires?-EL_STALE:-EL_AGAIN;word((unsigned char *)b,64,model.expires);return 160;}
    if(call==53){check(a==time_control&&c==1024,"time begin authority and width");model.begins++;return model.begin_failure?-13:1024;}
    if(call==54){check(a==time_control&&c==392,"time complete authority and response");model.completes++;if(model.verify_failure)return -13;model.expires=model.now+60000;return 0;}
    if(call==63){if(a==16){check(b==10+model.shells&&!c,"collect exact current console domain");model.waits++;return model.waits==2?7:model.waits==4?0:-EL_AGAIN;}if(a==12)return 0;if(a==1)return 0;if(a==4){((sm_status *)b)->phase=SM_STOPPED;return 0;}if(a==5){model.stops++;return 0;}}
    if(call==49){
        el_u64 *r=(el_u64 *)b;check(c==64,"original network request width");
        if(a==9){
            el_dns_config *s=(el_dns_config *)r[6];memset(s,0,sizeof(*s));
            word(s->bytes,0,1);word(s->bytes,8,128);word(s->bytes,16,1);
            if(!model.configured){word(s->bytes,56,EL_DNS_UNAVAILABLE);word(s->bytes,64,1);return 128;}
            for(unsigned i=0;i<4;i++)word(s->bytes,24+8*i,i==3?model.generation:1);
            word(s->bytes,56,EL_DNS_READY);s->bytes[80]=10;s->bytes[83]=3;s->bytes[88]=10;s->bytes[91]=15;s->bytes[92]=24;s->bytes[93]=1;
            word(s->bytes,96,0);word(s->bytes,104,100000);word(s->bytes,112,200000);word(s->bytes,120,300000);return 128;
        }
        if(a==0){check(r[1]==55000&&r[3]==2002&&r[4]==3&&r[5]==1,"bounded time socket tuple and cloexec");model.opens++;return model.open_failure?-13:20;}
        check(r[0]==20&&r[3]==0,"nonblocking time datagram");
        if(a==1){model.sends++;check(r[2]==1024,"padded complete request");if(model.send_again)return -EL_AGAIN;return model.short_send?1:1024;}
        if(a==2){model.receives++;if(model.receive_error)return -5;return model.receive_again?-EL_AGAIN:392;}
    }
    check(0,"unexpected raw syscall");return -1;
}
el_net_result el_net_nss_selected_load_dhcp(const el_net_nss_selected_transport *t,el_net_nss_selected_config *s,unsigned char *p,el_u64 cap,el_net_nss_selected_report *r){
    (void)s;(void)p;(void)r;model.dns++;check(t->dns.udp_port==53001&&t->dns.deadline==model.now+200&&cap==1024,"dedicated bounded original NSS");return model.dns_failure?EL_NET_IO:EL_NET_OK;
}
el_net_result el_net_nss_selected_resolve_dhcp_seeded(const char *host,const el_net_nss_selected_config *s,unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r,el_u64 seed){
    (void)s;(void)p;(void)cap;(void)r;check(!strcmp(host,"time.txryan.com")&&seed==entropy,"fixed source and approved entropy handle");*ip=0xc0000201;return EL_NET_OK;
}
#include "default_boot.h"
static void reset(void){memset(&model,0,sizeof(model));memset(&boot_time,0,sizeof(boot_time));model.now=100;model.generation=1;log_used=0;log_bytes[0]=0;}
int main(int argc,char **argv){
    if(argc==2&&!strcmp(argv[1],"close-failure")){reset();model.configured=1;model.close_failure=1;boot_time_poll();check(0,"close failure cannot report stopped");}
    reset();boot_time_poll();check(!model.dns&&!model.opens,"offline never starts transport");
    network_console();check(model.shells==2&&model.waits==4&&model.stops==1,"offline console restarts and shuts down");
    check(strstr(log_bytes,"status=7")&&strstr(log_bytes,"status=0")&&strstr(log_bytes,"NETWORK_BOOT_STOPPED"),"console reports actual exits");
    reset();model.configured=1;model.send_again=1;boot_time_poll();
    check(boot_time.phase==BOOT_TIME_SEND&&model.begins==1&&!model.receives,"Again retains request and socket");
    boot_time_poll();check(model.begins==1&&model.opens==1,"Again never remints nonce");
    model.send_again=0;model.receive_again=1;boot_time_poll();check(boot_time.phase==BOOT_TIME_RECEIVE,"receive can yield");
    model.receive_again=0;boot_time_poll();check(model.completes==1&&model.closes==1&&boot_time.phase==BOOT_TIME_IDLE,"verified exchange retires socket");
    check(boot_time.next==30100&&model.expires==60100,"refresh scheduled before original expiry");
    model.now=30099;boot_time_poll();check(model.begins==1,"no early busy refresh");
    model.now=30100;boot_time_poll();check(model.begins==2&&model.completes==2&&model.expires==90100,"automatic refresh uses new exchange");
    reset();model.configured=1;model.receive_again=1;boot_time_poll();
    model.now=boot_time.deadline;boot_time_poll();check(model.closes==1&&boot_time.next==950&&!model.completes,"absolute timeout closes without install");
    model.now=949;boot_time_poll();check(model.begins==1,"timeout backoff prevents busy retries");
    model.now=950;boot_time_poll();check(model.begins==2,"retry resumes at exact deadline");
    model.configured=0;boot_time_poll();check(model.closes==2&&boot_time.phase==BOOT_TIME_IDLE,"configuration withdrawal retires pending socket");
    reset();model.configured=1;model.send_again=1;boot_time_poll();model.generation=2;boot_time_poll();
    check(model.closes==1&&model.opens==2&&model.begins==2,"new publication closes old exchange before replacement");
    for(unsigned failure=0;failure<5;failure++){
        reset();model.configured=1;model.expires=20000;
        if(failure==0)model.dns_failure=1;else if(failure==1)model.open_failure=1;else if(failure==2)model.begin_failure=1;else if(failure==3)model.short_send=1;else model.verify_failure=1;
        boot_time_poll();check(boot_time.next==600&&model.expires==20000,"failure preserves old unexpired trust without extension");
        check(model.closes==(failure>=2?1U:0U),"every opened failure socket closes");
        model.now=600;boot_time_poll();check(boot_time.next==2600,"second failure backs off 2000 ticks");
        model.now=2600;boot_time_poll();check(boot_time.next==8600,"third failure backs off 6000 ticks");
        model.now=8600;boot_time_poll();check(boot_time.next==14600&&boot_time.retries==3,"backoff saturates");
        model.now=26000;boot_time_poll();check(model.expires==20000&&strstr(log_bytes,"trust_valid=0"),"expired old trust stays expired on refresh failure");
    }
    reset();model.configured=1;model.receive_error=1;boot_time_poll();check(model.closes==1&&!model.expires,"receive error closes without trust");
    model.now=boot_time.next;model.receive_error=0;boot_time_poll();check(!boot_time.retries&&model.expires>model.now,"recovery clears retry penalty");
    reset();model.configured=1;model.send_again=1;network_console();check(model.opens==1&&model.closes==1,"shutdown closes pending time exchange");
    printf("DEFAULT_BOOT_NATIVE_OK checks=%u boundary=modeled_syscall_nss actual_policy=true\n",checks);return 0;
}
