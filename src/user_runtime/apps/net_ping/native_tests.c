#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned calls,opens,sends,receives,closes,yields,loads,resolves,mode;
static el_u64 now,tick_step;
static unsigned char payload[16];
static char printed[2048];
static unsigned printed_bytes;
static el_i64 mock_call(el_u64 number,el_u64 a,el_u64 b,el_u64 c){
    ++calls;
    if(number==4){now+=tick_step;return (el_i64)now;}
    if(number==10)return 7;
    if(number==9){++yields;return 0;}
    if(number==8){assert(a==11);++closes;if(mode==13)now=8001;return mode==9?-5:0;}
    assert(number==49 && c==64);el_u64 *r=(el_u64 *)(uintptr_t)b;
    if(a==0){++opens;assert(r[0]==9 && r[2]==0x7f000001 && r[4]==3 && r[5]==1);return mode==1?-13:11;}
    assert(r[0]==11 && r[2]==20 && !r[3]);
    unsigned char *bytes=(unsigned char *)(uintptr_t)r[1];
    if(a==1){
        ++sends;assert(bytes[0]==0 && bytes[1]==0 && bytes[2]==1 && bytes[3]==0);
        memcpy(payload,bytes+4,16);
        if(mode==2)return -5;
        if(mode==3 || (mode==4 && sends==1))return -EL_AGAIN;
        return 20;
    }
    assert(a==2);++receives;
    if(mode==5 || (mode==4 && receives==1))return -EL_AGAIN;
    bytes[0]=mode==6?0:1;bytes[1]=0;bytes[2]=mode==7?2:1;bytes[3]=0;
    memcpy(bytes+4,payload,16);if(mode==8)bytes[4]^=1;return 20;
}
el_i64 el_write_all(el_u64 h,const void *bytes,el_u64 n){
    assert(h==3 || h==4);if(mode==10)return -5;
    assert(n<sizeof(printed)-printed_bytes);memcpy(printed+printed_bytes,bytes,(size_t)n);
    printed_bytes+=(unsigned)n;printed[printed_bytes]=0;return (el_i64)n;
}
el_net_result el_net_nss_load(const el_net_dns_config *config,el_net_nss_config *out,unsigned char *scratch,el_u64 capacity,el_net_nss_report *report){
    (void)out;(void)scratch;(void)report;++loads;assert(capacity==4096 && config->udp_port==53000 && config->fallback==EL_NET_DNS_UDP_ONLY);
    return mode==11?EL_NET_PERMISSION:EL_NET_OK;
}
el_net_result el_net_nss_resolve_udp_only(const char *host,const el_net_nss_config *config,unsigned char *scratch,el_u64 capacity,el_u64 *ip,el_net_nss_report *report){
    (void)config;(void)scratch;(void)report;++resolves;assert(capacity==4096 && host);*ip=0x7f000001;return mode==12?EL_NET_NO_ADDRESS:EL_NET_OK;
}
static int run(char **argv,el_u64 argc,unsigned behavior){
    calls=opens=sends=receives=closes=yields=loads=resolves=printed_bytes=0;
    mode=behavior;now=0;tick_step=(mode==3 || mode==5)?1000:1;printed[0]=0;
    char *env[]={"ELARA_STDOUT=3","ELARA_STDERR=4",0};return el_main(argc,argv,env);
}
int main(void){
    char *valid[]={"/bin/ping","-c","1","www.baidu.com",0};
    assert(run(valid,4,0)==0 && opens==1 && sends==1 && receives==1 && closes==1);
    assert(strstr(printed,"1 packets transmitted, 1 received"));
    assert(run(valid,4,4)==0 && sends==2 && receives==2 && yields==2 && closes==1);
    for(unsigned behavior=1;behavior<=13;behavior++){
        int expected=(behavior==3 || behavior==5 || behavior==13)?28:behavior==4?0:behavior==10?23:1;
        assert(run(valid,4,behavior)==expected);
        if(behavior==1 || behavior==11 || behavior==12)assert(closes==0);else assert(closes==1);
    }
    const char *bad[]={"","-host","host-","a..b","a/b","https://www.baidu.com","a b","a;id"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){valid[3]=(char *)bad[i];assert(run(valid,4,0)==2 && !loads && !opens && !calls);}
    valid[3]="www.youtube.com";assert(run(valid,4,0)==0);
    valid[2]="2";assert(run(valid,4,0)==2 && !loads && !calls);
    valid[2]="1";assert(run(valid,3,0)==2 && !loads && !calls);
    puts("PING_CLI_NATIVE_OK cases=26 transport=modeled_only");return 0;
}
