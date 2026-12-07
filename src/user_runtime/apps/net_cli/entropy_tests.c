/* Expanded with the actual fixed CLI/NSS/DNS/HTTP chain, not a resolver stub. */
static unsigned entropy_calls,entropy_again,entropy_partial,entropy_waiting,entropy_cases;
static unsigned entropy_nonce,entropy_late,entropy_short,entropy_bad_header;
static el_i64 entropy_error,entropy_sleep_error;
static el_u64 entropy_first_tick;
#define ENTROPY_CHECK(label,condition) do{entropy_cases++;if(!(condition)){fprintf(stderr,"DNS_ENTROPY_ASSERT %s\n",label);exit(1);}}while(0)
static void entropy_reset(void){
    entropy_calls=entropy_again=entropy_partial=entropy_waiting=0;
    entropy_nonce=111;entropy_late=entropy_short=entropy_bad_header=0;entropy_error=entropy_sleep_error=0;entropy_first_tick=0;
}
static el_i64 entropy_model(el_u64 handle,el_u64 out,el_u64 size){
    if(entropy_waiting)ENTROPY_CHECK("AGAIN waits one tick before resampling",0);
    if(tick>=8100)ENTROPY_CHECK("seed remains within original CLI deadline",0);
    if(!entropy_calls)entropy_first_tick=tick;entropy_calls++;ENTROPY_CHECK("complete sixteen-byte request",size==64);
    ENTROPY_CHECK("seed follows final configuration close",opened==closed_files);
    if(handle!=77)return -9;
    unsigned char *packet=(unsigned char *)out;memset(packet,0,(size_t)size);
    memcpy(packet,"ERS1",4);packet[4]=1;packet[6]=48;packet[8]=packet[10]=1;
    packet[16]=packet[24]=packet[32]=1;packet[40]=16;
    packet[48]=(unsigned char)entropy_nonce;packet[49]=(unsigned char)(entropy_nonce>>8);
    if(entropy_partial){entropy_partial--;memset(packet+48,0x5a,8);entropy_waiting=1;return -EL_AGAIN;}
    if(entropy_late)tick=8100;
    if(entropy_again){entropy_again--;entropy_waiting=1;return -EL_AGAIN;}
    if(entropy_error)return entropy_error;
    if(entropy_bad_header)packet[10]=2;
    return entropy_short?63:64;
}
/* ENTROPY_TEST_BODY */
int main(void){
    if(entropy_prior_main())return 1;entropy_cases=0;
    reset(NORMAL);ENTROPY_CHECK("literal needs no seed",run(0,0,"203.0.113.4")==0&&!entropy_calls&&!udp_opens&&!http_sends);
    reset(NORMAL);ENTROPY_CHECK("files need no seed",run(0,0,"LOCAL.ELARA")==0&&!entropy_calls&&!udp_opens&&!http_sends);
    const char *targets[]={"203.0.113.4","local.elara","www.baidu.com"};
    for(unsigned i=0;i<3;i++){reset(NORMAL);deny_file=3;entropy_error=-38;
        ENTROPY_CHECK("VFS permission precedes every seed",run(0,0,targets[i])==1&&!entropy_calls&&!udp_opens&&!tcp_opens&&strstr(captured,"error=10"));}
    const el_i64 errors[]={-9,-13,-38,-22,-5,-116,-24};
    const unsigned results[]={10,10,5,2,8,8,8};
    for(unsigned i=0;i<sizeof(errors)/sizeof(*errors);i++)for(unsigned http=0;http<2;http++){
        reset(NORMAL);entropy_error=errors[i];char expected[32];snprintf(expected,sizeof(expected),"net: dns error=%u\n",results[i]);
        ENTROPY_CHECK("seed errors prevent DNS and HTTP",run((int)http,0,"www.baidu.com")==1&&entropy_calls==1&&!udp_opens&&!tcp_opens&&!execs&&!strcmp(captured,expected));
    }
    reset(NORMAL);entropy_short=1;ENTROPY_CHECK("short success never publishes nonce",run(0,0,"www.baidu.com")==1&&entropy_calls==1&&!udp_opens&&strstr(captured,"error=8"));
    reset(NORMAL);entropy_bad_header=1;ENTROPY_CHECK("untrusted header never publishes nonce",run(0,0,"www.baidu.com")==1&&entropy_calls==1&&!udp_opens&&strstr(captured,"error=2"));
    reset(NORMAL);entropy_late=1;ENTROPY_CHECK("seed completion obeys original deadline",run(1,0,"www.baidu.com")==28&&tick==8100&&entropy_calls==1&&!udp_opens&&!tcp_opens&&!execs);
    reset(NORMAL);entropy_again=2;entropy_nonce=0x3412;ENTROPY_CHECK("AGAIN sleeps before retry",run(0,0,"www.baidu.com")==0&&entropy_calls==3&&tick==entropy_first_tick+2&&dns_sends==1);
    reset(NORMAL);entropy_again=9000;ENTROPY_CHECK("AGAIN bounded by original deadline",run(0,0,"www.baidu.com")==28&&entropy_calls==8100-entropy_first_tick&&tick==8100&&!udp_opens);
    reset(NORMAL);entropy_again=1;entropy_sleep_error=-14;ENTROPY_CHECK("sleep error prevents DNS",run(0,0,"www.baidu.com")==1&&entropy_calls==1&&!udp_opens&&strstr(captured,"error=8"));
    reset(NORMAL);entropy_partial=1;entropy_error=-38;ENTROPY_CHECK("first u64 then Retry publishes nothing",run(0,0,"www.baidu.com")==1&&entropy_calls==2&&tick==entropy_first_tick+1&&!udp_opens&&strstr(captured,"error=5"));
    for(unsigned i=0;i<2;i++){reset(NORMAL);entropy_nonce=0;ENTROPY_CHECK("zero and repeated nonce remain valid",run(0,0,"www.baidu.com")==0&&entropy_calls==1&&dns_sends==1&&be16(rootdot_query)==0);}
    reset(NORMAL);entropy_nonce=0xabcd;ENTROPY_CHECK("LE16 seed binds actual DNS query",run(1,0,"www.baidu.com")==0&&entropy_calls==1&&be16(rootdot_query)==0xabcd&&http_sends&&execs==1);
    reset(NORMAL);char *args[]={"/bin/getent","hosts","www.baidu.com"},*env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    ENTROPY_CHECK("missing data has no authority",el_main(3,args,env)==1&&entropy_calls==1&&!udp_opens&&strstr(captured,"error=10"));
    reset(NORMAL);entropy_late=1;unsigned nonce=0xfeed;el_net_nss_report report={0};
    ENTROPY_CHECK("expired completion cannot publish nonce",el_net_nss_seed_nonce(77,8100,&nonce,&report)==EL_NET_TIMEOUT&&nonce==0xfeed&&!udp_opens);
    reset(NORMAL);entropy_error=-13;nonce=0xfeed;
    ENTROPY_CHECK("denial cannot publish nonce",el_net_nss_seed_nonce(77,8100,&nonce,&report)==EL_NET_PERMISSION&&nonce==0xfeed&&report.dns.system_error==-13&&!udp_opens);
    unsigned char bytes[]={0,1,2,3,4,5,6,7,8,9};
    for(unsigned offset=0;offset<2;offset++)for(unsigned width=0;width<=8;width++){
        el_u64 expected=0;for(unsigned i=0;i<width;i++)expected|=(el_u64)bytes[offset+i]<<(8*i);
        ENTROPY_CHECK("LE reader preserves every bounded width unaligned",el_entropy_le(bytes+offset,width)==expected);
    }
    printf("DNS_ENTROPY_FIXED_OK assertions=%u transport=modeled_only\n",entropy_cases);return 0;
}
