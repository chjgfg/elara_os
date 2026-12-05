/* Extends the original NSS EDNS syscall model; production codecs are unchanged. */
static const char *seed_case_id;
static unsigned seed_cases,seed_checks;
static unsigned entropy_calls,entropy_nonce,entropy_again,entropy_partial,entropy_waiting;
static unsigned entropy_sleeps,entropy_short,entropy_bad_magic,entropy_bad_quality,entropy_zero_identity;
static unsigned entropy_late,large_response,bad_identity_pending,bad_identity_sent,udp_receives;
static el_i64 entropy_error,entropy_sleep_error;
static el_u64 entropy_handle;
#define SASSERT(label,x) do{seed_checks++;if(!(x)){fprintf(stderr,"NSS_EDNS_SEEDED_ASSERT case=%s label=%s expression=%s line=%d\n",seed_case_id,label,#x,__LINE__);exit(1);}}while(0)
static void entropy_reset(void){
    entropy_calls=entropy_again=entropy_partial=entropy_waiting=entropy_sleeps=0;
    entropy_short=entropy_bad_magic=entropy_bad_quality=entropy_zero_identity=entropy_late=0;
    large_response=bad_identity_pending=bad_identity_sent=udp_receives=0;
    entropy_error=entropy_sleep_error=0;entropy_nonce=0x3412;entropy_handle=77;
}
static el_i64 entropy_model(el_u64 handle,el_u64 output,el_u64 size){
    SASSERT("AGAIN must sleep before resample",!entropy_waiting);
    SASSERT("complete sixteen byte seed request",size==64);
    SASSERT("seed follows configuration close",opened==closed_files);
    SASSERT("seed request uses original deadline",tick<input.transport.deadline);
    entropy_calls++;
    if(handle!=77)return -9;
    unsigned char *p=(unsigned char *)output;memset(p,0,(size_t)size);
    memcpy(p,"ERS1",4);p[4]=1;p[6]=48;p[8]=p[10]=1;
    p[16]=p[24]=p[32]=1;p[40]=16;
    p[48]=(unsigned char)entropy_nonce;p[49]=(unsigned char)(entropy_nonce>>8);
    for(unsigned i=2;i<16;i++)p[48+i]=(unsigned char)(0x80+i);
    if(entropy_partial){entropy_partial--;memset(p+48,0x5a,8);entropy_waiting=1;return -EL_AGAIN;}
    if(entropy_late)tick=input.transport.deadline;
    if(entropy_again){entropy_again--;entropy_waiting=1;return -EL_AGAIN;}
    if(entropy_error)return entropy_error;
    if(entropy_bad_magic)p[0]^=1;
    if(entropy_bad_quality)p[10]=2;
    if(entropy_zero_identity&1)p[16]=0;
    if(entropy_zero_identity&2)p[24]=0;
    if(entropy_zero_identity&4)p[32]=0;
    return entropy_short?63:64;
}
/* SEEDED_TEST_BODY */
static el_net_result seeded_lookup(const char *host){
    return el_net_nss_edns_resolve_seeded(host,&config,scratch,sizeof(scratch),&ip,&report,entropy_handle);
}
static void next_lookup(void){
    udp_opens=tcp_opens=udp_closed=tcp_closed=udp_sends=tcp_sends=0;
    question_size=udp_size=frame_size=frame_at=sent_size=0;
}
#define READY() SASSERT("load ready",load()==EL_NET_OK)
#define NO_NETWORK() (!udp_opens&&!tcp_opens&&!udp_sends&&!tcp_sends)
static void seeded_load_lazy(void){
    reset(NORMAL);READY();SASSERT("load consumes no seed",!entropy_calls&&NO_NETWORK());
    for(unsigned file=1;file<=3;file++){
        reset(NORMAL);deny_file=file;
        SASSERT("VFS denial consumes no seed",load()==EL_NET_PERMISSION&&!config.sources.ready&&!entropy_calls&&NO_NETWORK());
    }
    reset(NORMAL);READY();deny_file=1;positions[0]=0;
    SASSERT("failed reload is not usable",load()==EL_NET_PERMISSION&&!config.sources.ready&&!entropy_calls&&NO_NETWORK());
    SASSERT("failed reload cannot seed",seeded_lookup("local.elara")==EL_NET_INVALID&&!entropy_calls&&NO_NETWORK());
}
static void seeded_literal(void){
    reset(NORMAL);READY();entropy_handle=0;
    SASSERT("literal needs no seed",seeded_lookup("203.0.113.10")==EL_NET_OK&&ip==0xcb00710a&&report.transport.source==EL_NET_NSS_LITERAL&&!entropy_calls&&NO_NETWORK());
}
static void seeded_files(void){
    reset(NORMAL);READY();entropy_handle=0;
    SASSERT("files need no seed",seeded_lookup("LOCAL.ELARA.")==EL_NET_OK&&ip==0xcb007109&&report.transport.source==EL_NET_NSS_FILES&&!entropy_calls&&NO_NETWORK());
}
static void seeded_files_small(void){
    reset(NORMAL);READY();
    SASSERT("files preserve small scratch",el_net_nss_edns_resolve_seeded("local.elara",&config,scratch,512,&ip,&report,0)==EL_NET_OK&&!entropy_calls&&NO_NETWORK());
}
static void seeded_files_miss(void){
    reset(NORMAL);texts[0]="hosts: files\n";READY();entropy_handle=0;
    SASSERT("files miss does not seed",seeded_lookup("www.baidu.com")==EL_NET_NO_ADDRESS&&!entropy_calls&&NO_NETWORK());
}
static void seeded_nxdomain_files(void){
    reset(NX);texts[0]="hosts: dns files\n";expected_host="local.elara";READY();
    SASSERT("NXDOMAIN may continue files",seeded_lookup("LOCAL.ELARA.")==EL_NET_OK&&ip==0xcb007109&&report.transport.source==EL_NET_NSS_FILES&&report.edns.rcode==3&&entropy_calls==1&&udp_sends==1);
}
static void seeded_dns_permission(void){
    reset(UDP_DENY);texts[0]="hosts: dns files\n";expected_host="local.elara";READY();
    SASSERT("DNS permission stops files",seeded_lookup("local.elara")==EL_NET_PERMISSION);
    SASSERT("DNS permission preserves errno",report.transport.system_error==-13&&report.transport.dns.system_error==-13&&entropy_calls==1&&!udp_sends&&!tcp_opens&&ip==0x99999999);
}
static void seeded_badvers(void){
    reset(BADVERS);texts[0]="hosts: dns files\n";expected_host="local.elara";READY();
    SASSERT("BADVERS stops files",seeded_lookup("local.elara")==EL_NET_UNSUPPORTED&&report.edns.rcode==16&&report.transport.source==EL_NET_NSS_DNS&&entropy_calls==1&&udp_sends==1&&!tcp_opens&&ip==0x99999999);
}
static void seeded_udp(void){
    reset(NORMAL);READY();large_response=1;
    SASSERT("seeded UDP succeeds",seeded_lookup("www.baidu.com")==EL_NET_OK&&ip==0xcb007107);
    SASSERT("one seed transaction",entropy_calls==1&&udp_sends==1&&!tcp_opens&&udp_size>512);
    SASSERT("EDNS report preserved",report.edns.opt_present&&report.edns.udp_payload==1232&&report.edns.flags==0x8000&&report.transport.dns.transport==EL_NET_DNS_UDP);
}
static void seeded_tcp(void){
    reset(TC);READY();large_response=1;el_net_nss_edns_config before=config;
    SASSERT("seeded TCP succeeds",seeded_lookup("www.baidu.com")==EL_NET_OK&&ip==0xcb007107);
    SASSERT("TCP uses same seed and deadline",entropy_calls==1&&tcp_opens==1&&udp_closed==1&&tcp_closed==1&&frame_size>514&&report.transport.dns.fallback_attempted&&report.transport.dns.transport==EL_NET_DNS_TCP&&report.edns.opt_present&&!memcmp(&config,&before,sizeof(config)));
}
static void seeded_udp_only_tc(void){
    reset(TC);input.transport.fallback=EL_NET_DNS_UDP_ONLY;READY();
    SASSERT("explicit UDP only remains truncated",seeded_lookup("www.baidu.com")==EL_NET_TRUNCATED&&entropy_calls==1&&!tcp_opens&&udp_sends==1);
}
static void seeded_zero(void){
    reset(NORMAL);READY();entropy_nonce=0;
    SASSERT("zero nonce is valid",seeded_lookup("www.baidu.com")==EL_NET_OK&&entropy_calls==1&&be16(question)==0);
}
static void seeded_repeat(void){
    reset(NORMAL);READY();entropy_nonce=0x5555;
    SASSERT("first repeated nonce valid",seeded_lookup("www.baidu.com")==EL_NET_OK&&be16(question)==0x5555);
    next_lookup();SASSERT("second repeated nonce valid",seeded_lookup("www.baidu.com")==EL_NET_OK&&entropy_calls==2&&be16(question)==0x5555);
}
static void seeded_per_lookup(void){
    reset(NORMAL);READY();entropy_nonce=0xabcd;
    SASSERT("first lookup actual ID",seeded_lookup("www.baidu.com")==EL_NET_OK&&entropy_calls==1&&be16(question)==0xabcd);
    next_lookup();entropy_nonce=0x1357;
    SASSERT("second lookup actual ID",seeded_lookup("www.baidu.com")==EL_NET_OK&&entropy_calls==2&&be16(question)==0x1357);
}
static void seeded_config_unchanged(void){
    const unsigned modes[]={NORMAL,UDP_DENY,TC};
    for(unsigned i=0;i<3;i++){
        reset(modes[i]);READY();el_net_nss_edns_config before=config;
        el_net_result result=seeded_lookup("www.baidu.com");
        SASSERT("expected transport result",result==(modes[i]==UDP_DENY?EL_NET_PERMISSION:EL_NET_OK));
        SASSERT("caller config unchanged",!memcmp(&before,&config,sizeof(config)));
    }
}
static void seeded_missing(void){
    reset(NORMAL);READY();entropy_handle=0;
    SASSERT("missing seed denied",seeded_lookup("www.baidu.com")==EL_NET_PERMISSION);
    SASSERT("missing seed raw errno",report.transport.system_error==-9&&report.transport.dns.system_error==-9&&entropy_calls==1&&NO_NETWORK());
}
static void seeded_denied(void){
    reset(NORMAL);READY();entropy_error=-13;
    SASSERT("seed denied",seeded_lookup("www.baidu.com")==EL_NET_PERMISSION);
    SASSERT("seed raw errno preserved",report.transport.system_error==-13&&report.transport.dns.system_error==-13&&entropy_calls==1&&NO_NETWORK());
}
static void seeded_unsupported(void){
    reset(NORMAL);READY();entropy_error=-38;
    SASSERT("seed unsupported",seeded_lookup("www.baidu.com")==EL_NET_UNSUPPORTED&&report.transport.system_error==-38&&NO_NETWORK());
}
static void seeded_io(void){
    reset(NORMAL);READY();entropy_error=-5;
    SASSERT("seed IO",seeded_lookup("www.baidu.com")==EL_NET_IO&&report.transport.system_error==-5&&NO_NETWORK());
}
static void seeded_invalid(void){
    reset(NORMAL);READY();entropy_error=-22;
    SASSERT("seed invalid",seeded_lookup("www.baidu.com")==EL_NET_INVALID&&report.transport.system_error==-22&&NO_NETWORK());
}
static void seeded_short(void){
    reset(NORMAL);READY();entropy_short=1;
    SASSERT("short success rejected",seeded_lookup("www.baidu.com")==EL_NET_IO&&entropy_calls==1&&NO_NETWORK());
}
static void seeded_magic(void){
    reset(NORMAL);READY();entropy_bad_magic=1;
    SASSERT("bad ERS1 magic rejected",seeded_lookup("www.baidu.com")==EL_NET_INVALID&&NO_NETWORK());
}
static void seeded_quality(void){
    reset(NORMAL);READY();entropy_bad_quality=1;
    SASSERT("bad ERS1 quality rejected",seeded_lookup("www.baidu.com")==EL_NET_INVALID&&NO_NETWORK());
}
static void seeded_identity(void){
    for(unsigned i=1;i<=4;i*=2){reset(NORMAL);READY();entropy_zero_identity=i;
        SASSERT("zero ERS1 identity rejected",seeded_lookup("www.baidu.com")==EL_NET_INVALID&&NO_NETWORK());}
}
static void seeded_retry_success(void){
    reset(NORMAL);READY();entropy_again=2;el_u64 start=tick;
    SASSERT("retry success",seeded_lookup("www.baidu.com")==EL_NET_OK&&entropy_calls==3&&entropy_sleeps==2&&tick==start+2&&udp_sends==1);
}
static void seeded_retry_deadline(void){
    reset(NORMAL);READY();config.sources.dns.deadline=input.transport.deadline=tick+3;entropy_again=100;
    SASSERT("retry original deadline",seeded_lookup("www.baidu.com")==EL_NET_TIMEOUT&&tick==input.transport.deadline&&entropy_calls==3&&NO_NETWORK());
}
static void seeded_partial(void){
    reset(NORMAL);READY();entropy_partial=1;entropy_error=-38;
    SASSERT("partial word never published",seeded_lookup("www.baidu.com")==EL_NET_UNSUPPORTED&&entropy_calls==2&&entropy_sleeps==1&&NO_NETWORK());
}
static void seeded_late(void){
    reset(NORMAL);READY();entropy_late=1;
    SASSERT("late complete seed rejected",seeded_lookup("www.baidu.com")==EL_NET_TIMEOUT&&entropy_calls==1&&tick==input.transport.deadline&&NO_NETWORK());
}
static void seeded_sleep_error(void){
    reset(NORMAL);READY();entropy_again=1;entropy_sleep_error=-14;
    SASSERT("sleep error stops DNS",seeded_lookup("www.baidu.com")==EL_NET_IO&&report.transport.system_error==-14&&entropy_calls==1&&NO_NETWORK());
}
static void seeded_expired(void){
    reset(NORMAL);READY();tick=input.transport.deadline;
    SASSERT("expired call does not seed",seeded_lookup("www.baidu.com")==EL_NET_TIMEOUT&&!entropy_calls&&NO_NETWORK());
}
static void seeded_nonce_atomic(void){
    reset(NORMAL);entropy_late=1;unsigned nonce=0xfeed;el_net_nss_report direct={0};
    SASSERT("completed seed cannot publish after deadline",el_net_nss_seed_nonce(77,input.transport.deadline,&nonce,&direct)==EL_NET_TIMEOUT&&nonce==0xfeed&&NO_NETWORK());
    reset(NORMAL);entropy_error=-13;nonce=0xfeed;
    SASSERT("denied seed cannot publish nonce",el_net_nss_seed_nonce(77,input.transport.deadline,&nonce,&direct)==EL_NET_PERMISSION&&nonce==0xfeed&&direct.dns.system_error==-13&&NO_NETWORK());
}
static void seeded_bad_edns(void){
    reset(NORMAL);READY();config.edns.udp_payload=1233;
    SASSERT("invalid payload before seed",seeded_lookup("local.elara")==EL_NET_INVALID&&!entropy_calls&&NO_NETWORK());
    config.edns.udp_payload=1232;config.edns.dnssec_ok=2;
    SASSERT("invalid DO before seed",seeded_lookup("203.0.113.4")==EL_NET_INVALID&&!entropy_calls&&NO_NETWORK());
}
static void seeded_unready(void){
    reset(NORMAL);READY();config.sources.ready=0;
    SASSERT("unready before seed",seeded_lookup("www.baidu.com")==EL_NET_INVALID&&!entropy_calls&&NO_NETWORK());
}
static void seeded_bad_host(void){
    reset(NORMAL);READY();
    SASSERT("bad label before seed",seeded_lookup("a..b")==EL_NET_INVALID&&!entropy_calls&&NO_NETWORK());
    SASSERT("double root before seed",seeded_lookup("local.elara..")==EL_NET_INVALID&&!entropy_calls&&NO_NETWORK());
}
static void seeded_small_dns(void){
    reset(NORMAL);READY();
    SASSERT("DNS small scratch consumes one seed",el_net_nss_edns_resolve_seeded("www.baidu.com",&config,scratch,1231,&ip,&report,77)==EL_NET_TOO_BIG&&entropy_calls==1&&NO_NETWORK());
}
static void seeded_no_opt(void){
    reset(NO_OPT);READY();
    SASSERT("no OPT answer no plain retry",seeded_lookup("www.baidu.com")==EL_NET_OK&&!report.edns.opt_present&&entropy_calls==1&&udp_sends==1&&!tcp_opens);
}
static void seeded_tcp_denied(void){
    reset(TCP_DENY);READY();
    SASSERT("TCP53 separately denied",seeded_lookup("www.baidu.com")==EL_NET_PERMISSION&&report.transport.system_error==-13&&report.transport.dns.fallback_attempted&&entropy_calls==1&&udp_sends==1&&tcp_opens==1&&!tcp_sends);
}
static void seeded_wrong_id(void){
    reset(NORMAL);READY();bad_identity_pending=1;
    SASSERT("wrong ID ignored before valid",seeded_lookup("www.baidu.com")==EL_NET_OK&&ip==0xcb007107&&bad_identity_sent&&udp_receives==2&&entropy_calls==1&&!tcp_opens);
}
static void seeded_wrong_question(void){
    reset(NORMAL);READY();bad_identity_pending=2;
    SASSERT("wrong question ignored before valid",seeded_lookup("www.baidu.com")==EL_NET_OK&&ip==0xcb007107&&bad_identity_sent&&udp_receives==2&&entropy_calls==1&&!tcp_opens);
}
static void seeded_report_clear(void){
    reset(NORMAL);READY();SASSERT("first DNS report",seeded_lookup("www.baidu.com")==EL_NET_OK&&report.edns.opt_present);
    SASSERT("literal clears old reports",seeded_lookup("203.0.113.10")==EL_NET_OK&&report.transport.source==EL_NET_NSS_LITERAL&&!report.edns.opt_present&&!report.transport.dns.udp_attempts&&!report.transport.system_error&&entropy_calls==1&&udp_sends==1);
}
