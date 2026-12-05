/* Actual selected NSS, binding resolver and wire decoder; raw ABI modeled. */
static unsigned seeded_calls,seeded_cases,seeded_nonce,seeded_again,seeded_partial,seeded_late;
static el_i64 seeded_error;
#define SEEDED_CHECK(label,condition) do{seeded_cases++;if(!(condition)){fprintf(stderr,"DNS_ENTROPY_SELECTED_ASSERT %s\n",label);exit(1);}}while(0)
static el_i64 seeded_model(el_u64 handle,el_u64 out,el_u64 bytes){
    seeded_calls++;SEEDED_CHECK("selected requests full sixteen bytes",bytes==64);
    SEEDED_CHECK("selected seed follows all configuration closes",select_closed==3);
    if(handle!=77)return -9;
    unsigned char *p=(unsigned char *)out;memset(p,0,(size_t)bytes);memcpy(p,"ERS1",4);
    p[4]=1;p[6]=48;p[8]=p[10]=1;p[16]=p[24]=p[32]=1;p[40]=16;
    p[48]=(unsigned char)seeded_nonce;p[49]=(unsigned char)(seeded_nonce>>8);
    if(seeded_partial){seeded_partial--;memset(p+48,0x5a,8);return -EL_AGAIN;}
    if(seeded_late)tick=100;
    if(seeded_again){seeded_again--;return -EL_AGAIN;}
    return seeded_error?seeded_error:64;
}
/* ENTROPY_TEST_BODY */
static void seeded_reset(void){
    select_reset();seeded_calls=seeded_again=seeded_partial=seeded_late=0;seeded_error=0;seeded_nonce=0x1234;
}
static el_net_result seeded_lookup(const char *host,el_u64 handle){
    return el_net_nss_selected_resolve_dhcp_seeded(host,&select_config,select_scratch,sizeof(select_scratch),&select_ip,&select_report,handle);
}
int main(void){
    if(seeded_prior_main())return 1;seeded_cases=0;
    seeded_reset();SEEDED_CHECK("seeded DHCP configuration loads",select_load()==EL_NET_OK);
    SEEDED_CHECK("selected literal needs no seed",seeded_lookup("203.0.113.10",0)==EL_NET_OK&&!seeded_calls&&!config_calls&&!opens&&!select_report.lookup_attempted);
    SEEDED_CHECK("selected files need no seed",seeded_lookup("LOCAL.ELARA.",0)==EL_NET_OK&&!seeded_calls&&!config_calls&&!opens&&!select_report.lookup_attempted);
    const el_i64 errors[]={-9,-13,-38,-22,-5,-116,-24};
    const el_net_result results[]={EL_NET_PERMISSION,EL_NET_PERMISSION,EL_NET_UNSUPPORTED,EL_NET_INVALID,EL_NET_IO,EL_NET_IO,EL_NET_IO};
    for(unsigned i=0;i<sizeof(errors)/sizeof(*errors);i++){
        seeded_reset();SEEDED_CHECK("selected error fixture loads",select_load()==EL_NET_OK);seeded_error=errors[i];
        SEEDED_CHECK("selected seed errors preserve errno and prevent ticket",seeded_lookup("www.baidu.com",77)==results[i]&&select_report.sources.system_error==errors[i]&&seeded_calls==1&&!config_calls&&!opens&&!select_report.lookup_attempted);
    }
    for(unsigned i=0;i<3;i++){
        seeded_reset();SEEDED_CHECK("selected nonce fixture loads",select_load()==EL_NET_OK);seeded_nonce=i==2?0x3412:0;request.nonce=seeded_nonce;
        /* The raw send model copies the real query into reply without changing
         * its ID. An echoed response alone would also accept a stale nonce. */
        SEEDED_CHECK("selected LE16 zero and repeat bind real request",seeded_lookup("www.baidu.com",77)==EL_NET_OK&&seeded_calls==1&&select_ip==0xcb007107&&select_report.lookup_attempted&&select_report.lookup.retirement==EL_DNS_CLOSED&&sends&&reply_size>=12&&reply[0]==(unsigned char)(seeded_nonce>>8)&&reply[1]==(unsigned char)seeded_nonce&&select_config.sources.dns.nonce==0x1234);
    }
    seeded_reset();SEEDED_CHECK("selected retry fixture loads",select_load()==EL_NET_OK);seeded_again=2;
    SEEDED_CHECK("selected AGAIN retains one logical lookup",seeded_lookup("www.baidu.com",77)==EL_NET_OK&&seeded_calls==3&&sends==1);
    seeded_reset();SEEDED_CHECK("selected late fixture loads",select_load()==EL_NET_OK);seeded_late=1;
    SEEDED_CHECK("selected completion deadline blocks ticket",seeded_lookup("www.baidu.com",77)==EL_NET_TIMEOUT&&seeded_calls==1&&!config_calls&&!opens&&!select_report.lookup_attempted);
    seeded_reset();SEEDED_CHECK("selected partial fixture loads",select_load()==EL_NET_OK);seeded_partial=1;seeded_error=-38;
    SEEDED_CHECK("selected first u64 Retry never publishes partial",seeded_lookup("www.baidu.com",77)==EL_NET_UNSUPPORTED&&seeded_calls==2&&!config_calls&&!opens&&!select_report.lookup_attempted);
    seeded_reset();SEEDED_CHECK("selected missing fixture loads",select_load()==EL_NET_OK);
    SEEDED_CHECK("selected missing handle has no authority",seeded_lookup("www.baidu.com",0)==EL_NET_PERMISSION&&seeded_calls==1&&!config_calls&&!opens);
    seeded_reset();select_files[0]="fixed\n";SEEDED_CHECK("selected fixed fixture loads",select_load()==EL_NET_OK);
    SEEDED_CHECK("seeded DHCP rejects fixed before literal",seeded_lookup("203.0.113.10",77)==EL_NET_INVALID&&!seeded_calls&&!config_calls&&!opens);
    seeded_reset();SEEDED_CHECK("selected explicit API fixture loads",select_load()==EL_NET_OK);
    SEEDED_CHECK("explicit nonce API remains caller controlled",select_lookup("www.baidu.com")==EL_NET_OK&&!seeded_calls&&sends==1);
    printf("DNS_ENTROPY_SELECTED_OK assertions=%u transport=modeled_only\n",seeded_cases);return 0;
}
