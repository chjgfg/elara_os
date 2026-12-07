/* Production NSS, bound resolver and SDK; only raw syscalls are modeled. */
static const char *select_files[4];
static el_u64 select_positions[4];
static unsigned select_opened[4],select_closed,select_denied,select_missing,select_read_error,select_close_error,select_cases;
static el_net_nss_selected_config select_config;
static el_net_nss_selected_report select_report;
static unsigned char select_scratch[1024];
static el_u64 select_ip;
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==48){
        el_namespace_request *r=(el_namespace_request *)a;check(b==sizeof(*r)&&!c&&r->operation==8,"selected original normalize ABI");
        check(r->path.size<r->capacity,"selected original normalize bound");
        memcpy(r->out,r->path.data,(size_t)r->path.size);return (el_i64)r->path.size;
    }
    if(call==11){
        const char *paths[]={"/etc/nss-dns.conf","/etc/nsswitch.conf","/etc/hosts","/etc/resolv.conf"};
        unsigned i=0;while(i<4&&(strlen(paths[i])!=b||memcmp((const void *)a,paths[i],(size_t)b)))i++;
        check(i<4&&c==(EL_READ|EL_CLOEXEC),"only fixed guest configuration paths");
        if(select_denied==i+1)return -13;if(select_missing==i+1)return -2;
        select_opened[i]++;return (el_i64)(20+i);
    }
    if(call==0){
        check(a>=20&&a<24&&c<=256,"selected original bounded VFS read");
        if(select_read_error)return -14;unsigned i=(unsigned)a-20;
        el_u64 n=strlen(select_files[i])-select_positions[i];if(n>c)n=c;if(n>7)n=7;
        memcpy((void *)b,select_files[i]+select_positions[i],(size_t)n);select_positions[i]+=n;return (el_i64)n;
    }
    if(call==8&&a>=20&&a<24){select_closed++;return select_close_error?-16:0;}
    if(call==49&&a==0){
        el_u64 *r=(el_u64 *)b;check(c==64&&r[0]==1&&r[1]==53000&&r[2]==0x0a000002&&r[3]==53,"fixed explicit resolv peer");
        opens++;return 7;
    }
    return adapter_mock_call(call,a,b,c);
}
static void select_reset(void){
    reset();select_denied=select_missing=select_read_error=select_close_error=select_closed=0;
    select_files[0]="dhcp 1 0\n";select_files[1]="hosts: files dns\n";
    select_files[2]="203.0.113.9 local.elara LOCAL-ALIAS.\n";select_files[3]="nameserver 10.0.0.2\n";
    memset(select_positions,0,sizeof(select_positions));memset(select_opened,0,sizeof(select_opened));select_ip=0;
}
static el_net_result select_load(void){
    el_net_nss_selected_transport t={{0,53000,0,100,0x1234,EL_NET_DNS_UDP_ONLY},3,10};
    select_cases++;return el_net_nss_selected_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report);
}
static el_net_result select_lookup(const char *host){
    select_cases++;return el_net_nss_selected_resolve_udp_only(host,&select_config,select_scratch,sizeof(select_scratch),&select_ip,&select_report);
}
static void select_configuration(void){
    select_reset();check(select_load()==EL_NET_OK&&select_config.mode==EL_NET_NSS_DHCP,"explicit DHCP selector loads");
    check(select_opened[0]==1&&select_opened[1]==1&&select_opened[2]==1&&!select_opened[3]&&select_closed==3,"DHCP never reads static resolv");
    check(select_lookup("LOCAL.ELARA.")==EL_NET_OK&&select_ip==0xcb007109&&!config_calls&&!opens&&!select_report.lookup_attempted,"files mint no DHCP ticket");
    check(select_lookup("203.0.113.10")==EL_NET_OK&&!config_calls&&!opens&&!select_report.lookup_attempted,"literal mint no DHCP ticket");
    check(select_lookup("www.baidu.com")==EL_NET_OK&&select_ip==0xcb007107&&select_report.lookup_attempted,"DHCP address delivered");
    check(select_report.lookup.kind==EL_DNS_LOOKUP_ADDRESS&&select_report.lookup.binding==EL_DNS_SOCKET_APPLIED_PUBLICATION&&select_report.lookup.retirement==EL_DNS_CLOSED,"entire bound result retained");
    check(select_report.lookup.identity.words[3]==current[3]&&select_report.lookup.server==expected_server&&select_report.lookup.config_calls==config_calls&&select_report.lookup.close_return==0,"original ticket and diagnostics retained");
    select_reset();select_files[0]="fixed\r\n";check(select_load()==EL_NET_OK&&select_config.mode==EL_NET_NSS_FIXED&&select_opened[3]==1,"fixed reads original resolver");
    check(select_lookup("www.baidu.com")==EL_NET_OK&&select_ip==0xcb007107&&!config_calls&&!select_report.lookup_attempted&&opens==1,"fixed reuses original DNS");
    check(el_net_nss_selected_resolve_dhcp("local.elara",&select_config,select_scratch,sizeof(select_scratch),&select_ip,&select_report)==EL_NET_INVALID,"DHCP worker explicitly rejects fixed configuration");
    select_reset();check(select_load()==EL_NET_OK,"DHCP worker config loads");
    check(el_net_nss_selected_resolve_dhcp("www.baidu.com",&select_config,select_scratch,sizeof(select_scratch),&select_ip,&select_report)==EL_NET_OK&&select_ip==0xcb007107,"DHCP worker uses original shared NSS");
    select_config.sources.dns.fallback=EL_NET_DNS_TCP_ON_TC;
    check(select_lookup("local.elara")==EL_NET_INVALID&&!select_report.lookup_attempted,"UDP worker refuses TCP policy before files");
    const char *bad[]={"","auto","dhcp","dhcp 0 0","dhcp 5 0","dhcp 1 2","dhcp 01 0","dhcp 1 00","dhcp 1 0 extra","fixed extra","fixed\nfixed","dhcp\n1 0","dhcp 1\n0","fixed #comment","fixed\n\n","dhcp 1 0\177"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){select_reset();select_files[0]=bad[i];
        check(select_load()==EL_NET_INVALID&&!select_config.sources.ready&&!select_opened[1],"malformed selector fails closed");
        check(select_lookup("local.elara")==EL_NET_INVALID&&!config_calls&&!opens,"failed reload unusable");}
    for(unsigned i=1;i<=2;i++){select_reset();if(i==1)select_denied=1;else select_missing=1;
        check(select_load()==(i==1?EL_NET_PERMISSION:EL_NET_IO)&&!select_config.sources.ready&&select_report.sources.config_file==EL_NET_NSS_SELECT_FILE,"missing or denied selector never defaults");}
    char oversized[66];memset(oversized,' ',65);oversized[65]=0;select_reset();select_files[0]=oversized;
    check(select_load()==EL_NET_TOO_BIG&&!select_config.sources.ready&&select_closed==1,"selector capacity enforced");
    select_reset();select_read_error=1;check(select_load()==EL_NET_IO&&select_report.sources.system_error==-14&&select_closed==1,"selector read errno retained");
    select_reset();select_close_error=1;check(select_load()==EL_NET_IO&&select_report.sources.system_error==-16&&!select_config.sources.ready,"selector close errno retained");
    select_reset();select_files[0]="dhcp 1 1";request.dns_slot=1;expected_server=0x0a000036;
    check(select_load()==EL_NET_OK&&select_lookup("www.youtube.com")==EL_NET_OK&&select_report.lookup.server==expected_server,"explicit second slot retained");
}
static void select_failures(void){
    unsigned states[]={EL_DNS_UNAVAILABLE,EL_DNS_BLOCKED,EL_DNS_STALE,EL_DNS_FOREIGN_SERVICE};
    el_dns_lookup_kind kinds[]={EL_DNS_LOOKUP_UNAVAILABLE,EL_DNS_LOOKUP_BLOCKED,EL_DNS_LOOKUP_STALE,EL_DNS_LOOKUP_FOREIGN_SERVICE};
    for(unsigned i=0;i<4;i++){select_reset();select_files[1]="hosts: dns files\n";check(select_load()==EL_NET_OK,"failure config loads");state=states[i];
        check(select_lookup("local.elara")!=EL_NET_OK&&select_report.sources.source==EL_NET_NSS_DNS&&select_report.lookup.kind==kinds[i]&&!opens,"non-ready DHCP never falls back to files");}
    select_reset();select_files[1]="hosts: dns files\n";check(select_load()==EL_NET_OK,"no-server config loads");dns_mask=2;
    check(select_lookup("local.elara")==EL_NET_IO&&select_report.lookup.kind==EL_DNS_LOOKUP_NO_SERVER&&!opens,"absent slot never falls back");
    enum mode modes[]={CONFIG_DENIED,OPEN_DENIED,SEND_DENIED,CLOSE_BUSY,SEND_AND_CLOSE,LATE_RECEIVE,LATE_CLOSE,CLOSE_CHANGE,BINDING_REVOKED,DNS_TC};
    for(unsigned i=0;i<sizeof(modes)/sizeof(*modes);i++){select_reset();select_files[1]="hosts: dns files\n";check(select_load()==EL_NET_OK,"error config loads");mode=modes[i];
        check(select_lookup("local.elara")!=EL_NET_OK&&select_report.sources.source==EL_NET_NSS_DNS,"DHCP errors never hide behind files");
        if(mode==CLOSE_BUSY||mode==SEND_AND_CLOSE)check(select_report.lookup.kind==EL_DNS_LOOKUP_CLEANUP_FAILED&&select_report.lookup.close_return==-EL_BUSY,"cleanup failure preserved");
        if(mode==SEND_AND_CLOSE)check(select_report.lookup.cause==EL_DNS_LOOKUP_TRANSPORT_ERROR&&select_report.lookup.error==-13,"both original failures preserved");
        if(mode==CLOSE_CHANGE)check(select_report.lookup.kind==EL_DNS_LOOKUP_STALE&&select_report.lookup.address==0,"post-close stale blocks NSS delivery");
    }
    select_reset();select_files[1]="hosts: dns files\n";check(select_load()==EL_NET_OK,"NXDOMAIN config loads");mode=DNS_NXDOMAIN;
    check(select_lookup("local.elara")==EL_NET_OK&&select_ip==0xcb007109&&select_report.sources.source==EL_NET_NSS_FILES&&select_report.lookup.kind==EL_DNS_LOOKUP_DNS_ERROR&&select_report.lookup.dns_result==EL_NET_NO_ADDRESS,"only DNS no-address continues source order");
    select_reset();check(select_load()==EL_NET_OK,"deadline config loads");tick=100;
    check(select_lookup("www.baidu.com")==EL_NET_TIMEOUT&&!opens&&!config_calls,"absolute deadline preserved");
}
static el_net_result select_dhcp_load(const el_net_nss_selected_transport *t,el_net_nss_selected_config *c,
    unsigned char *p,el_u64 cap,el_net_nss_selected_report *r){
    select_cases++;return el_net_nss_selected_load_dhcp(t,c,p,cap,r);
}
static void select_dhcp_loader(void){
    el_net_nss_selected_transport t={{0,53000,0,100,0x1234,EL_NET_DNS_UDP_ONLY},3,10};
    select_reset();check(select_load()==EL_NET_OK,"generic DHCP reference loads");
    el_net_nss_selected_config original=select_config;el_net_nss_selected_report report=select_report;
    select_reset();check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_OK
        &&!memcmp(&select_config,&original,sizeof(original))&&!memcmp(&select_report,&report,sizeof(report))
        &&select_closed==3&&!select_opened[3]&&!config_calls&&!opens,"DHCP loader shares identical source configuration and report");
    check(select_lookup("www.baidu.com")==EL_NET_OK&&select_ip==0xcb007107,"DHCP loader reaches bound publication");
    select_reset();select_files[0]="fixed\n";
    check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_INVALID
        &&select_config.mode==EL_NET_NSS_FIXED&&!select_config.sources.ready&&select_opened[0]==1
        &&!select_opened[1]&&!select_opened[2]&&!select_opened[3]&&select_closed==1&&!config_calls&&!opens,
        "DHCP loader rejects fixed before all source reads");
    select_reset();check(select_dhcp_load(0,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_INVALID&&!select_opened[0],"DHCP loader rejects null transport before VFS");
    select_reset();check(select_dhcp_load(&t,0,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_INVALID&&!select_opened[0],"DHCP loader rejects null config before VFS");
    select_reset();check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),0)==EL_NET_INVALID&&!select_opened[0],"DHCP loader rejects null report before VFS");
    select_reset();check(select_dhcp_load(&t,&select_config,0,sizeof(select_scratch),&select_report)==EL_NET_INVALID&&!select_opened[0],"DHCP loader rejects null scratch before VFS");
    for(unsigned i=0;i<2;i++){select_reset();check(select_dhcp_load(&t,&select_config,select_scratch,i?4097:511,&select_report)==EL_NET_INVALID&&!select_opened[0],"DHCP loader keeps original scratch capacity");}
    select_reset();check(select_dhcp_load(&t,&select_config,select_scratch,512,&select_report)==EL_NET_OK&&select_config.sources.ready,"DHCP loader accepts original minimum capacity");
    const char *bad[]={"","auto","dhcp 0 0","dhcp 1 2","dhcp 1 0 extra"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){select_reset();select_files[0]=bad[i];check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_INVALID&&!select_opened[1]&&!select_config.sources.ready,"DHCP loader malformed selector remains unusable");}
    for(unsigned i=0;i<4;i++){select_reset();if(i==0)select_denied=1;else if(i==1)select_missing=1;else if(i==2)select_read_error=1;else select_close_error=1;
        check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==(i?EL_NET_IO:EL_NET_PERMISSION)&&!select_opened[1]&&!select_config.sources.ready,"DHCP loader preserves VFS failures without fallback");}
    select_reset();t.attempts=0;check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_INVALID&&!select_opened[1],"DHCP loader rejects zero attempts");
    select_reset();t.attempts=3;t.dns.fallback=EL_NET_DNS_TCP_ON_TC;t.dns.tcp_port=53001;check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_INVALID&&!select_opened[1],"DHCP loader never downgrades TCP policy");
    select_reset();t.dns.fallback=EL_NET_DNS_UDP_ONLY;t.dns.tcp_port=0;tick=100;check(select_dhcp_load(&t,&select_config,select_scratch,sizeof(select_scratch),&select_report)==EL_NET_TIMEOUT&&!select_opened[0],"DHCP loader keeps original absolute deadline");
}
int main(void){
    char *argv[]={"adapter",0};adapter_regression_main(1,argv);
    select_configuration();select_failures();select_dhcp_loader();
    printf("NSS_SELECTED_NATIVE_OK cases=%u checks=%u transport=modeled_only\n",select_cases,checks);return 0;
}
