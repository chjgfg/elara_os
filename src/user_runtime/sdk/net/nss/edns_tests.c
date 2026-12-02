/* Production fixed-VFS NSS and EDNS resolver, modeled syscalls only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define MUST(x) do{if(!(x)){fprintf(stderr,"NSS_EDNS_MODEL %s line=%d\n",#x,__LINE__);exit(2);}}while(0)
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"NSS_EDNS_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{cases++;CHECK(x);}while(0)
enum {NORMAL,NX,BADVERS,TC,UDP_DENY,TCP_DENY,READ_LATE,MALFORMED,NO_OPT};
static const char *texts[3],*expected_host;
static el_u64 positions[3],tick,ip,question_size,udp_size,frame_size,frame_at,sent_size;
static unsigned mode,cases,checks,opened,closed_files,open_calls,read_calls,deny_file;
static unsigned udp_opens,tcp_opens,udp_closed,tcp_closed,udp_sends,tcp_sends,plain_query;
static unsigned read_error,close_error;
static unsigned char question[512],udp_reply[512],frame[512],sent[512],scratch[2048];
static el_net_dns_edns_config input;
static el_net_nss_edns_config config;
static el_net_nss_edns_report report;
static unsigned be16(const unsigned char *p){return ((unsigned)p[0]<<8)|p[1];}
static void reset(unsigned which){
    mode=which;tick=10;ip=0x99999999;question_size=udp_size=frame_size=frame_at=sent_size=0;
    opened=closed_files=open_calls=read_calls=deny_file=udp_opens=tcp_opens=0;
    udp_closed=tcp_closed=udp_sends=tcp_sends=plain_query=read_error=close_error=0;
    texts[0]="hosts: files dns\n";texts[1]="203.0.113.9 Local.Elara local-alias.\n";
    texts[2]="nameserver 10.0.0.2\n";positions[0]=positions[1]=positions[2]=0;
    input=(el_net_dns_edns_config){{0,53000,54000,10000,0x1234,EL_NET_DNS_TCP_ON_TC},{1232,1}};
    memset(&config,0x55,sizeof(config));memset(&report,0x55,sizeof(report));
    expected_host="www.baidu.com";
}
static el_u64 response(unsigned char *p,int truncated){
    memcpy(p,question,(size_t)question_size);p[2]=(unsigned char)(truncated?0x83:0x81);
    p[3]=(unsigned char)(mode==NX?0x83:0x80);p[6]=0;p[7]=(unsigned char)(!truncated&&mode!=NX);
    p[8]=p[9]=p[10]=0;p[11]=(unsigned char)(!plain_query&&mode!=NO_OPT);el_u64 at=question_size;
    if(!truncated&&mode!=NX){const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,7};
        memcpy(p+at,a,sizeof(a));at+=sizeof(a);}
    if(!plain_query&&mode!=NO_OPT){
        const unsigned char opt[]={0,0,41,4,208,(unsigned char)(mode==BADVERS),0,0x80,0,0,0};
        memcpy(p+at,opt,sizeof(opt));at+=sizeof(opt);
    }
    if(mode==MALFORMED){p[at-1]=1;p[at++]=0;}return at;
}
static void accept_query(const unsigned char *p,el_u64 size){
    unsigned char expected[272];el_u64 used=0;
    MUST(el_net_dns_query(expected_host,0x1234,expected,sizeof(expected),&used)==EL_NET_OK);
    CHECK(size==used+(plain_query?0:11)&&be16(p+10)==(plain_query?0:1));
    CHECK(!memcmp(p,expected,10)&&!memcmp(p+12,expected+12,(size_t)(used-12)));
    if(!plain_query){const unsigned char *opt=p+used;
        CHECK(!opt[0]&&be16(opt+1)==41&&be16(opt+3)==config.edns.udp_payload
            &&!opt[5]&&!opt[6]&&be16(opt+7)==(config.edns.dnssec_ok?0x8000:0)&&!be16(opt+9));}
    memcpy(question,expected,(size_t)used);question_size=used;
    udp_size=response(udp_reply,mode==TC||mode==TCP_DENY);
    el_u64 body=response(frame+2,0);frame[0]=(unsigned char)(body>>8);frame[1]=(unsigned char)body;frame_size=body+2;
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;if(call==10)return 11;
    if(call==26){CHECK(a==tick+1);tick=a;return 0;}
    if(call==48){el_namespace_request *r=(el_namespace_request *)a;
        CHECK(b==sizeof(*r)&&!c&&r->operation==8&&r->path.size<r->capacity);
        memcpy(r->out,r->path.data,(size_t)r->path.size);return (el_i64)r->path.size;}
    if(call==11){
        CHECK(c==(EL_READ|EL_CLOEXEC));open_calls++;
        const char *paths[]={"/etc/nsswitch.conf","/etc/hosts","/etc/resolv.conf"};unsigned file=0;
        while(file<3&&(strlen(paths[file])!=b||memcmp((const void *)a,paths[file],(size_t)b)))file++;
        CHECK(file<3);if(deny_file==file+1)return -13;opened++;return 20+file;
    }
    if(call==0){CHECK(c<=256&&a>=20&&a<=22);unsigned file=(unsigned)a-20;read_calls++;
        if(read_error)return -14;if(read_calls%3==1)return -EL_AGAIN;
        el_u64 size=strlen(texts[file])-positions[file];if(size>c)size=c;if(size>7)size=7;
        memcpy((void *)b,texts[file]+positions[file],(size_t)size);positions[file]+=size;return (el_i64)size;}
    if(call==8){if(a>=20&&a<=22){closed_files++;return close_error?-16:0;}
        CHECK(a==7||a==8);if(a==7)udp_closed++;else tcp_closed++;return 0;}
    MUST(call==49&&c==64);const el_u64 *r=(const el_u64 *)b;CHECK(!r[6]&&!r[7]);
    if(a==0){CHECK(r[2]==0x0a000002&&r[3]==53&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1);
        if(r[0]==1){CHECK(r[1]==53000);udp_opens++;return mode==UDP_DENY?-13:7;}
        CHECK(r[0]==2&&r[1]==54000&&udp_closed==1);tcp_opens++;return mode==TCP_DENY?-13:8;}
    CHECK(!r[3]&&!r[4]&&!r[5]&&r[2]>0&&r[2]<=EL_NET_TRANSFER_BYTES);
    unsigned char *p=(unsigned char *)r[1];el_u64 size=r[2];
    if(r[0]==7){CHECK(!udp_closed);
        if(a==1){udp_sends++;accept_query(p,size);return (el_i64)size;}
        CHECK(a==2&&size==(plain_query?512:config.edns.udp_payload));
        MUST(udp_size<=size);memcpy(p,udp_reply,(size_t)udp_size);if(mode==READ_LATE)tick=10000;return (el_i64)udp_size;}
    CHECK(r[0]==8&&!tcp_closed);
    if(a==1){tcp_sends++;if(tcp_sends%3==1)return -EL_AGAIN;if(size>5)size=5;
        MUST(sent_size+size<=sizeof(sent));memcpy(sent+sent_size,p,(size_t)size);sent_size+=size;return (el_i64)size;}
    CHECK(a==2&&sent_size==question_size+13&&be16(sent)==question_size+11);
    CHECK(!memcmp(sent+2,question,10)&&!memcmp(sent+14,question+12,(size_t)(question_size-12))&&be16(sent+12)==1);
    CHECK(be16(sent+2+question_size+1)==41&&be16(sent+2+question_size+3)==config.edns.udp_payload);
    if(size>11)size=11;if(size>frame_size-frame_at)size=frame_size-frame_at;
    memcpy(p,frame+frame_at,(size_t)size);frame_at+=size;return (el_i64)size;
}
static el_net_result load(void){return el_net_nss_edns_load(&input,&config,scratch,sizeof(scratch),&report);}
static el_net_result lookup(const char *host){return el_net_nss_edns_resolve(host,&config,scratch,sizeof(scratch),&ip,&report);}
int main(void){
    reset(NORMAL);CASE(load()==EL_NET_OK&&config.sources.ready&&opened==3&&closed_files==3&&!udp_opens);
    CASE(config.sources.dns.server==0x0a000002&&config.edns.udp_payload==1232&&config.edns.dnssec_ok==1);
    input.edns=(el_net_dns_edns){512,0};CASE(config.edns.udp_payload==1232&&config.edns.dnssec_ok==1);
    CASE(lookup("LOCAL.ELARA.")==EL_NET_OK&&ip==0xcb007109&&report.transport.source==EL_NET_NSS_FILES&&!udp_opens&&!report.edns.opt_present);
    CASE(lookup("203.0.113.10")==EL_NET_OK&&ip==0xcb00710a&&report.transport.source==EL_NET_NSS_LITERAL&&!udp_opens);
    CASE(lookup("www.baidu.com")==EL_NET_OK&&ip==0xcb007107&&udp_opens==1&&!tcp_opens&&udp_closed==1);
    CASE(report.transport.source==EL_NET_NSS_DNS&&report.transport.dns.transport==EL_NET_DNS_UDP
        &&report.edns.opt_present&&report.edns.udp_payload==1232&&report.edns.flags==0x8000);
    CASE(lookup("local-alias")==EL_NET_OK&&!report.edns.opt_present&&!report.transport.dns.udp_attempts&&udp_opens==1);
    reset(TC);CHECK(load()==EL_NET_OK);CASE(lookup("www.baidu.com")==EL_NET_OK&&tcp_opens==1&&udp_closed==1&&tcp_closed==1);
    CASE(report.transport.dns.transport==EL_NET_DNS_TCP&&report.transport.dns.fallback_attempted&&report.edns.opt_present);
    reset(NO_OPT);CHECK(load()==EL_NET_OK);CASE(lookup("www.baidu.com")==EL_NET_OK&&!report.edns.opt_present&&udp_sends==1&&!tcp_opens);
    reset(NX);texts[0]="hosts: dns files\n";expected_host="local.elara";CHECK(load()==EL_NET_OK);
    CASE(lookup("LOCAL.ELARA.")==EL_NET_OK&&ip==0xcb007109&&report.transport.source==EL_NET_NSS_FILES&&report.edns.rcode==3&&udp_opens==1);
    reset(NX);CHECK(load()==EL_NET_OK);CASE(lookup("www.baidu.com")==EL_NET_NO_ADDRESS&&report.edns.rcode==3&&ip==0x99999999);
    reset(BADVERS);texts[0]="hosts: dns files\n";expected_host="local.elara";CHECK(load()==EL_NET_OK);
    CASE(lookup("local.elara")==EL_NET_UNSUPPORTED&&report.transport.source==EL_NET_NSS_DNS&&report.edns.rcode==16&&udp_sends==1&&!tcp_opens&&ip==0x99999999);
    reset(MALFORMED);CHECK(load()==EL_NET_OK);CASE(lookup("www.baidu.com")==EL_NET_INVALID&&udp_sends==1&&!tcp_opens);
    reset(UDP_DENY);texts[0]="hosts: dns files\n";expected_host="local.elara";CHECK(load()==EL_NET_OK);
    CASE(lookup("local.elara")==EL_NET_PERMISSION&&report.transport.source==EL_NET_NSS_DNS&&report.transport.system_error==-13&&udp_opens==1&&!udp_sends&&!tcp_opens&&ip==0x99999999);
    reset(TCP_DENY);texts[0]="hosts: dns files\n";expected_host="local.elara";CHECK(load()==EL_NET_OK);
    CASE(lookup("local.elara")==EL_NET_PERMISSION&&report.transport.system_error==-13&&report.transport.dns.fallback_attempted&&tcp_opens==1&&!tcp_sends&&ip==0x99999999);
    reset(READ_LATE);texts[0]="hosts: dns files\n";expected_host="local.elara";CHECK(load()==EL_NET_OK);
    CASE(lookup("local.elara")==EL_NET_TIMEOUT&&report.transport.source==EL_NET_NSS_DNS&&!tcp_opens&&ip==0x99999999);
    for(unsigned file=1;file<=3;file++){reset(NORMAL);deny_file=file;
        CASE(load()==EL_NET_PERMISSION&&!config.sources.ready&&report.transport.system_error==-13&&report.transport.config_file==(el_net_nss_file)file&&!udp_opens);
        CHECK(opened==file-1&&closed_files==file-1);CASE(lookup("local.elara")==EL_NET_INVALID&&!udp_opens);}
    reset(NORMAL);CHECK(load()==EL_NET_OK);config.sources.ready=0;CASE(lookup("local.elara")==EL_NET_INVALID&&!udp_opens);
    reset(NORMAL);read_error=1;CASE(load()==EL_NET_IO&&!config.sources.ready&&opened==1&&closed_files==1&&report.transport.system_error==-14);
    reset(NORMAL);close_error=1;CASE(load()==EL_NET_IO&&!config.sources.ready&&report.transport.system_error==-16);
    reset(NORMAL);texts[0]="hosts: files\n";deny_file=3;CASE(load()==EL_NET_OK&&opened==2);
    CASE(lookup("www.baidu.com")==EL_NET_NO_ADDRESS&&!udp_opens);
    reset(NORMAL);texts[0]="hosts: dns\n";deny_file=2;CASE(load()==EL_NET_OK&&opened==2);
    expected_host="www.youtube.com";CASE(lookup("WWW.YOUTUBE.COM.")==EL_NET_OK&&udp_opens==1);
    reset(NORMAL);input.edns.udp_payload=511;CASE(load()==EL_NET_INVALID&&!open_calls&&!config.sources.ready);
    reset(NORMAL);input.edns.udp_payload=1233;CASE(load()==EL_NET_INVALID&&!open_calls&&!config.sources.ready);
    reset(NORMAL);input.edns.dnssec_ok=2;CASE(load()==EL_NET_INVALID&&!open_calls);
    reset(NORMAL);input.transport.server=0x08080808;CASE(load()==EL_NET_INVALID&&!open_calls);
    reset(NORMAL);input.edns=(el_net_dns_edns){512,0};CHECK(load()==EL_NET_OK);CASE(lookup("www.baidu.com")==EL_NET_OK&&udp_opens==1);
    reset(NORMAL);CHECK(load()==EL_NET_OK);
    CASE(el_net_nss_edns_resolve("www.baidu.com",&config,scratch,1231,&ip,&report)==EL_NET_TOO_BIG&&!udp_opens);
    CASE(el_net_nss_edns_resolve("local.elara",&config,scratch,512,&ip,&report)==EL_NET_OK&&!udp_opens);
    CASE(lookup("local.elara..")==EL_NET_INVALID&&!udp_opens);CASE(lookup("www.baidu.com..")==EL_NET_INVALID&&!udp_opens);
    CASE(lookup("999.1.1.1")==EL_NET_INVALID&&!udp_opens);
    config.edns.udp_payload=1233;CASE(lookup("local.elara")==EL_NET_INVALID&&!udp_opens);
    reset(NORMAL);CHECK(load()==EL_NET_OK);config.edns.dnssec_ok=2;CASE(lookup("203.0.113.10")==EL_NET_INVALID&&!udp_opens);
    reset(NORMAL);input.transport.deadline=10;CASE(load()==EL_NET_TIMEOUT&&!open_calls&&!config.sources.ready);
    reset(NORMAL);CHECK(load()==EL_NET_OK);tick=10000;CASE(lookup("www.baidu.com")==EL_NET_TIMEOUT&&!udp_opens);
    reset(NORMAL);CHECK(load()==EL_NET_OK);deny_file=1;positions[0]=0;CASE(load()==EL_NET_PERMISSION&&!config.sources.ready);
    CASE(lookup("local.elara")==EL_NET_INVALID&&!udp_opens);
    reset(NORMAL);texts[2]="nameserver 10.0.0.2\noptions edns0\n";CASE(load()==EL_NET_UNSUPPORTED&&!config.sources.ready);
    reset(NORMAL);texts[2]="nameserver 10.0.0.2\nnameserver 10.0.0.3\n";CASE(load()==EL_NET_UNSUPPORTED&&!config.sources.ready);
    reset(NORMAL);CASE(el_net_nss_edns_load(0,&config,scratch,sizeof(scratch),&report)==EL_NET_INVALID&&!open_calls&&!config.sources.ready);
    CASE(el_net_nss_edns_load(&input,0,scratch,sizeof(scratch),&report)==EL_NET_INVALID&&!open_calls);
    CASE(el_net_nss_edns_load(&input,&config,scratch,sizeof(scratch),0)==EL_NET_INVALID&&!open_calls);
    CASE(el_net_nss_edns_load(&input,&config,0,sizeof(scratch),&report)==EL_NET_INVALID&&!open_calls);
    CASE(el_net_nss_edns_load(&input,&config,scratch,511,&report)==EL_NET_INVALID&&!open_calls);
    CASE(el_net_nss_edns_load(&input,&config,scratch,4097,&report)==EL_NET_INVALID&&!open_calls);
    CASE(el_net_nss_edns_resolve("www.baidu.com",0,scratch,sizeof(scratch),&ip,&report)==EL_NET_INVALID&&!udp_opens);
    CASE(el_net_nss_edns_resolve("www.baidu.com",&config,scratch,sizeof(scratch),&ip,0)==EL_NET_INVALID&&!udp_opens);
    CHECK(load()==EL_NET_OK);CASE(lookup(0)==EL_NET_INVALID&&!udp_opens);
    CASE(el_net_nss_edns_resolve("www.baidu.com",&config,scratch,sizeof(scratch),0,&report)==EL_NET_INVALID&&!udp_opens);
    reset(NORMAL);el_net_nss_report old_report;CHECK(el_net_nss_load(&input.transport,&config.sources,scratch,sizeof(scratch),&old_report)==EL_NET_OK);
    plain_query=1;CASE(el_net_nss_resolve("www.baidu.com",&config.sources,scratch,sizeof(scratch),&ip,&old_report)==EL_NET_OK&&udp_opens==1&&!tcp_opens);
    printf("USER_NSS_EDNS_NATIVE_OK cases=%u checks=%u transport=modeled_only dnssec_validated=0\n",cases,checks);return 0;
}
