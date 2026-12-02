/* Actual SDK/parser code with a deterministic syscall boundary; no wire claim. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"NSS_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{CHECK(x);cases++;}while(0)
static const char *texts[3];
static el_u64 positions[3],tick;
static unsigned cases,opened,closed_count,read_calls,open_calls,dns_calls,deny_file,read_error,close_error,dns_error,nx,open_again;
static unsigned char dns_reply[512];static el_u64 dns_size;
static const char good_switch[]="# Elara bounded NSS\npasswd: files\nhosts: files dns # exact order\n";
static const char good_hosts[]="203.0.113.9 Local.Elara local-alias. # aliases\n127.0.0.1 localhost\n";
static const char good_resolv[]="# one explicitly authorized peer\nnameserver 10.0.0.2\n";
static void reset(void){
    texts[0]=good_switch;texts[1]=good_hosts;texts[2]=good_resolv;
    positions[0]=positions[1]=positions[2]=0;tick=10;
    opened=closed_count=read_calls=open_calls=dns_calls=deny_file=read_error=close_error=dns_error=nx=open_again=0;
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==10)return 11;
    if(call==26){CHECK(a==tick+1);tick=a;return 0;}
    if(call==48){
        el_namespace_request *r=(el_namespace_request *)a;CHECK(b==sizeof(*r)&&!c&&r->operation==8);
        CHECK(r->path.size<r->capacity);memcpy(r->out,r->path.data,(size_t)r->path.size);return (el_i64)r->path.size;
    }
    if(call==11){
        CHECK(c==(EL_READ|EL_CLOEXEC));open_calls++;
        if(open_again&&open_calls==1)return -EL_AGAIN;
        const char *names[]={"/etc/nsswitch.conf","/etc/hosts","/etc/resolv.conf"};unsigned file=0;
        while(file<3&&(strlen(names[file])!=b||memcmp((const void *)a,names[file],(size_t)b)))file++;
        CHECK(file<3);if(deny_file==file+1)return -13;opened++;return 20+file;
    }
    if(call==0){
        CHECK(c<=256);
        CHECK(a>=20&&a<=22);unsigned file=(unsigned)a-20;read_calls++;
        if(read_error)return -14;if(read_calls%3==1)return -EL_AGAIN;
        el_u64 size=strlen(texts[file])-positions[file];if(size>c)size=c;if(size>7)size=7;
        memcpy((void *)b,texts[file]+positions[file],(size_t)size);positions[file]+=size;return (el_i64)size;
    }
    if(call==8){CHECK((a>=20&&a<=22)||a==7);closed_count++;return close_error?-16:0;}
    CHECK(call==49&&c==64);el_u64 *r=(el_u64 *)b;
    if(a==0){CHECK(r[0]==1&&r[1]==53000&&r[2]==0x0a000002&&r[3]==53);dns_calls++;return dns_error?-13:7;}
    CHECK(r[0]==7&&r[3]==0);unsigned char *bytes=(unsigned char *)r[1];
    if(a==1){
        CHECK(r[2]+16<=512);memcpy(dns_reply,bytes,(size_t)r[2]);dns_reply[2]=0x81;dns_reply[3]=(unsigned char)(nx?0x83:0x80);
        dns_size=r[2];if(!nx){
            dns_reply[7]=1;const unsigned char rec[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,7};
            memcpy(dns_reply+dns_size,rec,sizeof(rec));dns_size+=sizeof(rec);
        }return (el_i64)r[2];
    }
    CHECK(a==2&&r[2]>=dns_size);memcpy(bytes,dns_reply,(size_t)dns_size);return (el_i64)dns_size;
}
static el_net_nss_config config;static el_net_nss_report report;static unsigned char scratch[1024];
static el_net_result load(el_u64 deadline){el_net_dns_config t={0,53000,54000,deadline,0x1234,EL_NET_DNS_TCP_ON_TC};return el_net_nss_load(&t,&config,scratch,sizeof(scratch),&report);}
static el_net_result lookup(const char *host,el_u64 *ip){return el_net_nss_resolve(host,&config,scratch,sizeof(scratch),ip,&report);}
int main(void){
    el_u64 ip=0;reset();CASE(load(1000)==EL_NET_OK);CHECK(config.ready&&config.names==3&&opened==3&&closed_count==3&&config.dns.server==0x0a000002);
    CASE(lookup("LOCAL.ELARA.",&ip)==EL_NET_OK&&ip==0xcb007109&&report.source==EL_NET_NSS_FILES&&!dns_calls);
    CASE(lookup("LOCAL.ELARA..",&ip)==EL_NET_INVALID&&!dns_calls);
    CASE(lookup("www.baidu.com..",&ip)==EL_NET_INVALID&&!dns_calls);
    CASE(lookup("local-alias",&ip)==EL_NET_OK&&ip==0xcb007109&&!dns_calls);
    CASE(lookup("203.0.113.10",&ip)==EL_NET_OK&&ip==0xcb00710a&&report.source==EL_NET_NSS_LITERAL&&!dns_calls);
    CASE(lookup("www.baidu.com",&ip)==EL_NET_OK&&ip==0xcb007107&&report.source==EL_NET_NSS_DNS&&dns_calls==1&&closed_count==4);
    reset();texts[0]="hosts: files\n";CASE(load(1000)==EL_NET_OK&&opened==2&&closed_count==2);
    CASE(lookup("www.baidu.com",&ip)==EL_NET_NO_ADDRESS&&!dns_calls);
    reset();texts[0]="hosts: dns\n";deny_file=2;CASE(load(1000)==EL_NET_OK&&opened==2);
    CASE(lookup("www.baidu.com",&ip)==EL_NET_OK&&report.source==EL_NET_NSS_DNS&&dns_calls==1);
    reset();texts[0]="hosts: dns files\n";nx=1;CHECK(load(1000)==EL_NET_OK);
    CASE(lookup("local.elara",&ip)==EL_NET_OK&&report.source==EL_NET_NSS_FILES&&ip==0xcb007109&&dns_calls==1);
    reset();texts[0]="hosts: dns files\n";CHECK(load(1000)==EL_NET_OK);dns_error=1;
    CASE(lookup("local.elara",&ip)==EL_NET_PERMISSION&&report.source==EL_NET_NSS_DNS&&report.system_error==-13&&dns_calls==1);
    for(unsigned file=1;file<=3;file++){
        reset();deny_file=file;CASE(load(1000)==EL_NET_PERMISSION&&!config.ready&&report.system_error==-13&&report.config_file==(el_net_nss_file)file);
        CHECK(opened==file-1&&closed_count==file-1&&!dns_calls);
        CASE(lookup("local.elara",&ip)==EL_NET_INVALID&&!dns_calls);
    }
    reset();read_error=1;CASE(load(1000)==EL_NET_IO&&!config.ready&&opened==1&&closed_count==1&&report.system_error==-14);
    reset();close_error=1;CASE(load(1000)==EL_NET_IO&&!config.ready&&closed_count==1&&report.system_error==-16);
    reset();texts[0]="hosts: files mdns\n";CASE(load(1000)==EL_NET_UNSUPPORTED&&!config.ready&&!dns_calls);
    reset();texts[0]="hosts: files\nhosts: dns\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready);
    reset();texts[0]="# no hosts database\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready);
    reset();texts[2]="nameserver 10.0.0.2\noptions trust-ad\n";CASE(load(1000)==EL_NET_UNSUPPORTED&&!config.ready);
    reset();texts[2]="nameserver 10.0.0.2\nnameserver 10.0.0.3\n";CASE(load(1000)==EL_NET_UNSUPPORTED&&!config.ready);
    reset();texts[1]="203.0.113.1 same\n203.0.113.2 same\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready);
    reset();texts[1]="203.0.113.1 a b c d e f g h i j k l m n o p q\n";CASE(load(1000)==EL_NET_TOO_BIG&&!config.ready);
    reset();texts[1]="203.0.113.1 bad..name\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready);
    reset();texts[1]="203.0.113.9 local.elara..\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready&&opened==2&&closed_count==2&&!dns_calls);
    reset();texts[1]="203.0.113.9 LOCAL.ELARA.\n";CASE(load(1000)==EL_NET_OK&&config.names==1&&el_equal(config.hosts[0].name,"local.elara")&&!dns_calls);
    CASE(lookup("local.elara",&ip)==EL_NET_OK&&ip==0xcb007109&&report.source==EL_NET_NSS_FILES&&!dns_calls);
    CASE(lookup("LOCAL.ELARA.",&ip)==EL_NET_OK&&ip==0xcb007109&&report.source==EL_NET_NSS_FILES&&!dns_calls);
    reset();texts[1]="0.0.0.0 bad\n";CASE(load(1000)==EL_NET_UNSUPPORTED&&!config.ready);
    reset();texts[2]="nameserver 010.0.0.2\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready);
    reset();CASE(load(10)==EL_NET_TIMEOUT&&!opened&&!closed_count);
    reset();open_again=1;CASE(load(1000)==EL_NET_OK&&open_calls==4&&opened==closed_count);
    CASE(lookup("999.1.1.1",&ip)==EL_NET_INVALID&&!dns_calls);
    char long_name[256];memset(long_name,'a',255);long_name[255]=0;CASE(lookup(long_name,&ip)==EL_NET_INVALID&&!dns_calls);
    reset();texts[0]="hosts: files files\n";CASE(load(1000)==EL_NET_INVALID&&!config.ready);
    reset();texts[1]="203.0.113.1 same SAME.\n";CASE(load(1000)==EL_NET_OK&&config.names==1);
    char large[1100];memset(large,' ',sizeof(large)-1);large[sizeof(large)-1]=0;reset();texts[0]=large;
    CASE(load(1000)==EL_NET_TOO_BIG&&opened==1&&closed_count==1&&!config.ready);
    printf("USER_NSS_NATIVE_OK cases=%u transport=modeled_only\n",cases);return 0;
}
