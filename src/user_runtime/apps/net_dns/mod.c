#include "../../sdk/net/net.h"
static el_u64 output;
static unsigned char scratch[1024],expected[512];
#ifdef EL_NET_NSS_PROBE
static el_net_nss_config nss_config;
#endif
/* A syscall may schedule the NIC between writes. Keep each bounded diagnostic
 * record in one original stdout write, including its terminating newline. */
static char record[256];
static unsigned record_size;
static int output_failed;
static __attribute__((noinline)) void trace(const char *s){
    while(*s&&!output_failed){
        if(record_size==sizeof(record)){output_failed=1;return;}
        record[record_size++]=*s;
        if(*s=='\n'){
            if(el_write_wait(output,record,record_size)!=(el_i64)record_size)output_failed=1;
            record_size=0;
        }s++;
    }
}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static __attribute__((noinline)) void decimal(el_u64 n){char d[24],text[24];unsigned length=0,at=0;do{d[length++]=(char)('0'+n%10);n/=10;}while(n);while(length)text[at++]=d[--length];text[at]=0;trace(text);}
static int gate(el_u64 fd,int sending,unsigned char expected_byte){
    unsigned char b=expected_byte;return sending?el_write_wait(fd,&b,1)==1:el_read_wait(fd,&b,1)==1&&b==expected_byte;
}
static int transfer(el_u64 fd,unsigned char *bytes,el_u64 size,int sending){
    el_u64 at=0;while(at<size){
        el_u64 chunk=size-at;if(chunk>73)chunk=73;
        el_i64 count=sending?el_tcp_send(fd,bytes+at,chunk,1):el_tcp_receive(fd,bytes+at,chunk,1);
        if(count<=0||(el_u64)count>chunk)return 0;at+=(el_u64)count;
        if(sending&&el_sleep_until(el_ticks()+1))return 0;
    }return 1;
}
static int server(el_u64 ready,int deny){
    if(!gate(ready,0,'L'))return 201;
    el_i64 udp=el_udp_open(53,0x0a000001,53000,3,1),tcp=el_tcp_listen(53,3,1);
    if(udp<0||tcp<0||!gate(ready,1,'R'))return 202;
    el_u64 size=0;if(el_net_dns_query("www.baidu.com",0x1234,expected,sizeof(expected),&size)!=EL_NET_OK)return 203;
    if(el_udp_receive((el_u64)udp,scratch,512,1)!=(el_i64)size||el_memcmp(scratch,expected,size))return 204;
    scratch[2]=0x83;scratch[3]=0x80;
    if(el_udp_send((el_u64)udp,scratch,size,1)!=(el_i64)size)return 205;
    trace("RING3_USER_DNS_TC_SENT host=www.baidu.com\n");
    if(!deny){
        if(!transfer((el_u64)tcp,scratch,2,0)||scratch[0]||scratch[1]!=size)return 206;
        if(!transfer((el_u64)tcp,scratch,size,0)||el_memcmp(scratch,expected,size))return 207;
        /* Deliberately valid >512-byte DNS frame on a real Ring3 byte stream. */
        unsigned char *p=scratch+2;el_memcpy(p,expected,size);p[2]=0x81;p[3]=0x80;p[7]=1;p[11]=1;
        const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,7};
        el_memcpy(p+size,a,sizeof(a));el_u64 at=size+16;
        const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,2,88};
        el_memcpy(p+at,txt,sizeof(txt));at+=12;
        p[at++]=255;el_memset(p+at,'a',255);at+=255;p[at++]=255;el_memset(p+at,'b',255);at+=255;
        p[at++]=87;el_memset(p+at,'c',87);at+=87;
        scratch[0]=(unsigned char)(at>>8);scratch[1]=(unsigned char)at;
        if(!transfer((el_u64)tcp,scratch,at+2,1))return 208;
        trace("RING3_USER_DNS_TCP_SENT bytes=");decimal(at+2);trace("\n");
    }
    if(!gate(ready,0,'D')||el_close((el_u64)udp)||el_close((el_u64)tcp)||el_close(ready))return 209;
    trace(deny?"RING3_USER_DNS_SERVER_OK tcp=denied\n":"RING3_USER_DNS_SERVER_OK tcp=framed\n");return 80;
}
static int client(el_u64 ready,int deny){
    if(!gate(ready,1,'L')||!gate(ready,0,'R'))return 210;
    el_net_dns_config config={0x0a000002,53000,54000,el_ticks()+2000,0x1234,EL_NET_DNS_TCP_ON_TC};
    el_net_dns_report report;el_u64 ip=0;
#ifdef EL_NET_NSS_PROBE
    el_net_nss_report nss_report;el_net_dns_config transport=config;transport.server=0;
    el_net_result loaded=el_net_nss_load(&transport,&nss_config,scratch,sizeof(scratch),&nss_report);
    trace("RING3_NSS_CONFIG_RESULT code=");decimal(loaded);trace(" file=");decimal(nss_report.config_file);trace("\n");
#ifdef EL_NET_NSS_DENIED
    if(loaded!=EL_NET_PERMISSION||nss_report.system_error!=-13||nss_report.config_file!=EL_NET_NSS_RESOLV_FILE||nss_config.ready)return 214;
    if(el_net_nss_resolve("local.elara",&nss_config,scratch,sizeof(scratch),&ip,&nss_report)!=EL_NET_INVALID)return 215;
    trace("RING3_NSS_CONFIG_DENIED_OK file=resolv.conf errno=-13 no_dns=1\n");
    /* Explicit independent API test after the denied NSS operation. This
     * retains the original full wire/lifetime probe; NSS did not resolve. */
    trace("RING3_NSS_INDEPENDENT_DIRECT_PROBE_BEGIN\n");
    el_net_result result=el_net_resolve_config("www.baidu.com",&config,scratch,sizeof(scratch),&ip,&report);
#else
    if(loaded!=EL_NET_OK||nss_report.files_opened!=3||nss_config.names!=2)return 216;
    if(el_net_nss_resolve("LOCAL.ELARA.",&nss_config,scratch,sizeof(scratch),&ip,&nss_report)!=EL_NET_OK
       ||ip!=0xcb007109||nss_report.source!=EL_NET_NSS_FILES||nss_report.dns.udp_attempts)return 217;
    trace("RING3_NSS_FILES_OK host=LOCAL.ELARA. ipv4=203.0.113.9 no_dns=1\n");
    if(el_net_nss_resolve("203.0.113.10",&nss_config,scratch,sizeof(scratch),&ip,&nss_report)!=EL_NET_OK
       ||ip!=0xcb00710a||nss_report.source!=EL_NET_NSS_LITERAL)return 218;
    trace("RING3_NSS_LITERAL_OK ipv4=203.0.113.10 no_dns=1\n");
    trace("RING3_NSS_DNS_BEGIN source=resolv.conf\n");
    el_net_result result=el_net_nss_resolve("www.baidu.com",&nss_config,scratch,sizeof(scratch),&ip,&nss_report);
    if(nss_report.source!=EL_NET_NSS_DNS)return 219;report=nss_report.dns;
#endif
#else
    el_net_result result=el_net_resolve_config("www.baidu.com",&config,scratch,sizeof(scratch),&ip,&report);
#endif
    trace("RING3_USER_DNS_RESULT code=");decimal(result);trace(" transport=");decimal(report.transport);
    trace(" fallback=");decimal(report.fallback_attempted);trace(" udp=");decimal(report.udp_attempts);
    trace(" tcp_read=");decimal(report.tcp_read_bytes);trace(" tcp_write=");decimal(report.tcp_write_bytes);trace("\n");
    if(deny){
        if(result!=EL_NET_PERMISSION||report.system_error!=-13||report.transport!=EL_NET_DNS_UDP||!report.fallback_attempted||report.tcp_reads||report.tcp_writes)return 211;
        trace("RING3_USER_DNS_DENIED_OK errno=-13 tcp_http80_only=1\n");
    }else{
        if(result!=EL_NET_OK||ip!=0xcb007107||report.transport!=EL_NET_DNS_TCP||!report.fallback_attempted||report.tcp_read_bytes<=512||report.tcp_write_bytes!=33||report.tcp_reads<3)return 212;
        trace("RING3_USER_DNS_CLIENT_OK host=www.baidu.com ipv4=203.0.113.7 fixture_only=1\n");
    }
    if(!gate(ready,1,'D')||el_close(ready))return 213;
    return 80;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=5||!el_equal(argv[1],"dns-user")||(!el_equal(argv[2],"0")&&!el_equal(argv[2],"1"))||!number(argv[3]))return 240;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=number(*env+13);
    if(!output)return 241;
    int deny=el_equal(argv[4],"1");
    int status=argv[2][0]=='0'?client(number(argv[3]),deny):server(number(argv[3]),deny);
    return output_failed||record_size?242:status;
}
