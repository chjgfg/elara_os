#include "../../sdk/net/net.h"
static el_u64 output;
static unsigned char scratch[1024],expected[512];
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static void decimal(el_u64 n){char d[24],text[24];unsigned length=0,at=0;do{d[length++]=(char)('0'+n%10);n/=10;}while(n);while(length)text[at++]=d[--length];el_write_all(output,text,at);}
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
    el_net_result result=el_net_resolve_config("www.baidu.com",&config,scratch,sizeof(scratch),&ip,&report);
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
    return argv[2][0]=='0'?client(number(argv[3]),deny):server(number(argv[3]),deny);
}
