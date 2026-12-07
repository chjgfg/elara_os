/* Deterministic syscall boundary model; not network wire evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"DNS_RESOLVER_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
enum{GOOD,UDP_A,WRONG_ID,WRONG_QUESTION,SHORT_TC,DENY_TCP,DENY_UDP,
    ZERO_LENGTH,SHORT_LENGTH,LARGE_LENGTH,EOF_PREFIX,EOF_BODY,TCP_TC,
    SEND_ERROR,READ_ERROR,CLOSE_ERROR,TCP_LATE,NEVER_SEND};
static unsigned mode,opens,closes,udp_sends,tcp_sends,tcp_reads;
static unsigned char query[512],udp_reply[512],framed[1026],received_query[512];
static el_u64 tick,query_size,udp_size,frame_size,frame_at,query_at;
static void reset(unsigned which){
    mode=which;opens=closes=udp_sends=tcp_sends=tcp_reads=0;tick=10;
    query_size=udp_size=frame_size=frame_at=query_at=0;
}
static void make_reply(const unsigned char *p,el_u64 size){
    CHECK(size<256);memcpy(query,p,(size_t)size);query_size=size;
    memcpy(udp_reply,p,(size_t)size);udp_size=size;udp_reply[2]=0x83;udp_reply[3]=0x80;
    if(mode==WRONG_ID)udp_reply[0]^=1;
    if(mode==WRONG_QUESTION)udp_reply[13]='z';
    if(mode==SHORT_TC)udp_size=12;
    unsigned char *body=framed+2;memcpy(body,p,(size_t)size);body[2]=0x81;body[3]=0x80;body[7]=1;body[11]=1;
    const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,7};
    memcpy(body+size,a,sizeof(a));
    unsigned at=(unsigned)size+16;
    const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,2,88};
    memcpy(body+at,txt,sizeof(txt));at+=12;
    /* A valid 600-byte TXT rdata: 255+255+87 payload plus 3 lengths. */
    body[at++]=255;memset(body+at,'a',255);at+=255;
    body[at++]=255;memset(body+at,'b',255);at+=255;
    body[at++]=87;memset(body+at,'c',87);at+=87;
    framed[0]=(unsigned char)(at>>8);framed[1]=(unsigned char)at;frame_size=at+2;
    if(mode==UDP_A){memcpy(udp_reply,body,(size_t)size+16);udp_size=size+16;udp_reply[11]=0;}
    if(mode==ZERO_LENGTH)framed[0]=framed[1]=0;
    if(mode==SHORT_LENGTH){framed[0]=0;framed[1]=11;}
    if(mode==LARGE_LENGTH){framed[0]=4;framed[1]=1;}
    if(mode==EOF_PREFIX)frame_size=1;
    if(mode==EOF_BODY)frame_size-=1;
    if(mode==TCP_TC)body[2]|=2;
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==10)return 1;
    if(call==26){CHECK(a==tick+1);tick=a;return 0;}
    if(call==8){CHECK(a==7||a==8);closes++;return mode==CLOSE_ERROR?-16:0;}
    CHECK(call==49&&c==64);el_u64 *r=(el_u64 *)b;
    if(a==0){
        opens++;CHECK(r[2]==0x0a000002&&r[3]==53&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1);
        if(r[0]==1){CHECK(r[1]==53000);return mode==DENY_UDP?-13:7;}
        CHECK(r[0]==2&&r[1]==54000&&closes==1);
        return mode==DENY_TCP?-13:8;
    }
    CHECK(r[3]==0);unsigned char *bytes=(unsigned char *)r[1];el_u64 nbytes=r[2];
    CHECK(nbytes<=1472);
    if(r[0]==7){
        if(a==1){udp_sends++;if(mode==NEVER_SEND)return -EL_AGAIN;make_reply(bytes,nbytes);return (el_i64)nbytes;}
        CHECK(a==2&&nbytes==512);memcpy(bytes,udp_reply,(size_t)udp_size);return (el_i64)udp_size;
    }
    CHECK(r[0]==8);
    if(a==1){
        tcp_sends++;if(mode==SEND_ERROR)return -14;
        if(tcp_sends%3==1)return -EL_AGAIN;
        if(nbytes>3)nbytes=3;CHECK(query_at+nbytes<sizeof(received_query));
        memcpy(received_query+query_at,bytes,(size_t)nbytes);query_at+=nbytes;return (el_i64)nbytes;
    }
    CHECK(a==2&&query_at==query_size+2);tcp_reads++;
    CHECK(received_query[0]==0&&received_query[1]==query_size&&memcmp(received_query+2,query,(size_t)query_size)==0);
    if(mode==READ_ERROR)return -14;
    if(mode==TCP_LATE){tick=10000;return -EL_AGAIN;}
    if(tcp_reads%3==1)return -EL_AGAIN;
    if(nbytes>5)nbytes=5;if(nbytes>frame_size-frame_at)nbytes=frame_size-frame_at;
    memcpy(bytes,framed+frame_at,(size_t)nbytes);frame_at+=nbytes;return (el_i64)nbytes;
}
static el_net_result resolve(unsigned which,el_net_dns_fallback fallback,el_u64 cap,el_net_dns_report *r){
    unsigned char scratch[1024];el_u64 ip=0;reset(which);
    el_net_dns_config c={0x0a000002,53000,54000,1000,0x1234,fallback};
    el_net_result result=el_net_resolve_config("www.baidu.com",&c,scratch,cap,&ip,r);
    if(result==EL_NET_OK)CHECK(ip==0xcb007107);return result;
}
int main(void){
    el_net_dns_report r;
    CHECK(resolve(GOOD,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_OK);
    CHECK(opens==2&&closes==2&&r.transport==EL_NET_DNS_TCP&&r.fallback_attempted==1&&r.udp_attempts==1);
    CHECK(r.tcp_writes==tcp_sends&&r.tcp_reads==tcp_reads&&r.tcp_write_bytes==query_size+2&&r.tcp_read_bytes==frame_size&&frame_size>512);
    CHECK(resolve(UDP_A,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_OK&&opens==1&&closes==1&&r.transport==EL_NET_DNS_UDP&&!r.fallback_attempted);
    CHECK(resolve(GOOD,EL_NET_DNS_UDP_ONLY,1024,&r)==EL_NET_TRUNCATED&&opens==1&&closes==1&&!r.fallback_attempted);
    CHECK(resolve(WRONG_ID,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TIMEOUT&&opens==1&&closes==1&&!r.fallback_attempted&&r.udp_attempts==3);
    CHECK(resolve(WRONG_QUESTION,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TIMEOUT&&opens==1&&closes==1&&!r.fallback_attempted);
    CHECK(resolve(SHORT_TC,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_INVALID&&opens==1&&closes==1&&!r.fallback_attempted);
    CHECK(resolve(DENY_TCP,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_PERMISSION&&opens==2&&closes==1&&r.system_error==-13&&r.fallback_attempted);
    CHECK(resolve(DENY_UDP,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_PERMISSION&&opens==1&&!closes&&r.system_error==-13);
    CHECK(resolve(ZERO_LENGTH,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_INVALID&&closes==2&&r.tcp_read_bytes==2);
    CHECK(resolve(SHORT_LENGTH,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_INVALID&&closes==2&&r.tcp_read_bytes==2);
    CHECK(resolve(LARGE_LENGTH,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TOO_BIG&&closes==2&&r.tcp_read_bytes==2);
    CHECK(resolve(GOOD,EL_NET_DNS_TCP_ON_TC,512,&r)==EL_NET_TOO_BIG&&closes==2&&r.tcp_read_bytes==2);
    CHECK(resolve(EOF_PREFIX,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TRUNCATED&&closes==2);
    CHECK(resolve(EOF_BODY,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TRUNCATED&&closes==2);
    CHECK(resolve(TCP_TC,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TRUNCATED&&opens==2&&closes==2);
    CHECK(resolve(SEND_ERROR,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_IO&&closes==2&&r.system_error==-14);
    CHECK(resolve(READ_ERROR,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_IO&&closes==2&&r.system_error==-14);
    CHECK(resolve(CLOSE_ERROR,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_IO&&opens==1&&closes==1&&r.system_error==-16);
    CHECK(resolve(TCP_LATE,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TIMEOUT&&closes==2&&tick>=1000);
    CHECK(resolve(NEVER_SEND,EL_NET_DNS_TCP_ON_TC,1024,&r)==EL_NET_TIMEOUT&&opens==1&&closes==1&&!r.udp_attempts);
    puts("USER_DNS_NATIVE_OK cases=20 transport=modeled_only");return 0;
}
