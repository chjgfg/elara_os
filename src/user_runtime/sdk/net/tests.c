/* Native deterministic boundary tests; real transport evidence is separate. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "net.h"
#define CHECK(x) do { if(!(x)){fprintf(stderr,"NET_ASSERT %s line=%d\n",#x,__LINE__);exit(1);} } while(0)
static unsigned char reply[512],request[2048];
static el_u64 reply_size,request_size,tick;
static unsigned opened,closed,sends,receives,transport,mode,grain;
static const char response_ok[]="HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello";
static const char *http_response;static el_u64 http_at,http_size;
static void reset(unsigned m){
    mode=m;opened=closed=sends=receives=transport=0;tick=10;request_size=0;grain=7;
    http_response=response_ok;http_at=0;http_size=sizeof(response_ok)-1;
}
static void answer(const unsigned char *query,el_u64 size){
    CHECK(size+16<=sizeof(reply));memcpy(reply,query,(size_t)size);
    reply[2]=0x81;reply[3]=0x80;reply[7]=1;
    const unsigned char record[]={0xc0,12,0,1,0,1,0,0,0,60,0,4,93,184,215,14};
    memcpy(reply+size,record,sizeof(record));reply_size=size+sizeof(record);
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    (void)c;
    if(call==4)return (el_i64)tick;
    if(call==10)return 17;
    if(call==26){tick=a;return 0;}
    if(call==8){CHECK(a==7);closed++;return 0;}
    CHECK(call==49);el_u64 *r=(el_u64 *)b;
    if(a==0){CHECK(c==64);opened++;transport=(unsigned)r[0];return mode==8?-13:7;}
    CHECK(r[0]==7);unsigned char *bytes=(unsigned char *)r[1];el_u64 size=r[2];
    CHECK(size<=1472); /* Actual syscall 49 transfer gate, including TCP. */
    if(a==1){
        sends++;if(mode==10){tick+=1000;return -EL_AGAIN;}
        if(mode==9||sends==1)return -EL_AGAIN;
        if(transport==1){CHECK(r[3]==0);answer(bytes,size);return (el_i64)size;}
        CHECK(transport==2&&r[3]==0);
        if(size>3)size=3;CHECK(request_size+size<=sizeof(request));
        memcpy(request+request_size,bytes,(size_t)size);request_size+=size;return (el_i64)size;
    }
    CHECK(a==2&&r[3]==0);receives++;
    if(mode==9)return -EL_AGAIN;
    if(transport==1){
        CHECK(size>=reply_size);memcpy(bytes,reply,(size_t)reply_size);
        if(receives==1)bytes[0]^=1;return (el_i64)reply_size;
    }
    CHECK(transport==2);if(receives%3==1)return -EL_AGAIN;
    if(size>grain)size=grain;if(size>http_size-http_at)size=http_size-http_at;
    memcpy(bytes,http_response+http_at,(size_t)size);http_at+=size;return (el_i64)size;
}
static void dns_vectors(void){
    unsigned char query[512];el_u64 size=0,ip=0;
    CHECK(el_net_dns_query("Example.COM",0x1234,query,sizeof(query),&size)==EL_NET_OK);
    CHECK(size==29&&query[0]==0x12&&query[1]==0x34&&query[13]=='e');
    answer(query,size);
    CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_OK&&ip==0x5db8d70e);
    for(el_u64 n=0;n<reply_size;n++)CHECK(el_net_dns_answer("example.com",0x1234,reply,n,&ip)!=EL_NET_OK);
    reply[0]^=1;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_MISMATCH);reply[0]^=1;
    CHECK(el_net_dns_answer("other.com",0x1234,reply,reply_size,&ip)==EL_NET_MISMATCH);
    reply[2]|=2;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_TRUNCATED);reply[2]&=(unsigned char)~2;
    reply[size+1]=(unsigned char)size;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_INVALID);
    answer(query,size);reply[size+1]=0;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_INVALID);
    answer(query,size);reply[size+1]=13;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)!=EL_NET_OK);
    answer(query,size);reply[size+10]=1;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_INVALID);
    answer(query,size);reply[size+12]=224;CHECK(el_net_dns_answer("example.com",0x1234,reply,reply_size,&ip)==EL_NET_NO_ADDRESS);
    for(const char **p=(const char *[]){"","a..b","-a.b","a-.b","a b","a\r\nb",0};*p;p++)CHECK(el_net_dns_query(*p,1,query,sizeof(query),&size)==EL_NET_INVALID);
    unsigned char guarded[5]={11,22,33,44,55};
    CHECK(el_net_dns_query("example.com",1,guarded+1,3,&size)==EL_NET_TOO_BIG);
    CHECK(guarded[0]==11&&guarded[1]==22&&guarded[4]==55);
    puts("NET_TEST dns_identity_bounds_pointers_and_no_unrelated_address OK");
}
static void cname_vectors(void){
    unsigned char query[512];el_u64 size=0,ip=0;
    CHECK(el_net_dns_query("example.com",7,query,sizeof(query),&size)==EL_NET_OK);
    answer(query,size);reply[7]=2;reply[size+3]=5;reply[size+11]=8;
    const unsigned char cname[]={5,'a','l','i','a','s',0xc0,20};
    memcpy(reply+size+12,cname,sizeof(cname));
    el_u64 at=size+20;unsigned pointer=(unsigned)(size+12);
    const unsigned char record[]={0xc0,0,0,1,0,1,0,0,0,5,0,4,1,2,3,4};
    memcpy(reply+at,record,sizeof(record));reply[at]=(unsigned char)(0xc0|(pointer>>8));reply[at+1]=(unsigned char)pointer;
    reply_size=at+16;
    CHECK(el_net_dns_answer("example.com",7,reply,reply_size,&ip)==EL_NET_OK&&ip==0x01020304);
    /* CNAME self-cycle must not be resolved using an unrelated A answer. */
    answer(query,size);reply[size+3]=5;reply[size+11]=2;reply[size+12]=0xc0;reply[size+13]=12;reply_size=size+14;
    CHECK(el_net_dns_answer("example.com",7,reply,reply_size,&ip)==EL_NET_INVALID);
    puts("NET_TEST dns_cname_chain_and_cycles OK");
}
static void http_vectors(void){
    const unsigned char *p=(const unsigned char *)response_ok;el_u64 n=sizeof(response_ok)-1;
    el_net_http_info info={0,0,0,0};
    for(el_u64 i=0;i<n-5;i++)CHECK(el_net_http_head(p,i,&info)==EL_NET_MORE);
    CHECK(el_net_http_head(p,n,&info)==EL_NET_OK&&info.status==200&&info.content_bytes==5&&info.header_bytes==n-5);
    const char *bad[]={
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length : 1\r\n\r\n",
        "HTTP/1.1 200 OK\r\n Fold: value\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX: x\nforged: y\r\n\r\n",0};
    for(unsigned i=0;bad[i];i++)CHECK(el_net_http_head((const unsigned char *)bad[i],strlen(bad[i]),&info)==EL_NET_INVALID);
    const char *unsupported="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    CHECK(el_net_http_head((const unsigned char *)unsupported,strlen(unsupported),&info)==EL_NET_UNSUPPORTED);
    const char *overflow="HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n";
    CHECK(el_net_http_head((const unsigned char *)overflow,strlen(overflow),&info)==EL_NET_TOO_BIG);
    unsigned char request_bytes[1536];el_u64 size=0;
    CHECK(el_net_http_request("example.com","/",request_bytes,sizeof(request_bytes),&size)==EL_NET_OK);
    const char expected[]="GET / HTTP/1.0\r\nHost: example.com\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n";
    CHECK(size==sizeof(expected)-1&&!memcmp(request_bytes,expected,size));
    memset(request_bytes,0xa5,sizeof(request_bytes));
    CHECK(el_net_http_request("example.com","/",request_bytes,sizeof(expected)-2,&size)==EL_NET_TOO_BIG);
    for(unsigned i=0;i<sizeof(request_bytes);i++)CHECK(request_bytes[i]==0xa5);
    CHECK(el_net_http_request("example.com","/",request_bytes,sizeof(expected)-1,&size)==EL_NET_OK);
    CHECK(size==sizeof(expected)-1&&!memcmp(request_bytes,expected,size)&&request_bytes[size]==0xa5);
    CHECK(el_net_http_request("example.com\r\nX: bad","/",request_bytes,sizeof(request_bytes),&size)==EL_NET_INVALID);
    CHECK(el_net_http_request("example.com","/a b",request_bytes,sizeof(request_bytes),&size)==EL_NET_INVALID);
    puts("NET_TEST http_fragment_framing_overflow_and_request_injection OK");
}
static void hostile_sweep(void){
    unsigned char bytes[513];unsigned state=123456789;el_u64 ip=0;el_net_http_info info;
    for(unsigned round=0;round<8192;round++){
        unsigned size=round%513;
        for(unsigned j=0;j<size;j++){state=state*1664525+1013904223;bytes[j]=(unsigned char)(state>>24);}
        el_net_result dns=el_net_dns_answer("example.com",7,bytes,size,&ip);
        CHECK(dns!=EL_NET_OK);(void)el_net_http_head(bytes,size,&info);
    }
    puts("NET_TEST hostile_sweep_8192 OK");
}
static void client_vectors(void){
    el_u64 ip=0,used=0;unsigned char bytes[512];el_net_http_info info;
    reset(0);CHECK(el_net_resolve("example.com",0x0a000203,53000,1000,&ip)==EL_NET_OK);
    CHECK(ip==0x5db8d70e&&opened==1&&closed==1&&receives==2&&sends==2);
    reset(9);CHECK(el_net_resolve("example.com",0x0a000203,53000,20,&ip)==EL_NET_TIMEOUT);
    CHECK(opened==1&&closed==1);
    reset(0);CHECK(el_net_http_get("example.com","/",1,54000,1000,bytes,sizeof(bytes),&used,&info)==EL_NET_OK);
    CHECK(opened==1&&closed==1&&info.content_bytes==5&&used==sizeof(response_ok)-1&&memcmp(bytes+info.header_bytes,"hello",5)==0);
    CHECK(request_size>60&&memcmp(request,"GET / HTTP/1.0\r\n",16)==0);
    { unsigned char large[8192];reset(0);
      CHECK(el_net_http_get("example.com","/",1,54000,1000,large,sizeof(large),&used,&info)==EL_NET_OK);
      CHECK(closed==1&&used==sizeof(response_ok)-1); }
    reset(0);http_size--;CHECK(el_net_http_get("example.com","/",1,54000,1000,bytes,sizeof(bytes),&used,&info)==EL_NET_TRUNCATED);
    CHECK(closed==1);
    reset(0);CHECK(el_net_http_get("example.com","/",1,54000,1000,bytes,16,&used,&info)==EL_NET_TOO_BIG&&closed==1);
    reset(9);CHECK(el_net_http_get("example.com","/",1,54000,20,bytes,sizeof(bytes),&used,&info)==EL_NET_TIMEOUT&&closed==1);
    /* A real timer may cross the deadline during the original syscall. */
    reset(10);CHECK(el_net_http_get("example.com","/",1,54000,20,bytes,sizeof(bytes),&used,&info)==EL_NET_TIMEOUT&&closed==1&&tick>=20);
    reset(8);CHECK(el_net_http_get("example.com","/",1,54000,1000,bytes,sizeof(bytes),&used,&info)==EL_NET_IO&&closed==0);
    puts("NET_TEST client_partial_again_deadlines_eof_capacity_and_cleanup OK");
}
int main(void){dns_vectors();cname_vectors();http_vectors();hostile_sweep();client_vectors();puts("NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only");return 0;}
