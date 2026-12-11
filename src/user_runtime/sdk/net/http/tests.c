/* Compiled with the exact production SDK; modeled syscalls are not wire proof. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define REQUIRE(x) do{checks++;if(!(x)){fprintf(stderr,"HTTP11_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
static unsigned checks,cases,slices,hostile;
static const el_net_http11_limits limits={4096,4096,128,4096};
static unsigned char guarded[40962],request_bytes[1536];
static const char chunked[]="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n";
static const char length[]="HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
static const char until[]="HTTP/1.1 200 OK\r\nX-Mode: eof\r\n\r\nbody";
static el_u64 tick,request_size,read_at;
static unsigned opened,closed,writes,reads,mode,grain,shutdowns,quiescences,eofs;
static const char *wire;
static el_u64 wire_size;
enum { NORMAL,OPEN_DENY,OPEN_LATE,SEND_ZERO,SEND_LATE,READ_LATE,READ_BIG,STALL,CLOSE_FAIL,SLEEP_FAIL,READ_DENY,CLOSE_LATE,SEND_DENY,SHUTDOWN_DENY,SHUTDOWN_AGAIN,SHUTDOWN_STALL,FIN_PENDING,FIN_UNCONFIRMED,FIN_LATE,FIN_DENY,DRAIN_STALL,DRAIN_LATE,DRAIN_DENY,DRAIN_EXTRA,READ_LATE_BAD };
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==26){REQUIRE(a==tick+1);if(mode==SLEEP_FAIL)return -16;tick=a;return 0;}
    if(call==8){REQUIRE(a==7);closed++;if(mode==CLOSE_FAIL)return -16;if(mode==CLOSE_LATE)tick=1000;return 0;}
    REQUIRE(call==49&&c==64);el_u64 *r=(el_u64 *)b;
    if(a==0){REQUIRE(r[0]==2&&r[1]==54000&&r[2]==0x01020304&&r[3]==80&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1&&!r[6]&&!r[7]);
        opened++;if(mode==OPEN_DENY)return -13;if(mode==OPEN_LATE)tick=1000;return 7;}
    if(a==3||a==5){
        REQUIRE(r[0]==7&&!r[1]&&!r[2]&&!r[3]&&!r[4]&&!r[5]&&!r[6]&&!r[7]);
        if(a==3){shutdowns++;if(mode==SHUTDOWN_DENY)return -13;if(mode==SHUTDOWN_STALL||(mode==SHUTDOWN_AGAIN&&shutdowns<3))return -EL_AGAIN;return 0;}
        quiescences++;REQUIRE(shutdowns&&eofs);
        if(mode==FIN_LATE)tick=1000;if(mode==FIN_DENY)return -13;
        return mode==FIN_PENDING?EL_TCP_PENDING:mode==FIN_UNCONFIRMED?EL_TCP_CLOSED_UNCONFIRMED:EL_TCP_FIN_ACKNOWLEDGED;
    }
    REQUIRE(r[0]==7&&!r[3]&&!r[4]&&!r[5]&&!r[6]&&!r[7]&&r[2]>0&&r[2]<=1472);
    unsigned char *p=(unsigned char *)r[1];el_u64 size=r[2];
    if(a==1){writes++;if(mode==SEND_ZERO)return 0;if(mode==SEND_DENY)return -13;if(mode==SEND_LATE)tick=1000;
        if(writes%3==1)return -EL_AGAIN;if(size>17)size=17;
        REQUIRE(request_size+size<sizeof(request_bytes));memcpy(request_bytes+request_size,p,(size_t)size);request_size+=size;return (el_i64)size;}
    REQUIRE(a==2);reads++;request_bytes[request_size]=0;
    if(shutdowns){
        if(mode==DRAIN_STALL)return -EL_AGAIN;if(mode==DRAIN_LATE)tick=1000;if(mode==DRAIN_DENY)return -13;
        if(mode==DRAIN_EXTRA){p[0]='x';return 1;}
    }
    REQUIRE(strstr((char *)request_bytes,"GET /robots.txt HTTP/1.1\r\nHost: www.baidu.com\r\n")&&!strcmp((char *)request_bytes,"GET /robots.txt HTTP/1.1\r\nHost: www.baidu.com\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n"));
    if(mode==READ_BIG)return (el_i64)size+1;if(mode==READ_DENY)return -13;
    if(mode==READ_LATE||mode==READ_LATE_BAD)tick=1000;if(mode==STALL||mode==SLEEP_FAIL)return -EL_AGAIN;
    if(size>grain)size=grain;if(size>wire_size-read_at)size=wire_size-read_at;
    memcpy(p,wire+read_at,(size_t)size);read_at+=size;if(!size)eofs++;return (el_i64)size;
}
static void reset(unsigned which,const char *bytes){
    mode=which;wire=bytes;wire_size=strlen(bytes);tick=10;request_size=read_at=0;
    opened=closed=writes=reads=shutdowns=quiescences=eofs=0;grain=(which==READ_LATE||which==READ_LATE_BAD)?1472:7;memset(guarded,0xa5,sizeof(guarded));
}
static el_net_result parse(const char *bytes,el_u64 size,el_u64 split,el_u64 cap,const el_net_http11_limits *bound,el_net_http11_decoder *d){
    memset(guarded,0xa5,sizeof(guarded));REQUIRE(el_net_http11_init(d,guarded+1,cap,bound)==EL_NET_MORE);
    el_net_result r=el_net_http11_feed(d,(const unsigned char *)bytes,split,0);
    if(r==EL_NET_MORE||r==EL_NET_OK)r=el_net_http11_feed(d,(const unsigned char *)bytes+split,size-split,1);
    REQUIRE(guarded[0]==0xa5&&guarded[cap+1]==0xa5);return r;
}
static void good(const char *bytes,el_net_http_framing framing){
    el_u64 n=strlen(bytes);el_net_http11_decoder d;
    for(el_u64 split=0;split<=n;split++){
        REQUIRE(parse(bytes,n,split,8192,&limits,&d)==EL_NET_OK);
        REQUIRE(d.info.framing==framing&&d.info.response.status==200&&d.info.response.content_bytes==4);
        REQUIRE(d.used==d.info.response.header_bytes+4&&!memcmp(d.bytes+d.info.response.header_bytes,"body",4));
        REQUIRE(d.info.wire_bytes==n);slices++;
    }
    for(el_u64 width=1;width<=n;width++){
        REQUIRE(el_net_http11_init(&d,guarded+1,8192,&limits)==EL_NET_MORE);
        el_net_result r=EL_NET_MORE;
        for(el_u64 at=0;at<n;){el_u64 take=n-at;if(take>width)take=width;r=el_net_http11_feed(&d,(const unsigned char *)bytes+at,take,at+take==n);at+=take;REQUIRE(r==EL_NET_MORE||r==EL_NET_OK);}
        REQUIRE(r==EL_NET_OK&&d.info.response.content_bytes==4&&!memcmp(d.bytes+d.info.response.header_bytes,"body",4));slices++;
    }
    cases++;
}
static void bad(const char *bytes,el_net_result expected){
    el_u64 size=strlen(bytes);el_net_http11_decoder d;
    for(el_u64 split=0;split<=size;split++){
        REQUIRE(parse(bytes,size,split,8192,&limits,&d)==expected);
        REQUIRE(el_net_http11_feed(&d,0,0,0)==expected);slices++;
    }
    cases++;
}
static void parsers(void){
    good(chunked,EL_NET_HTTP_CHUNKED);good(length,EL_NET_HTTP_CONTENT_LENGTH);good(until,EL_NET_HTTP_UNTIL_EOF);
    const char *invalid[]={
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody",
        "HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nbody",
        "HTTP/1.1 200 OK\r\nContent-Length: 4,4\r\n\r\nbody",
        "HTTP/1.1 200 OK\r\n Folded: bad\r\n\r\n",
        "HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n",
        "HTTP/1.1 200 OK\nX: bad\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\nx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\nx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\rXx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxX\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\rX0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\rX",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxx",
    };
    for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++)bad(invalid[i],EL_NET_INVALID);
    const char *unsupported[]={
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTrailer: X-End\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;x=y\r\nx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-End: bad\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 1\r\n\r\n",
    };
    for(unsigned i=0;i<sizeof(unsupported)/sizeof(unsupported[0]);i++)bad(unsupported[i],EL_NET_UNSUPPORTED);
    bad("HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999999999\r\n\r\n",EL_NET_TOO_BIG);
    bad("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",EL_NET_TOO_BIG);
    bad("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1001\r\n",EL_NET_TOO_BIG);
    el_net_http11_decoder d;el_u64 n=strlen(chunked);
    for(el_u64 size=0;size<n;size++){REQUIRE(parse(chunked,size,size,8192,&limits,&d)==EL_NET_TRUNCATED);cases++;}
    el_net_http11_limits small=limits;
    small.body_bytes=small.chunk_bytes=3;REQUIRE(parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG);cases++;
    small=limits;small.chunk_bytes=1;REQUIRE(parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG);cases++;
    small=limits;small.chunks=1;REQUIRE(parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG);cases++;
    small=limits;small.metadata_bytes=14;REQUIRE(parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG);cases++;
    small.metadata_bytes=15;REQUIRE(parse(chunked,n,0,8192,&small,&d)==EL_NET_OK&&d.info.chunks==2&&d.info.metadata_bytes==15);cases++;
    REQUIRE(parse(length,strlen(length),0,strlen(length),&limits,&d)==EL_NET_OK);cases++;
    REQUIRE(parse(until,strlen(until),0,strlen(until),&limits,&d)==EL_NET_OK);cases++;
    REQUIRE(parse(chunked,n,0,strlen(chunked)-15,&limits,&d)==EL_NET_OK);cases++;
    REQUIRE(parse(length,strlen(length),0,strlen(length)-1,&limits,&d)==EL_NET_TOO_BIG);cases++;
    const char mixed[]="HTTP/1.1 200 OK\r\nTransfer-Encoding:  ChUnKeD \t\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n";
    REQUIRE(parse(mixed,strlen(mixed),0,8192,&limits,&d)==EL_NET_OK&&d.info.response.content_bytes==10);cases++;
    const char empty[]="HTTP/1.1 204 No Content\r\n\r\n";
    REQUIRE(parse(empty,strlen(empty),0,8192,&limits,&d)==EL_NET_OK&&d.info.framing==EL_NET_HTTP_CONTENT_LENGTH);cases++;
    REQUIRE(el_net_http11_init(&d,guarded,8192,0)==EL_NET_INVALID);cases++;
    small=limits;small.body_bytes=32769;REQUIRE(el_net_http11_init(&d,guarded,8192,&small)==EL_NET_INVALID);cases++;
    small=limits;small.chunks=1025;REQUIRE(el_net_http11_init(&d,guarded,8192,&small)==EL_NET_INVALID);cases++;
    const el_net_http11_limits invalid_limits[]={
        {0,1,1,1},{32769,1,1,1},{1,0,1,1},{1,2,1,1},{1,1,0,1},{1,1,1025,1},{1,1,1,0},{1,1,1,16385}};
    for(unsigned i=0;i<sizeof(invalid_limits)/sizeof(invalid_limits[0]);i++){
        REQUIRE(el_net_http11_init(&d,guarded,8192,&invalid_limits[i])==EL_NET_INVALID);cases++;}
    REQUIRE(el_net_http11_init(0,guarded,8192,&limits)==EL_NET_INVALID);cases++;
    REQUIRE(el_net_http11_init(&d,0,8192,&limits)==EL_NET_INVALID);cases++;
    REQUIRE(el_net_http11_init(&d,guarded,15,&limits)==EL_NET_INVALID);cases++;
    REQUIRE(el_net_http11_init(&d,guarded,40961,&limits)==EL_NET_INVALID);cases++;
    char header_limit[8194];const char first[]="HTTP/1.1 200 OK\r\nX: ";
    memcpy(header_limit,first,sizeof(first)-1);memset(header_limit+sizeof(first)-1,'x',8192-(sizeof(first)-1));
    REQUIRE(el_net_http11_init(&d,guarded,8192,&limits)==EL_NET_MORE);
    REQUIRE(el_net_http11_feed(&d,(const unsigned char *)header_limit,8191,0)==EL_NET_MORE);
    REQUIRE(el_net_http11_feed(&d,(const unsigned char *)header_limit+8191,1,0)==EL_NET_TOO_BIG);cases++;
    REQUIRE(el_net_http11_init(&d,guarded,32,&limits)==EL_NET_MORE);
    REQUIRE(el_net_http11_feed(&d,(const unsigned char *)header_limit,32,0)==EL_NET_TOO_BIG);cases++;
    memcpy(header_limit+8188,"\r\n\r\n",4);
    REQUIRE(el_net_http11_init(&d,guarded,8192,&limits)==EL_NET_MORE);
    REQUIRE(el_net_http11_feed(&d,(const unsigned char *)header_limit,8192,1)==EL_NET_OK&&d.info.response.header_bytes==8192);cases++;
    char line_limit[256];el_u64 begin=strlen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    memcpy(line_limit,chunked,(size_t)begin);memset(line_limit+begin,'0',64);memcpy(line_limit+begin+64,"\r\n\r\n",5);
    REQUIRE(parse(line_limit,begin+68,0,8192,&limits,&d)==EL_NET_OK);cases++;
    memset(line_limit+begin,'0',65);memcpy(line_limit+begin+65,"\r\n\r\n",5);
    REQUIRE(parse(line_limit,begin+69,0,8192,&limits,&d)==EL_NET_TOO_BIG);cases++;
    REQUIRE(el_net_http11_init(&d,guarded,8192,&limits)==EL_NET_MORE);REQUIRE(el_net_http11_feed(&d,0,1,0)==EL_NET_INVALID);cases++;
    REQUIRE(el_net_http11_init(&d,guarded,8192,&limits)==EL_NET_MORE);REQUIRE(el_net_http11_feed(&d,0,0,2)==EL_NET_INVALID);cases++;
    unsigned seed=0x14ca37;char bytes[256];
    for(unsigned k=0;k<8192;k++){unsigned size=k%sizeof(bytes);for(unsigned i=0;i<size;i++){seed=seed*1664525u+1013904223u;bytes[i]=(char)(seed>>24);}
        el_net_result r=parse(bytes,size,size/2,8192,&limits,&d);REQUIRE(r!=EL_NET_MORE);hostile++;}
}
static el_net_result client(el_u64 deadline,el_u64 *used,el_net_http11_report *report){
    return el_net_http11_get("www.baidu.com","/robots.txt",0x01020304,54000,deadline,&limits,guarded+1,8192,used,report);
}
static void clients(void){
    el_u64 used;el_net_http11_report report;
    for(unsigned width=1;width<80;width++){reset(NORMAL,chunked);grain=width;
        REQUIRE(client(1000,&used,&report)==EL_NET_OK&&opened==1&&closed==1&&report.handle==-1);
        REQUIRE(report.info.framing==EL_NET_HTTP_CHUNKED&&report.transfer_result==EL_NET_OK&&report.read_bytes==strlen(chunked));
        REQUIRE(used==report.info.response.header_bytes+4&&!memcmp(guarded+1+report.info.response.header_bytes,"body",4));cases++;}
    reset(NORMAL,until);REQUIRE(client(1000,&used,&report)==EL_NET_OK&&report.info.framing==EL_NET_HTTP_UNTIL_EOF&&used==strlen(until));cases++;
    reset(NORMAL,length);REQUIRE(client(1000,&used,&report)==EL_NET_OK&&report.info.framing==EL_NET_HTTP_CONTENT_LENGTH);cases++;
    reset(CLOSE_LATE,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_TIMEOUT&&!used&&closed==1&&report.handle==-1&&report.transfer_result==EL_NET_OK);cases++;
    reset(NORMAL,chunked);REQUIRE(client(10,&used,&report)==EL_NET_TIMEOUT&&!opened&&!used&&report.handle==-1);cases++;
    reset(OPEN_DENY,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_PERMISSION&&opened==1&&!writes&&!closed&&!used&&report.system_error==-13);cases++;
    const unsigned timeout[]={OPEN_LATE,SEND_LATE,READ_LATE,STALL,SLEEP_FAIL};
    for(unsigned i=0;i<sizeof(timeout)/sizeof(timeout[0]);i++){reset(timeout[i],chunked);
        REQUIRE(client(1000,&used,&report)==EL_NET_TIMEOUT&&closed==1&&!used&&report.transfer_result==EL_NET_TIMEOUT);cases++;}
    reset(SEND_ZERO,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_IO&&!used&&closed==1&&!reads);cases++;
    reset(SEND_DENY,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_PERMISSION&&!used&&closed==1&&!reads&&report.system_error==-13);cases++;
    reset(READ_BIG,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_IO&&!used&&closed==1);cases++;
    reset(READ_DENY,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_PERMISSION&&!used&&closed==1&&report.system_error==-13);cases++;
    reset(NORMAL,chunked);wire_size--;REQUIRE(client(1000,&used,&report)==EL_NET_TRUNCATED&&!used&&closed==1);cases++;
    reset(CLOSE_FAIL,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_IO&&!used&&report.transfer_result==EL_NET_OK&&report.close_error==-16&&report.handle==7);cases++;
    mode=NORMAL;REQUIRE(el_close((el_u64)report.handle)==0&&closed==2);cases++;
    reset(CLOSE_FAIL,chunked);wire_size--;REQUIRE(client(1000,&used,&report)==EL_NET_IO&&!used&&report.transfer_result==EL_NET_TRUNCATED&&report.close_error==-16&&report.handle==7);cases++;
    reset(NORMAL,chunked);REQUIRE(el_net_http11_get("www.baidu.com","/\r",1,54000,1000,&limits,guarded,8192,&used,&report)==EL_NET_INVALID&&!opened&&!used);cases++;
    reset(READ_LATE_BAD,"HTTP/1.1 000 Invalid\r\n\r\n");REQUIRE(client(1000,&used,&report)==EL_NET_TIMEOUT&&closed==1&&!used&&report.transfer_result==EL_NET_TIMEOUT);cases++;
    reset(NORMAL,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_OK&&shutdowns==1&&eofs==1&&quiescences==1&&report.handle==-1);cases++;
    reset(SHUTDOWN_AGAIN,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_OK&&shutdowns==3&&eofs==1&&quiescences==1);cases++;
    const unsigned close_timeout[]={SHUTDOWN_STALL,FIN_PENDING,FIN_LATE,DRAIN_STALL,DRAIN_LATE};
    for(unsigned i=0;i<sizeof(close_timeout)/sizeof(close_timeout[0]);i++){reset(close_timeout[i],chunked);
        REQUIRE(client(1000,&used,&report)==EL_NET_TIMEOUT&&!used&&closed==1&&report.transfer_result==EL_NET_TIMEOUT);cases++;}
    reset(SHUTDOWN_DENY,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_PERMISSION&&!used&&closed==1&&report.system_error==-13&&!quiescences);cases++;
    reset(DRAIN_DENY,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_PERMISSION&&!used&&closed==1&&report.system_error==-13&&!quiescences);cases++;
    reset(FIN_DENY,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_IO&&!used&&closed==1&&report.system_error==-13);cases++;
    reset(FIN_UNCONFIRMED,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_IO&&!used&&closed==1&&report.system_error==EL_TCP_CLOSED_UNCONFIRMED);cases++;
    reset(DRAIN_EXTRA,chunked);REQUIRE(client(1000,&used,&report)==EL_NET_INVALID&&!used&&closed==1&&!quiescences);cases++;
}
int main(void){parsers();clients();printf("HTTP11_NATIVE_OK cases=%u checks=%u slices=%u hostile=%u transport=modeled_only\n",cases,checks,slices,hostile);return 0;}
