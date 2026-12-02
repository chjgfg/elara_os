/* Execute the production resolver against a syscall model; never wire/Ring3 evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define MUST(x) do{if(!(x)){fprintf(stderr,"DNS_EDNS_RESOLVER_MODEL %s line=%d\n",#x,__LINE__);exit(2);}}while(0)
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"DNS_EDNS_RESOLVER_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{cases++;CHECK(x);}while(0)
enum { UDP_GOOD,TCP_GOOD,UDP_NO_OPT,TCP_NO_OPT,WRONG_ID,WRONG_QUESTION,SHORT_TC,
    UDP_BADVERS,UDP_VERSION,UDP_EXT_RCODE,UDP_DUP_OPT,UDP_BAD_OWNER,UDP_BAD_OPTION,
    UDP_OVERSIZE,UDP_NX,UDP_DENIED,TCP_DENIED,UDP_CLOSE_FAIL,TCP_CLOSE_FAIL,
    TCP_SEND_FAIL,TCP_READ_FAIL,ZERO_PREFIX,SHORT_PREFIX,LARGE_PREFIX,EOF_PREFIX,
    EOF_BODY,TCP_BADVERS,TCP_BAD_QUESTION,TCP_TC,NEVER_RECEIVE,NEVER_SEND,
    UDP_LATE,TCP_LATE,SLEEP_FAIL,WRONG_THEN_GOOD,TC_PARTIAL_RECORD,UDP_RECEIVE_FAIL,
    UDP_SEND_FAIL,TCP_OVERSIZE_READ,UDP_AD,TCP_FINAL_LATE };
static unsigned mode,cases,checks,udp_opens,tcp_opens,closes,udp_sends,udp_reads,tcp_sends,tcp_reads;
static unsigned udp_closed,tcp_closed,plain_query;
static el_u64 tick,deadline,question_size,query_size,udp_size,frame_size,frame_at,query_at,ip;
static unsigned char question[512],query[512],udp_reply[2048],frame[4096],tcp_query[512],scratch[4096];
static el_net_dns_edns_config config;
static el_net_dns_edns_report report;
static unsigned be16(const unsigned char *p){return ((unsigned)p[0]<<8)|p[1];}
static void reset(unsigned which){
    mode=which;udp_opens=tcp_opens=closes=udp_sends=udp_reads=tcp_sends=tcp_reads=udp_closed=tcp_closed=0;
    tick=10;deadline=1000;question_size=query_size=udp_size=frame_size=frame_at=query_at=plain_query=0;ip=0x99999999;
    config=(el_net_dns_edns_config){{0x0a000002,53000,54000,deadline,0x1234,EL_NET_DNS_TCP_ON_TC},{1232,1}};
    memset(&report,0x55,sizeof(report));memset(scratch,0x5a,sizeof(scratch));
}
static el_u64 add_opt(unsigned char *p,el_u64 at,unsigned extended,unsigned version,unsigned flags){
    const unsigned char opt[]={0,0,41,4,208,(unsigned char)extended,(unsigned char)version,
        (unsigned char)(flags>>8),(unsigned char)flags,0,0};
    memcpy(p+at,opt,sizeof(opt));return at+sizeof(opt);
}
static el_u64 response(unsigned char *p,int tc,int opt,unsigned fill,unsigned extended,unsigned version){
    memcpy(p,question,(size_t)question_size);p[2]=(unsigned char)(tc?0x83:0x81);p[3]=0x80;
    p[6]=0;p[7]=(unsigned char)(tc?0:1);p[8]=p[9]=p[10]=0;p[11]=(unsigned char)((opt?1:0)+(fill?1:0));
    el_u64 at=question_size;
    if(!tc){const unsigned char answer[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,7};
        memcpy(p+at,answer,sizeof(answer));at+=sizeof(answer);}
    if(fill){
        const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,(unsigned char)(fill>>8),(unsigned char)fill};
        memcpy(p+at,txt,sizeof(txt));at+=sizeof(txt);
        unsigned left=fill;while(left){unsigned length=left>256?255:left-1;p[at++]=(unsigned char)length;
            memset(p+at,'T',length);at+=length;left-=length+1;}
    }
    if(opt)at=add_opt(p,at,extended,version,0x8000);return at;
}
static void check_query(const unsigned char *p,el_u64 size){
    static const unsigned char expected[]={3,'w','w','w',5,'b','a','i','d','u',3,'c','o','m',0,0,1,0,1};
    CHECK(size==12+sizeof(expected)+(plain_query?0:11)&&size<=sizeof(query));
    CHECK(be16(p)==0x1234&&p[2]==1&&!p[3]&&be16(p+4)==1&&!be16(p+6)&&!be16(p+8)&&be16(p+10)==(plain_query?0:1));
    CHECK(memcmp(p+12,expected,sizeof(expected))==0);
    if(!plain_query){const unsigned char *opt=p+12+sizeof(expected);
        CHECK(!opt[0]&&be16(opt+1)==41&&be16(opt+3)==config.edns.udp_payload
            &&!opt[5]&&!opt[6]&&be16(opt+7)==(config.edns.dnssec_ok?0x8000:0)&&!be16(opt+9));}
    memcpy(query,p,(size_t)size);query_size=size;question_size=size-(plain_query?0:11);memcpy(question,p,(size_t)question_size);
    question[10]=question[11]=0;
}
static void replies(void){
    int tcp=mode==TCP_GOOD||mode==TCP_NO_OPT||mode==TCP_DENIED||mode==UDP_CLOSE_FAIL
        ||(mode>=TCP_CLOSE_FAIL&&mode<=TCP_TC)||mode==TCP_LATE||mode==SLEEP_FAIL
        ||mode==TC_PARTIAL_RECORD||mode==TCP_OVERSIZE_READ||mode==TCP_FINAL_LATE;
    int tc=tcp||mode==WRONG_ID||mode==WRONG_QUESTION||mode==SHORT_TC
        ||(mode>=UDP_BADVERS&&mode<=UDP_BAD_OPTION);
    udp_size=response(udp_reply,tc,!plain_query&&mode!=UDP_NO_OPT,tc||plain_query||config.edns.udp_payload==512?0:600,mode==UDP_BADVERS||mode==UDP_EXT_RCODE?1:0,mode==UDP_VERSION?1:0);
    if(mode==UDP_EXT_RCODE)udp_reply[3]|=3;
    if(mode==WRONG_ID)udp_reply[0]^=1;
    if(mode==WRONG_QUESTION)udp_reply[13]='x';
    if(mode==SHORT_TC)udp_size=12;
    if(mode==UDP_DUP_OPT){udp_reply[11]=2;udp_size=add_opt(udp_reply,udp_size,0,0,0);}
    if(mode==UDP_BAD_OWNER){
        memmove(udp_reply+question_size+3,udp_reply+question_size+1,(size_t)(udp_size-question_size-1));
        udp_reply[question_size]=1;udp_reply[question_size+1]='x';udp_reply[question_size+2]=0;udp_size+=2;
    }
    if(mode==UDP_BAD_OPTION){udp_reply[udp_size-1]=1;udp_reply[udp_size++]=0;}
    if(mode==UDP_NX){udp_reply[3]|=3;udp_reply[6]=udp_reply[7]=0;
        memmove(udp_reply+question_size,udp_reply+question_size+16,(size_t)(udp_size-question_size-16));udp_size-=16;}
    if(mode==UDP_AD)udp_reply[3]|=0x20;
    if(mode==TC_PARTIAL_RECORD){udp_reply[11]=2;udp_reply[udp_size++]=0;}
    el_u64 body=response(frame+2,mode==TCP_TC,mode!=TCP_NO_OPT,1800,mode==TCP_BADVERS?1:0,0);
    if(mode==TCP_BAD_QUESTION)frame[15]='x';
    frame[0]=(unsigned char)(body>>8);frame[1]=(unsigned char)body;frame_size=body+2;
    if(mode==ZERO_PREFIX)frame[0]=frame[1]=0;
    if(mode==SHORT_PREFIX){frame[0]=0;frame[1]=11;}
    if(mode==LARGE_PREFIX){frame[0]=16;frame[1]=1;}
    if(mode==EOF_PREFIX)frame_size=1;
    if(mode==EOF_BODY)frame_size--;
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==10)return 1;
    if(call==26){MUST(a==tick+1);if(mode==SLEEP_FAIL)return -14;tick=a;return 0;}
    if(call==8){MUST(a==7||a==8);closes++;if(a==7){udp_closed++;return mode==UDP_CLOSE_FAIL?-16:0;}
        tcp_closed++;return mode==TCP_CLOSE_FAIL?-16:0;}
    MUST(call==49&&c==64);const el_u64 *r=(const el_u64 *)b;
    CHECK(!r[6]&&!r[7]);
    if(a==0){
        CHECK(r[2]==config.transport.server&&r[3]==53&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1);
        if(r[0]==1){CHECK(r[1]==53000);udp_opens++;return mode==UDP_DENIED?-13:7;}
        CHECK(r[0]==2&&r[1]==54000&&udp_closed==1);tcp_opens++;return mode==TCP_DENIED?-13:8;
    }
    CHECK(r[3]==0&&!r[4]&&!r[5]);unsigned char *p=(unsigned char *)r[1];el_u64 size=r[2];
    CHECK(size>0&&size<=EL_NET_TRANSFER_BYTES);
    if(r[0]==7){
        MUST(!udp_closed);
        if(a==1){udp_sends++;check_query(p,size);if(mode==UDP_SEND_FAIL)return -14;
            if(mode==NEVER_SEND)return -EL_AGAIN;replies();return (el_i64)size;}
        MUST(a==2);CHECK(size==(plain_query?512:config.edns.udp_payload));udp_reads++;
        if(mode==NEVER_RECEIVE)return -EL_AGAIN;
        if(mode==UDP_RECEIVE_FAIL)return -14;
        if(mode==UDP_OVERSIZE)return (el_i64)size+1;
        MUST(udp_size<=size);memcpy(p,udp_reply,(size_t)udp_size);
        if(mode==WRONG_THEN_GOOD&&udp_reads==1)p[0]^=1;
        if(mode==UDP_LATE)tick=deadline;
        return (el_i64)udp_size;
    }
    MUST(r[0]==8&&!tcp_closed);
    if(a==1){tcp_sends++;if(mode==TCP_SEND_FAIL)return -14;
        if(tcp_sends%3==1)return -EL_AGAIN;if(size>5)size=5;
        MUST(query_at+size<=sizeof(tcp_query));memcpy(tcp_query+query_at,p,(size_t)size);query_at+=size;return (el_i64)size;}
    MUST(a==2);tcp_reads++;
    CHECK(query_at==query_size+2&&be16(tcp_query)==query_size&&memcmp(tcp_query+2,query,(size_t)query_size)==0);
    if(mode==TCP_READ_FAIL)return -14;
    if(mode==TCP_LATE){tick=deadline;return -EL_AGAIN;}
    if(mode==TCP_OVERSIZE_READ)return (el_i64)size+1;
    if(tcp_reads%3==1)return -EL_AGAIN;
    if(size>29)size=29;if(size>frame_size-frame_at)size=frame_size-frame_at;
    memcpy(p,frame+frame_at,(size_t)size);frame_at+=size;
    if(mode==TCP_FINAL_LATE&&frame_at==frame_size)tick=deadline;
    return (el_i64)size;
}
static el_net_result run(void){return el_net_resolve_edns_config("www.baidu.com",&config,scratch,sizeof(scratch),&ip,&report);}
static el_net_result scenario(unsigned which){reset(which);return run();}
int main(void){
    CASE(scenario(UDP_GOOD)==EL_NET_OK&&ip==0xcb007107&&udp_opens==1&&!tcp_opens&&closes==1&&udp_size>512);
    CHECK(report.transport.transport==EL_NET_DNS_UDP&&!report.transport.fallback_attempted&&report.transport.udp_attempts==1);
    CHECK(report.edns.opt_present&&report.edns.udp_payload==1232&&!report.edns.rcode&&report.edns.flags==0x8000);
    CASE(scenario(TCP_GOOD)==EL_NET_OK&&ip==0xcb007107&&udp_opens==1&&tcp_opens==1&&closes==2&&frame_size>1472);
    CHECK(report.transport.transport==EL_NET_DNS_TCP&&report.transport.fallback_attempted==1&&report.transport.udp_attempts==1);
    CHECK(report.transport.tcp_reads==tcp_reads&&report.transport.tcp_writes==tcp_sends
        &&report.transport.tcp_read_bytes==frame_size&&report.transport.tcp_write_bytes==query_size+2);
    CHECK(report.edns.opt_present&&!report.edns.rcode);
    CASE(scenario(UDP_NO_OPT)==EL_NET_OK&&!report.edns.opt_present&&!tcp_opens);
    CASE(scenario(TCP_NO_OPT)==EL_NET_OK&&!report.edns.opt_present&&tcp_opens==1);
    CASE(scenario(WRONG_ID)==EL_NET_TIMEOUT&&!tcp_opens&&report.transport.udp_attempts==3);
    CASE(scenario(WRONG_QUESTION)==EL_NET_TIMEOUT&&!tcp_opens&&report.transport.udp_attempts==3);
    CASE(scenario(SHORT_TC)==EL_NET_INVALID&&!tcp_opens&&closes==1);
    CASE(scenario(UDP_BADVERS)==EL_NET_UNSUPPORTED&&!tcp_opens&&report.edns.rcode==16&&closes==1);
    CASE(scenario(UDP_VERSION)==EL_NET_UNSUPPORTED&&!tcp_opens&&report.edns.version==1);
    CASE(scenario(UDP_EXT_RCODE)==EL_NET_IO&&!tcp_opens&&report.edns.rcode==19);
    CASE(scenario(UDP_DUP_OPT)==EL_NET_INVALID&&!tcp_opens);
    CASE(scenario(UDP_BAD_OWNER)==EL_NET_INVALID&&!tcp_opens);
    CASE(scenario(UDP_BAD_OPTION)==EL_NET_INVALID&&!tcp_opens);
    CASE(scenario(UDP_OVERSIZE)==EL_NET_IO&&!tcp_opens&&closes==1);
    CASE(scenario(UDP_NX)==EL_NET_NO_ADDRESS&&ip==0x99999999&&report.edns.rcode==3&&!tcp_opens);
    CASE(scenario(UDP_DENIED)==EL_NET_PERMISSION&&udp_opens==1&&!tcp_opens&&!closes&&report.transport.system_error==-13);
    CASE(scenario(TCP_DENIED)==EL_NET_PERMISSION&&tcp_opens==1&&closes==1&&report.transport.system_error==-13);
    CASE(scenario(UDP_CLOSE_FAIL)==EL_NET_IO&&!tcp_opens&&closes==1&&report.transport.system_error==-16);
    CASE(scenario(TCP_CLOSE_FAIL)==EL_NET_IO&&tcp_opens==1&&closes==2&&report.transport.system_error==-16);
    CASE(scenario(TCP_SEND_FAIL)==EL_NET_IO&&closes==2&&report.transport.system_error==-14);
    CASE(scenario(TCP_READ_FAIL)==EL_NET_IO&&closes==2&&report.transport.system_error==-14);
    CASE(scenario(ZERO_PREFIX)==EL_NET_INVALID&&closes==2&&report.transport.tcp_read_bytes==2);
    CASE(scenario(SHORT_PREFIX)==EL_NET_INVALID&&closes==2&&report.transport.tcp_read_bytes==2);
    CASE(scenario(LARGE_PREFIX)==EL_NET_TOO_BIG&&closes==2&&report.transport.tcp_read_bytes==2);
    CASE(scenario(EOF_PREFIX)==EL_NET_TRUNCATED&&closes==2);
    CASE(scenario(EOF_BODY)==EL_NET_TRUNCATED&&closes==2);
    CASE(scenario(TCP_BADVERS)==EL_NET_UNSUPPORTED&&report.edns.rcode==16&&closes==2);
    CASE(scenario(TCP_BAD_QUESTION)==EL_NET_MISMATCH&&closes==2);
    CASE(scenario(TCP_TC)==EL_NET_TRUNCATED&&closes==2);
    CASE(scenario(NEVER_RECEIVE)==EL_NET_TIMEOUT&&!tcp_opens&&report.transport.udp_attempts==3&&closes==1);
    CASE(scenario(NEVER_SEND)==EL_NET_TIMEOUT&&!report.transport.udp_attempts&&closes==1);
    CASE(scenario(UDP_LATE)==EL_NET_TIMEOUT&&tick==deadline&&!tcp_opens&&closes==1);
    CASE(scenario(TCP_LATE)==EL_NET_TIMEOUT&&tick==deadline&&closes==2);
    CASE(scenario(SLEEP_FAIL)==EL_NET_TIMEOUT&&closes==2);
    CASE(scenario(WRONG_THEN_GOOD)==EL_NET_OK&&udp_reads==2&&report.transport.udp_attempts==1);
    CASE(scenario(TC_PARTIAL_RECORD)==EL_NET_OK&&tcp_opens==1&&closes==2);
    CASE(scenario(UDP_RECEIVE_FAIL)==EL_NET_IO&&closes==1&&report.transport.system_error==-14);
    CASE(scenario(UDP_SEND_FAIL)==EL_NET_IO&&closes==1&&report.transport.system_error==-14);
    CASE(scenario(TCP_OVERSIZE_READ)==EL_NET_IO&&closes==2);
    CASE(scenario(UDP_AD)==EL_NET_OK&&ip==0xcb007107);
    CASE(scenario(TCP_FINAL_LATE)==EL_NET_TIMEOUT&&tick==deadline&&closes==2);
    reset(TCP_GOOD);config.transport.deadline=deadline=25;
    CASE(run()==EL_NET_TIMEOUT&&tick<=deadline&&tcp_opens==1&&closes==2);
    reset(TCP_GOOD);config.transport.fallback=EL_NET_DNS_UDP_ONLY;
    CASE(run()==EL_NET_TRUNCATED&&!tcp_opens&&!report.transport.fallback_attempted);
    reset(UDP_GOOD);config.edns.dnssec_ok=0;CASE(run()==EL_NET_OK&&query[query_size-4]==0);
    reset(UDP_NO_OPT);config.edns.udp_payload=512;
    CASE(el_net_resolve_edns_config("www.baidu.com",&config,scratch,512,&ip,&report)==EL_NET_OK
        &&udp_opens==1&&!tcp_opens&&!report.edns.opt_present);
    reset(UDP_GOOD);config.edns.udp_payload=1233;CASE(run()==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);config.edns.udp_payload=511;CASE(run()==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);config.edns.dnssec_ok=2;CASE(run()==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);CASE(el_net_resolve_edns_config("www.baidu.com",&config,scratch,1231,&ip,&report)==EL_NET_TOO_BIG&&!udp_opens);
    reset(UDP_GOOD);CASE(el_net_resolve_edns_config("www.baidu.com",&config,scratch,65536,&ip,&report)==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);config.transport.deadline=10;CASE(run()==EL_NET_TIMEOUT&&!udp_opens);
    reset(UDP_GOOD);config.transport.tcp_port=0;CASE(run()==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);config.transport.fallback=(el_net_dns_fallback)2;CASE(run()==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);CASE(el_net_resolve_edns_config("www.baidu.com",0,scratch,sizeof(scratch),&ip,&report)==EL_NET_INVALID&&!udp_opens&&!report.edns.opt_present);
    reset(UDP_GOOD);CASE(el_net_resolve_edns_config("www.baidu.com",&config,scratch,sizeof(scratch),&ip,0)==EL_NET_INVALID&&!udp_opens);
    reset(UDP_GOOD);CASE(el_net_resolve_edns_config("www..baidu.com",&config,scratch,sizeof(scratch),&ip,&report)==EL_NET_INVALID&&!udp_opens);
    reset(UDP_LATE);plain_query=1;
    CASE(el_net_resolve_config("www.baidu.com",&config.transport,scratch,sizeof(scratch),&ip,&report.transport)==EL_NET_TIMEOUT
        &&tick==deadline&&!tcp_opens&&closes==1);
    printf("USER_DNS_EDNS_RESOLVER_NATIVE_OK cases=%u checks=%u transport=modeled_only dnssec_validated=0\n",cases,checks);return 0;
}
