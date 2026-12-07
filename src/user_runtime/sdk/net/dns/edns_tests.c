/* Native parser evidence only. No host or guest network calls. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define MUST(x) do { if(!(x)){fprintf(stderr,"DNS_EDNS_BUILD %s line=%d\n",#x,__LINE__);exit(2);} } while(0)
#define CHECK(x) do { cases++;if(!(x)){fprintf(stderr,"DNS_EDNS_ASSERT %s line=%d\n",#x,__LINE__);exit(1);} } while(0)
static unsigned cases;
static unsigned char bytes[4096],saved[4096],query[512],legacy[512];
static el_u64 size,question,opt,ip;
static const char *host="www.baidu.com";
static el_net_dns_edns config={1232,0};
static el_net_dns_edns_reply metadata;
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    (void)n;(void)a;(void)b;(void)c;return -EL_AGAIN;
}
static void put16(el_u64 at,unsigned value){bytes[at]=(unsigned char)(value>>8);bytes[at+1]=(unsigned char)value;}
static void base(void){
    memset(bytes,0,sizeof(bytes));
    MUST(el_net_dns_query(host,0x1234,bytes,sizeof(bytes),&question)==EL_NET_OK);
    bytes[2]=0x81;bytes[3]=0x80;bytes[7]=1;
    const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,60,0,4,1,2,3,4};
    memcpy(bytes+question,a,sizeof(a));size=question+sizeof(a);ip=0x99999999;
}
static void add_opt(unsigned payload,unsigned ext,unsigned version,unsigned flags,unsigned options){
    opt=size;bytes[size++]=0;put16(size,41);put16(size+2,payload);
    bytes[size+4]=(unsigned char)ext;bytes[size+5]=(unsigned char)version;put16(size+6,flags);put16(size+8,options*4);size+=10;
    for(unsigned i=0;i<options;i++){put16(size,65000+i);put16(size+2,0);size+=4;}
    put16(10,((unsigned)bytes[10]<<8|bytes[11])+1);
}
static el_net_result parse(void){return el_net_dns_answer_edns(host,0x1234,&config,bytes,size,&ip,&metadata);}
static el_net_result truncated(void){return el_net_dns_truncated_edns(host,0x1234,&config,bytes,size);}
static void queries(void){
    el_u64 a=0,b=0;
    CHECK(el_net_dns_query("WwW.BaiDu.Com",0x1234,legacy,sizeof(legacy),&a)==EL_NET_OK);
    CHECK(el_net_dns_query_edns("WwW.BaiDu.Com",0x1234,&config,query,sizeof(query),&b)==EL_NET_OK);
    CHECK(a==31&&b==a+11&&query[11]==1);
    query[11]=0;CHECK(memcmp(query,legacy,(size_t)a)==0);query[11]=1;
    const unsigned char expected[]={0,0,41,4,208,0,0,0,0,0,0};
    CHECK(memcmp(query+a,expected,11)==0);
    config=(el_net_dns_edns){512,1};
    CHECK(el_net_dns_query_edns(host,0x1234,&config,query,sizeof(query),&b)==EL_NET_OK&&query[a+3]==2&&query[a+4]==0&&query[a+7]==0x80);
    unsigned invalid[]={0,511,1233,65535};
    for(unsigned i=0;i<4;i++){config.udp_payload=invalid[i];b=777;
        CHECK(el_net_dns_query_edns(host,0x1234,&config,query,sizeof(query),&b)==EL_NET_INVALID&&b==777);}
    config=(el_net_dns_edns){1232,2};
    CHECK(el_net_dns_query_edns(host,0x1234,&config,query,sizeof(query),&b)==EL_NET_INVALID);
    config=(el_net_dns_edns){1232,0};memset(query,0x5a,sizeof(query));b=777;
    CHECK(el_net_dns_query_edns(host,0x1234,&config,query,a+10,&b)==EL_NET_TOO_BIG&&b==777&&query[0]==0x5a);
    CHECK(el_net_dns_query_edns(host,0x1234,&config,query,a+11,&b)==EL_NET_OK&&b==a+11);
    CHECK(el_net_dns_query_edns(host,65536,&config,query,sizeof(query),&b)==EL_NET_INVALID);
    CHECK(el_net_dns_query_edns("www..baidu.com",1,&config,query,sizeof(query),&b)==EL_NET_INVALID);
    CHECK(el_net_dns_query_edns(host,1,0,query,sizeof(query),&b)==EL_NET_INVALID);
    CHECK(el_net_dns_query_edns(host,1,&config,0,sizeof(query),&b)==EL_NET_INVALID);
    CHECK(el_net_dns_query_edns(host,1,&config,query,sizeof(query),0)==EL_NET_INVALID);
}
static void ordinary(void){
    base();CHECK(parse()==EL_NET_OK&&ip==0x01020304&&!metadata.opt_present&&!metadata.rcode);
    add_opt(1232,0,0,0,0);CHECK(parse()==EL_NET_OK&&metadata.opt_present&&metadata.udp_payload==1232);
    CHECK(el_net_dns_answer(host,0x1234,bytes,size,&ip)==EL_NET_OK);
    CHECK(el_net_dns_answer_tcp_edns(host,0x1234,&config,bytes,size,&ip,&metadata)==EL_NET_OK);
    base();add_opt(1,0,0,0xffff,0);bytes[3]|=0x20;
    CHECK(parse()==EL_NET_OK&&metadata.udp_payload==512&&metadata.flags==0xffff);
    base();add_opt(4096,0,0,0,0);
    CHECK(parse()==EL_NET_OK&&metadata.udp_payload==4096&&config.udp_payload==1232);
    /* Additional unknown RR padding makes a valid response exceed legacy 512. */
    opt=size;bytes[size++]=0;put16(size,16);put16(size+2,1);put16(size+8,600);size+=610;bytes[11]++;
    CHECK(size>512&&size<1232&&parse()==EL_NET_OK);
    CHECK(el_net_dns_answer(host,0x1234,bytes,size,&ip)==EL_NET_TRUNCATED);
    config.udp_payload=512;CHECK(parse()==EL_NET_TRUNCATED);
    CHECK(el_net_dns_answer_tcp_edns(host,0x1234,&config,bytes,size,&ip,&metadata)==EL_NET_OK);
    config.udp_payload=1232;
    CHECK(el_net_dns_answer_tcp_edns(host,0x1234,&config,bytes,65536,&ip,&metadata)==EL_NET_TRUNCATED);
    base();bytes[3]|=3;add_opt(1232,0,0,0,0);
    CHECK(parse()==EL_NET_NO_ADDRESS&&metadata.rcode==3&&ip==0x99999999);
    base();add_opt(1232,1,0,0,0);CHECK(parse()==EL_NET_UNSUPPORTED&&metadata.rcode==16);
    base();bytes[3]|=3;add_opt(1232,1,0,0,0);CHECK(parse()==EL_NET_IO&&metadata.rcode==19);
    base();bytes[3]|=15;add_opt(1232,255,0,0,0);CHECK(parse()==EL_NET_IO&&metadata.rcode==4095);
    base();add_opt(1232,0,1,0,0);CHECK(parse()==EL_NET_UNSUPPORTED&&metadata.version==1);
    base();add_opt(1232,0,0,0,16);CHECK(parse()==EL_NET_OK);
    base();add_opt(1232,0,0,0,17);CHECK(parse()==EL_NET_TOO_BIG);
    base();add_opt(1232,0,0,0,1);put16(opt+13,1);
    CHECK(parse()==EL_NET_INVALID); /* TLV exceeds OPT RDLEN. */
    for(unsigned tail=1;tail<=3;tail++){base();add_opt(1232,0,0,0,0);put16(opt+9,tail);size+=tail;
        CHECK(parse()==EL_NET_INVALID);}
    base();add_opt(1232,0,0,0,1);put16(opt+13,1);put16(opt+9,5);bytes[size++]=0xee;
    CHECK(parse()==EL_NET_OK); /* Unknown option is opaque, not an error. */
}
static void structure(void){
    base();add_opt(1232,0,0,0,0);add_opt(1232,0,0,0,0);CHECK(parse()==EL_NET_INVALID);
    base();add_opt(1232,0,0,0,0);bytes[7]=2;bytes[11]=0;CHECK(parse()==EL_NET_INVALID);
    base();add_opt(1232,0,0,0,0);bytes[9]=1;bytes[11]=0;CHECK(parse()==EL_NET_INVALID);
    base();add_opt(1232,0,0,0,0);
    memmove(bytes+opt+2,bytes+opt+1,(size_t)(size-opt-1));bytes[opt]=0xc0;bytes[opt+1]=(unsigned char)(question-5);size++;
    CHECK(parse()==EL_NET_INVALID); /* Even a compressed root is not wire root. */
    base();add_opt(1232,0,0,0,0);
    memmove(bytes+opt+3,bytes+opt+1,(size_t)(size-opt-1));bytes[opt]=1;bytes[opt+1]='x';bytes[opt+2]=0;size+=2;
    CHECK(parse()==EL_NET_INVALID);
    base();add_opt(1232,0,0,0,0);bytes[size++]=0;CHECK(parse()==EL_NET_INVALID);
    base();bytes[11]=1;CHECK(parse()==EL_NET_INVALID);
    base();bytes[7]=0;CHECK(parse()==EL_NET_INVALID);
    base();bytes[7]=65;CHECK(parse()==EL_NET_TOO_BIG);
    base();add_opt(1232,0,0,0,0);bytes[5]=0;CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);bytes[5]=2;CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);bytes[1]^=1;CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);bytes[2]&=0x7f;CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);bytes[2]|=8;CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);put16(question-4,28);CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);put16(question-2,3);CHECK(parse()==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);
    CHECK(el_net_dns_answer_edns("baidu.com",0x1234,&config,bytes,size,&ip,&metadata)==EL_NET_MISMATCH);
    CHECK(el_net_dns_answer_edns("www.baidu.com.evil",0x1234,&config,bytes,size,&ip,&metadata)==EL_NET_MISMATCH);
    base();add_opt(1232,0,0,0,0);bytes[question]=0xc0;bytes[question+1]=(unsigned char)question;CHECK(parse()==EL_NET_INVALID);
    base();add_opt(1232,0,0,0,0);put16(question+10,3);CHECK(parse()==EL_NET_INVALID);
    base();CHECK(el_net_dns_answer_edns(host,0x1234,&config,bytes,size,0,&metadata)==EL_NET_INVALID);
    CHECK(el_net_dns_answer_edns(host,0x1234,&config,bytes,size,&ip,0)==EL_NET_INVALID);
}
static void tc_gate(void){
    base();add_opt(1232,0,0,0,0);CHECK(truncated()==EL_NET_MISMATCH);bytes[2]|=2;
    CHECK(parse()==EL_NET_TRUNCATED&&truncated()==EL_NET_OK);
    memcpy(saved,bytes,(size_t)size);el_u64 full=size;
    for(el_u64 cut=question;cut<full;cut++){
        memcpy(bytes,saved,(size_t)full);size=cut;
        CHECK(parse()==EL_NET_TRUNCATED&&truncated()==EL_NET_OK);
    }
    memcpy(bytes,saved,(size_t)full);size=full;bytes[1]^=1;
    CHECK(parse()==EL_NET_MISMATCH&&truncated()==EL_NET_MISMATCH);
    base();bytes[2]|=2;bytes[13]='x';CHECK(parse()==EL_NET_MISMATCH&&truncated()==EL_NET_MISMATCH);
    base();bytes[2]|=2;size=question-1;CHECK(parse()==EL_NET_INVALID&&truncated()==EL_NET_INVALID);
    base();bytes[2]|=2;add_opt(1232,1,0,0,0);
    CHECK(parse()==EL_NET_UNSUPPORTED&&truncated()==EL_NET_UNSUPPORTED);
    base();bytes[2]|=2;add_opt(1232,1,0,0,1);size--;
    CHECK(parse()==EL_NET_UNSUPPORTED&&truncated()==EL_NET_UNSUPPORTED);
    base();bytes[2]|=2;add_opt(1232,0,1,0,0);
    CHECK(parse()==EL_NET_UNSUPPORTED&&truncated()==EL_NET_UNSUPPORTED);
    base();bytes[2]|=2;bytes[3]|=3;add_opt(1232,1,0,0,0);
    CHECK(parse()==EL_NET_IO&&truncated()==EL_NET_IO);
    base();bytes[2]|=2;add_opt(1232,0,0,0,0);add_opt(1232,0,0,0,0);
    CHECK(parse()==EL_NET_INVALID&&truncated()==EL_NET_INVALID);
    base();bytes[2]|=2;add_opt(1232,0,0,0,0);bytes[7]=2;bytes[11]=0;
    CHECK(parse()==EL_NET_INVALID&&truncated()==EL_NET_INVALID);
    base();bytes[2]|=2;bytes[question]=0xc0;bytes[question+1]=(unsigned char)question;
    CHECK(parse()==EL_NET_INVALID&&truncated()==EL_NET_INVALID);
    base();bytes[2]|=2;bytes[size++]=0;CHECK(parse()==EL_NET_INVALID&&truncated()==EL_NET_INVALID);
}
static void hostile(void){
    unsigned state=123456789;
    for(unsigned round=0;round<8192;round++){
        size=round%1233;
        for(el_u64 at=0;at<size;at++){state=state*1664525+1013904223;bytes[at]=(unsigned char)(state>>24);}
        MUST(parse()!=EL_NET_OK);
    }
}
int main(void){
    queries();ordinary();structure();tc_gate();hostile();
    printf("USER_DNS_EDNS_NATIVE_OK cases=%u hostile_cases=8192 transport=parser_only\n",cases);return 0;
}
