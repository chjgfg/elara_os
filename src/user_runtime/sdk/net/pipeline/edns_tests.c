/* Production EDNS TCP pipeline over modeled original syscalls, never wire. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define MUST(x) do{if(!(x)){fprintf(stderr,"DNS_EDNS_PIPE_MODEL %s line=%d\n",#x,__LINE__);exit(2);}}while(0)
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"DNS_EDNS_PIPE_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{cases++;CHECK(x);}while(0)
enum {NORMAL,NO_OPT,NX,BADVERS,VERSION,EXT_RCODE,DUP_OPT,BAD_OWNER,BAD_OPTION,
    MANY_OPTIONS,TC,WRONG_ID,WRONG_QUESTION,DUPLICATE,ZERO_LENGTH,LARGE_LENGTH,
    EOF_PREFIX,EOF_BODY,DENY_OPEN,DENY_SEND,DENY_READ,NEVER_SEND,SLEEP_DENY,
    FINAL_LATE,OPEN_LATE,CLOSE_FAIL,LARGE_BODY,UNKNOWN_OPTION,AD,LATE_OLD,MIXED_FAIL};
static unsigned mode,cases,checks,opens,closes,writes,reads,prepared,expected,grain;
static el_u64 tick,sent_size,batch_start,received_size,received_at;
static unsigned char sent[8192],received[32768],scratch[4096];
static el_net_dns_edns_pipeline pipe;
static el_net_dns_edns config;
static unsigned be16(const unsigned char *p){return ((unsigned)p[0]<<8)|p[1];}
static void put16(unsigned char *p,unsigned value){p[0]=(unsigned char)(value>>8);p[1]=(unsigned char)value;}
static void reset(unsigned which){
    mode=which;opens=closes=writes=reads=prepared=0;expected=1;grain=7;tick=10;
    sent_size=batch_start=received_size=received_at=0;memset(&pipe,0,sizeof(pipe));
    config=(el_net_dns_edns){1232,1};memset(scratch,0x5a,sizeof(scratch));
}
static el_u64 checked_question(const unsigned char *p,el_u64 size){
    CHECK(size>=28&&size<=282&&p[2]==1&&!p[3]&&be16(p+4)==1&&!be16(p+6)&&!be16(p+8)&&be16(p+10)==1);
    el_u64 at=12;
    while(at<size&&p[at]){unsigned n=p[at++];CHECK(n<=63&&at+n<size);at+=n;}
    CHECK(at+16==size&&!p[at]&&be16(p+at+1)==1&&be16(p+at+3)==1);at+=5;
    const unsigned char *opt=p+at;
    CHECK(!opt[0]&&be16(opt+1)==41&&be16(opt+3)==pipe.edns.udp_payload&&!opt[5]&&!opt[6]
        &&be16(opt+7)==(pipe.edns.dnssec_ok?0x8000:0)&&!be16(opt+9));
    return at;
}
static el_u64 add_opt(unsigned char *p,el_u64 at,unsigned id,int bad){
    p[at]=0;put16(p+at+1,41);put16(p+at+3,2048+id);
    p[at+5]=(unsigned char)(bad==BADVERS||bad==EXT_RCODE);p[at+6]=(unsigned char)(bad==VERSION);
    put16(p+at+7,0x8000|id);put16(p+at+9,0);el_u64 start=at;at+=11;
    if(bad==BAD_OPTION){put16(p+start+9,5);put16(p+at,65000);put16(p+at+2,2);p[at+4]=0xaa;at+=5;}
    if(bad==UNKNOWN_OPTION){put16(p+start+9,5);put16(p+at,65000);put16(p+at+2,1);p[at+4]=0xaa;at+=5;}
    if(bad==MANY_OPTIONS){put16(p+start+9,17*4);
        for(unsigned i=0;i<17;i++){put16(p+at,65000+i);put16(p+at+2,0);at+=4;}}
    if(bad==BAD_OWNER){memmove(p+start+2,p+start+1,(size_t)(at-start-1));p[start]=0xc0;p[start+1]=12;at++;}
    return at;
}
static void responses(void){
    el_u64 starts[4],sizes[4],at=batch_start;
    for(unsigned i=0;i<expected;i++){
        MUST(at+2<=sent_size);el_u64 n=be16(sent+at);MUST(at+2+n<=sent_size);
        starts[i]=at+2;sizes[i]=checked_question(sent+at+2,n);at+=2+n;
    }
    CHECK(at==sent_size);batch_start=sent_size;received_size=received_at=0;
    for(unsigned i=0;i<expected;i++){
        unsigned index=mode==DUPLICATE?expected-1:expected-1-i;
        unsigned char *out=received+received_size+2;el_u64 n=sizes[index];
        memcpy(out,sent+starts[index],(size_t)n);out[2]=(unsigned char)(mode==TC?0x83:0x81);
        out[3]=(unsigned char)(mode==NX?0x83:0x80);out[6]=out[7]=out[8]=out[9]=out[10]=out[11]=0;
        unsigned id=be16(out);int bad=mode==MIXED_FAIL?(i?BADVERS:NORMAL):(int)mode;
        if(mode==EXT_RCODE)out[3]|=3;if(mode==AD)out[3]|=0x20;
        if(mode!=NX){const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,0};
            out[7]=1;memcpy(out+n,a,sizeof(a));out[n+15]=(unsigned char)id;n+=sizeof(a);}
        if(mode==LARGE_BODY){const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,11,184};
            out[11]++;memcpy(out+n,txt,sizeof(txt));n+=sizeof(txt);memset(out+n,0,3000);n+=3000;}
        if(mode!=NO_OPT){out[11]++;n=add_opt(out,n,id,bad);}
        if(mode==DUP_OPT){out[11]++;n=add_opt(out,n,id,NORMAL);}
        if(mode==WRONG_ID)out[0]^=1;if(mode==WRONG_QUESTION)out[13]='z';
        if(mode==LATE_OLD&&id>1)put16(out,id-1);
        put16(received+received_size,(unsigned)n);received_size+=n+2;
    }
    if(mode==ZERO_LENGTH)put16(received,0);if(mode==LARGE_LENGTH)put16(received,4097);
    if(mode==EOF_PREFIX)received_size=1;if(mode==EOF_BODY)received_size--;prepared=1;
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==26){CHECK(a==tick+1);if(mode==SLEEP_DENY)return -13;tick=a;return 0;}
    if(call==8){CHECK(a==7);closes++;return mode==CLOSE_FAIL&&closes==1?-16:0;}
    CHECK(call==49&&c==64);const el_u64 *r=(const el_u64 *)b;CHECK(!r[6]&&!r[7]);
    if(a==0){CHECK(r[0]==2&&r[1]==54000&&r[2]==0x0a000002&&r[3]==53&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1);
        opens++;if(mode==OPEN_LATE)tick=1000;return mode==DENY_OPEN?-13:7;}
    CHECK(r[0]==7&&!r[3]&&!r[4]&&!r[5]);unsigned char *bytes=(unsigned char *)r[1];el_u64 n=r[2];
    CHECK(n>0&&n<=EL_NET_TRANSFER_BYTES);
    if(a==1){writes++;if(mode==DENY_SEND)return -13;
        if(mode==NEVER_SEND||writes%3==1)return -EL_AGAIN;
        if(n>5)n=5;MUST(sent_size+n<=sizeof(sent));memcpy(sent+sent_size,bytes,(size_t)n);sent_size+=n;return (el_i64)n;}
    CHECK(a==2);reads++;if(mode==DENY_READ)return -13;if(reads%3==1)return -EL_AGAIN;
    if(!prepared)responses();if(n>grain)n=grain;if(n>received_size-received_at)n=received_size-received_at;
    memcpy(bytes,received+received_at,(size_t)n);received_at+=n;
    if(mode==FINAL_LATE&&received_at==received_size)tick=1000;return (el_i64)n;
}
static el_net_result open_pipe(void){return el_net_dns_edns_pipeline_open(&pipe,0x0a000002,54000,1000,&config);}
static void query(unsigned id){CHECK(el_net_dns_edns_pipeline_submit(&pipe,id%2?"www.baidu.com":"www.youtube.com",id)==EL_NET_OK);}
static el_net_result run_pipe(void){return el_net_dns_edns_pipeline_run(&pipe,scratch,sizeof(scratch),1000);}
static el_net_dns_edns_pipe_answer answer(unsigned id){
    el_net_dns_edns_pipe_answer a;CHECK(el_net_dns_edns_pipeline_take(&pipe,id,&a)==EL_NET_OK&&a.transport.id==id);return a;
}
static el_net_result scenario(unsigned which){reset(which);CHECK(open_pipe()==EL_NET_OK);query(1);return run_pipe();}
int main(void){
    reset(NORMAL);CASE(open_pipe()==EL_NET_OK&&opens==1&&!closes);config=(el_net_dns_edns){512,0};
    CASE(pipe.edns.udp_payload==1232&&pipe.edns.dnssec_ok==1);CASE(open_pipe()==EL_NET_BUSY&&opens==1);
    query(1);query(2);expected=2;el_net_dns_edns_pipe_answer a;
    CASE(el_net_dns_edns_pipeline_take(&pipe,1,&a)==EL_NET_MORE&&!reads&&!writes);
    CASE(run_pipe()==EL_NET_OK&&pipe.transport.responses==2&&opens==1&&!closes);
    a=answer(1);CASE(a.transport.result==EL_NET_OK&&a.transport.ipv4==0xcb007101&&a.edns.opt_present&&a.edns.udp_payload==2049&&a.edns.flags==0x8001);
    CASE(!pipe.replies[0].opt_present&&!pipe.replies[0].flags);
    a=answer(2);CASE(a.transport.ipv4==0xcb007102&&a.edns.udp_payload==2050&&a.edns.flags==0x8002);
    CASE(el_net_dns_edns_pipeline_take(&pipe,2,&a)==EL_NET_MISMATCH);
    CASE(el_net_dns_edns_pipeline_submit(&pipe,"www.baidu.com",1)==EL_NET_MISMATCH);
    query(3);expected=1;prepared=0;mode=NO_OPT;CASE(run_pipe()==EL_NET_OK&&opens==1&&!closes&&pipe.transport.responses==3);
    a=answer(3);CASE(a.transport.ipv4==0xcb007103&&!a.edns.opt_present&&!a.edns.flags);
    query(4);CASE(el_net_dns_edns_pipeline_cancel(&pipe)==EL_NET_CANCELLED&&closes==1);a=answer(4);
    CASE(a.transport.result==EL_NET_CANCELLED&&!a.edns.opt_present&&!a.transport.ipv4);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);for(unsigned i=0;i<4;i++)query(i);expected=4;
    CASE(el_net_dns_edns_pipeline_submit(&pipe,"www.baidu.com",4)==EL_NET_BUSY&&pipe.transport.last_id==3);
    CASE(run_pipe()==EL_NET_OK&&pipe.transport.responses==4);
    CASE(el_net_dns_edns_pipeline_submit(&pipe,"www.baidu.com",4)==EL_NET_BUSY);
    for(unsigned i=0;i<4;i++){a=answer(i);CHECK(a.edns.udp_payload==2048+i&&a.transport.ipv4==0xcb007100+i);}
    CHECK(el_net_dns_edns_pipeline_close(&pipe)==EL_NET_OK);
    CASE(scenario(NO_OPT)==EL_NET_OK&&opens==1&&!closes);a=answer(1);CASE(!a.edns.opt_present&&a.transport.result==EL_NET_OK);
    CASE(scenario(NX)==EL_NET_OK);a=answer(1);CASE(a.transport.result==EL_NET_NO_ADDRESS&&!a.transport.ipv4&&a.edns.rcode==3);
    CASE(scenario(BADVERS)==EL_NET_UNSUPPORTED&&closes==1&&opens==1);a=answer(1);CASE(a.edns.rcode==16&&a.edns.opt_present&&a.transport.result==EL_NET_UNSUPPORTED);
    CASE(scenario(VERSION)==EL_NET_UNSUPPORTED&&closes==1);a=answer(1);CASE(a.edns.version==1);
    CASE(scenario(EXT_RCODE)==EL_NET_IO&&closes==1);a=answer(1);CASE(a.edns.rcode==19);
    CASE(scenario(DUP_OPT)==EL_NET_INVALID&&closes==1);CASE(scenario(BAD_OWNER)==EL_NET_INVALID);
    CASE(scenario(BAD_OPTION)==EL_NET_INVALID);CASE(scenario(MANY_OPTIONS)==EL_NET_TOO_BIG);
    CASE(scenario(UNKNOWN_OPTION)==EL_NET_OK);a=answer(1);CASE(a.edns.opt_present&&a.edns.udp_payload==2049);
    CASE(scenario(AD)==EL_NET_OK);a=answer(1);CASE(a.edns.flags==0x8001&&a.transport.ipv4==0xcb007101);
    CASE(scenario(TC)==EL_NET_TRUNCATED&&closes==1);CASE(scenario(WRONG_ID)==EL_NET_MISMATCH);
    CASE(scenario(WRONG_QUESTION)==EL_NET_MISMATCH);
    reset(MIXED_FAIL);CHECK(open_pipe()==EL_NET_OK);query(1);query(2);expected=2;
    CASE(run_pipe()==EL_NET_UNSUPPORTED&&pipe.transport.responses==1&&closes==1);
    a=answer(2);CASE(a.transport.result==EL_NET_OK&&a.edns.udp_payload==2050);
    a=answer(1);CASE(a.transport.result==EL_NET_UNSUPPORTED&&a.edns.rcode==16);
    reset(DUPLICATE);CHECK(open_pipe()==EL_NET_OK);query(1);query(2);expected=2;
    CASE(run_pipe()==EL_NET_MISMATCH&&pipe.transport.responses==1&&closes==1);
    a=answer(2);CASE(a.transport.result==EL_NET_OK&&a.edns.udp_payload==2050);
    a=answer(1);CASE(a.transport.result==EL_NET_MISMATCH&&!a.edns.opt_present);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);CHECK(run_pipe()==EL_NET_OK);a=answer(1);
    mode=LATE_OLD;prepared=0;query(2);CASE(run_pipe()==EL_NET_MISMATCH&&closes==1);a=answer(2);CASE(!a.edns.opt_present);
    CASE(scenario(ZERO_LENGTH)==EL_NET_INVALID&&pipe.transport.read_bytes==2);
    CASE(scenario(LARGE_LENGTH)==EL_NET_TOO_BIG&&pipe.transport.read_bytes==2);
    CASE(scenario(EOF_PREFIX)==EL_NET_TRUNCATED);CASE(scenario(EOF_BODY)==EL_NET_TRUNCATED);
    CASE(scenario(DENY_SEND)==EL_NET_PERMISSION&&pipe.transport.system_error==-13&&closes==1&&!reads);
    CASE(scenario(DENY_READ)==EL_NET_PERMISSION&&closes==1);
    CASE(scenario(NEVER_SEND)==EL_NET_TIMEOUT&&closes==1&&!reads&&!pipe.transport.write_bytes);
    CASE(scenario(SLEEP_DENY)==EL_NET_PERMISSION&&closes==1&&!reads);
    CASE(scenario(FINAL_LATE)==EL_NET_TIMEOUT&&closes==1&&!pipe.transport.responses);a=answer(1);CASE(!a.edns.opt_present&&a.transport.result==EL_NET_TIMEOUT);
    reset(DENY_OPEN);CASE(open_pipe()==EL_NET_PERMISSION&&opens==1&&!closes);
    reset(OPEN_LATE);CASE(open_pipe()==EL_NET_TIMEOUT&&opens==1&&closes==1);
    reset(NORMAL);tick=1000;CASE(open_pipe()==EL_NET_TIMEOUT&&!opens);
    reset(CLOSE_FAIL);CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(el_net_dns_edns_pipeline_cancel(&pipe)==EL_NET_CANCELLED&&pipe.transport.state==EL_NET_DNS_PIPE_CLOSE_PENDING&&pipe.transport.fd==7);
    a=answer(1);CASE(a.transport.result==EL_NET_CANCELLED&&!a.edns.opt_present);
    CASE(open_pipe()==EL_NET_BUSY&&opens==1);
    CASE(el_net_dns_edns_pipeline_close(&pipe)==EL_NET_OK&&closes==2&&pipe.transport.state==EL_NET_DNS_PIPE_CANCELLED);
    CASE(open_pipe()==EL_NET_OK&&opens==2);CHECK(el_net_dns_edns_pipeline_close(&pipe)==EL_NET_OK);
    reset(LARGE_BODY);grain=4096;CHECK(open_pipe()==EL_NET_OK);query(1);CASE(run_pipe()==EL_NET_OK&&pipe.transport.read_bytes>3000);
    a=answer(1);CASE(a.edns.opt_present&&a.transport.ipv4==0xcb007101);
    reset(NORMAL);config=(el_net_dns_edns){512,0};CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(el_net_dns_edns_pipeline_run(&pipe,scratch,512,1000)==EL_NET_OK);a=answer(1);CASE(a.edns.opt_present);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);CASE(el_net_dns_edns_pipeline_run(&pipe,scratch,511,1000)==EL_NET_INVALID&&!writes&&!reads);
    CASE(el_net_dns_edns_pipeline_run(&pipe,scratch,65536,1000)==EL_NET_INVALID&&!writes&&!reads);
    CASE(el_net_dns_edns_pipeline_run(&pipe,0,512,1000)==EL_NET_INVALID&&!writes&&!reads);
    reset(NORMAL);config.udp_payload=511;CASE(open_pipe()==EL_NET_INVALID&&!opens);config.udp_payload=1233;CASE(open_pipe()==EL_NET_INVALID&&!opens);
    config=(el_net_dns_edns){1232,2};CASE(open_pipe()==EL_NET_INVALID&&!opens);
    reset(NORMAL);CASE(el_net_dns_edns_pipeline_open(&pipe,0,54000,1000,&config)==EL_NET_INVALID&&!opens);
    CASE(el_net_dns_edns_pipeline_open(&pipe,0x0a000002,0,1000,&config)==EL_NET_INVALID&&!opens);
    CASE(el_net_dns_edns_pipeline_open(&pipe,0x0a000002,54000,1000,0)==EL_NET_INVALID&&!opens);
    CHECK(open_pipe()==EL_NET_OK);CASE(el_net_dns_edns_pipeline_submit(&pipe,"www..baidu.com",1)==EL_NET_INVALID&&!pipe.transport.ids_used);
    CASE(el_net_dns_edns_pipeline_submit(&pipe,"www.baidu.com",65536)==EL_NET_INVALID&&!pipe.transport.ids_used);
    CASE(el_net_dns_edns_pipeline_take(&pipe,65536,&a)==EL_NET_INVALID);
    CASE(el_net_dns_edns_pipeline_open(0,1,1,1,&config)==EL_NET_INVALID);
    CASE(el_net_dns_edns_pipeline_submit(0,"www.baidu.com",1)==EL_NET_INVALID);
    CASE(el_net_dns_edns_pipeline_run(0,scratch,512,1000)==EL_NET_INVALID);
    CASE(el_net_dns_edns_pipeline_take(0,1,&a)==EL_NET_INVALID);
    CASE(el_net_dns_edns_pipeline_take(&pipe,1,0)==EL_NET_INVALID);
    CASE(el_net_dns_edns_pipeline_close(0)==EL_NET_INVALID);CASE(el_net_dns_edns_pipeline_cancel(0)==EL_NET_INVALID);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(65535);CHECK(run_pipe()==EL_NET_OK);a=answer(65535);
    CASE(el_net_dns_edns_pipeline_submit(&pipe,"www.baidu.com",0)==EL_NET_MISMATCH);
    CASE(el_net_dns_edns_pipeline_close(&pipe)==EL_NET_OK);CASE(open_pipe()==EL_NET_OK);prepared=0;query(0);CHECK(run_pipe()==EL_NET_OK);a=answer(0);
    CASE(a.transport.ipv4==0xcb007100&&a.edns.udp_payload==2048);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);char longest[254];memset(longest,'a',253);
    longest[63]=longest[127]=longest[191]='.';longest[253]=0;
    CASE(el_net_dns_edns_pipeline_submit(&pipe,longest,1)==EL_NET_OK);CASE(run_pipe()==EL_NET_OK);a=answer(1);
    CASE(a.transport.result==EL_NET_OK&&a.edns.opt_present);
    printf("USER_DNS_EDNS_PIPE_NATIVE_OK cases=%u checks=%u transport=modeled_only dnssec_validated=0\n",cases,checks);return 0;
}
