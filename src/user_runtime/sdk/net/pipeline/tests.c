/* Production SDK pipeline with modeled syscall 49; no wire evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../net.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"DNS_PIPE_ASSERT %s line=%d\n",#x,__LINE__);exit(1);}}while(0)
#define CASE(x) do{CHECK(x);cases++;}while(0)
enum {NORMAL,WRONG_ID,WRONG_QUESTION,DUPLICATE,ZERO_LENGTH,SHORT_LENGTH,LARGE_LENGTH,
    EOF_PREFIX,EOF_BODY,DENY_OPEN,SEND_ERROR,READ_ERROR,SEND_ZERO,SEND_OVER,READ_OVER,
    LATE_READ,NEVER_SEND,CLOSE_FAIL,NX,LARGE_BODY,OPEN_LATE,LATE_FINAL,SLEEP_DENY};
static unsigned mode,opens,closes,writes,reads,cases,expected,prepared,grain;
static el_u64 tick,sent_size,batch_start,received_size,received_at;
static unsigned char sent[4096],received[16384],scratch[4096];
static el_net_dns_pipeline pipe;
static void reset(unsigned which){
    mode=which;opens=closes=writes=reads=prepared=0;expected=1;grain=5;tick=10;
    sent_size=batch_start=received_size=received_at=0;memset(&pipe,0,sizeof(pipe));
}
static void responses(void){
    el_u64 starts[4],sizes[4],at=batch_start;
    for(unsigned i=0;i<expected;i++){
        CHECK(at+2<=sent_size);el_u64 n=((el_u64)sent[at]<<8)|sent[at+1];
        CHECK(n>=12&&at+2+n<=sent_size);starts[i]=at+2;sizes[i]=n;at+=2+n;
    }
    CHECK(at==sent_size);batch_start=sent_size;received_size=received_at=0;
    for(unsigned i=0;i<expected;i++){
        unsigned index=expected-1-i;if(mode==DUPLICATE)index=expected-1;
        unsigned char *out=received+received_size+2;el_u64 n=sizes[index];
        memcpy(out,sent+starts[index],(size_t)n);out[2]=0x81;out[3]=(unsigned char)(mode==NX?0x83:0x80);
        unsigned id=((unsigned)out[0]<<8)|out[1];
        if(mode!=NX){
            out[7]=1;const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,0};
            memcpy(out+n,a,sizeof(a));out[n+15]=(unsigned char)id;n+=sizeof(a);
        }
        if(mode==LARGE_BODY){
            out[11]=1;const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,11,184};
            memcpy(out+n,txt,sizeof(txt));n+=sizeof(txt);memset(out+n,0,3000);n+=3000;
        }
        if(mode==WRONG_ID&&i==0)out[0]^=1;
        if(mode==WRONG_QUESTION&&i==0)out[13]='z';
        received[received_size]=(unsigned char)(n>>8);received[received_size+1]=(unsigned char)n;
        received_size+=n+2;
    }
    if(mode==ZERO_LENGTH)received[0]=received[1]=0;
    if(mode==SHORT_LENGTH){received[0]=0;received[1]=11;}
    if(mode==LARGE_LENGTH){received[0]=16;received[1]=1;}
    if(mode==EOF_PREFIX)received_size=1;
    if(mode==EOF_BODY)received_size--;
    prepared=1;
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==26){CHECK(a==tick+1);if(mode==SLEEP_DENY)return -13;tick=a;return 0;}
    if(call==8){CHECK(a==7);closes++;return mode==CLOSE_FAIL&&closes==1?-16:0;}
    CHECK(call==49&&c==64);el_u64 *r=(el_u64 *)b;
    if(a==0){
        CHECK(r[0]==2&&r[1]==54000&&r[2]==0x0a000002&&r[3]==53&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1);
        opens++;if(mode==OPEN_LATE)tick=1000;return mode==DENY_OPEN?-13:7;
    }
    CHECK(r[0]==7&&r[3]==0);unsigned char *bytes=(unsigned char *)r[1];el_u64 n=r[2];
    CHECK(n>0&&n<=EL_NET_TRANSFER_BYTES);
    if(a==1){
        writes++;if(mode==SEND_ERROR)return -13;if(mode==SEND_ZERO)return 0;if(mode==SEND_OVER)return (el_i64)n+1;
        if(mode==NEVER_SEND||writes%3==1)return -EL_AGAIN;
        if(n>3)n=3;CHECK(sent_size+n<=sizeof(sent));memcpy(sent+sent_size,bytes,(size_t)n);sent_size+=n;return (el_i64)n;
    }
    CHECK(a==2);reads++;
    if(mode==READ_ERROR)return -14;if(mode==READ_OVER)return (el_i64)n+1;
    if(mode==LATE_READ){tick=1000;return -EL_AGAIN;}
    if(reads%3==1)return -EL_AGAIN;if(!prepared)responses();
    if(n>grain)n=grain;if(n>received_size-received_at)n=received_size-received_at;
    memcpy(bytes,received+received_at,(size_t)n);received_at+=n;
    if(mode==LATE_FINAL&&received_at==received_size)tick=1000;return (el_i64)n;
}
static el_net_result open_pipe(void){return el_net_dns_pipeline_open(&pipe,0x0a000002,54000,1000);}
static void query(unsigned id){CHECK(el_net_dns_pipeline_submit(&pipe,id%2?"www.baidu.com":"www.youtube.com",id)==EL_NET_OK);}
static el_net_result run_pipe(void){return el_net_dns_pipeline_run(&pipe,scratch,sizeof(scratch),1000);}
static el_net_dns_pipe_answer answer(unsigned id){el_net_dns_pipe_answer a;CHECK(el_net_dns_pipeline_take(&pipe,id,&a)==EL_NET_OK&&a.id==id);return a;}
static el_net_result scenario(unsigned which){
    reset(which);CHECK(open_pipe()==EL_NET_OK);query(1);return run_pipe();
}
int main(void){
    reset(NORMAL);CASE(open_pipe()==EL_NET_OK&&opens==1&&!closes);
    CASE(open_pipe()==EL_NET_BUSY&&opens==1);
    query(1);query(2);expected=2;el_net_dns_pipe_answer a;
    CASE(el_net_dns_pipeline_take(&pipe,1,&a)==EL_NET_MORE&&!reads&&!writes);
    CASE(run_pipe()==EL_NET_OK&&pipe.state==EL_NET_DNS_PIPE_OPEN&&opens==1&&!closes&&pipe.responses==2);
    a=answer(1);CASE(a.result==EL_NET_OK&&a.ipv4==0xcb007101);
    a=answer(2);CASE(a.result==EL_NET_OK&&a.ipv4==0xcb007102);
    CASE(el_net_dns_pipeline_take(&pipe,2,&a)==EL_NET_MISMATCH);
    CASE(el_net_dns_pipeline_submit(&pipe,"www.baidu.com",1)==EL_NET_MISMATCH);
    el_u64 prior_read=pipe.read_bytes;query(3);expected=1;prepared=0;CASE(run_pipe()==EL_NET_OK&&opens==1&&!closes&&pipe.responses==3);
    a=answer(3);CASE(a.ipv4==0xcb007103&&pipe.read_bytes==prior_read+received_size&&pipe.write_bytes==sent_size);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK&&closes==1&&pipe.fd==-1);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK&&closes==1);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);for(unsigned i=0;i<4;i++)query(i);expected=4;
    CASE(el_net_dns_pipeline_submit(&pipe,"www.baidu.com",4)==EL_NET_BUSY&&pipe.last_id==3);
    CASE(run_pipe()==EL_NET_OK&&pipe.responses==4);
    CASE(el_net_dns_pipeline_submit(&pipe,"www.baidu.com",4)==EL_NET_BUSY);
    for(unsigned i=0;i<4;i++){a=answer(i);CHECK(a.result==EL_NET_OK&&a.ipv4==0xcb007100+i);}
    CHECK(el_net_dns_pipeline_close(&pipe)==EL_NET_OK);
    reset(WRONG_ID);CHECK(open_pipe()==EL_NET_OK);query(1);CASE(run_pipe()==EL_NET_MISMATCH&&closes==1);
    a=answer(1);CASE(a.result==EL_NET_MISMATCH&&!a.ipv4);
    CASE(scenario(WRONG_QUESTION)==EL_NET_MISMATCH&&closes==1);
    reset(DUPLICATE);CHECK(open_pipe()==EL_NET_OK);query(1);query(2);expected=2;
    CASE(run_pipe()==EL_NET_MISMATCH&&pipe.responses==1&&closes==1);
    a=answer(2);CASE(a.result==EL_NET_OK&&a.ipv4==0xcb007102);
    a=answer(1);CASE(a.result==EL_NET_MISMATCH&&!a.ipv4);
    CASE(scenario(ZERO_LENGTH)==EL_NET_INVALID&&pipe.read_bytes==2&&closes==1);
    CASE(scenario(SHORT_LENGTH)==EL_NET_INVALID&&pipe.read_bytes==2&&closes==1);
    CASE(scenario(LARGE_LENGTH)==EL_NET_TOO_BIG&&pipe.read_bytes==2&&closes==1);
    CASE(scenario(EOF_PREFIX)==EL_NET_TRUNCATED&&closes==1);
    CASE(scenario(EOF_BODY)==EL_NET_TRUNCATED&&closes==1);
    CASE(scenario(SEND_ERROR)==EL_NET_PERMISSION&&pipe.system_error==-13&&closes==1&&!reads);
    CASE(scenario(READ_ERROR)==EL_NET_IO&&pipe.system_error==-14&&closes==1);
    CASE(scenario(SEND_ZERO)==EL_NET_IO&&closes==1);
    CASE(scenario(SEND_OVER)==EL_NET_IO&&closes==1);
    CASE(scenario(READ_OVER)==EL_NET_IO&&closes==1);
    CASE(scenario(LATE_READ)==EL_NET_TIMEOUT&&closes==1&&!pipe.responses);
    CASE(scenario(LATE_FINAL)==EL_NET_TIMEOUT&&closes==1&&!pipe.responses);
    CASE(scenario(SLEEP_DENY)==EL_NET_PERMISSION&&closes==1&&pipe.system_error==-13&&!reads);
    CASE(scenario(NEVER_SEND)==EL_NET_TIMEOUT&&closes==1&&!reads&&!pipe.write_bytes);
    reset(DENY_OPEN);CASE(open_pipe()==EL_NET_PERMISSION&&opens==1&&!closes&&pipe.system_error==-13);
    reset(NORMAL);tick=1000;CASE(open_pipe()==EL_NET_TIMEOUT&&!opens&&!closes);
    reset(OPEN_LATE);CASE(open_pipe()==EL_NET_TIMEOUT&&opens==1&&closes==1);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(el_net_dns_pipeline_cancel(&pipe)==EL_NET_CANCELLED&&closes==1&&!reads&&!writes);
    a=answer(1);CASE(a.result==EL_NET_CANCELLED&&!a.ipv4&&pipe.state==EL_NET_DNS_PIPE_CANCELLED);
    CASE(el_net_dns_pipeline_cancel(&pipe)==EL_NET_CANCELLED&&closes==1);
    CASE(el_net_dns_pipeline_submit(&pipe,"www.baidu.com",2)==EL_NET_INVALID);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);CHECK(run_pipe()==EL_NET_OK);
    CASE(el_net_dns_pipeline_cancel(&pipe)==EL_NET_CANCELLED&&closes==1);a=answer(1);CASE(a.result==EL_NET_OK&&a.ipv4==0xcb007101);
    reset(CLOSE_FAIL);CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_IO&&pipe.state==EL_NET_DNS_PIPE_CLOSE_PENDING&&pipe.fd==7&&pipe.close_error==-16);
    a=answer(1);CASE(a.result==EL_NET_CANCELLED);
    CASE(open_pipe()==EL_NET_BUSY&&opens==1);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK&&closes==2&&pipe.fd==-1&&pipe.state==EL_NET_DNS_PIPE_CLOSED);
    CASE(open_pipe()==EL_NET_OK&&opens==2);CHECK(el_net_dns_pipeline_close(&pipe)==EL_NET_OK);
    CASE(scenario(NX)==EL_NET_OK&&pipe.state==EL_NET_DNS_PIPE_OPEN);a=answer(1);CASE(a.result==EL_NET_NO_ADDRESS&&!a.ipv4);CHECK(el_net_dns_pipeline_close(&pipe)==EL_NET_OK);
    reset(LARGE_BODY);grain=4096;CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(run_pipe()==EL_NET_OK&&pipe.read_bytes>3000&&pipe.reads>3);a=answer(1);CHECK(a.ipv4==0xcb007101);CHECK(el_net_dns_pipeline_close(&pipe)==EL_NET_OK);
    reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);
    CASE(el_net_dns_pipeline_submit(&pipe,"www.baidu.com..",1)==EL_NET_INVALID&&!writes&&!reads&&!pipe.ids_used);
    CASE(el_net_dns_pipeline_submit(&pipe,"WWW.BAIDU.COM.",65535)==EL_NET_OK);CHECK(run_pipe()==EL_NET_OK);a=answer(65535);CHECK(a.ipv4==0xcb0071ff);
    CASE(el_net_dns_pipeline_submit(&pipe,"www.baidu.com",0)==EL_NET_MISMATCH);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK);CASE(open_pipe()==EL_NET_OK);query(0);CHECK(el_net_dns_pipeline_cancel(&pipe)==EL_NET_CANCELLED);a=answer(0);
    reset(NORMAL);CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK&&!closes&&pipe.fd==-1);
    CASE(el_net_dns_pipeline_open(0,1,1,1000)==EL_NET_INVALID);
    CASE(el_net_dns_pipeline_submit(0,"www.baidu.com",1)==EL_NET_INVALID);
    CASE(el_net_dns_pipeline_run(0,scratch,sizeof(scratch),1000)==EL_NET_INVALID);
    CASE(el_net_dns_pipeline_take(0,1,&a)==EL_NET_INVALID);
    CASE(el_net_dns_pipeline_close(0)==EL_NET_INVALID);
    CASE(el_net_dns_pipeline_cancel(0)==EL_NET_INVALID);
    reset(NORMAL);CASE(el_net_dns_pipeline_open(&pipe,0,54000,1000)==EL_NET_INVALID&&!opens);
    CASE(el_net_dns_pipeline_open(&pipe,0x0a000002,0,1000)==EL_NET_INVALID&&!opens);
    CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(el_net_dns_pipeline_run(&pipe,scratch,511,1000)==EL_NET_INVALID&&!writes&&!reads&&pipe.state==EL_NET_DNS_PIPE_OPEN);
    CASE(el_net_dns_pipeline_run(&pipe,scratch,65536,1000)==EL_NET_INVALID&&!writes&&!reads);
    CASE(el_net_dns_pipeline_run(&pipe,0,sizeof(scratch),1000)==EL_NET_INVALID&&!writes&&!reads);
    CHECK(run_pipe()==EL_NET_OK);CHECK(el_net_dns_pipeline_close(&pipe)==EL_NET_OK);
    CASE(open_pipe()==EL_NET_BUSY&&opens==1);a=answer(1);
    CASE(a.result==EL_NET_OK&&a.ipv4==0xcb007101);CHECK(open_pipe()==EL_NET_OK);
    el_u64 old_reads=pipe.reads,old_writes=pipe.writes;
    CASE(run_pipe()==EL_NET_OK&&pipe.reads==old_reads&&pipe.writes==old_writes);
    query(1);tick=1000;
    CASE(run_pipe()==EL_NET_TIMEOUT&&closes==2&&!pipe.responses);a=answer(1);CHECK(a.result==EL_NET_TIMEOUT);
    reset(CLOSE_FAIL);CHECK(open_pipe()==EL_NET_OK);query(1);
    CASE(el_net_dns_pipeline_cancel(&pipe)==EL_NET_CANCELLED&&pipe.state==EL_NET_DNS_PIPE_CLOSE_PENDING&&pipe.fd==7);
    a=answer(1);CHECK(a.result==EL_NET_CANCELLED);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK&&pipe.state==EL_NET_DNS_PIPE_CANCELLED&&closes==2&&pipe.fd==-1);
    reset(CLOSE_FAIL);CHECK(open_pipe()==EL_NET_OK);query(1);tick=1000;
    CASE(run_pipe()==EL_NET_TIMEOUT&&pipe.state==EL_NET_DNS_PIPE_CLOSE_PENDING&&pipe.fd==7&&pipe.terminal_result==EL_NET_TIMEOUT);
    CASE(el_net_dns_pipeline_close(&pipe)==EL_NET_OK&&pipe.state==EL_NET_DNS_PIPE_FAILED&&closes==2&&pipe.fd==-1);
    a=answer(1);CASE(a.result==EL_NET_TIMEOUT);
    printf("USER_DNS_PIPE_NATIVE_OK cases=%u transport=modeled_only\n",cases);return 0;
}
