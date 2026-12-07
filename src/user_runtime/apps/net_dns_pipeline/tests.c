/* Modeled helper/parser or production-server lifecycle checks; no Ring3/wire evidence. */
#include <stdio.h>
#include <stdlib.h>
#ifdef EL_DNS_PIPE_SERVER_NATIVE
/* Execute the real server() against a deferred syscall transport model.
 * A UDP send is queued; the ready-pipe wait lets the peer receive it. Closing
 * the last UDP reference before that wait discards the still-unsent datagram.
 * This is lifecycle evidence only, never Ring3 or captured-wire evidence. */
static unsigned cases,opens,receives,sends,pending,delivered,dropped,done_reads,udp_closed,ready_closed,logs,phase,mode;
static void server_check(int yes,const char *why){if(!yes){fprintf(stderr,"PIPE_SERVER_ASSERT %s\n",why);exit(1);}cases++;}
#define SERVER_CHECK(x) server_check((x),#x)
int el_memcmp(const void *a,const void *b,el_u64 n){const unsigned char *x=a,*y=b;for(el_u64 i=0;i<n;i++)if(x[i]!=y[i])return x[i]<y[i]?-1:1;return 0;}
void el_exit(int status){fprintf(stderr,"UNEXPECTED_SERVER_EXIT %d\n",status);exit(1);}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==22&&a==7&&c==1){
        if(!phase){*(unsigned char *)b='L';phase=1;return 1;}
        done_reads++;
        if(mode==1)return -EL_AGAIN;
        if(pending&&!udp_closed){pending=0;delivered++;}
        if(!delivered||done_reads!=1)return -EL_AGAIN;
        *(unsigned char *)b='D';return 1;
    }
    if(n==23&&a==7&&c==1){SERVER_CHECK(phase==1&&opens==1&&*(const unsigned char *)b=='R');phase=2;return mode==2?0:1;}
    if(n==23&&a==9){logs++;return (el_i64)c;}
    if(n==8&&a==11){udp_closed++;if(pending){pending=0;dropped++;}return mode==3?-EL_AGAIN:0;}
    if(n==8&&a==7){ready_closed++;return 0;}
    if(n==49&&c==64){
        const el_u64 *r=(const el_u64 *)b;
        if(a==0){SERVER_CHECK(r[0]==1&&r[1]==53&&r[2]==0x0a000001&&r[3]==53000&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1&&!r[6]&&!r[7]);opens++;return 11;}
        SERVER_CHECK(r[0]==11&&r[2]==160&&r[3]==1&&!r[4]&&!r[5]&&!r[6]&&!r[7]&&phase==2&&!udp_closed);
        if(a==2){receives++;for(unsigned i=0;i<160;i++)((unsigned char *)r[1])[i]='P';return 160;}
        if(a==1){SERVER_CHECK(receives==1);for(unsigned i=0;i<160;i++)SERVER_CHECK(((const unsigned char *)r[1])[i]=='P');sends++;pending=1;return 160;}
    }
    fprintf(stderr,"UNEXPECTED_SERVER_SYSCALL %llu\n",(unsigned long long)n);exit(1);
}
static int server_case(unsigned test_mode){
    opens=receives=sends=pending=delivered=dropped=done_reads=udp_closed=ready_closed=logs=phase=0;mode=test_mode;output=9;return server(7,1);
}
int main(void){
    int result=server_case(0);
    SERVER_CHECK(delivered==1&&!dropped&&done_reads==1);
    SERVER_CHECK(result==80&&opens==1&&receives==1&&sends==1&&udp_closed==1&&ready_closed==1&&logs==1);
    result=server_case(1);
    SERVER_CHECK(result==204&&pending==1&&!delivered&&!dropped&&done_reads==1&&!udp_closed&&!ready_closed&&!logs);
    result=server_case(2);
    SERVER_CHECK(result==202&&opens==1&&!receives&&!sends&&!done_reads&&!udp_closed&&!ready_closed&&!logs);
    result=server_case(3);
    SERVER_CHECK(result==204&&delivered==1&&!dropped&&done_reads==1&&udp_closed==1&&!ready_closed&&!logs);
    printf("DNS_PIPE_SERVER_NATIVE_OK scenarios=4 checks=%u production_server=1 transport=modeled_only\n",cases);return 0;
}
#else
static unsigned output_calls,output_mode;static el_u64 output_size;static char output_bytes[512];
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n!=23||a!=7||!c||c>256||output_size+c>sizeof(output_bytes))abort();
    for(el_u64 i=0;i<c;i++)output_bytes[output_size+i]=((const char *)b)[i];
    output_calls++;output_size+=c;return output_mode==1?(el_i64)c-1:output_mode==2?-EL_AGAIN:(el_i64)c;
}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"PIPE_FIXTURE_ASSERT %s\n",#x);return 1;}cases++;}while(0)
int main(void){
    unsigned cases=0;unsigned char bytes[1024];el_u64 used=0,ip=0;
    for(unsigned i=0;i<3;i++){
        CHECK(answer_frame(i,bytes,sizeof(bytes),&used)==EL_NET_OK);
        CHECK((((el_u64)bytes[0]<<8)|bytes[1])==used-2);
        CHECK(el_net_dns_answer_tcp(names[i],0x1234+i,bytes+2,used-2,&ip)==EL_NET_OK&&ip==addresses[i]);
        CHECK(el_net_dns_answer_tcp(names[i],0x1235+i,bytes+2,used-2,&ip)==EL_NET_MISMATCH);
    }
    CHECK(question(3,bytes,sizeof(bytes),&used)==EL_NET_INVALID);
    CHECK(answer_frame(3,bytes,sizeof(bytes),&used)==EL_NET_INVALID);
    CHECK(answer_frame(0,bytes,1,&used)==EL_NET_TOO_BIG);
    CHECK(answer_frame(0,bytes,40,&used)==EL_NET_TOO_BIG);
    CHECK(answer_frame(0,0,sizeof(bytes),&used)==EL_NET_INVALID);
    CHECK(answer_frame(0,bytes,sizeof(bytes),0)==EL_NET_INVALID);
    log_record record={.valid=1};log_text(&record,"complete=1\n");
    CHECK(log_emit(7,&record)&&output_calls==1&&output_size==11);
    output_calls=0;output_size=0;record=(log_record){.valid=1};
    for(unsigned i=0;i<255;i++)log_text(&record,"x");log_text(&record,"\n");
    CHECK(log_emit(7,&record)&&output_calls==1&&output_size==256&&output_bytes[255]=='\n');
    output_calls=0;output_size=0;log_text(&record,"x");CHECK(!log_emit(7,&record)&&!output_calls);
    record=(log_record){.valid=1};log_text(&record,"missing newline");CHECK(!log_emit(7,&record)&&!output_calls);
    record=(log_record){.valid=1};CHECK(!log_emit(7,&record)&&!output_calls);
    log_text(&record,"n=");log_number(&record,~(el_u64)0);log_text(&record,"\n");
    CHECK(log_emit(7,&record)&&output_calls==1&&output_size==23&&output_bytes[2]=='1'&&output_bytes[21]=='5');
    output_calls=0;output_size=0;output_mode=1;CHECK(!log_emit(7,&record)&&output_calls==1);
    output_calls=0;output_size=0;output_mode=2;CHECK(!log_emit(7,&record)&&output_calls==1);
    printf("DNS_PIPE_FIXTURE_NATIVE_OK cases=%u modeled_helpers_only=1\n",cases);return 0;
}
#endif
