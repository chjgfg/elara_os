#include <stdio.h>
#include <stdlib.h>
static el_u64 tick,until;static el_i64 replies[16];static unsigned calls,sleeps,count,mode,bytes,checks;static char captured[1024];
#define CHECK(ok) do{checks++;if(!(ok)){printf("OUTPUT_ASSERT line=%d\n",__LINE__);exit(1);}}while(0)
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    (void)a;
    if(n==4)return (el_i64)tick;
    if(n==26){sleeps++;if(mode==1)return -EL_INTR;if(mode!=2)tick=a;return 0;}
    if(n!=1){CHECK(0);return -EL_INVALID;}
    el_i64 result=calls<count?replies[calls]:(el_i64)c;calls++;
    CHECK(c<=256);
    if(result>0&&(el_u64)result<=c){const char *data=(const char *)b;for(el_u64 i=0;i<(el_u64)result;i++)captured[bytes++]=data[i];}
    if(mode==3)tick--;if(mode==4)tick=until;
    return result;
}
static renewal_output reset(void){tick=10;until=20;calls=sleeps=count=mode=bytes=0;return (renewal_output){until,tick,0,0,0};}
int main(void){
    renewal_output state=reset();replies[0]=3;replies[1]=-EL_AGAIN;replies[2]=2;replies[3]=1;count=4;
    CHECK(renewal_emit(&state,7,"abcdef",6)==RENEWAL_OUTPUT_OK);
    CHECK(bytes==6&&calls==4&&sleeps==1&&state.again==1&&state.partial==2);
    for(unsigned i=0;i<6;i++)CHECK(captured[i]=="abcdef"[i]);
    state=reset();until=state.deadline=12;count=16;for(unsigned i=0;i<count;i++)replies[i]=-EL_AGAIN;
    CHECK(renewal_emit(&state,7,"abcdef",6)==RENEWAL_OUTPUT_DEADLINE);CHECK(calls==2&&sleeps==2&&bytes==0);
    state=reset();state.deadline=tick;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_DEADLINE);CHECK(calls==0);
    state=reset();state.last=tick+1;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_CLOCK);CHECK(calls==0);
    state=reset();count=1;replies[0]=0;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_WRITE);CHECK(calls==1&&sleeps==0);
    state=reset();count=1;replies[0]=-EL_INTR;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_WRITE);CHECK(calls==1&&sleeps==0);
    state=reset();count=1;replies[0]=2;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_WRITE);CHECK(calls==1&&bytes==0);
    for(unsigned i=1;i<=2;i++){state=reset();count=1;replies[0]=-EL_AGAIN;mode=i;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_SLEEP);CHECK(calls==1&&sleeps==1);}
    state=reset();mode=3;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_CLOCK);CHECK(calls==1&&bytes==1);
    state=reset();mode=4;CHECK(renewal_emit(&state,7,"a",1)==RENEWAL_OUTPUT_DEADLINE);CHECK(calls==1&&bytes==1);
    state=reset();char payload[600];for(unsigned i=0;i<600;i++)payload[i]=(char)i;
    CHECK(renewal_emit(&state,7,payload,sizeof(payload))==RENEWAL_OUTPUT_OK);CHECK(bytes==600&&calls==3);
    for(unsigned i=0;i<600;i++)CHECK(captured[i]==payload[i]);
    printf("NETD_RENEWAL_OUTPUT_NATIVE_OK checks=%u boundary=modeled_raw_write_tick_sleep\n",checks);return 0;
}
