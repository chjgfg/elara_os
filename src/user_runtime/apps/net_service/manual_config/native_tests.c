/* Actual supervised loop and op15 SDK. Model boundary is syscall only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,reads,dhcp_calls,starts,notifications,sleeps,opens,manual_state,again,malformed,notify_bad;
static unsigned reverse,late,release_at,appears_at,policy_calls;
static el_u64 ticks,service_ms;
static el_i64 manual_error;
static void check(int yes,const char *why){checks++;if(!yes){fprintf(stderr,"NETD_MANUAL_NATIVE_FAIL %s\n",why);exit(1);}}
static void put(unsigned char *b,unsigned at,el_u64 v){for(unsigned i=0;i<8;i++)b[at+i]=(unsigned char)(v>>(8*i));}
static el_manual_config config(void){
    el_manual_config c;const unsigned char ip[]={10,0,0,42},dns[]={10,0,0,53};
    check(el_manual_config_init(&c,ip,24)&&el_manual_config_dns(&c,0,dns),"canonical manual fixture");return c;
}
static void reset(void){
    reads=dhcp_calls=starts=notifications=sleeps=opens=manual_state=again=malformed=notify_bad=0;
    reverse=late=release_at=appears_at=policy_calls=0;ticks=0;service_ms=1000;manual_error=0;
}
el_i64 el_open(const char *p,el_u64 n,el_u64 flags){
    check((n==16&&el_equal(p,"/data/netd.lease"))||(n==17&&el_equal(p,"/data/netd.policy")),"only original DHCP persistence paths while manual is inactive");
    check(flags==EL_READ,"manual observation never writes a lease record");opens++;return -2;
}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==4){check(!a&&!b&&!c,"original ticks only");return (el_i64)ticks;}
    if(n==26){check(!b&&!c&&a==ticks+1,"one original tick wait without busy spin");ticks=a;sleeps++;return 0;}
    if(n==63){
        check(!c,"reserved service word zero");if(a==8){check(!b,"no user service identity");return 123;}
        check(a==7&&b==123,"Ready keeps exact Manager generation");
        check(ticks<5,"manual delayed reply rechecks original absolute tick deadline before Ready");
        notifications++;return notify_bad?-13:3;
    }
    if(n==49&&a==15){
        const el_u64 *r=(const el_u64 *)b;reads++;
        check(c==64&&r[0]==1&&r[1]==EL_MANUAL_READ&&r[3]==256&&!r[4]&&!r[5]&&!r[6]&&!r[7],"supervised driver only reads manual ownership through exact op15");
        if(again){again--;return -EL_AGAIN;}if(manual_error)return manual_error;
        if(ticks>=5)return -EL_INTR;
        unsigned char *out=(unsigned char *)r[2];memset(out,0,256);
        unsigned state=release_at&&ticks>=release_at?0:manual_state;
        if(appears_at&&ticks>=appears_at)state=1;
        put(out,0,1);put(out,8,256);put(out,16,1);put(out,24,reverse&&reads>1?999:service_ms+ticks*10);
        put(out,32,state);put(out,48,1);
        if(state==1||state==2){el_manual_config value=config();memcpy(out+96,&value,160);}
        if(malformed)out[56]=1;
        if(late){ticks=5;late=0;}
        return 256;
    }
    if(n==49&&a==14){
        const el_u64 *r=(const el_u64 *)b;policy_calls++;
        check(c==64&&r[0]==1&&r[1]==1&&r[3]==256,"default policy before DHCP start");
        unsigned char *out=(unsigned char *)r[2];memset(out,0,256);
        put(out,0,1);put(out,8,256);put(out,16,1);put(out,24,service_ms+ticks*10);
        put(out,32,0);put(out,40,4000);put(out,48,4);put(out,56,1000);put(out,64,10000);put(out,72,100);return 256;
    }
    check(n==49&&a==8&&c==64,"no fallback syscall or unapproved output");
    const el_u64 *r=(const el_u64 *)b;dhcp_calls++;
    check(r[0]==1&&r[1]<=3&&r[3]==256&&!r[4]&&!r[5]&&!r[6]&&!r[7],"original DHCP request shape");
    check(!manual_state||(release_at&&ticks>=release_at),"manual applied or retiring ownership suppresses all DHCP calls");
    check(!appears_at||ticks<appears_at,"new manual ownership wins before old scheduled DHCP action");
    check(r[1]!=EL_DHCP_STOP,"manual observer never stops shared configuration");
    if(r[1]==EL_DHCP_START)starts++;
    unsigned char *out=(unsigned char *)r[2];memset(out,0,256);
    put(out,0,1);put(out,8,256);put(out,16,1);put(out,24,service_ms+ticks*10);
    if(starts){put(out,32,1);put(out,40,1);put(out,48,42);put(out,56,1);put(out,64,service_ms+1000);}
    return 256;
}
static int supervised(void){char *argv[]={"netd","--supervised"};return el_main(2,argv,0);}
int main(void){
    for(unsigned state=1;state<=3;state++){
        reset();manual_state=state;
        check(supervised()==130&&reads==6&&!dhcp_calls&&!starts&&!opens&&!policy_calls&&notifications==1&&sleeps==5,"all manual states stay live without DHCP fallback or persistence mutation");
    }
    reset();manual_state=1;again=2;
    check(supervised()==130&&notifications==1&&sleeps==5&&!dhcp_calls,"manual budget Wait cannot fall through to DHCP or Ready");
    reset();manual_state=2;again=8;
    /* Budget Wait is intentionally unbounded by service lifetime; a direct
     * observer check proves each Wait is explicit, not a zeroed snapshot. */
    netd_state state;netd_init(&state);el_manual_status status={{0}};
    check(netd_manual_observe(&state,-EL_AGAIN,&status)==NETD_MANUAL_WAIT&&state.mode==NETD_BUDGET_WAIT&&!notifications,"Wait has an explicit typed result");
    reset();manual_error=-13;
    check(supervised()==78&&reads==1&&!dhcp_calls&&!notifications&&!sleeps,"missing manual authority fails closed without DHCP fallback");
    reset();manual_state=1;malformed=1;
    check(supervised()==78&&reads==1&&!dhcp_calls&&!notifications,"malformed manual reply cannot ready or start DHCP");
    reset();manual_state=1;reverse=1;
    check(supervised()==1&&reads==2&&notifications==1&&!dhcp_calls,"manual service time reversal stops before reusing configuration");
    reset();manual_state=3;notify_bad=1;
    check(supervised()==77&&reads==1&&notifications==1&&!dhcp_calls&&!sleeps,"Ready denial is terminal while manual retirement is pending");
    reset();manual_state=1;release_at=2;
    check(supervised()==130&&starts==1&&notifications==1&&opens==2&&policy_calls==1,"manual clear resumes original persisted DHCP state machine once");
    reset();appears_at=2;
    check(supervised()==130&&starts==1&&notifications==1&&dhcp_calls==2&&reads==6,"manual publication takes precedence over a queued DHCP poll");
    reset();manual_state=1;late=1;
    check(drive(0,0,1,5,0,0,123)==0&&reads==1&&!notifications&&!dhcp_calls&&!sleeps,"manual delayed reply rechecks original absolute tick deadline before Ready");
    reset();manual_error=-EL_INTR;
    check(supervised()==130&&reads==1&&!notifications&&!dhcp_calls,"manual control interruption is preserved without fallback");
    printf("NETD_MANUAL_NATIVE_OK checks=%u ring3=false\n",checks);return 0;
}
