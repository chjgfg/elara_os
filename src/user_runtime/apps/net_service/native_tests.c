/* Actual SDK, policy and event loop; only raw syscalls are modeled. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
enum { STATIC_STATE, ACQUIRE, LIFE, START_RACE, SERVICE_REVERSE };
static unsigned checks,calls,sleeps,writes,polls,starts,renew_polls,rebind_polls,scenario;
static unsigned actions[256],again_left,control_jump,sleep_jump,output_jump,write_failure,malformed;
static el_u64 tick,control_target,sleep_target,output_target,limit;
static unsigned tick_query_jump;static el_u64 tick_query_target;
static int limited;static el_i64 control_result,sleep_result;
static el_i64 service_generation,notify_result;static unsigned generation_calls,notifications,last_control_valid;
static el_dhcp_status fixture;static char captured[16384];static unsigned captured_size;
static unsigned char saved_disk[160];static unsigned saved_size,saved_opens,saved_commits,saved_syncs,saved_closes;
static el_u64 saved_position;
static el_i64 saved_open_error,saved_read_error,saved_write_error,saved_sync_error,saved_length_error,saved_close_error,saved_truncate_error;
static unsigned saved_partial_read,saved_partial_write;
static unsigned preferred_starts;
static unsigned char policy_disk[160];
static unsigned policy_size,policy_commits,policy_closes,policy_applies,policy_reads,policy_fault,policy_wait;
static el_dhcp_policy effective;
#ifdef EL_NETD_MANAGED_IPV6
static unsigned v6_calls,v6_active,v6_again,v6_stops,v6_bad_word,v6_phase;
static el_i64 v6_result;
#endif
static void check(int yes,const char *why);
el_i64 el_open(const char *path,el_u64 n,el_u64 flags){
    if(el_equal(path,NETD_POLICY_PATH)){
        check(n==17&&(flags==EL_READ||flags==(EL_WRITE|EL_CREATE)),"fixed policy path without destructive open");
        if(policy_fault==1)return -13;
        if(policy_wait){policy_wait--;return -EL_AGAIN;}
        return !policy_size&&!(flags&EL_CREATE)?-2:28;
    }
    check(el_equal(path,"/data/netd.lease")&&n==16,"only fixed lease persistence path");
    saved_opens++;saved_position=0;
    if(saved_open_error)return saved_open_error;
    if(!saved_size&&!(flags&EL_CREATE))return -2;
    return 27;
}
static void check(int yes,const char *why){
    checks++;if(!yes){fprintf(stderr,"NET_SERVICE_NATIVE_FAIL %s\n",why);exit(1);}
}
static void word(unsigned char *b,unsigned at,el_u64 n){for(unsigned i=0;i<8;i++)b[at+i]=(unsigned char)(n>>(8*i));}
static void disabled(void){memset(&fixture,0,sizeof(fixture));word(fixture.bytes,0,1);word(fixture.bytes,8,256);word(fixture.bytes,16,1);word(fixture.bytes,24,1000+tick*10);}
static void active(unsigned phase){disabled();word(fixture.bytes,32,1);word(fixture.bytes,40,phase);word(fixture.bytes,48,42);word(fixture.bytes,64,1030);}
static void lease(unsigned at,int renewed){
    unsigned char *p=fixture.bytes+at;word(p,0,1);p[8]=10;p[11]=42;p[12]=24;p[13]=3;p[16]=10;p[19]=1;p[20]=10;p[23]=53;p[28]=10;p[31]=1;
    word(p,32,renewed?1080:1000);word(p,40,renewed?1180:1030);word(p,48,renewed?1250:1060);word(p,56,renewed?1300:1100);
}
static void bound(void){active(4);lease(96,0);}
static void reset(void){
#ifdef EL_NETD_MANAGED_IPV6
    v6_calls=v6_active=v6_again=v6_stops=0;v6_bad_word=32;v6_phase=EL_V6_CONTROL_DAD;v6_result=256;
#endif
    policy_size=policy_commits=policy_closes=policy_applies=policy_reads=policy_fault=policy_wait=0;
    effective=policy_default();memset(policy_disk,0,sizeof(policy_disk));
    memset(saved_disk,0,sizeof(saved_disk));saved_size=saved_opens=saved_commits=saved_syncs=saved_closes=0;saved_position=0;
    saved_open_error=saved_read_error=saved_write_error=saved_sync_error=saved_length_error=saved_close_error=saved_truncate_error=0;
    saved_partial_read=saved_partial_write=0;preferred_starts=0;
    calls=sleeps=writes=polls=starts=renew_polls=rebind_polls=scenario=0;again_left=control_jump=sleep_jump=output_jump=write_failure=malformed=0;
    tick=control_target=sleep_target=output_target=limit=0;tick_query_jump=0;tick_query_target=0;limited=0;control_result=256;sleep_result=0;captured_size=0;captured[0]=0;disabled();
    service_generation=0x100000001LL;notify_result=3;generation_calls=notifications=last_control_valid=0;
}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
#ifdef EL_NETD_MANAGED_IPV6
    if(n==49&&a==17){
        const el_u64 *r=(const el_u64 *)b;
        check(c==64&&r[0]==1&&r[1]<=2&&r[2]&&r[3]==256&&!(r[4]|r[5]|r[6]|r[7]),"exact op17 header");
        ++v6_calls;
        if(v6_again){--v6_again;return -EL_AGAIN;}
        if(v6_result<0)return v6_result;
        if(r[1]==EL_V6_START){v6_active=1;}
        if(r[1]==EL_V6_STOP){v6_active=0;v6_stops++;}
        el_u64 *reply=(el_u64 *)r[2];memset(reply,0,256);
        reply[0]=1;reply[1]=256;reply[2]=1;reply[3]=1000+tick*10;
        reply[4]=r[1]==EL_V6_STOP?0:v6_phase;
        if(v6_bad_word<32)reply[v6_bad_word]=~(el_u64)0;
        /* Short copy of an otherwise valid record: only the return-length
         * check distinguishes it from a full reply with zero padding. */
        return v6_result;
    }
#endif
    if(a==28&&(n==0||n==1||n==8||n==13||n==14||n==15)){
        if(n==8){policy_closes++;return policy_fault==5?-5:0;}
        if(n==13)return policy_fault==2?-5:(el_i64)policy_size;
        if(n==14){check(!b&&policy_size>160,"repair only oversized policy");policy_size=0;return 0;}
        if(n==15)return policy_fault==4?-5:0;
        check(c==160,"one complete bounded policy transfer");
        if(n==0){memcpy((void *)b,policy_disk,160);return policy_fault==6?159:160;}
        check(n==1,"policy write syscall");if(policy_fault==3)return 159;
        memcpy(policy_disk,(void *)b,160);policy_size=160;policy_commits++;return 160;
    }
    if(n==49&&a==14){
        const el_u64 *r=(const el_u64 *)b;
        check(c==64&&r[0]==1&&r[1]<=1&&r[3]==256&&!(r[7]>>56),"exact policy header");
        if(policy_fault==7)return -13;
        if(r[1]){
            policy_applies++;
            effective=(el_dhcp_policy){r[4],r[5],r[7]>>48,r[6],r[7]&0xffffffffULL,(r[7]>>32)&65535};
        }else{policy_reads++;check(!(r[4]|r[5]|r[6]|r[7]),"policy read has no hidden input");}
        check(el_dhcp_policy_valid(&effective),"bounded live policy");
        unsigned char *reply=(unsigned char *)r[2];memset(reply,0,256);
        word(reply,0,1);word(reply,8,256);word(reply,16,1);word(reply,24,1000+tick*10);
        word(reply,32,effective.initial_delay_ms);word(reply,40,effective.retry_ms);word(reply,48,effective.max_attempts);
        word(reply,56,effective.probe_wait_ms);word(reply,64,effective.decline_wait_ms);word(reply,72,effective.route_metric);
        if(policy_fault==8)reply[255]=1;
        if(policy_fault==9)word(reply,72,333);
        return 256;
    }
    if(a==27&&(n==0||n==1||n==8||n==13||n==14||n==15)){
        if(n==8){saved_closes++;return saved_close_error;}
        if(n==13)return saved_length_error?saved_length_error:saved_size;
        if(n==14){check(!b,"lease repair truncates only malformed length");if(saved_truncate_error)return saved_truncate_error;saved_size=0;return 0;}
        if(n==15){saved_syncs++;return saved_sync_error;}
        if(n==0){if(saved_read_error)return saved_read_error;check(saved_position+c<=saved_size,"bounded persisted read");memcpy((void *)b,saved_disk+saved_position,(size_t)c);saved_position+=c;return(el_i64)(saved_partial_read?c-1:c);}
        check(c==160&&saved_position==0,"one complete lease record per journal write");
        if(saved_write_error)return saved_write_error;if(saved_partial_write)return 159;
        memcpy(saved_disk,(const void *)b,160);saved_size=160;saved_position=160;saved_commits++;return 160;
    }
    if(n==63){
        check(!c,"service ABI reserved length is zero");
        if(a==8){check(!b,"service generation has no user identity argument");generation_calls++;return service_generation;}
        check(a==7&&b==(el_u64)service_generation,"ready uses actual service generation");
#ifdef EL_NETD_MANAGED_IPV6
        check(v6_active,"ready requires IPv6 start intent");
#endif
        check(calls&&actions[calls-1]==EL_DHCP_STATUS&&last_control_valid,"ready follows a validated authorized status");
        notifications++;return notify_result;
    }
    if(n==1){
        const char *p=(const char *)b;check(a==11||a==12,"only original inherited output handles");
        check(c&&c<=192&&p[c-1]=='\n'&&!memchr(p,'\n',(size_t)c-1),"one complete bounded record per raw write");writes++;
        if(write_failure){if(write_failure==1)return(el_i64)c-1;if(write_failure==2)return-EL_AGAIN;if(write_failure==3)return 0;if(write_failure==4)return-EL_INTR;return-5;}
        check(c<sizeof(captured)-captured_size,"bounded test output");memcpy(captured+captured_size,p,(size_t)c);captured_size+=(unsigned)c;captured[captured_size]=0;
        if(output_jump){tick=output_target;output_jump=0;}return(el_i64)c;
    }
    if(n==4){check(!a&&!b&&!c,"only original tick query");el_u64 now=tick;if(tick_query_jump){tick=tick_query_target;tick_query_jump=0;}return(el_i64)now;}
    if(n==26){
        check(!b&&!c&&a>tick,"sleep deadline stays future and absolute");
        check(!limited||a<=limit,"sleep never passes original stop deadline");
        check(a-tick<=1,"backpressure and Bound wait at most one original tick");sleeps++;
        if(sleep_jump){tick=sleep_target;sleep_jump=0;return sleep_result;}
        if(sleep_result)return sleep_result;tick=a;return 0;
    }
    check(n==49&&a==8&&c==64,"only actual DHCP op8 is permitted");
    last_control_valid=0;
    const el_u64 *r=(const el_u64 *)b;check(r[0]==1&&r[1]<=4&&r[3]==256,"actual fixed version and DHCP output size");
    if(r[1]==4){check(r[4]==0x0a00002aUL,"saved address goes only to preferred start");preferred_starts++;}
    else check(!r[4],"ordinary control has no saved address");
    for(unsigned i=5;i<8;i++)check(!r[i],"reserved request words stay zero");
    check(r[1]!=EL_DHCP_STOP,"driver never stops the shared lease");
    check(!limited||tick<limit,"control never runs at or beyond stop deadline");
    check(calls<256,"driver never spins without clock progress");actions[calls++]=(unsigned)r[1];
    if(scenario==LIFE)check(r[1]!=EL_DHCP_START,"bound restart never starts existing shared lease");
    if(r[1]==EL_DHCP_START||r[1]==4)starts++;if(r[1]==EL_DHCP_POLL)polls++;
    if(control_jump){tick=control_target;control_jump=0;}
    if(generation_calls&&tick>=4)return-EL_INTR;
    if(again_left){again_left--;return-EL_AGAIN;}
    if(control_result!=256)return control_result;
    if(scenario==ACQUIRE){
        if(r[1]==EL_DHCP_START||r[1]==4)active(1);
        if(r[1]==EL_DHCP_POLL){unsigned phase=polls<2?1:polls==2?2:polls==3?3:4;active(phase);if(phase==3)lease(176,0);if(phase==4)lease(96,0);}
    }else if(scenario==LIFE&&r[1]==EL_DHCP_POLL){
        unsigned phase=tick<3?4:tick<6?5:tick<8?6:4;active(phase);lease(96,tick>=8);
        if(tick>=3)word(fixture.bytes,48,43);if(phase==5)renew_polls++;if(phase==6)rebind_polls++;
    }else if(scenario==START_RACE&&r[1]==EL_DHCP_START){bound();return-EL_BUSY;}
    word(fixture.bytes,24,scenario==SERVICE_REVERSE&&calls>1?999:1000+tick*10);
    if(malformed)fixture.bytes[255]=1;memcpy((void *)r[2],fixture.bytes,256);last_control_valid=!malformed;return 256;
}
static int run_until(el_u64 until){
    char digits[24],value[24];unsigned n=0,at=0;do{digits[n++]=(char)('0'+until%10);until/=10;}while(until);while(n)value[at++]=digits[--n];value[at]=0;
    char *argv[]={"netd","--until-tick",value},*env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    limit=0;check(decimal(value,&limit),"test deadline roundtrip");limited=1;return el_main(3,argv,env);
}
static int run_forever(void){char *argv[]={"netd"},*env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};return el_main(1,argv,env);}
static int run_for(el_u64 ticks){
    char digits[24],value[24];unsigned n=0,at=0;el_u64 remaining=ticks;
    do{digits[n++]=(char)('0'+remaining%10);remaining/=10;}while(remaining);
    while(n)value[at++]=digits[--n];value[at]=0;
    char *argv[]={"netd","--for-ticks",value},*env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    limited=1;limit=ticks<=~(el_u64)0-tick?tick+ticks:~(el_u64)0;return el_main(3,argv,env);
}
int main(void){
    netd_state state;el_u64 wake=0;
    reset();active(8);word(fixture.bytes,72,5);word(fixture.bytes,88,8);
    check(el_dhcp_valid(&fixture),"SDK accepts physical link-down status encoding");
    word(fixture.bytes,88,9);check(!el_dhcp_valid(&fixture),"SDK rejects unknown DHCP progress encoding");
    word(fixture.bytes,88,8);word(fixture.bytes,72,6);check(!el_dhcp_valid(&fixture),"SDK rejects unknown DHCP loss encoding");
    for(unsigned failure=1;failure<=3;failure++){
        reset();active(10);word(fixture.bytes,80,failure);netd_init(&state);
        check(netd_observe(&state,0,&fixture)==NETD_ABORT&&state.exit_code==75,"exhaustion is terminal without reset");
    }
    reset();active(8);word(fixture.bytes,88,8);netd_init(&state);
    check(netd_observe(&state,0,&fixture)==NETD_CONTINUE&&state.mode==NETD_LINK_DOWN&&state.action==EL_DHCP_POLL,"physical link loss keeps supervised DHCP driver alive for bounded retry");
    check(netd_wake(&state,0,0,&wake)==NETD_CONTINUE&&wake==1,"physical link loss schedules a bounded one-tick retry");
    reset();scenario=LIFE;bound();check(run_until(10)==0,"controlled stop exits successfully");
    check(starts==0&&polls==9&&renew_polls==3&&rebind_polls==2&&calls==10&&sleeps==10,"continuous Poll drives modeled T1 and T2 after Bound");
    check(strstr(captured,"state=bound")&&strstr(captured,"state=renewing")&&strstr(captured,"state=rebinding")&&strstr(captured,"xid=43")&&strstr(captured,"state=stopped"),"modeled renewal transitions are explicit");
    check(el_dhcp_word(fixture.bytes,96)==1&&el_dhcp_word(fixture.bytes,48)==43,"controlled exit preserves shared lease and XID");
    unsigned first_calls=calls;check(run_until(13)==0&&actions[first_calls]==EL_DHCP_STATUS&&starts==0&&polls==11,"restart observes retained shared state before Poll");
    reset();scenario=ACQUIRE;check(run_until(8)==0&&actions[0]==EL_DHCP_STATUS&&actions[1]==EL_DHCP_START&&starts==1&&polls==6,"disabled startup acquires once and keeps polling after Bound");
    check(strstr(captured,"state=selecting")&&strstr(captured,"state=requesting")&&strstr(captured,"state=probing")&&strstr(captured,"state=bound"),"startup reports actual validated control phases");
    reset();scenario=START_RACE;check(run_until(5)==0&&calls==5&&actions[0]==0&&actions[1]==1&&actions[2]==0&&actions[3]==3&&strstr(captured,"state=start-race"),"competing Start rereads shared state without stop or reset");
    reset();active(9);lease(176,0);check(run_until(4)==0&&polls==3&&strstr(captured,"state=apply-blocked")&&!strstr(captured,"state=bound"),"ApplyBlocked remains degraded and continues bounded Poll");
    for(unsigned phase=1;phase<=8;phase++){
        reset();active(phase);if(phase==4)lease(96,0);check(run_until(3)==0&&polls==2&&starts==0,"every active phase keeps original control state");
    }
    for(unsigned failure=1;failure<=3;failure++){
        static const char *names[]={"","attempts-exhausted","identity-exhausted","service-clock-exhausted"};
        reset();active(10);word(fixture.bytes,80,failure);check(run_until(8)==75&&calls==1&&!starts&&!sleeps&&strstr(captured,names[failure]),"all exhaustion classes exit explicitly without restart");
    }
    reset();bound();again_left=3;check(run_until(6)==0&&calls==6&&polls==2&&sleeps==6&&strstr(captured,"state=budget-wait"),"budget denial yields and never extends absolute stop");
    reset();control_result=-EL_AGAIN;check(run_until(4)==0&&calls==4&&sleeps==4&&tick==4,"persistent backpressure uses one fixed stop deadline");
    reset();bound();tick=20;control_jump=1;control_target=19;check(run_until(50)==1&&calls==1&&!sleeps&&strstr(captured,"state=tick-reversed")&&!strstr(captured,"state=bound"),"post-control tick reversal rejects successful reply");
    reset();bound();scenario=SERVICE_REVERSE;check(run_until(5)==1&&calls==2&&sleeps==1&&strstr(captured,"state=service-reversed"),"service millisecond reversal is independent of ticks");
    for(unsigned late=5;late<=6;late++){
        reset();bound();control_jump=1;control_target=late;check(run_until(5)==0&&calls==1&&!sleeps&&strstr(captured,"state=stopped")&&!strstr(captured,"state=bound"),"control reply at or after fixed stop cannot publish Bound");
    }
    reset();bound();output_jump=1;output_target=5;check(run_until(5)==0&&calls==1&&!sleeps,"delayed output cannot append a wait past stop");
    reset();bound();tick=10;sleep_jump=1;sleep_target=9;check(run_until(30)==1&&calls==1&&sleeps==1&&strstr(captured,"state=tick-reversed"),"sleep clock reversal is terminal");
    reset();bound();sleep_jump=1;sleep_target=0;check(run_until(10)==1&&calls==1&&sleeps==1&&strstr(captured,"state=sleep-stalled"),"successful early sleep cannot spin the driver");
    reset();bound();control_result=-EL_INTR;check(run_until(10)==130&&calls==1&&!sleeps&&strstr(captured,"state=interrupted"),"interrupted control exits without stop");
    reset();bound();sleep_result=-EL_INTR;check(run_until(10)==130&&calls==1&&sleeps==1&&strstr(captured,"state=interrupted"),"interrupted sleep exits without stop");
    reset();bound();sleep_result=-13;check(run_until(10)==1&&calls==1&&sleeps==1&&strstr(captured,"state=sleep-error"),"sleep failure never retries with hidden timing");
    reset();bound();control_result=-13;check(run_until(10)==1&&calls==1&&!sleeps&&strstr(captured,"state=control-error"),"permission denial cannot borrow another grant");
    reset();bound();control_result=-EL_BUSY;check(run_until(10)==1&&calls==1&&!sleeps,"Busy is recoverable only for a competing Start");
    reset();bound();malformed=1;check(run_until(10)==1&&calls==1&&!sleeps&&!strstr(captured,"state=bound"),"actual SDK rejects malformed state before rendering");
    reset();bound();tick=~(el_u64)0;check(run_forever()==1&&calls==1&&!sleeps&&strstr(captured,"state=tick-exhausted"),"unlimited driver rejects tick overflow without wrapping");
    reset();bound();check(run_until(0)==0&&!calls&&!sleeps,"expired stop boundary performs no control");
    reset();bound();tick=20;check(run_for(3)==0&&tick==23&&calls==3&&polls==2&&sleeps==3&&!starts,"relative duration anchors one absolute deadline at invocation");
    check(strstr(captured,"start_tick=20 nss=unchanged")!=0,"driver publishes original invocation anchor without resetting it");
    reset();bound();tick=20;check(run_for(0)==0&&!calls&&!sleeps,"zero relative duration performs no control");
    reset();bound();tick=~(el_u64)0;check(run_for(1)==2&&!calls&&!sleeps&&!writes,"relative deadline overflow rejects before control or output");
    reset();bound();tick=~(el_u64)0;check(run_for(0)==0&&!calls&&!sleeps,"relative zero remains valid at maximum tick");
    reset();bound();tick=20;tick_query_jump=1;tick_query_target=19;check(run_for(3)==1&&!calls&&!sleeps&&strstr(captured,"state=tick-reversed"),"relative entry clock cannot reverse before first control");
    reset();bound();tick=20;control_jump=1;control_target=23;check(run_for(3)==0&&calls==1&&!sleeps&&!strstr(captured,"state=bound"),"relative duration never extends after delayed control");
    for(unsigned mode=1;mode<=5;mode++){reset();bound();write_failure=mode;check(run_until(5)==23&&calls==1&&!sleeps&&writes==1&&!captured_size,"partial failed or interrupted output is terminal without retry");}
    reset();bound();check(run_until(2)==0&&strstr(captured,"nss=unchanged"),"fresh invocation clears local output state and never claims NSS");
    char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};
    const char *bad[]={"","-1","1x","18446744073709551616"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){reset();char *argv[]={"netd","--until-tick",(char *)bad[i]};check(el_main(3,argv,env)==2&&!calls&&!sleeps&&!writes,"invalid absolute stop has no side effects");}
    reset();char *bad_args[]={"netd","--server","10.0.0.1"};check(el_main(3,bad_args,env)==2&&!calls,"user cannot override trusted DHCP or interface configuration");
    char *argv[]={"netd"},*duplicate[]={"ELARA_STDOUT=11","ELARA_STDOUT=12",0},*missing[]={0};
    check(el_main(1,argv,duplicate)==2&&!calls&&el_main(1,argv,missing)==2&&!calls,"inherited output capabilities must be explicit and unique");
    reset();netd_init(&state);check(netd_clock(&state,~(el_u64)0,0,0)==NETD_CONTINUE&&netd_wake(&state,0,0,&wake)==NETD_ABORT,"pure scheduling policy checks overflow");
    char *supervised[]={"netd","--supervised"};
#ifdef EL_NETD_MANAGED_IPV6
    check(!v6_calls,"ordinary driver never requests managed IPv6");
    reset();v6_again=2;scenario=ACQUIRE;
    check(el_main(2,supervised,missing)==130&&notifications==1&&v6_calls==4&&v6_stops==1&&!v6_active&&starts==1,
          "retry IPv6 budget then one start and graceful stop");
    reset();v6_result=-13;
    check(el_main(2,supervised,missing)==79&&v6_calls==1&&!notifications&&!calls,"denied IPv6 fails before ready");
    reset();v6_phase=EL_V6_STOPPED;
    check(el_main(2,supervised,missing)==79&&!notifications&&!calls,"start cannot accept stopped reply");
    reset();v6_phase=EL_V6_LINK_DOWN;bound();
    check(el_main(2,supervised,missing)==130&&notifications==1&&v6_calls==2&&v6_stops==1&&!starts,"link down keeps original DHCP lease");
    reset();el_v6_status decoded={42,91,EL_V6_PREFERRED};
    check(el_managed_ipv6(3,&decoded)==-EL_INVALID&&el_managed_ipv6(0,0)==-EL_INVALID&&!v6_calls,"invalid op17 no call");
    for(unsigned i=0;i<32;i++)if(i!=3){
        v6_bad_word=i;
        check(el_managed_ipv6(EL_V6_STATUS,&decoded)==-EL_INVALID&&decoded.index==42&&decoded.service_ms==91&&decoded.phase==EL_V6_PREFERRED,"invalid op17 reply unchanged");
    }
    v6_bad_word=32;v6_result=255;
    check(el_managed_ipv6(EL_V6_STATUS,&decoded)==-EL_INVALID&&decoded.index==42,"short op17 reply unchanged");
    v6_result=256;
    for(unsigned i=0;i<=EL_V6_AWAIT_ACTIVATION;++i){
        v6_phase=i;
        check(!el_managed_ipv6(EL_V6_STATUS,&decoded)&&decoded.index==1&&decoded.service_ms==1000&&decoded.phase==i,"all live op17 phases");
    }
#endif
    reset();scenario=ACQUIRE;check(el_main(2,supervised,missing)==130&&generation_calls==1&&notifications==1&&!writes&&starts==1&&polls>0,"supervised silent driver readies exactly once before acquisition");
    reset();again_left=2;check(el_main(2,supervised,missing)==130&&notifications==1&&!again_left,"supervised budget retry waits for an authorized status");
    reset();bound();check(el_main(2,supervised,missing)==130&&notifications==1&&!starts&&!writes,"supervised restart retains a bound shared lease");
    reset();service_generation=-13;check(el_main(2,supervised,missing)==77&&!calls&&!notifications,"nonservice invocation cannot enter supervised loop");
    reset();control_result=-13;check(el_main(2,supervised,missing)==1&&calls==1&&!notifications&&!writes,"no DHCP grant never notifies ready");
    reset();malformed=1;check(el_main(2,supervised,missing)==1&&!notifications,"malformed DHCP reply never notifies ready");
    reset();notify_result=-13;check(el_main(2,supervised,missing)==77&&calls==1&&notifications==1&&!starts,"rejected ready exits before starting DHCP");
    reset();check(el_main(2,supervised,env)==2&&!generation_calls&&!calls,"supervised mode rejects inherited output environment");
    reset();netd_saved saved={0},recovered={0};
    check(netd_saved_load(&saved,1)==NETD_SAVED_ABSENT&&!saved.preferred,"missing record requests fresh DHCP without preference");
    bound();check(!netd_saved_store(&saved,&fixture)&&saved.sequence==1&&saved_commits==1&&saved_size==160,"new bound lease is committed as one fixed record");
    check(!netd_saved_store(&saved,&fixture)&&saved_commits==1,"unchanged lease never adds disk wear");
    check(netd_saved_load(&recovered,1)==NETD_SAVED_RECONFIRM&&recovered.sequence==1&&recovered.preferred==0x0a00002aUL,"restart recovers only address preference and sequence");
    for(unsigned i=0;i<160;i++){
        unsigned char old=saved_disk[i];saved_disk[i]^=1;
        check(netd_saved_load(&recovered,1)==NETD_SAVED_CORRUPT&&!recovered.preferred&&!recovered.sequence,"every corrupt byte rejects persisted hint");saved_disk[i]=old;
    }
    check(netd_saved_load(&recovered,2)==NETD_SAVED_CORRUPT&&!recovered.preferred,"different interface cannot borrow saved lease");
    unsigned char original[160];memcpy(original,saved_disk,160);
    word(saved_disk,32,2);word(saved_disk,152,netd_saved_hash(saved_disk));
    check(netd_saved_load(&recovered,1)==NETD_SAVED_CORRUPT,"unknown saved policy fails despite valid checksum");
    memcpy(saved_disk,original,160);saved_disk[56]=127;word(saved_disk,152,netd_saved_hash(saved_disk));
    check(netd_saved_load(&recovered,1)==NETD_SAVED_CORRUPT&&!recovered.preferred,"loopback hint is rejected despite valid checksum");
    memcpy(saved_disk,original,160);word(saved_disk,104,999);word(saved_disk,152,netd_saved_hash(saved_disk));
    check(netd_saved_load(&recovered,1)==NETD_SAVED_CORRUPT,"unordered old deadlines reject saved record");
    memcpy(saved_disk,original,160);saved_read_error=-EL_AGAIN;
    check(!netd_saved_load(&recovered,1)&&!recovered.loaded,"read budget wait retries persistence before DHCP start");saved_read_error=0;
    saved_open_error=-EL_AGAIN;check(!netd_saved_load(&recovered,1)&&!recovered.loaded,"open budget wait is not corrupt or missing");saved_open_error=0;
    saved_read_error=-5;check(netd_saved_load(&recovered,1)==NETD_SAVED_IO&&!recovered.preferred,"read I/O failure is explicit");saved_read_error=0;
    active(8);word(fixture.bytes,72,5);
    check(!netd_saved_store(&saved,&fixture)&&saved.sequence==2&&saved_commits==2,"lease loss durably replaces prior hint with tombstone");
    check(netd_saved_load(&recovered,1)==NETD_SAVED_EMPTY&&!recovered.preferred&&recovered.sequence==2,"restart after loss never resurrects old lease");
    bound();saved_write_error=-5;unsigned attempts=saved_opens;
    check(netd_saved_store(&saved,&fixture)==-5&&saved.phase==NETD_SAVE_FAILED&&saved.sequence==2,"failed write never acknowledges new record");
    check(netd_saved_store(&saved,&fixture)==-5&&saved_opens==attempts+1,"failed persistence is quarantined without repeated writes");
    check(netd_saved_load(&recovered,1)==NETD_SAVED_EMPTY,"write failure preserves prior committed record");
    reset();bound();saved=(netd_saved){0};saved_sync_error=-5;
    check(netd_saved_store(&saved,&fixture)==-5&&saved.phase==NETD_SAVE_FAILED&&!saved.sequence,"failed flush never reports durable success");
    reset();bound();saved=(netd_saved){0};saved.sequence=~(el_u64)0;
    check(netd_saved_store(&saved,&fixture)==-5&&saved.phase==NETD_SAVE_FAILED&&!saved_opens,"record sequence cannot wrap");
    reset();bound();saved=(netd_saved){0};check(!netd_saved_store(&saved,&fixture),"test record seed committed");
    disabled();scenario=ACQUIRE;
    check(el_main(2,supervised,missing)==130&&preferred_starts==1&&starts==1,"supervised restart uses persisted preference in actual SDK call");
    reset();saved_open_error=-5;
    check(el_main(2,supervised,missing)==78&&!notifications&&!starts,"persistence read failure is explicit service failure before ready");
    reset();bound();saved=(netd_saved){0};saved_sync_error=-EL_AGAIN;
    check(netd_saved_store(&saved,&fixture)==-EL_AGAIN&&saved.phase==NETD_SAVE_SYNC&&!saved.sequence&&saved_commits==1&&!saved_closes,"sync backpressure retains typed pending write and handle");
    for(unsigned i=0;i<100;i++)check(netd_saved_store(&saved,&fixture)==-EL_AGAIN&&saved_commits==1&&saved_opens==1&&!saved_closes,"pending flush never repeats journal writes");
    saved_sync_error=0;active(8);word(fixture.bytes,72,5);
    check(!netd_saved_store(&saved,&fixture)&&saved.sequence==2&&saved_commits==2&&saved_closes==2&&saved.phase==NETD_SAVE_IDLE,"pending lease completes before current loss tombstone");
    check(netd_saved_load(&recovered,1)==NETD_SAVED_EMPTY&&!recovered.preferred,"pending write cannot resurrect lease lost during flush wait");
    reset();bound();saved=(netd_saved){0};saved_write_error=-EL_AGAIN;
    check(netd_saved_store(&saved,&fixture)==-EL_AGAIN&&saved.phase==NETD_SAVE_IDLE&&!saved.sequence&&!saved_commits&&saved_closes==1,"write budget denial closes unused handle without claiming commit");
    saved_write_error=0;check(!netd_saved_store(&saved,&fixture)&&saved.sequence==1&&saved_commits==1,"write budget retry commits exactly once");
    for(unsigned size=1;size<160;size++){
        reset();saved_size=size;bound();saved=(netd_saved){0};
        check(netd_saved_load(&saved,1)==NETD_SAVED_CORRUPT&&!saved.preferred,"malformed length cannot supply saved hint");
        check(!netd_saved_store(&saved,&fixture)&&saved_size==160&&saved_commits==1,"malformed length is repaired through bounded journal write");
    }
    for(unsigned failure=1;failure<=6;failure++){
        reset();bound();saved=(netd_saved){0};
        if(failure==1)saved_open_error=-13;
        if(failure==2)saved_open_error=-28;
        if(failure==3)saved_partial_write=1;
        if(failure==4)saved_close_error=-5;
        if(failure==5)saved_length_error=-5;
        if(failure==6){saved_size=17;saved_truncate_error=-5;}
        check(netd_saved_store(&saved,&fixture)<0&&saved.phase==NETD_SAVE_FAILED&&!saved.sequence,"write failures never acknowledge uncertain persistence");
    }
    reset();bound();saved=(netd_saved){0};check(!netd_saved_store(&saved,&fixture),"seed partial read case");saved_partial_read=1;
    check(netd_saved_load(&recovered,1)==NETD_SAVED_IO&&!recovered.preferred,"partial read never lends hint");
    reset();saved_open_error=-EL_AGAIN;
    check(el_main(2,supervised,missing)==130&&!starts&&!notifications&&saved_opens==4,"persistent read budget denial cannot bypass load before DHCP start");
    char *set[]={"netd","--policy-set","750","7000","3","2000","20000","321"};
    char *show[]={"netd","--policy-show"},*clear[]={"netd","--policy-reset"};
    reset();check(!el_main(2,show,env)&&strstr(captured,"missing-default"),"missing policy is explicit");
    check(!el_main(8,set,env)&&policy_commits==1&&!policy_applies,"CLI stages only one future policy");
    check(!el_main(2,show,env)&&strstr(captured,"saved delay=750 retry=7000 attempts=3 probe=2000 decline=20000 metric=321"),"persisted policy roundtrip");
    scenario=ACQUIRE;
    check(el_main(2,supervised,missing)==130&&policy_applies==1&&effective.route_metric==321&&effective.max_attempts==3&&starts==1,"cold start applies saved policy before acquisition");
    for(unsigned i=0;i<160;i++){
        el_dhcp_policy result;policy_disk[i]^=1;
        check(policy_load(&result)==POLICY_CORRUPT&&result.route_metric==100,"every corrupt policy byte falls back to defaults");
        policy_disk[i]^=1;
    }
    for(unsigned i=0;i<4;i++){
        el_dhcp_policy result;policy_encode(policy_disk,&effective);
        if(i==0)policy_disk[7]='2';if(i==1)policy_disk[64]=1;
        if(i==2)word(policy_disk,24,999);if(i==3)word(policy_disk,56,65536);
        word(policy_disk,152,netd_saved_hash(policy_disk));
        check(policy_load(&result)==POLICY_CORRUPT&&result.route_metric==100,"semantic policy validation survives recomputed checksum");
    }
    check(!el_main(2,clear,env)&&!el_main(2,show,env)&&strstr(captured,"saved delay=0 retry=4000"),"policy reset commits defaults");
    reset();bound();check(!el_main(8,set,env)&&el_main(2,supervised,missing)==130&&policy_reads==1&&!policy_applies&&!starts,"active restart reads effective policy without applying staged edit");
    for(unsigned i=1;i<=5;i++){
        reset();policy_fault=i;check(el_main(8,set,env)==78&&policy_closes==(i!=1),"uncertain policy writes never acknowledge success");
    }
    for(unsigned i=1;i<=9;i++){
        if(i==3||i==4)continue;
        reset();check(!el_main(8,set,env),"seed policy failure");policy_fault=i;
        check(el_main(2,supervised,missing)==78&&!notifications&&!starts,"policy failure blocks ready and acquisition");
    }
    reset();policy_wait=5;
    check(el_main(2,supervised,missing)==130&&!notifications&&!starts&&!policy_applies,"policy budget wait cannot bypass load");
    reset();set[2]="1001";check(el_main(8,set,env)==2&&!policy_commits,"invalid policy bounds never reach disk");
    set[2]="18446744073709551616";check(el_main(8,set,env)==2&&!policy_commits,"decimal overflow never reaches disk");
    printf("NET_SERVICE_NATIVE_OK checks=%u host_network_operations=0 boundary=modeled_only\n",checks);return 0;
}
