#include "service.h"
#include "../../../service_manager/abi.h"
#include "config.h"
#ifdef EL_NETD_MANAGED_IPV6
#include "../../sdk/net/managed_ipv6/control.h"
#endif
#ifdef EL_NETD_MANUAL_CONFIG
#include "manual_config/mod.h"
#endif
#ifdef EL_NETD_MANUAL_APPLY
#include "manual_apply/mod.h"
#endif
typedef struct {char bytes[192];unsigned size;} netd_record;
static int text(netd_record *line,const char *s){
    while(*s){if(line->size==sizeof(line->bytes))return 0;line->bytes[line->size++]=*s++;}return 1;
}
static int number(netd_record *line,el_u64 n){
    char digits[24];unsigned size=0;do{digits[size++]=(char)('0'+n%10);n/=10;}while(n);
    if(size>sizeof(line->bytes)-line->size)return 0;while(size)line->bytes[line->size++]=digits[--size];return 1;
}
static int report(el_u64 fd,const netd_state *state,el_u64 xid,el_u64 start){
    if(!fd)return 1; /* Explicit supervised service mode has no inherited handles. */
    netd_record line;line.size=0;
    if(!text(&line,"netd state=")||!text(&line,netd_mode_name(state->mode))||!text(&line," tick=")||!number(&line,state->tick)||
       !text(&line," service_ms=")||!number(&line,state->service_ms)||!text(&line," xid=")||!number(&line,xid)||
       !text(&line," start_tick=")||!number(&line,start)||!text(&line," nss=unchanged\n"))return 0;
    /* One full record, one original raw write. Never retry a partial record. */
    return el_write(fd,line.bytes,line.size)==(el_i64)line.size;
}
static int decimal(const char *s,el_u64 *out){
    if(!s||!*s)return 0;el_u64 n=0;while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||n>(~(el_u64)0-d)/10)return 0;n=n*10+d;}*out=n;return 1;
}
static int prefix(const char *s,const char *p){while(*p)if(*s++!=*p++)return 0;return 1;}
static int policy_cli(el_u64 argc,char **argv,el_u64 output){
    el_dhcp_policy policy=policy_default();
    if(argc==8&&el_equal(argv[1],"--policy-set")){
        if(!decimal(argv[2],&policy.initial_delay_ms)||!decimal(argv[3],&policy.retry_ms)||
           !decimal(argv[4],&policy.max_attempts)||!decimal(argv[5],&policy.probe_wait_ms)||
           !decimal(argv[6],&policy.decline_wait_ms)||!decimal(argv[7],&policy.route_metric))return 2;
        return policy_store(&policy);
    }
    if(argc==2&&el_equal(argv[1],"--policy-reset"))return policy_store(&policy);
    if(argc!=2||!el_equal(argv[1],"--policy-show"))return 2;
    policy_source source=policy_load(&policy);
    if(source==POLICY_IO||source==POLICY_WAIT)return 78;
    netd_record line;line.size=0;
    if(!text(&line,"netd next-boot=")||!text(&line,source==POLICY_SAVED?"saved":source==POLICY_CORRUPT?"corrupt-default":"missing-default")||
       !text(&line," delay=")||!number(&line,policy.initial_delay_ms)||!text(&line," retry=")||!number(&line,policy.retry_ms)||
       !text(&line," attempts=")||!number(&line,policy.max_attempts)||!text(&line," probe=")||!number(&line,policy.probe_wait_ms)||
       !text(&line," decline=")||!number(&line,policy.decline_wait_ms)||!text(&line," metric=")||!number(&line,policy.route_metric)||
       !text(&line,"\n"))return 23;
    return el_write(output,line.bytes,line.size)==(el_i64)line.size?0:23;
}
static int drive(el_u64 output,el_u64 errors,int limited,el_u64 deadline,int have_start,el_u64 start,el_u64 generation){
    netd_state state;netd_init(&state);el_dhcp_status snapshot;
    netd_saved saved={0};unsigned persistent=generation!=0,policy_done=0;
#ifdef EL_NETD_MANAGED_IPV6
    unsigned ipv6_started=0;
#endif
    if(have_start){state.have_tick=1;state.tick=start;}
    int have_origin=have_start;
    unsigned reported=0;netd_mode last_mode=NETD_DISABLED;el_u64 xid=0,last_xid=0,obtained=0,last_obtained=0,loss=0,last_loss=0;
    for(;;){
        el_u64 now=el_ticks();if(!have_origin){start=now;have_origin=1;}
        netd_decision decision=netd_clock(&state,now,limited,deadline);
        if(decision!=NETD_CONTINUE)break;
#ifdef EL_NETD_MANAGED_IPV6
        /* The managed profile starts both families independently. Retry only
         * an unadmitted start; never consume a second DHCP permit to retry it.
         * The original worker maintains the binding through link changes. */
        if(persistent&&!ipv6_started){
            el_v6_status status;
            el_i64 started=el_managed_ipv6(EL_V6_START,&status);
            decision=netd_clock(&state,el_ticks(),limited,deadline);
            if(decision!=NETD_CONTINUE)break;
            if(started==-EL_AGAIN)goto wait_next;
            if(started)return started==-EL_INTR?130:79;
            ipv6_started=1;
        }
#endif
#ifdef EL_NETD_MANUAL_APPLY
        if(persistent){
            netd_apply_decision ownership=netd_manual_apply_step(&state,limited,deadline);
            if(ownership==NETD_APPLY_FINISH||ownership==NETD_APPLY_FATAL)break;
            if(ownership==NETD_APPLY_WAIT)goto wait_next;
            if(ownership==NETD_APPLY_HOLD){
                /* Driver liveness is not proof of Applied or DHCP readiness. */
                if(generation){if(sm_call(7,generation,0)!=3)return 77;generation=0;}
                goto wait_next;
            }
        }
#elif defined(EL_NETD_MANUAL_CONFIG)
        if(persistent){
            el_manual_status manual;
            el_i64 observed=el_manual_control(EL_MANUAL_READ,0,&manual);
            /* No Start/Ready after a delayed control reply reaches the original
             * tick deadline. Manual service milliseconds are not user ticks. */
            decision=netd_clock(&state,el_ticks(),limited,deadline);
            if(decision!=NETD_CONTINUE)break;
            netd_manual_decision ownership=netd_manual_observe(&state,observed,&manual);
            if(ownership==NETD_MANUAL_FATAL)break;
            if(ownership==NETD_MANUAL_WAIT)goto wait_next;
            if(ownership==NETD_MANUAL_HOLD){
                int ready=netd_manual_ready(&generation);if(ready)return ready;
                /* Manager readiness is driver liveness, never proof that a
                 * RetiringApply payload is installed or a lease exists. */
                goto wait_next;
            }
        }
#endif
        if(persistent&&!saved.loaded)state.action=EL_DHCP_STATUS;
        el_i64 result=state.action==EL_DHCP_START&&saved.preferred?
            el_dhcp_start_preferred(saved.preferred,&snapshot):el_dhcp_control(state.action,&snapshot);
        /* Check fresh time before consuming even a successful control reply. */
        decision=netd_clock(&state,el_ticks(),limited,deadline);
        if(decision!=NETD_CONTINUE)break;
        decision=netd_observe(&state,result,&snapshot);
        if(result==0){xid=el_dhcp_word(snapshot.bytes,48);obtained=el_dhcp_word(snapshot.bytes,128);loss=el_dhcp_word(snapshot.bytes,72);}
        if(decision!=NETD_CONTINUE)break;
        if(persistent&&result==0){
            if(!policy_done){
                /* A live lease keeps its original policy across manager restarts.
                 * A cold start must finish policy authorization before Ready/Start. */
                el_dhcp_policy policy={0};
                unsigned apply=!el_dhcp_word(snapshot.bytes,32);
                if(apply){
                    policy_source source=policy_load(&policy);
                    if(source==POLICY_WAIT)goto wait_next;
                    if(source==POLICY_IO)return 78;
                }
                el_i64 configured=el_dhcp_policy_control(apply,&policy);
                if(configured==-EL_AGAIN||(apply&&configured==-EL_BUSY))goto wait_next;
                if(configured)return 78;
                policy_done=1;
            }
            if(!saved.loaded){
                if(!netd_saved_load(&saved,el_dhcp_word(snapshot.bytes,16)))goto wait_next;
                if(saved.disposition==NETD_SAVED_IO)return 78;
            }
            /* Even a missing/corrupt record follows ordinary DORA. I/O failure
             * is retained explicitly; it cannot turn cached bytes into trust. */
            if(saved.phase==NETD_SAVE_SYNC||(el_dhcp_word(snapshot.bytes,32)&&
               (el_dhcp_word(snapshot.bytes,96)||loss))){
                el_i64 stored=netd_saved_store(&saved,&snapshot);
                if(stored&&stored!=-EL_AGAIN)return 78;
            }
        }
        /* Ready means the authorized driver is live, not that a lease is Bound. */
        if(generation&&result==0){
            if(sm_call(7,generation,0)!=3)return 77;
            generation=0;
        }
        if(!reported||state.mode!=last_mode||xid!=last_xid||obtained!=last_obtained||loss!=last_loss){
            if(!report(output,&state,xid,start))return 23;reported=1;last_mode=state.mode;last_xid=xid;last_obtained=obtained;last_loss=loss;
        }
        /* Output can also be delayed by scheduling; keep the same deadline. */
        decision=netd_clock(&state,el_ticks(),limited,deadline);
        if(decision!=NETD_CONTINUE)break;
wait_next:;
        el_u64 wake=0;if(netd_wake(&state,limited,deadline,&wake)!=NETD_CONTINUE)break;
        result=el_sleep_until(wake);
        decision=netd_slept(&state,result,el_ticks(),wake,limited,deadline);
        if(decision!=NETD_CONTINUE)break;
    }
    /* Leaving the driver never stops or restarts the shared interface lease. */
#ifdef EL_NETD_MANAGED_IPV6
    /* Explicit graceful withdrawal. Exit cleanup is unconditional, including
     * abrupt termination and an unadmitted Stop. Preserve the first error. */
    if(ipv6_started){
        el_v6_status stopped;
        if(el_managed_ipv6(EL_V6_STOP,&stopped)&&!state.exit_code)return 79;
    }
#endif
    if(!report(state.exit_code?errors:output,&state,xid,start))return 23;
    return state.exit_code;
}
int el_main(el_u64 argc,char **argv,char **env){
    el_u64 output=0,errors=0,deadline=0;unsigned got_out=0,got_err=0;
    for(;env&&*env;env++){
        if(prefix(*env,"ELARA_STDOUT=")){if(got_out++||!decimal(*env+13,&output)||!output)return 2;}
        if(prefix(*env,"ELARA_STDERR=")){if(got_err++||!decimal(*env+13,&errors)||!errors)return 2;}
    }
    int supervised=argc==2&&el_equal(argv[1],"--supervised");
    if(!output&&!supervised)return 2;if(!errors)errors=output;
    if(argc>=2&&prefix(argv[1],"--policy-"))return policy_cli(argc,argv,output);
    el_u64 generation=0;
    if(supervised){
        if(got_out||got_err)return 2;
        el_i64 current=sm_call(8,0,0);if(current<=0)return 77;generation=(el_u64)current;
    }
    int relative=argc==3&&el_equal(argv[1],"--for-ticks");
    int limited=argc==3&&(relative||el_equal(argv[1],"--until-tick"))&&decimal(argv[2],&deadline);
    if(argc!=1&&!limited&&!supervised)return 2;
    el_u64 start=0;
    if(relative){
        start=el_ticks();if(deadline>~(el_u64)0-start)return 2;
        deadline+=start;
    }
    return drive(output,errors,limited,deadline,relative,start,generation);
}
