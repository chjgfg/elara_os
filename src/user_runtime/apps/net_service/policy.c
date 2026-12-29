#include "service.h"
static netd_decision abort_with(netd_state *state,netd_mode mode,int code){
    state->mode=mode;state->exit_code=code;return NETD_ABORT;
}
void netd_init(netd_state *state){
    *state=(netd_state){.action=EL_DHCP_STATUS,.mode=NETD_DISABLED};
}
netd_decision netd_clock(netd_state *state,el_u64 now,int limited,el_u64 deadline){
    if(state->have_tick&&now<state->tick)return abort_with(state,NETD_TICK_REVERSED,1);
    state->have_tick=1;state->tick=now;
    if(limited&&now>=deadline){state->mode=NETD_STOPPED;return NETD_FINISH;}
    return NETD_CONTINUE;
}
netd_decision netd_observe(netd_state *state,el_i64 result,const el_dhcp_status *snapshot){
    if(result==-EL_INTR)return abort_with(state,NETD_INTERRUPTED,130);
    if(result==-EL_AGAIN){state->mode=NETD_BUDGET_WAIT;return NETD_CONTINUE;}
    if(result==-EL_BUSY&&state->action==EL_DHCP_START){
        state->action=EL_DHCP_STATUS;state->mode=NETD_START_RACE;return NETD_CONTINUE;
    }
    if(result)return abort_with(state,NETD_CONTROL_ERROR,1);
    el_u64 now=el_dhcp_word(snapshot->bytes,24);
    if(state->have_service&&now<state->service_ms)return abort_with(state,NETD_SERVICE_REVERSED,1);
    state->have_service=1;state->service_ms=now;
    if(!el_dhcp_word(snapshot->bytes,32)){
        state->action=EL_DHCP_START;state->mode=NETD_DISABLED;return NETD_CONTINUE;
    }
    unsigned failure=(unsigned)el_dhcp_word(snapshot->bytes,80);
    if(failure){
        netd_mode mode=failure==1?NETD_ATTEMPTS_EXHAUSTED:failure==2?NETD_IDENTITY_EXHAUSTED:NETD_SERVICE_CLOCK_EXHAUSTED;
        return abort_with(state,mode,75);
    }
    if(el_dhcp_word(snapshot->bytes,88)==8){
        state->mode=NETD_LINK_DOWN;state->action=EL_DHCP_POLL;return NETD_CONTINUE;
    }
    state->mode=(netd_mode)el_dhcp_word(snapshot->bytes,40);
    /* Bound is an ongoing lease: only Poll can drive its future T1/T2. */
    state->action=EL_DHCP_POLL;
    return NETD_CONTINUE;
}
netd_decision netd_wake(netd_state *state,int limited,el_u64 deadline,el_u64 *wake){
    if(state->tick==~(el_u64)0)return abort_with(state,NETD_TICK_EXHAUSTED,1);
    /* One original tick bounds backoff without converting service milliseconds. */
    *wake=state->tick+1;
    if(limited&&*wake>deadline)*wake=deadline;
    return NETD_CONTINUE;
}
netd_decision netd_slept(netd_state *state,el_i64 result,el_u64 now,el_u64 wake,int limited,el_u64 deadline){
    netd_decision decision=netd_clock(state,now,limited,deadline);
    if(decision!=NETD_CONTINUE)return decision;
    if(result==-EL_INTR)return abort_with(state,NETD_INTERRUPTED,130);
    if(result)return abort_with(state,NETD_SLEEP_ERROR,1);
    if(now<wake)return abort_with(state,NETD_SLEEP_STALLED,1);
    return NETD_CONTINUE;
}
const char *netd_mode_name(netd_mode mode){
    static const char *names[]={
        "disabled","selecting","requesting","probing","bound","renewing","rebinding","declining","backoff","apply-blocked",
        "attempts-exhausted","identity-exhausted","service-clock-exhausted","budget-wait","start-race","control-error","interrupted",
        "tick-reversed","service-reversed","tick-exhausted","sleep-stalled","sleep-error","stopped","link-down",
        "manual-applied","manual-retiring-apply","manual-retiring-clear"
    };
    return names[(unsigned)mode];
}
