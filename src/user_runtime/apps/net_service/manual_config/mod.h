#ifndef ELARA_NETD_MANUAL_CONFIG_H
#define ELARA_NETD_MANUAL_CONFIG_H
#include "../../../sdk/net/manual_config/manual_config.h"
/* No Option-style fallback: budget wait, configuration ownership and errors
 * are distinct. This observer never retries an Apply or invents a lease. */
typedef enum {
    NETD_MANUAL_DHCP, NETD_MANUAL_HOLD, NETD_MANUAL_WAIT, NETD_MANUAL_FATAL
} netd_manual_decision;
static netd_manual_decision netd_manual_observe(netd_state *state,el_i64 code,const el_manual_status *status){
    if(code==-EL_AGAIN){state->mode=NETD_BUDGET_WAIT;return NETD_MANUAL_WAIT;}
    if(code){
        state->mode=code==-EL_INTR?NETD_INTERRUPTED:NETD_CONTROL_ERROR;
        state->exit_code=code==-EL_INTR?130:78;return NETD_MANUAL_FATAL;
    }
    if(!el_manual_status_valid(status)||el_manual_word(status->bytes,40)!=0){
        state->mode=NETD_CONTROL_ERROR;state->exit_code=78;return NETD_MANUAL_FATAL;
    }
    el_u64 now=el_manual_word(status->bytes,24);
    if(state->have_service&&now<state->service_ms){
        state->mode=NETD_SERVICE_REVERSED;state->exit_code=1;return NETD_MANUAL_FATAL;
    }
    state->have_service=1;state->service_ms=now;
    el_u64 manual=el_manual_word(status->bytes,32);
    if(!manual)return NETD_MANUAL_DHCP;
    state->mode=manual==1?NETD_MANUAL_APPLIED:manual==2?NETD_MANUAL_RETIRING_APPLY:NETD_MANUAL_RETIRING_CLEAR;
    state->action=EL_DHCP_STATUS;
    return NETD_MANUAL_HOLD;
}
#ifndef EL_NETD_MANUAL_APPLY
static int netd_manual_ready(el_u64 *generation){
    if(*generation){if(sm_call(7,*generation,0)!=3)return 77;*generation=0;}
    return 0;
}
#endif
#endif
