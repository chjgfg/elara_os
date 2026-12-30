#include "mod.h"
#include "../../../sdk/net/manual_config/request/io/mod.h"
#include "../../../sdk/net/manual_config/request/reconcile/mod.h"
/* The common observer requires service.h and the original Manager ABI first. */
#include "../../../../service_manager/abi.h"
#include "../manual_config/mod.h"
static netd_apply_decision apply_fail(netd_state *state,el_i64 error){
    state->mode=error==-EL_INTR?NETD_INTERRUPTED:NETD_CONTROL_ERROR;
    state->exit_code=error==-EL_INTR?130:78;return NETD_APPLY_FATAL;
}
netd_apply_decision netd_manual_apply_step(netd_state *state,int limited,el_u64 deadline){
    el_manual_status observed;
    el_i64 code=el_manual_control(EL_MANUAL_READ,0,&observed);
    if(netd_clock(state,el_ticks(),limited,deadline)!=NETD_CONTINUE)return NETD_APPLY_FINISH;
    netd_manual_decision ownership=netd_manual_observe(state,code,&observed);
    if(ownership==NETD_MANUAL_FATAL)return NETD_APPLY_FATAL;
    if(ownership==NETD_MANUAL_WAIT)return NETD_APPLY_WAIT;
    el_manual_request request;
    el_manual_file_result file=el_manual_request_read(&request);
    if(netd_clock(state,el_ticks(),limited,deadline)!=NETD_CONTINUE)return NETD_APPLY_FINISH;
    if(file.kind==EL_MANUAL_FILE_ERROR)return apply_fail(state,file.error);
    if(file.kind==EL_MANUAL_FILE_WAIT){state->mode=NETD_BUDGET_WAIT;return NETD_APPLY_WAIT;}
    /* Missing/damaged desired bytes never implicitly clear a live manual
     * configuration or complete an unrecorded pending transaction. */
    if(file.kind!=EL_MANUAL_FILE_READY)return ownership==NETD_MANUAL_DHCP?NETD_APPLY_DHCP:NETD_APPLY_HOLD;
    el_manual_config config;
    el_manual_request_kind kind=el_manual_request_decode(request.bytes,192,&config);
    unsigned inactive_clear=kind==EL_MANUAL_REQUEST_CLEAR&&!el_manual_word(observed.bytes,32);
    el_manual_status reply;
    el_manual_reconcile_result result=el_manual_request_reconcile(&request,&observed,&reply);
    if(netd_clock(state,el_ticks(),limited,deadline)!=NETD_CONTINUE)return NETD_APPLY_FINISH;
    /* EINVAL may be a malformed success reply, not just topology rejection.
     * Fail closed into the existing bounded supervisor. Never run DHCP using
     * pre-mutation state or retry an invalid record in an unbounded tick loop. */
    if(result.kind==EL_MANUAL_RECONCILE_ERROR||result.kind==EL_MANUAL_RECONCILE_REJECTED)return apply_fail(state,result.error);
    if(result.kind==EL_MANUAL_RECONCILE_WAIT){state->mode=NETD_BUDGET_WAIT;return NETD_APPLY_WAIT;}
    state->service_ms=el_manual_word(reply.bytes,24);state->have_service=1;
    /* An idempotent inactive Clear must not overwrite the original DHCP
     * machine's queued Start/Poll on every tick. Mutations retire that action. */
    if(!inactive_clear)state->action=EL_DHCP_STATUS;
    el_u64 live=el_manual_word(reply.bytes,32);
    state->mode=live==1?NETD_MANUAL_APPLIED:live==2?NETD_MANUAL_RETIRING_APPLY:live==3?NETD_MANUAL_RETIRING_CLEAR:NETD_DISABLED;
    /* Even a successfully completed Clear gets a fresh Read/file next tick.
     * A superseded transaction never acknowledges the newer desired record. */
    return result.kind==EL_MANUAL_RECONCILE_DHCP&&inactive_clear?NETD_APPLY_DHCP:NETD_APPLY_HOLD;
}
