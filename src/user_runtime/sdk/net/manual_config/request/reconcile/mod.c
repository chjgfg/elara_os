#include "mod.h"
static int reconcile_same(const unsigned char *a,const unsigned char *b,unsigned size){
    for(unsigned i=0;i<size;i++)if(a[i]!=b[i])return 0;return 1;
}
static el_manual_reconcile_result reconcile_result(el_manual_reconcile_kind kind,el_i64 error){
    return (el_manual_reconcile_result){kind,error};
}
el_manual_reconcile_result el_manual_request_reconcile(
    const el_manual_request *request,const el_manual_status *observed,el_manual_status *out){
    el_manual_config desired;
    if(!request||!out||!el_manual_status_valid(observed)||el_manual_word(observed->bytes,40))
        return reconcile_result(EL_MANUAL_RECONCILE_ERROR,-EL_INVALID);
    el_manual_request_kind kind=el_manual_request_decode(request->bytes,192,&desired);
    if(!kind)return reconcile_result(EL_MANUAL_RECONCILE_ERROR,-EL_INVALID);
    el_u64 state=el_manual_word(observed->bytes,32);
    int same=(kind==EL_MANUAL_REQUEST_CLEAR&&(state==0||state==3))
        ||(kind==EL_MANUAL_REQUEST_APPLY&&(state==1||state==2)
           &&reconcile_same(desired.bytes,observed->bytes+96,160));
    if(same&&state<2){
        *out=*observed;return reconcile_result(state?EL_MANUAL_RECONCILE_APPLIED:EL_MANUAL_RECONCILE_DHCP,0);
    }
    unsigned action=kind==EL_MANUAL_REQUEST_APPLY?EL_MANUAL_APPLY:EL_MANUAL_CLEAR;
    int superseded=state>=2&&!same;
    if(state>=2){
        action=state==2?EL_MANUAL_APPLY:EL_MANUAL_CLEAR;
        if(state==2)for(unsigned i=0;i<160;i++)desired.bytes[i]=observed->bytes[96+i];
    }
    el_manual_status reply;
    el_i64 error=el_manual_control(action,action==EL_MANUAL_APPLY?&desired:0,&reply);
    if(error==-EL_AGAIN)return reconcile_result(EL_MANUAL_RECONCILE_WAIT,error);
    /* Re-read after a rejection as well: an invalid wire reply and a rejected
     * topology both use EINVAL in the existing SDK. Never reuse stale state
     * to run DHCP after a mutator was attempted. */
    if(error==-EL_INVALID||error==-EL_BUSY)return reconcile_result(EL_MANUAL_RECONCILE_REJECTED,error);
    if(error)return reconcile_result(EL_MANUAL_RECONCILE_ERROR,error);
    if(el_manual_word(reply.bytes,16)!=el_manual_word(observed->bytes,16)
       ||el_manual_word(reply.bytes,24)<el_manual_word(observed->bytes,24)
       ||el_manual_word(reply.bytes,48)<el_manual_word(observed->bytes,48))
        return reconcile_result(EL_MANUAL_RECONCILE_ERROR,-EL_STALE);
    *out=reply;
    if(superseded)return reconcile_result(EL_MANUAL_RECONCILE_SUPERSEDED,0);
    if(el_manual_word(reply.bytes,32)>=2)return reconcile_result(EL_MANUAL_RECONCILE_RETIRING,0);
    return reconcile_result(action==EL_MANUAL_APPLY?EL_MANUAL_RECONCILE_APPLIED:EL_MANUAL_RECONCILE_DHCP,0);
}
