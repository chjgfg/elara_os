/* Appended after the complete file-I/O fixture, which is re-run first. */
static unsigned reconcile_checks,reconcile_calls,expected_action,reply_pending,bad_reply;
static el_i64 control_error;
static el_manual_config expected_config;
#define RECONCILE_CHECK(x,s) do{reconcile_checks++;if(!(x)){fprintf(stderr,"MANUAL_RECONCILE_NATIVE_FAIL %s\n",s);return 1;}}while(0)
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n!=49)return file_contract_call(n,a,b,c);
    const el_u64 *r=(const el_u64 *)b;reconcile_calls++;
    check(a==15&&c==64&&r[0]==1&&r[1]==expected_action&&r[3]==256&&!r[6]&&!r[7],"reconciliation makes only one expected original op15 mutation");
    if(expected_action==EL_MANUAL_APPLY)
        check(r[4]&&r[5]==160&&!memcmp((const void *)r[4],&expected_config,160),"pending original payload wins over superseding desired bytes");
    else check(!r[4]&&!r[5],"pending Clear has no stray config payload");
    if(control_error)return control_error;
    unsigned char *out=(unsigned char *)r[2];memset(out,0,256);
    manual_put(out,0,1);manual_put(out,8,256);manual_put(out,16,bad_reply==1?2:1);
    manual_put(out,24,bad_reply==2?999:1100);manual_put(out,48,bad_reply==3?9:11);
    manual_put(out,32,expected_action==EL_MANUAL_APPLY?(reply_pending?2:1):(reply_pending?3:0));
    manual_put(out,40,reply_pending?2:1);
    if(expected_action==EL_MANUAL_APPLY)memcpy(out+96,&expected_config,160);
    if(bad_reply==4)out[56]=1;
    return 256;
}
static el_manual_status observation(unsigned state,const el_manual_config *config){
    el_manual_status status={{0}};
    manual_put(status.bytes,0,1);manual_put(status.bytes,8,256);manual_put(status.bytes,16,1);
    manual_put(status.bytes,24,1000);manual_put(status.bytes,32,state);manual_put(status.bytes,48,10);
    if(state==1||state==2)memcpy(status.bytes+96,config,160);return status;
}
static void reconcile_reset(void){
    reconcile_calls=reply_pending=bad_reply=0;control_error=0;expected_action=EL_MANUAL_APPLY;
}
int main(void){
    if(io_contract_main())return 1;
    el_manual_request apply=record(EL_MANUAL_REQUEST_APPLY),clear=record(EL_MANUAL_REQUEST_CLEAR);
    el_manual_config original,different;
    RECONCILE_CHECK(el_manual_request_decode(apply.bytes,192,&original)==EL_MANUAL_REQUEST_APPLY,"original request decodes");
    different=original;different.bytes[19]=43;
    el_manual_request replacement;RECONCILE_CHECK(el_manual_request_encode(&replacement,EL_MANUAL_REQUEST_APPLY,&different),"replacement request encodes");
    for(unsigned state=0;state<4;state++)for(unsigned action=1;action<=2;action++)
    for(unsigned changed=0;changed<=1;changed++)for(unsigned pending=0;pending<=1;pending++){
        reconcile_reset();reply_pending=pending;
        el_manual_status observed=observation(state,&original),reply;memset(&reply,0x71,sizeof(reply));
        const el_manual_request *desired=action==2?&clear:changed?&replacement:&apply;
        unsigned same=action==2?(state==0||state==3):((state==1||state==2)&&!changed);
        expected_action=state>=2?(state==2?EL_MANUAL_APPLY:EL_MANUAL_CLEAR):action==1?EL_MANUAL_APPLY:EL_MANUAL_CLEAR;
        expected_config=state==2?original:changed?different:original;
        el_manual_reconcile_result result=el_manual_request_reconcile(desired,&observed,&reply);
        if(same&&state<2){
            RECONCILE_CHECK(!reconcile_calls&&!result.error&&result.kind==(state?EL_MANUAL_RECONCILE_APPLIED:EL_MANUAL_RECONCILE_DHCP)
                &&!memcmp(&reply,&observed,256),"identical live configuration never repeats Apply or Clear");
        }else{
            RECONCILE_CHECK(reconcile_calls==1&&!result.error,"each reconciliation step is exactly one bounded control");
            if(state>=2&&!same){
                RECONCILE_CHECK(result.kind==EL_MANUAL_RECONCILE_SUPERSEDED,"superseded retirement never acknowledges the new desired configuration");
            }else if(pending){
                RECONCILE_CHECK(result.kind==EL_MANUAL_RECONCILE_RETIRING,"pending TCP retirement is never Applied or DHCP");
            }else{
                RECONCILE_CHECK(result.kind==(action==1?EL_MANUAL_RECONCILE_APPLIED:EL_MANUAL_RECONCILE_DHCP),"only completed matching control acknowledges live desired state");
            }
        }
    }
    const el_i64 errors[]={-EL_AGAIN,-EL_INVALID,-EL_BUSY,-EL_INTR,-13,-EL_STALE};
    for(unsigned i=0;i<sizeof(errors)/sizeof(errors[0]);i++){
        reconcile_reset();control_error=errors[i];expected_config=original;
        el_manual_status observed=observation(0,&original),reply,before;memset(&reply,0x71,sizeof(reply));before=reply;
        el_manual_reconcile_result result=el_manual_request_reconcile(&apply,&observed,&reply);
        RECONCILE_CHECK(result.kind==(i==0?EL_MANUAL_RECONCILE_WAIT:i<3?EL_MANUAL_RECONCILE_REJECTED:EL_MANUAL_RECONCILE_ERROR)
            &&result.error==errors[i]&&reconcile_calls==1&&!memcmp(&reply,&before,256),"control Wait rejection and fatal errors stay typed without output or DHCP fallback");
    }
    for(unsigned bad=1;bad<=4;bad++){
        reconcile_reset();bad_reply=bad;expected_config=original;
        el_manual_status observed=observation(0,&original),reply,before;memset(&reply,0x71,sizeof(reply));before=reply;
        el_manual_reconcile_result result=el_manual_request_reconcile(&apply,&observed,&reply);
        RECONCILE_CHECK(result.kind==(bad==4?EL_MANUAL_RECONCILE_REJECTED:EL_MANUAL_RECONCILE_ERROR)
            &&result.error==(bad==4?-EL_INVALID:-EL_STALE)&&!memcmp(&reply,&before,256),"reply identity time and generation cannot reverse or publish malformed output");
    }
    for(unsigned bad=0;bad<5;bad++){
        reconcile_reset();el_manual_request request=apply;el_manual_status observed=observation(0,&original),reply,before;
        memset(&reply,0x71,sizeof(reply));before=reply;
        if(bad==0)request.bytes[0]^=1;if(bad==1)observed.bytes[56]=1;if(bad==2)manual_put(observed.bytes,40,1);
        el_manual_reconcile_result result=el_manual_request_reconcile(bad==3?0:&request,bad==4?0:&observed,&reply);
        RECONCILE_CHECK(result.kind==EL_MANUAL_RECONCILE_ERROR&&result.error==-EL_INVALID&&!reconcile_calls
            &&!memcmp(&reply,&before,256),"invalid records or non-Read observations fail before mutation");
    }
    reconcile_reset();expected_config=original;el_manual_status alias=observation(0,&original);
    RECONCILE_CHECK(el_manual_request_reconcile(&apply,&alias,&alias).kind==EL_MANUAL_RECONCILE_APPLIED
        &&el_manual_word(alias.bytes,32)==1&&!memcmp(alias.bytes+96,&original,160),"successful output may alias original observation");
    unsigned calls=reconcile_calls;
    RECONCILE_CHECK(el_manual_request_reconcile(&clear,&alias,0).kind==EL_MANUAL_RECONCILE_ERROR&&reconcile_calls==calls,"null output rejects before mutation");
    printf("MANUAL_RECONCILE_NATIVE_OK checks=%u io_checks=%u ring3=false\n",reconcile_checks,checks);return 0;
}
