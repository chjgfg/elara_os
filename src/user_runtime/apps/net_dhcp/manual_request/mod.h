#ifndef ELARA_NETCFG_MANUAL_REQUEST_H
#define ELARA_NETCFG_MANUAL_REQUEST_H
#include "../../../sdk/net/manual_config/request/io/mod.h"
/* Included after the common complete parser and bounded line formatter.
 * Ordinary CLI authority is the protected file write, never op15. */
static int manual_request_failure(el_i64 error){
    emit(error_output,"netcfg: manual desired not confirmed; may already be visible; error=");
    number(error_output,0-(el_u64)error);emit(error_output,"\n");
    return error==-EL_INTR?130:78;
}
static int manual_request_command(el_u64 argc,char **argv){
    el_manual_config config;el_manual_request request;
    if(argc==3&&el_equal(argv[2],"status")){
        el_manual_file_result file=el_manual_request_read(&request);
        if(file.kind==EL_MANUAL_FILE_MISSING)return emit(output,"manual desired missing (live state not queried)\n")?0:23;
        if(file.kind==EL_MANUAL_FILE_CORRUPT)return emit(error_output,"netcfg: manual desired corrupt (live state not queried)\n")?65:23;
        if(file.kind==EL_MANUAL_FILE_WAIT)return 75;
        if(file.kind==EL_MANUAL_FILE_ERROR)return manual_request_failure(file.error);
        el_manual_request_kind kind=el_manual_request_decode(request.bytes,EL_MANUAL_REQUEST_BYTES,&config);
        if(!emit(output,kind==EL_MANUAL_REQUEST_CLEAR?"manual desired clear (not an acknowledgement of DHCP)\n":"manual desired apply (not an acknowledgement of Applied)\n"))return 23;
        return kind==EL_MANUAL_REQUEST_CLEAR?0:manual_lines(config.bytes,"    desired ","    desired-")?0:23;
    }
    el_manual_request_kind kind;
    if(argc==3&&el_equal(argv[2],"clear"))kind=EL_MANUAL_REQUEST_CLEAR;
    else if(argc>=4&&el_equal(argv[2],"apply")&&manual_parse(argc,argv,&config))kind=EL_MANUAL_REQUEST_APPLY;
    else{emit(error_output,"usage: netcfg manual status|clear|apply ADDRESS/PREFIX [dns=IP|-] [dns2=IP|-] [route=SLOT,NET/PREFIX,VIA|-,METRIC]...\n");return 2;}
    el_manual_writer writer;
    if(!el_manual_request_encode(&request,kind,kind==EL_MANUAL_REQUEST_APPLY?&config:0)||!el_manual_writer_init(&writer,&request))return 2;
    el_u64 previous=el_ticks();
    if(previous>~(el_u64)0-6000)return manual_request_failure(-EL_INVALID);
    const el_u64 deadline=previous+6000;
    for(;;){
        el_u64 now=el_ticks();
        if(now<previous||now>=deadline)return manual_request_failure(-EL_STALE);previous=now;
        el_manual_store_kind stored=el_manual_writer_step(&writer);
        now=el_ticks();
        if(now<previous||now>=deadline)return manual_request_failure(-EL_STALE);previous=now;
        if(stored==EL_MANUAL_STORE_ERROR)return manual_request_failure(writer.error);
        if(stored==EL_MANUAL_STORE_SAVED)return emit(output,"netcfg: manual desired saved (not Applied; netd reconciliation pending)\n")?0:23;
        el_u64 wake=deadline-now>10?now+10:deadline;
        el_i64 slept=el_sleep_until(wake);
        if(slept)return manual_request_failure(slept);
        now=el_ticks();
        if(now<=previous||now<wake||now>=deadline)return manual_request_failure(-EL_STALE);previous=now;
    }
}
#endif
