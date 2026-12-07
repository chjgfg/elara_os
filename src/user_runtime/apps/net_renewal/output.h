/* Actual raw ABI: positive partial writes commit only that prefix. */
typedef enum { RENEWAL_OUTPUT_OK, RENEWAL_OUTPUT_CLOCK, RENEWAL_OUTPUT_DEADLINE,
               RENEWAL_OUTPUT_WRITE, RENEWAL_OUTPUT_SLEEP } renewal_output_result;
typedef struct { el_u64 deadline,last,again,partial; el_i64 result; } renewal_output;
static renewal_output_result renewal_emit(renewal_output *state,el_u64 fd,const char *data,el_u64 size){
    el_u64 done=0;
    while(done<size){
        el_u64 now=el_ticks();
        if(now<state->last)return RENEWAL_OUTPUT_CLOCK;state->last=now;
        if(now>=state->deadline)return RENEWAL_OUTPUT_DEADLINE;
        el_u64 count=size-done;if(count>256)count=256;
        el_i64 actual=el_write(fd,data+done,count);state->result=actual;
        now=el_ticks();
        if(now<state->last)return RENEWAL_OUTPUT_CLOCK;state->last=now;
        if(now>=state->deadline)return RENEWAL_OUTPUT_DEADLINE;
        if(actual>0){
            if((el_u64)actual>count)return RENEWAL_OUTPUT_WRITE;
            if((el_u64)actual<count)state->partial++;
            done+=(el_u64)actual;continue;
        }
        if(actual!=-EL_AGAIN)return RENEWAL_OUTPUT_WRITE;
        state->again++;now=el_ticks();
        if(now<state->last)return RENEWAL_OUTPUT_CLOCK;state->last=now;
        if(now>=state->deadline)return RENEWAL_OUTPUT_DEADLINE;
        el_u64 wake=now+1;
        if(el_sleep_until(wake))return RENEWAL_OUTPUT_SLEEP;
        now=el_ticks();
        if(now<wake)return RENEWAL_OUTPUT_SLEEP;
        if(now<state->last)return RENEWAL_OUTPUT_CLOCK;state->last=now;
    }
    return RENEWAL_OUTPUT_OK;
}
