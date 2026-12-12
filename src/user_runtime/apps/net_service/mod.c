#include "service.h"
#include "../../../service_manager/abi.h"
#include "persist.h"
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
static int drive(el_u64 output,el_u64 errors,int limited,el_u64 deadline,int have_start,el_u64 start,el_u64 generation){
    netd_state state;netd_init(&state);el_dhcp_status snapshot;
    netd_saved saved={0};unsigned persistent=generation!=0;
    if(have_start){state.have_tick=1;state.tick=start;}
    int have_origin=have_start;
    unsigned reported=0;netd_mode last_mode=NETD_DISABLED;el_u64 xid=0,last_xid=0,obtained=0,last_obtained=0,loss=0,last_loss=0;
    for(;;){
        el_u64 now=el_ticks();if(!have_origin){start=now;have_origin=1;}
        netd_decision decision=netd_clock(&state,now,limited,deadline);
        if(decision!=NETD_CONTINUE)break;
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
