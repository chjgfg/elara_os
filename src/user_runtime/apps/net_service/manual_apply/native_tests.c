/* Actual daemon/helper/SDK/codec; raw file/network/clock syscalls modeled. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,reads,mutations,dhcp_calls,starts,notifications,sleeps,file_opens,file_reads,file_closes;
static unsigned live_fd,desired_present,manual_state,retire_left,policy_calls,file_corrupt,late_stage,notify_bad;
static el_u64 ticks,service_ms,generation,last_mutation_read;
static el_i64 read_error,file_error,mutate_error;
static el_manual_config current,desired_config,original;
static el_manual_request disk;
static void check(int yes,const char *why){checks++;if(!yes){fprintf(stderr,"NETD_MANUAL_APPLY_NATIVE_FAIL %s\n",why);exit(1);}}
static void put(unsigned char *b,unsigned at,el_u64 v){for(unsigned i=0;i<8;i++)b[at+i]=(unsigned char)(v>>(i*8));}
static void reset(unsigned state,el_manual_request_kind kind){
    reads=mutations=dhcp_calls=starts=notifications=sleeps=file_opens=file_reads=file_closes=0;
    live_fd=retire_left=policy_calls=file_corrupt=late_stage=notify_bad=0;ticks=0;service_ms=1000;generation=10;
    read_error=file_error=mutate_error=0;last_mutation_read=0;manual_state=state;desired_present=kind!=EL_MANUAL_REQUEST_INVALID;
    const unsigned char ip[]={10,0,2,42},dns[]={10,0,2,3};
    check(el_manual_config_init(&current,ip,24)&&el_manual_config_dns(&current,1,dns),"manual fixture configuration valid");
    original=desired_config=current;
    if(kind)check(el_manual_request_encode(&disk,kind,kind==EL_MANUAL_REQUEST_APPLY?&desired_config:0),"full desired fixture record");
}
el_i64 el_open(const char *path,el_u64 n,el_u64 flags){
    if(n==17&&el_equal(path,"/data/netd.manual")){
        file_opens++;check(flags==(EL_READ|EL_CLOEXEC)&&!live_fd,"daemon opens protected desired file read-only without leak");
        if(file_error)return file_error;if(!desired_present)return -2;live_fd=1;return 97;
    }
    check((n==16&&el_equal(path,"/data/netd.lease"))||(n==17&&el_equal(path,"/data/netd.policy")),"only original other persistence paths");
    check(flags==EL_READ,"fixture never acquires lease or policy write authority");return -2;
}
static void manual_reply(unsigned char *out,unsigned progress){
    memset(out,0,256);put(out,0,1);put(out,8,256);put(out,16,1);put(out,24,service_ms+ticks*10);
    put(out,32,manual_state);put(out,40,progress);put(out,48,generation);
    if(manual_state==1||manual_state==2)memcpy(out+96,&current,160);
}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==4){check(!a&&!b&&!c,"original tick shape");return (el_i64)ticks;}
    if(n==26){check(!b&&!c&&a==ticks+1,"one original tick wait");ticks=a;sleeps++;return 0;}
    if(n==63){
        check(!c,"service reserved field");if(a==8){check(!b,"original Manager generation lookup");return 123;}
        check(a==7&&b==123,"original precise Manager Ready identity");notifications++;return notify_bad?-13:3;
    }
    if(a==97&&(n==13||n==0||n==8)){
        check(live_fd,"desired file operations use live original descriptor");
        if(n==13){check(!b&&!c,"file length shape");return file_corrupt==2?193:192;}
        if(n==8){file_closes++;live_fd=0;check(!b&&!c,"file close shape");return 0;}
        check(c==192,"complete desired record read");file_reads++;memcpy((void *)b,&disk,192);
        if(file_corrupt==1)((unsigned char *)b)[191]^=1;
        if(late_stage==2)ticks=6;
        return 192;
    }
    if(n==49&&a==15){
        const el_u64 *r=(const el_u64 *)b;
        check(c==64&&r[0]==1&&r[1]<=2&&r[3]==256&&!r[6]&&!r[7],"exact original manual ABI without user clock or interface");
        if(!r[1]){
            reads++;check(!r[4]&&!r[5],"Read contains no mutation payload");
            if(read_error)return read_error;if(ticks>=6)return -EL_INTR;
            manual_reply((unsigned char *)r[2],0);if(late_stage==1)ticks=6;return 256;
        }
        mutations++;last_mutation_read=reads;
        if(r[1]==EL_MANUAL_APPLY){
            check(r[4]&&r[5]==160,"Apply exact original payload");
            if(manual_state==2)check(!memcmp((const void *)r[4],&current,160),"superseded pending Apply completes original not replacement payload");
        }else check(!r[4]&&!r[5],"Clear has no payload");
        if(mutate_error)return mutate_error;
        if(r[1]==EL_MANUAL_APPLY)memcpy(&current,(const void *)r[4],160);
        manual_state=r[1]==EL_MANUAL_APPLY?(retire_left?2:1):(retire_left?3:0);
        if(retire_left)retire_left--;generation++;
        manual_reply((unsigned char *)r[2],manual_state>=2?2:1);
        if(late_stage==3)ticks=6;return 256;
    }
    if(n==49&&a==14){
        const el_u64 *r=(const el_u64 *)b;policy_calls++;
        check(c==64&&r[0]==1&&r[1]==1&&r[3]==256,"original policy authority before Start");
        unsigned char *out=(unsigned char *)r[2];memset(out,0,256);
        put(out,0,1);put(out,8,256);put(out,16,1);put(out,24,service_ms+ticks*10);
        put(out,40,4000);put(out,48,4);put(out,56,1000);put(out,64,10000);put(out,72,100);return 256;
    }
    check(n==49&&a==8&&c==64,"no unexpected write query network or Runtime syscall");
    dhcp_calls++;const el_u64 *r=(const el_u64 *)b;
    check(!manual_state&&(!desired_present||file_corrupt||el_manual_word(disk.bytes,16)==EL_MANUAL_REQUEST_CLEAR),"manual ownership and desired Apply suppress all DHCP calls");
    check(!last_mutation_read||reads>last_mutation_read,"Clear completion requires fresh Read before any DHCP call");
    check(r[0]==1&&r[1]<=3&&r[1]!=EL_DHCP_STOP&&r[3]==256&&!r[4]&&!r[5]&&!r[6]&&!r[7],"unchanged DHCP ABI no Stop or cached preference");
    if(r[1]==EL_DHCP_START)starts++;
    unsigned char *out=(unsigned char *)r[2];memset(out,0,256);
    put(out,0,1);put(out,8,256);put(out,16,1);put(out,24,service_ms+ticks*10);
    if(starts){put(out,32,1);put(out,40,1);put(out,48,42);put(out,56,1);put(out,64,service_ms+1000);}
    return 256;
}
static int supervised(void){char *argv[]={"netd","--supervised"};return el_main(2,argv,0);}
int main(void){
    reset(0,EL_MANUAL_REQUEST_APPLY);
    check(supervised()==130&&mutations==1&&reads==7&&file_reads==6&&!dhcp_calls&&notifications==1&&sleeps==6&&!live_fd,
        "desired Apply is reconciled once by real daemon before all DHCP actions");
    reset(1,EL_MANUAL_REQUEST_APPLY);
    check(supervised()==130&&!mutations&&!dhcp_calls&&notifications==1,"identical applied desired record does not reapply");
    reset(1,EL_MANUAL_REQUEST_CLEAR);
    check(supervised()==130&&mutations==1&&starts==1&&dhcp_calls==5&&policy_calls==1&&notifications==1&&!live_fd,
        "Clear resumes original persisted DHCP machine only after fresh state");
    reset(2,EL_MANUAL_REQUEST_APPLY);retire_left=1;desired_config.bytes[19]=43;
    check(el_manual_request_encode(&disk,EL_MANUAL_REQUEST_APPLY,&desired_config),"replacement fixture encode");
    check(supervised()==130&&mutations==3&&!dhcp_calls&&notifications==1&&!memcmp(&current,&desired_config,160),
        "original pending retirement completes before newer file applies once");
    reset(3,EL_MANUAL_REQUEST_APPLY);retire_left=1;
    check(supervised()==130&&mutations==3&&!dhcp_calls&&!memcmp(&current,&desired_config,160),"pending Clear completes before superseding Apply without DHCP window");
    for(unsigned state=0;state<4;state++)for(unsigned bad=0;bad<3;bad++){
        reset(state,bad?EL_MANUAL_REQUEST_APPLY:EL_MANUAL_REQUEST_INVALID);file_corrupt=bad;
        check(supervised()==130&&!mutations&&!live_fd&&notifications==1&&((state&&!dhcp_calls)||(!state&&starts==1)),
            "missing or corrupt desired never clears manual state or installs cached payload");
    }
    const el_i64 errors[]={-EL_AGAIN,-EL_INVALID,-EL_BUSY,-13,-EL_INTR};
    for(unsigned i=0;i<5;i++){
        reset(0,EL_MANUAL_REQUEST_APPLY);mutate_error=errors[i];
        if(!i){
            netd_state state;netd_init(&state);
            check(netd_manual_apply_step(&state,1,6)==NETD_APPLY_WAIT&&mutations==1&&!notifications&&!dhcp_calls,
                "mutation Again is explicit Wait not DHCP or Ready");
        }else check(supervised()==(i==4?130:78)&&mutations==1&&!dhcp_calls&&!notifications&&!sleeps,
            "rejected or malformed mutation fails closed under original supervisor");
    }
    for(unsigned i=0;i<3;i++){
        reset(0,EL_MANUAL_REQUEST_APPLY);file_error=i==0?-EL_AGAIN:i==1?-13:-EL_INTR;
        if(!i){netd_state state;netd_init(&state);check(netd_manual_apply_step(&state,1,6)==NETD_APPLY_WAIT&&!mutations&&!dhcp_calls&&!notifications,"desired read Wait cannot fall back or Ready");}
        else check(supervised()==(i==2?130:78)&&!mutations&&!dhcp_calls&&!notifications,"desired file fatal error is not missing or DHCP fallback");
    }
    for(unsigned stage=1;stage<=3;stage++){
        reset(0,EL_MANUAL_REQUEST_APPLY);late_stage=stage;
        check(drive(0,0,1,6,0,0,123)==0&&!dhcp_calls&&!notifications&&!sleeps
            &&mutations==(stage==3?1U:0U),"Read file and mutation each recheck original deadline before Ready or DHCP");
    }
    reset(1,EL_MANUAL_REQUEST_APPLY);notify_bad=1;
    check(supervised()==77&&notifications==1&&!mutations&&!dhcp_calls&&!sleeps,"manual liveness notification denial terminates original process");
    printf("NETD_MANUAL_APPLY_NATIVE_OK checks=%u ring3=false file_boundary=modeled\n",checks);return 0;
}
