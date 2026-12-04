#include "../../sdk/diagnostics/diagnostics.h"

/* Real Ring3 workloads only. No synthetic TaskKey, event, history or I/O total. */
static el_u64 output,error_output;
static int io_failed;
typedef struct {el_u64 ns,slot,generation,pid,tid;} identity;
static identity subject;
static unsigned char subject_wire[256],summary_wire[256];
static const char child_marker[]="admin-target-child-log";
static const char parent_marker[]="admin-target-parent-log";
static int put(const void *p,el_u64 bytes){
    el_u64 done=0;while(done<bytes){el_u64 n=bytes-done;if(n>256)n=256;
        el_i64 k=el_write_wait(output,(const unsigned char *)p+done,n);
        if(k<=0||(el_u64)k>n){io_failed=1;return 0;}done+=(el_u64)k;}return 1;
}
static void say(const char *s){if(!io_failed)put(s,el_strlen(s));}
static void number(el_u64 n){char b[21];unsigned i=21;do{b[--i]=(char)('0'+n%10);n/=10;}while(n);if(!io_failed)put(b+i,21-i);}
static void field(const char *s,el_u64 n){say(s);number(n);say(" ");}
static void hex(const unsigned char *p){static const char digits[]="0123456789abcdef";char text[256];
    for(unsigned block=0;block<2;block++){for(unsigned i=0;i<128;i++){unsigned char c=p[block*128+i];text[i*2]=digits[c>>4];text[i*2+1]=digits[c&15];}if(!io_failed)put(text,256);}}
static int parse(const char *s,el_u64 *n){el_u64 v=0;if(!*s)return 0;while(*s){if(*s<'0'||*s>'9'||v>(~(el_u64)0-(el_u64)(*s-'0'))/10)return 0;v=v*10+(el_u64)(*s++-'0');}*n=v;return 1;}
static int fail(el_u64 stage,el_i64 error){el_u64 saved=output;output=error_output;field("ADMIN_CHECK_FAIL stage=",stage);field("errno=",error<0?0-(el_u64)error:(el_u64)error);say("\n");output=saved;return 1;}
static el_i64 pause_ticks(el_u64 ticks){el_u64 now=el_ticks();if(now>~(el_u64)0-ticks)return -75;return el_sleep_until(now+ticks);}
static el_i64 read_diag(el_u64 op,el_diag_request *r){for(unsigned retry=0;;retry++){el_i64 n=el_diag(op,r);if((n!=-EL_BUSY&&n!=-EL_AGAIN)||retry==64)return n;el_i64 slept=pause_ticks(1);if(slept<0)return slept;}}
static int frame(const unsigned char *b,el_u64 type){return !el_memcmp(b,"ELDS0001",8)&&el_diag_valid(b)&&el_diag_u64(b+8)==type;}
static int same(const unsigned char *b){return el_diag_u64(b+72)==subject.ns&&el_diag_u32(b+80)==subject.slot&&el_diag_u32(b+84)==subject.generation&&el_diag_u64(b+88)==subject.pid&&el_diag_u64(b+96)==subject.tid;}
static el_i64 log_text(const char *text){el_diag_request r;el_u64 n=el_strlen(text);el_diag_init(&r,(void *)text,n);r.words[9]=2;el_i64 result=el_diag(EL_DIAG_LOG,&r);return result==(el_i64)n?0:result<0?result:-5;}
static int snapshot_subject(el_u64 pid){
    unsigned char b[256];el_diag_request r;el_diag_init(&r,b,256);
    if(read_diag(EL_DIAG_SNAPSHOT,&r)!=256||!frame(b,8)||el_diag_u64(b+16)>el_diag_u64(b+120)||el_diag_u64(b+128)!=3||!(el_diag_u64(b+136)&1)||(el_diag_u64(b+136)&~(el_u64)7))return 0;
    el_memcpy(summary_wire,b,256);
    for(el_u64 row=1;row<=64;row++){r.words[3]=row;
        if(read_diag(EL_DIAG_SNAPSHOT,&r)!=256||!el_diag_valid(b)||el_memcmp(b,"ELDS0001",8))return 0;
        if(el_diag_u64(b+8)==10)return 0;
        if(!frame(b,9)||el_diag_u64(b+16)!=row||el_diag_u64(b+168)>el_diag_u64(b+160)||el_diag_u64(b+176)!=3||(el_diag_u64(b+184)&~(el_u64)12))return 0;
        if(el_diag_u64(b+48)==pid){subject=(identity){el_diag_u64(b+24),el_diag_u64(b+32),el_diag_u64(b+40),pid,el_diag_u64(b+56)};
            if(!subject.ns||subject.slot>0xffffffffULL||!subject.generation||subject.generation>0xffffffffULL||!subject.tid||el_diag_u64(b+64)==6)return 0;
            el_memcpy(subject_wire,b,256);return 1;}
    }return 0;
}
static int show(unsigned char b[256],el_u64 session,int active){
    el_diag_request r;el_diag_init(&r,b,256);
    if(read_diag(EL_DIAG_TRACE_SHOW,&r)!=256||!frame(b,5))return 0;
    return el_diag_u64(b+16)==(el_u64)active&&el_diag_u64(b+24)==session&&el_diag_u64(b+120)==1&&
        el_diag_u64(b+128)==subject.ns&&el_diag_u64(b+136)==subject.slot&&el_diag_u64(b+144)==subject.generation&&el_diag_u64(b+152)==subject.pid&&el_diag_u64(b+160)==subject.tid;
}
static int cleanup(el_u64 pid,el_u64 stage,el_i64 error){el_i64 killed=el_kill(pid,EL_SIGKILL),waited=el_wait(pid);field("ADMIN_TARGET_CLEANUP kill=",(el_u64)killed);field("wait=",(el_u64)waited);say("\n");return fail(stage,error);}
static int read_exact(el_u64 handle,void *p,el_u64 size){el_u64 done=0;while(done<size){el_i64 n=el_read_wait(handle,(unsigned char *)p+done,size-done);if(n<=0||(el_u64)n>size-done)return 0;done+=(el_u64)n;}return 1;}
static int write_exact(el_u64 handle,const void *p,el_u64 size){el_u64 done=0;while(done<size){el_i64 n=el_write_wait(handle,(const unsigned char *)p+done,size-done);if(n<=0||(el_u64)n>size-done)return 0;done+=(el_u64)n;}return 1;}
static int trace_check(void){
    unsigned char b[256],active_wire[256],stopped_wire[256];el_diag_request r;
    el_u64 gate[2];el_i64 result=el_pipe(gate);if(result)return fail(1,result);
    el_i64 child=el_fork();if(child<0){el_close(gate[0]);el_close(gate[1]);return fail(2,child);}
    if(!child){
        if(el_close(gate[1]))el_exit(1);unsigned char token=0;
        int ok=read_exact(gate[0],&token,1);el_i64 closed=el_close(gate[0]);
        if(!ok||token!=0xa7||closed||log_text(child_marker))el_exit(1);el_exit(23);
    }
    if(el_close(gate[0])||!snapshot_subject((el_u64)child)){el_close(gate[1]);return cleanup((el_u64)child,3,-5);}
    for(el_u64 cpu=0;cpu<2;cpu++){
        el_diag_init(&r,b,256);r.words[1]=cpu;
        if(read_diag(EL_DIAG_STATUS,&r)!=256||!frame(b,1)){el_close(gate[1]);return cleanup((el_u64)child,4,-5);}
        r.words[2]=el_diag_u64(b+40);
        if(el_diag(EL_DIAG_CLEAR,&r)<=0){el_close(gate[1]);return cleanup((el_u64)child,5,-5);}
    }
    el_u64 response[2];result=el_pipe(response);if(result){el_close(gate[1]);return cleanup((el_u64)child,6,result);}
    el_i64 starter=el_fork();
    if(starter<0){el_close(response[0]);el_close(response[1]);el_close(gate[1]);return cleanup((el_u64)child,7,starter);}
    if(!starter){
        if(el_close(response[0])||el_close(gate[1]))el_exit(1);
        el_diag_init(&r,0,0);r.words[7]=(el_u64)1<<11;
        el_i64 session=el_diag_trace_start_task(&r,subject.ns,(unsigned)subject.slot,(unsigned)subject.generation,subject.pid,subject.tid);
        int ok=write_exact(response[1],&session,sizeof(session));el_i64 closed=el_close(response[1]);el_exit(ok&&!closed&&session>0?0:1);
    }
    el_i64 session=0;int read_ok=el_close(response[1])==0&&read_exact(response[0],&session,sizeof(session));
    el_i64 closed=el_close(response[0]),starter_status=el_wait((el_u64)starter);
    if(!read_ok||closed||starter_status||session<=0){el_close(gate[1]);return cleanup((el_u64)child,8,session<0?session:-5);}
    if(!show(active_wire,(el_u64)session,1)||el_diag_u64(active_wire+40)==(el_u64)starter||el_diag_u64(active_wire+40)==subject.pid){el_close(gate[1]);return cleanup((el_u64)child,9,-5);}
    if(log_text(parent_marker)){el_close(gate[1]);return cleanup((el_u64)child,10,-5);}
    unsigned char token=0xa7;int released=write_exact(gate[1],&token,1);closed=el_close(gate[1]);
    if(!released||closed)return cleanup((el_u64)child,11,-5);
    result=el_wait((el_u64)child);if(result!=23)return fail(12,result<0?result:-5);
    if(!show(stopped_wire,(el_u64)session,0))return fail(13,-5);
    field("ADMIN_TARGET_SUBJECT pid=",subject.pid);field("tid=",subject.tid);say("summary_hex=");hex(summary_wire);say(" subject_hex=");hex(subject_wire);say("\n");
    field("ADMIN_TARGET_CONTROLLER starter=",(el_u64)starter);field("starter_status=",(el_u64)starter_status);field("session=",(el_u64)session);say(" active_hex=");hex(active_wire);say(" stopped_hex=");hex(stopped_wire);say("\n");
    unsigned matched=0;
    for(el_u64 cpu=0;cpu<2;cpu++){
        el_diag_init(&r,b,256);r.words[1]=cpu;r.words[14]=(el_u64)session;
        int ended=0;for(unsigned scan=0;scan<256;scan++){
            if(read_diag(EL_DIAG_TRACE_EXPORT,&r)!=256||!el_diag_valid(b))return fail(14,-5);
            if(!el_memcmp(b,"ELDE",4)){
                if(el_diag_u64(b+32)!=(el_u64)session||!same(b)||el_diag_u16(b+8)!=12||b[11]!=1||el_diag_u32(b+12)!=1||el_diag_u16(b+106)!=sizeof(child_marker)-1||el_memcmp(b+144,child_marker,sizeof(child_marker)-1))return fail(15,-5);
                field("ADMIN_TARGET_EVENT cpu=",cpu);field("session=",(el_u64)session);say("event_hex=");hex(b);say("\n");matched++;
                r.words[2]=el_diag_u64(b+48);r.words[3]=el_diag_u64(b+40)+1;
            }else if(frame(b,1)||frame(b,4)){r.words[2]=el_diag_u64(b+24);r.words[3]=el_diag_u64(b+32);}
            else if(frame(b,3)){ended=1;break;}else return fail(16,-5);
        }if(!ended)return fail(17,-5);
    }
    if(!matched)return fail(18,-5);
    for(el_u64 cpu=0;cpu<2;cpu++){
        el_diag_init(&r,b,256);r.words[1]=cpu;r.words[3]=4;
        if(read_diag(EL_DIAG_STATS,&r)!=256||!frame(b,7)||el_diag_u64(b+16)!=4||el_diag_u64(b+24)!=0x100+cpu||el_diag_u64(b+208)>el_diag_u64(b+216)||el_diag_u64(b+240)>2047)return fail(19,-5);
        field("ADMIN_IRQ cpu=",cpu);say("wire_hex=");hex(b);say("\n");
    }
    field("ADMIN_TARGET_OK session=",(el_u64)session);field("child_status=",23);field("child_events=",matched);say("parent_events=0 starter_exit_preserved_active=1 target_exit_stopped=1\n");return io_failed?1:0;
}
static int valid_bounds(const unsigned char b[256]){
    if(!frame(b,11))return 0;
    el_u64 first=el_diag_u64(b+16),latest=el_diag_u64(b+24),floor=el_diag_u64(b+40),capacity=el_diag_u64(b+32);
    el_u64 retained=latest>=capacity?latest-capacity+1:1;if(retained<floor)retained=floor;
    for(unsigned i=56;i<252;i++)if(b[i])return 0;
    return capacity==128&&latest<=0x7fffffffffffffffULL&&el_diag_u64(b+48)<=0x7fffffffffffffffULL&&floor&&floor<=latest+1&&first==retained;
}
static int bounds(unsigned char b[256]){
    el_diag_request r;el_diag_init(&r,b,256);r.words[3]=EL_DIAG_HISTORY_BOUNDS;
    return read_diag(EL_DIAG_HISTORY,&r)==0&&valid_bounds(b);
}
static void bounds_line(const char *stage,const unsigned char b[256]){say("ADMIN_HISTORY_BOUNDS stage=");say(stage);field(" first=",el_diag_u64(b+16));field("latest=",el_diag_u64(b+24));field("floor=",el_diag_u64(b+40));field("generation=",el_diag_u64(b+48));say("wire_hex=");hex(b);say("\n");}
static int old_stale(el_u64 sequence){unsigned char b[256];el_diag_request r;el_diag_init(&r,b,256);r.words[3]=sequence;return read_diag(EL_DIAG_HISTORY,&r)==-EL_DIAG_STALE;}
/* One budget covers every poll, scan and Busy/Again retry. These limits are
 * separate from the unchanged host watchdog and the explicit initial drain. */
typedef struct {el_u64 deadline,last,calls;} history_budget;
static el_i64 history_clock(history_budget *budget){
    el_i64 pending=el_sigpending();if(pending<0)return pending;
    const el_u64 mask=((el_u64)1<<(EL_SIGHUP-1))|((el_u64)1<<(EL_SIGINT-1))|((el_u64)1<<(EL_SIGQUIT-1))|((el_u64)1<<(EL_SIGTERM-1));
    if((el_u64)pending&mask)return -EL_INTR;
    el_u64 now=el_ticks();if(now<budget->last)return -75;budget->last=now;
    return now>=budget->deadline?-110:0;
}
static el_i64 history_sleep(history_budget *budget){
    el_i64 n=history_clock(budget);if(n<0)return n;
    n=el_sleep_until(budget->last+1);if(n<0)return n;return history_clock(budget);
}
static el_i64 history_call(history_budget *budget,el_diag_request *r){
    for(;;){
        el_i64 n=history_clock(budget);if(n<0)return n;if(!budget->calls)return -7;budget->calls--;
        n=el_diag(EL_DIAG_HISTORY,r);el_i64 clock=history_clock(budget);if(clock<0)return clock;
        if(n!=-EL_BUSY&&n!=-EL_AGAIN)return n;
        n=history_sleep(budget);if(n<0)return n;
    }
}
enum history_scan_result {HISTORY_INVALID=-1,HISTORY_PENDING=0,HISTORY_FOUND=1};
static el_i64 history_record(const char *marker,el_u64 old,el_u64 first,el_u64 latest,history_budget *budget,unsigned char record[256],el_u64 *selected){
    unsigned char b[256];el_diag_request r;el_diag_init(&r,b,256);unsigned found=0;
    for(el_u64 sequence=first;sequence<=latest;sequence++){
        r.words[3]=sequence;el_i64 n=history_call(budget,&r);if(n<0)return n;
        if(n!=(el_i64)sequence||el_memcmp(b,"ELDE",4)||!el_diag_valid(b))return -5;
        if(el_diag_u16(b+8)==12&&el_diag_u16(b+106)==el_strlen(marker)&&!el_memcmp(b+144,marker,el_strlen(marker))){
            if(sequence<=old||b[10]!=2||b[11]!=1||el_diag_u32(b+12)!=1||(el_diag_u32(b+20)&97)!=97||found++)return -5;
            el_memcpy(record,b,256);*selected=sequence;
        }
    }return found?HISTORY_FOUND:HISTORY_PENDING;
}
static el_i64 history_wait(const char *marker,el_u64 old,el_u64 floor,el_u64 generation,unsigned char b[256],unsigned char record[256],el_u64 *selected){
    el_u64 now=el_ticks();if(now>~(el_u64)0-4096)return -75;
    history_budget budget={now+4096,now,4096};el_u64 next=0,previous=0;
    for(;;){
        el_diag_request r;el_diag_init(&r,b,256);r.words[3]=EL_DIAG_HISTORY_BOUNDS;
        el_i64 n=history_call(&budget,&r);if(n<0)return n;if(n||!valid_bounds(b))return -5;
        el_u64 first=el_diag_u64(b+16),latest=el_diag_u64(b+24);
        if(el_diag_u64(b+40)!=floor||el_diag_u64(b+48)!=generation||latest<previous)return -116;
        if(next){if(next<first)return -116;first=next;}
        n=history_record(marker,old,first,latest,&budget,record,selected);if(n!=HISTORY_PENDING)return n;
        next=latest+1;previous=latest;n=history_sleep(&budget);if(n<0)return n;
    }
}
static int history_transfer(const char *marker,el_u64 ticks,int write){
    unsigned char b[256],record[256];
    if(!bounds(b))return fail(40,-5);
    el_u64 old=write?el_diag_u64(b+24):0,floor=el_diag_u64(b+40),generation=el_diag_u64(b+48);
    el_i64 n=write?log_text(marker):0;if(n<0)return fail(41,n);
    n=pause_ticks(ticks);if(n<0)return fail(42,n);
    el_u64 selected=0;n=history_wait(marker,old,floor,generation,b,record,&selected);
    if(n!=HISTORY_FOUND)return fail(43,n);
    field("disk_sequence=",selected);say("hex=");hex(record);say(" kind=12 text=");say(marker);say("\n");
    return io_failed?1:0;
}
static int self_io(unsigned char b[256]){
    el_diag_request r;el_diag_init(&r,b,256);
    if(el_diag_self_io(&r)!=256||!frame(b,EL_DIAG_FRAME_SELF_IO)||!el_diag_u64(b+16)||
       el_diag_u64(b+24)>0xffffffffULL||!el_diag_u64(b+32)||el_diag_u64(b+32)>0xffffffffULL||
       el_diag_u64(b+40)!=el_getpid()||!el_diag_u64(b+48))return 0;
    for(unsigned i=72;i<252;i++)if(b[i])return 0;return 1;
}
static int history_check(const char *mode,const char *marker,el_u64 ticks){
    unsigned char b[256],before[256],after[256],record[256];
    if(!bounds(b))return fail(30,-5);bounds_line(mode,b);
    if(el_equal(mode,"before")){if(!el_diag_u64(b+24))return fail(31,-5);say("ADMIN_HISTORY_BEFORE_OK\n");return io_failed?1:0;}
    el_u64 floor=el_diag_u64(b+40),latest=el_diag_u64(b+24),generation=el_diag_u64(b+48);
    if(floor<=1||!generation||!old_stale(floor-1))return fail(32,-5);
    field("ADMIN_HISTORY_OLD_STALE sequence=",floor-1);say("errno=116\n");
    if(el_equal(mode,"after")){
        if(!self_io(before))return fail(33,-5);
        /* Reuse the CLI's committed floor endpoint. Normal task lifecycle
         * records may have drained between the two independent commands. */
        el_u64 through=floor-1;el_i64 cleared=el_diag_history_clear(generation,through);
        if(!self_io(after))return fail(34,-5);
        el_u64 admitted=el_diag_u64(after+56)-el_diag_u64(before+56),actual=el_diag_u64(after+64)-el_diag_u64(before+64);
        field("ADMIN_CLEAR_CHARGE generation=",(el_u64)cleared);field("through=",through);say("before_hex=");hex(before);say(" after_hex=");hex(after);
        field(" admitted_delta=",admitted);field("actual_delta=",actual);say("status_self=256 clear=512 scope=caller-TaskKey\n");
        if(cleared<=0||(el_u64)cleared!=generation+1||el_memcmp(before+16,after+16,40)||
           el_diag_u64(after+56)<el_diag_u64(before+56)||el_diag_u64(after+64)<el_diag_u64(before+64)||admitted!=768||actual!=768)return fail(35,cleared<0?cleared:-5);
        if(log_text(marker)||pause_ticks(ticks))return fail(36,-5);generation=(el_u64)cleared;
    }
    el_u64 selected=0;el_i64 found=history_wait(marker,floor-1,floor,generation,b,record,&selected);
    if(found!=HISTORY_FOUND)return fail(38,found);
    if(el_equal(mode,"after")){if(el_diag_u64(b+24)<=latest)return fail(37,-5);bounds_line("appended",b);}
    field("ADMIN_HISTORY_EVENT sequence=",selected);say("event_hex=");hex(record);say("\n");
    say("ADMIN_HISTORY_OK stage=");say(mode);field(" floor=",floor);field("generation=",el_diag_u64(b+48));say("\n");return io_failed?1:0;
}
int el_main(el_u64 argc,char **argv,char **env){
    for(el_u64 i=0;env[i];i++){const char *s=env[i];el_u64 *at=0;if(!el_memcmp(s,"ELARA_STDOUT=",13)){at=&output;s+=13;}else if(!el_memcmp(s,"ELARA_STDERR=",13)){at=&error_output;s+=13;}if(at&&!parse(s,at))return 2;}
    if(!error_output)error_output=output;if(!output)return 1;
    if(argc==2&&el_equal(argv[1],"trace"))return trace_check();
    if(argc==2&&el_equal(argv[1],"history-before"))return history_check("before",0,0);
    if(argc==4&&(el_equal(argv[1],"history-write")||el_equal(argv[1],"history-read"))){
        el_u64 ticks=0,size=el_strlen(argv[2]);if(!size||size>64||!parse(argv[3],&ticks)||ticks<1||ticks>4096)return 2;
        for(el_u64 i=0;i<size;i++){char c=argv[2][i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'))return 2;}
        return history_transfer(argv[2],ticks,el_equal(argv[1],"history-write"));
    }
    if((argc==3||argc==4)&&(el_equal(argv[1],"history-after")||el_equal(argv[1],"history-restart"))){
        el_u64 ticks=96;if(!el_strlen(argv[2])||el_strlen(argv[2])>64||(argc==4&&(!parse(argv[3],&ticks)||ticks<1||ticks>4096)))return 2;
        return history_check(el_equal(argv[1],"history-after")?"after":"restart",argv[2],ticks);
    }return 2;
}
