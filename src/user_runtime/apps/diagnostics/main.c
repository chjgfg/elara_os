#include "../../sdk/diagnostics/diagnostics.h"
/* Disk operations return Busy before touching the medium, or Again before I/O
 * admission. Yield through the caller's interruptible Runtime sleep; each
 * bounded retry revalidates authority and pays the original admission cost. */
__attribute__((noinline)) static el_i64 diagnostic_call(el_u64 op,el_diag_request *r){
    for(unsigned retry=0;;retry++){
        el_i64 n=el_diag(op,r);
        if((op!=EL_DIAG_HISTORY&&(op<EL_DIAG_CRASH_LIST||op>EL_DIAG_CRASH_CLEAR))
           ||(n!=-EL_BUSY&&n!=-EL_AGAIN)||retry==64)return n;
        el_u64 now=el_ticks();if(now==~(el_u64)0)return n;
        el_i64 slept=el_sleep_until(now+1);if(slept<0)return slept;
    }
}
#define el_diag diagnostic_call
static el_u64 output,error_output;
static int io_failed;
/* Bound output syscalls as well as bytes: formatting one record must not
 * generate hundreds of separately scheduled writes and rotate its history. */
static unsigned char output_bytes[256];
static el_u64 output_used;
__attribute__((noinline)) static int flush_output(void){
    el_u64 done=0;while(done<output_used){el_i64 k=el_write_wait(output,output_bytes+done,output_used-done);
        if(k<=0||(el_u64)k>output_used-done){output_used=0;io_failed=1;return 0;}done+=(el_u64)k;}output_used=0;return 1;
}
__attribute__((noinline)) static int sayn(const void *s,el_u64 n){
    if(io_failed)return 0;const unsigned char *p=s;
    while(n){el_u64 bytes=sizeof(output_bytes)-output_used;if(bytes>n)bytes=n;
        for(el_u64 i=0;i<bytes;i++)output_bytes[output_used+i]=p[i];
        output_used+=bytes;p+=bytes;n-=bytes;if(output_used==sizeof(output_bytes)&&!flush_output())return 0;}return 1;
}
__attribute__((noinline)) static void say(const char *s){el_u64 n=el_strlen(s);if(sayn(s,n)&&n&&s[n-1]=='\n')flush_output();}
__attribute__((noinline)) static void number(el_u64 n){char b[21];int i=21;do{b[--i]=(char)('0'+n%10);n/=10;}while(n);sayn(b+i,(el_u64)(21-i));}
__attribute__((noinline)) static void field(const char *name,el_u64 n){say(name);number(n);say(" ");}
static int parse(const char *s,el_u64 *n){el_u64 v=0;if(!*s)return 0;while(*s){if(*s<'0'||*s>'9'||v>(~0UL-(el_u64)(*s-'0'))/10)return 0;v=v*10+(el_u64)(*s++-'0');}*n=v;return 1;}
static void hex_record(const unsigned char *bytes){const char digits[]="0123456789abcdef";char text[64];for(int start=0;start<256;start+=32){for(int i=0;i<32;i++){unsigned char b=bytes[start+i];text[2*i]=digits[b>>4];text[2*i+1]=digits[b&15];}sayn(text,sizeof(text));}}
static int fail(el_i64 e){if(!flush_output())return 1;el_u64 saved=output;output=error_output;say("diag error=");if(e<0)e=-e;number((el_u64)e);say("\n");output=saved;return e==13?77:e==EL_INTR?130:1;}
static int help(void){
    say("diag help|--help\n"
        "diag status|stats|snapshot [--cpu N] [--binary]\n"
        "diag log TEXT [--warning]\n"
        "diag history [--sequence N | --tail] [--limit N] [--binary | --hex] [--text TEXT]\n"
        "diag events [filters] [--generation N --sequence N] [--limit N] [--follow] [--binary | --hex]\n"
        "diag trace start [filters] [--every N]\n"
        "diag trace stop [--session N] | show | export [filters] [--session N] [--limit N] [--binary | --hex]\n"
        "diag profile start [--every N] | stop [--session N] | report\n"
        "diag crash list | show | export [--binary] | clear\n"
        "diag clear --cpu N --generation N | freeze|thaw [--cpu N]\n"
        "Filters: --cpu N --kind MASK --event N --module N --severity N --own --from N --to N --domain N.\n"
        "Binary: 256-byte ELDE v1 + CRC32C; crash 4096 bytes.\n"
        "Follow requires --cpu; sleeps in Runtime; Ctrl-C cancels. Trace/profile belong to the authorized parent Shell.\n"
        "Units: source-domain ticks; --every: trace event attempts, profile per-CPU timer IRQs.\n"
        "Exit: 0 success,1 operation/partial-I/O,2 usage,77 denied,130 interrupted.\n");return io_failed?1:0;
}
static void metric(const unsigned char *b){
    static const char *names[]={"runtime","wait","syscall","syscall_error","irq","io_queue","io_complete","page_fault","reclaim","allocation_failure","user_log","drop","sync_io_service"};
    el_u64 index=el_diag_u64(b+16);say("metric=");if(index<13)say(names[index]);
    if(index==2||index==3||index==12){field(" missing=",el_diag_u64(b+232));field("flags=",el_diag_u64(b+240));}
    field(" domain=",el_diag_u64(b+24));field("count=",el_diag_u64(b+32));field("total_ticks=",el_diag_u64(b+40));field("min_ticks=",el_diag_u64(b+48));field("max_ticks=",el_diag_u64(b+56));field("contention=",el_diag_u64(b+64));field("exhausted=",el_diag_u64(b+72));say("buckets=");for(int i=0;i<16;i++){number(el_diag_u64(b+80+i*8));say(i==15?"\n":",");}
}
static void snapshot(const unsigned char *b){
    el_u64 type=el_diag_u64(b+8);
    if(type==8){static const char *names[]={"begin_tick=","processes=","threads=","ready=","running=","waiting=","sleeping=","period_wait=","stopped=","stale=","ipc_streams=","ipc_queued_bytes=","device_inflight=","end_tick="};for(int i=0;i<14;i++)field(names[i],el_diag_u64(b+(i+2)*8));say("\n");}
    else if(type==9){static const char *names[]={"row=","namespace=","slot=","generation=","pid=","tid=","state=","fd=","committed_pages=","resident_pages=","compressed_pages=","swapped_pages=","page_limit=","pending=","retry_tick=","execution_budget=","blocking_budget=","rights=","end_tick="};for(int i=0;i<19;i++)field(names[i],el_diag_u64(b+(i+2)*8));say("\n");}
}
static void status(const unsigned char *b){
    static const char *names[]={"version=","rights=","tick=","cpu=","generation=","earliest=","latest=","capacity=","used=","frozen=",
        "filtered=","sampled=","overwritten=","capacity_loss=","contention=","backend_loss=","encoding_loss=","frozen_loss=","threads=","fd=",
        "free_pages=","resident_pages=","pinned_pages=","spaces=","vmas=","mappings=","io_charged=","io_actual=","static_diagnostic_bytes=","end_tick="};
    for(int i=0;i<30;i++){field(names[i],el_diag_u64(b+(i+1)*8));if(i%5==4)say("\n");}
    say("consistency=Runtime-serialized missing=independent-device-inflight\n");
}
static void event(const unsigned char *b){
    field("kind=",el_diag_u16(b+8));field("id=",el_diag_u32(b+12));field("cpu=",el_diag_u16(b+18));
    field("seq=",el_diag_u64(b+40));field("generation=",el_diag_u64(b+48));field("pid=",el_diag_u64(b+88));
    field("tid=",el_diag_u64(b+96));field("namespace=",el_diag_u64(b+72));field("slot=",el_diag_u32(b+80));
    field("task_generation=",el_diag_u32(b+84));field("tick=",el_diag_u64(b+64));field("domain=",el_diag_u64(b+56));
    field("flags=",el_diag_u32(b+20));field("value0=",el_diag_u64(b+112));say("text=");
    unsigned n=el_diag_u16(b+106);if(n>64)n=64;for(unsigned i=0;i<n;i++){unsigned char c=b[144+i];if(c<32||c==127)c=' ';sayn(&c,1);}say("\n");
}
static int stream(el_u64 op,el_diag_request *r,int binary,int follow,el_u64 limit,int one_cpu){
    unsigned char bytes[256];el_u64 cpus=one_cpu?1:2,initial=r->words[1];
    for(el_u64 c=0;c<cpus;c++){r->words[1]=initial+c;
        for(el_u64 i=0;i<limit;i++){r->words[4]=(el_u64)bytes;r->words[5]=sizeof(bytes);
            el_i64 result=el_diag(follow?EL_DIAG_FOLLOW:op,r);if(result==-EL_INTR)return 130;if(result<0)return fail(result);
            if(result!=256||!el_diag_valid(bytes))return fail(-5);
            if(el_memcmp(bytes,"ELDE",4)==0){
                if(binary==1){if(!sayn(bytes,256))return 1;}else{if(binary==2){say("event_hex=");hex_record(bytes);say(" ");}event(bytes);}
                r->words[2]=el_diag_u64(bytes+48);r->words[3]=el_diag_u64(bytes+40)+1;
            }else if(el_memcmp(bytes,"ELDS0001",8)==0){
                el_u64 kind=el_diag_u64(bytes+8);r->words[2]=el_diag_u64(bytes+24);r->words[3]=el_diag_u64(bytes+32);
                if(kind==3)break;
                if(binary==1){if(!sayn(bytes,256))return 1;}else{field("gap_or_scan=",kind);field("next=",r->words[3]);field("missing=",el_diag_u64(bytes+40));say("\n");}
            }else return fail(-5);
            if(io_failed)return 1;
        }r->words[2]=0;r->words[3]=0;
    }return io_failed?1:0;
}
static int command_main(el_u64 argc,char **argv,char **env){
    for(el_u64 i=0;env[i];i++){const char *s=env[i];el_u64 *at=0;if(el_memcmp(s,"ELARA_STDOUT=",13)==0){at=&output;s+=13;}else if(el_memcmp(s,"ELARA_STDERR=",13)==0){at=&error_output;s+=13;}if(at&&!parse(s,at))return 2;}
    if(!error_output)error_output=output;if(!output)return 1;if(argc<2||el_equal(argv[1],"help")||el_equal(argv[1],"--help"))return help();
    unsigned char bytes[256];el_diag_request r;el_diag_init(&r,bytes,sizeof(bytes));
    el_u64 op=~0UL,position=2,limit=64,text_len=0;int binary=0,follow=0,one_cpu=0,hex=0,tail=0,sequence_set=0;const char *text_filter=0;
    if(el_equal(argv[1],"status"))op=EL_DIAG_STATUS;else if(el_equal(argv[1],"stats"))op=EL_DIAG_STATS;
    else if(el_equal(argv[1],"snapshot"))op=EL_DIAG_SNAPSHOT;else if(el_equal(argv[1],"events"))op=EL_DIAG_EVENTS;else if(el_equal(argv[1],"history"))op=EL_DIAG_HISTORY;
    else if(el_equal(argv[1],"clear"))op=EL_DIAG_CLEAR;else if(el_equal(argv[1],"freeze")){op=EL_DIAG_FREEZE;r.words[6]=1;}
    else if(el_equal(argv[1],"thaw"))op=EL_DIAG_FREEZE;
    else if(el_equal(argv[1],"log")){if(argc<3)return 2;op=EL_DIAG_LOG;r.words[4]=(el_u64)argv[2];r.words[5]=el_strlen(argv[2]);r.words[9]=2;position=3;}
    else if(argc>=3&&el_equal(argv[1],"trace")){position=3;
        if(el_equal(argv[2],"start"))op=EL_DIAG_TRACE_START;else if(el_equal(argv[2],"stop"))op=EL_DIAG_TRACE_STOP;
        else if(el_equal(argv[2],"show"))op=EL_DIAG_TRACE_SHOW;else if(el_equal(argv[2],"export"))op=EL_DIAG_TRACE_EXPORT;}
    else if(argc>=3&&el_equal(argv[1],"profile")){position=3;
        if(el_equal(argv[2],"start"))op=EL_DIAG_PROFILE_START;else if(el_equal(argv[2],"stop"))op=EL_DIAG_PROFILE_STOP;
        else if(el_equal(argv[2],"report"))op=EL_DIAG_PROFILE_REPORT;}
    else if(argc>=3&&el_equal(argv[1],"crash")){position=3;
        if(el_equal(argv[2],"list"))op=EL_DIAG_CRASH_LIST;else if(el_equal(argv[2],"show")||el_equal(argv[2],"export"))op=EL_DIAG_CRASH_READ;else if(el_equal(argv[2],"clear"))op=EL_DIAG_CRASH_CLEAR;}
    if(op==~0UL){help();return 2;}
    for(el_u64 i=position;i<argc;i++){
        if(el_equal(argv[i],"--binary")){binary=1;continue;}if(el_equal(argv[i],"--follow")){follow=1;continue;}
        if(el_equal(argv[i],"--hex")){if(hex)return 2;hex=1;continue;}
        if(el_equal(argv[i],"--tail")){if(tail)return 2;tail=1;continue;}
        if(el_equal(argv[i],"--text")){if(text_filter||i+1>=argc)return 2;text_filter=argv[++i];text_len=el_strlen(text_filter);if(text_len==0||text_len>64)return 2;continue;}
        if(el_equal(argv[i],"--own")){r.words[6]|=2;continue;}if(el_equal(argv[i],"--warning")){r.words[9]=3;continue;}
        if(i+1>=argc)return 2;el_u64 value;if(!parse(argv[i+1],&value))return 2;
        if(el_equal(argv[i],"--cpu")){r.words[1]=value;if(op!=EL_DIAG_FREEZE)r.words[6]|=1;one_cpu=1;}
        else if(el_equal(argv[i],"--generation"))r.words[2]=value;else if(el_equal(argv[i],"--sequence")){r.words[3]=value;sequence_set=1;}
        else if(el_equal(argv[i],"--session"))r.words[14]=value;else if(el_equal(argv[i],"--kind"))r.words[7]=value;
        else if(el_equal(argv[i],"--event"))r.words[15]=value;
        else if(el_equal(argv[i],"--module"))r.words[8]=value;else if(el_equal(argv[i],"--severity"))r.words[9]=value;
        else if(el_equal(argv[i],"--from")){r.words[10]=value;r.words[6]|=4;}else if(el_equal(argv[i],"--to")){r.words[11]=value;r.words[6]|=4;}
        else if(el_equal(argv[i],"--domain"))r.words[12]=value;else if(el_equal(argv[i],"--every"))r.words[13]=value;
        else if(el_equal(argv[i],"--limit")){if(value==0||value>4096)return 2;limit=value;}else return 2;i++;
    }
    if((hex&&(binary||(op!=EL_DIAG_HISTORY&&op!=EL_DIAG_EVENTS&&op!=EL_DIAG_TRACE_EXPORT)))||(text_filter&&op!=EL_DIAG_HISTORY))return 2;
    if(tail&&(op!=EL_DIAG_HISTORY||sequence_set))return 2;
    if(op==EL_DIAG_TRACE_STOP||op==EL_DIAG_PROFILE_STOP||op==EL_DIAG_TRACE_EXPORT){
        if(r.words[14]==0){el_i64 v=el_diag(op==EL_DIAG_PROFILE_STOP?EL_DIAG_PROFILE_REPORT:EL_DIAG_TRACE_SHOW,&r);if(v<0)return fail(v);if(v!=256||!el_diag_valid(bytes))return fail(-5);r.words[14]=el_diag_u64(bytes+24);}}
    if(follow&&!one_cpu)return 2;
    if(op==EL_DIAG_EVENTS||op==EL_DIAG_TRACE_EXPORT)return stream(op,&r,hex?2:binary,follow,limit,one_cpu);
    if(follow)return 2;
    if(op==EL_DIAG_HISTORY){
        el_u64 end=~(el_u64)0;if(tail){
            r.words[3]=EL_DIAG_HISTORY_BOUNDS;el_i64 n=el_diag(op,&r);if(n<0)return fail(n);
            if(n!=0||!el_diag_valid(bytes)||el_memcmp(bytes,"ELDS0001",8)||el_diag_u64(bytes+8)!=11)return fail(-5);
            el_u64 first=el_diag_u64(bytes+16),capacity=el_diag_u64(bytes+32),floor=el_diag_u64(bytes+40),generation=el_diag_u64(bytes+48);end=el_diag_u64(bytes+24);
            el_u64 retained=end>=capacity?end-capacity+1:1;if(floor>retained)retained=floor;
            if(capacity!=128||end>0x7fffffffffffffffUL||!floor||floor>end+1||generation>0x7fffffffffffffffUL||first!=retained)return fail(-5);
            for(unsigned i=56;i<252;i++)if(bytes[i])return fail(-5);
            if(first>end)return 0;r.words[3]=end>=limit?end-limit+1:1;if(r.words[3]<first)r.words[3]=first;
        }
        for(el_u64 i=0;i<limit;i++){if(tail&&r.words[3]>end)break;el_i64 n=el_diag(op,&r);if(n==-2)return io_failed?1:0;if(n<0)return fail(n);if(n==0||!el_diag_valid(bytes)||el_memcmp(bytes,"ELDE",4))return fail(-5);r.words[3]=(el_u64)n+1;if(text_filter&&(el_diag_u16(bytes+106)!=text_len||el_memcmp(bytes+144,text_filter,text_len)))continue;if(binary){if(!sayn(bytes,256))return 1;}else{field("disk_sequence=",(el_u64)n);if(hex){say("hex=");hex_record(bytes);say(" ");}event(bytes);}if(io_failed)return 1;}return io_failed?1:0;
    }
    if(op==EL_DIAG_STATS||op==EL_DIAG_SNAPSHOT){
        el_u64 end=op==EL_DIAG_STATS?13:65;for(el_u64 i=0;i<end;i++){r.words[3]=i;el_i64 n=el_diag(op,&r);if(n<0)return fail(n);if(n!=256||!el_diag_valid(bytes))return fail(-5);if(op==EL_DIAG_SNAPSHOT&&el_diag_u64(bytes+8)==10)break;if(binary){if(!sayn(bytes,256))return 1;}else if(op==EL_DIAG_STATS)metric(bytes);else snapshot(bytes);if(io_failed)return 1;}
        if(!binary)say("consistency=Runtime-serialized-per-record scope=bounded interval=begin-to-end unit=source-domain-ticks\n");return io_failed?1:0;
    }
    if(op==EL_DIAG_CRASH_READ){
        for(el_u64 offset=0;offset<EL_DIAG_CRASH_BYTES;offset+=256){r.words[3]=offset;el_i64 n=el_diag(op,&r);if(n<0)return fail(n);if(n!=256)return fail(-5);
            if(binary){if(!sayn(bytes,256))return 1;}else{field("crash_offset=",offset);say("hex=");hex_record(bytes);say("\n");}if(io_failed)return 1;}return io_failed?1:0;
    }
    el_i64 n=el_diag(op,&r);if(n<0)return fail(n);
    if(op==EL_DIAG_STATUS){if(n!=256||!el_diag_valid(bytes))return fail(-5);if(binary)sayn(bytes,256);else{status(bytes);if(io_failed)return 1;r.words[3]=1;n=el_diag(op,&r);if(n!=256||!el_diag_valid(bytes))return fail(n<0?n:-5);static const char *names[]={"health_queue_depth=","health_lost_per_check=","health_free_pages=","health_stalled_ticks=","health_consecutive=","health_cooldown_ticks=","pmu_supported=","pmu_version=","pmu_counters=","pmu_reason_code="};for(int i=0;i<10;i++)field(names[i],el_diag_u64(bytes+(i+2)*8));say("\n");}}
    else if(op==EL_DIAG_CRASH_LIST){if(n!=256||el_memcmp(bytes,"ELCDIAG1",8))return fail(-5);field("crash_sequence=",el_diag_u64(bytes+16));field("boot=",el_diag_u64(bytes+24));field("state=",el_diag_u64(bytes+32));field("bytes=",el_diag_u64(bytes+48));say("\n");}
    else if(op==EL_DIAG_TRACE_SHOW||op==EL_DIAG_PROFILE_REPORT){if(n!=256||!el_diag_valid(bytes))return fail(-5);if(binary)sayn(bytes,256);else{field("active=",el_diag_u64(bytes+16));field("session=",el_diag_u64(bytes+24));for(int i=4;i<15;i++)field("value=",el_diag_u64(bytes+i*8));say("\n");}
        if(op==EL_DIAG_PROFILE_REPORT&&!binary){static const char *names[]={"pmu_supported=","pmu_version=","pmu_counters=","pmu_reason_code=","pmu_probe_instructions=","pmu_counter_width=","pmu_probe_cpu="};for(int i=0;i<7;i++)field(names[i],el_diag_u64(bytes+72+i*8));say("\n");if(io_failed)return 1;el_diag_init(&r,bytes,sizeof(bytes));r.words[7]=1UL<<12;return stream(EL_DIAG_EVENTS,&r,0,0,limit,0);}}
    else{field("diag_result=",(el_u64)n);say("\n");}
    return io_failed?1:0;
}
int el_main(el_u64 argc,char **argv,char **env){
    int result=command_main(argc,argv,env);if(!flush_output()||io_failed)return 1;return result;
}
