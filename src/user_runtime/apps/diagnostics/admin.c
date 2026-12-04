#include "../../sdk/diagnostics/diagnostics.h"

/* Advanced controls live in a separate image to keep the original diag within
 * its 16 KiB loader budget. All operations retain the caller's Runtime. */
static el_u64 output,error_output;
static int io_failed;

static int sayn(const void *data,el_u64 bytes){
    el_u64 done=0;
    while(done<bytes){
        el_u64 count=bytes-done;if(count>256)count=256;
        el_i64 n=el_write_wait(output,(const unsigned char *)data+done,count);
        if(n<=0||(el_u64)n>count){io_failed=1;return 0;}
        done+=(el_u64)n;
    }
    return 1;
}
static void say(const char *text){if(!io_failed)sayn(text,el_strlen(text));}
static void number(el_u64 value){
    char text[21];unsigned at=21;
    do{text[--at]=(char)('0'+value%10);value/=10;}while(value);
    if(!io_failed)sayn(text+at,21-at);
}
static void field(const char *name,el_u64 value){say(name);number(value);say(" ");}
static void wire(const unsigned char *p){
    static const char digits[]="0123456789abcdef";char text[256];
    for(unsigned block=0;block<2;block++){for(unsigned i=0;i<128;i++){unsigned char c=p[block*128+i];text[i*2]=digits[c>>4];text[i*2+1]=digits[c&15];}if(!io_failed)sayn(text,256);}
}
static int parse(const char *text,el_u64 *number){
    el_u64 value=0;if(!*text)return 0;
    while(*text){
        if(*text<'0'||*text>'9'||value>(~(el_u64)0-(el_u64)(*text-'0'))/10)return 0;
        value=value*10+(el_u64)(*text++-'0');
    }
    *number=value;return 1;
}
static int fail(el_i64 error){
    el_u64 code=error<0?0-(el_u64)error:(el_u64)error;
    el_u64 saved=output;output=error_output;
    say("diag-admin error=");number(code);say("\n");output=saved;
    return code==13?77:code==EL_INTR?130:1;
}
static int help(void){
    say("diag-admin help|--help\n"
        "diag-admin trace start --task NS SLOT GEN PID TID [filters]\n"
        "diag-admin history clear [--generation N --through N]\n"
        "diag-admin stats --cpu N [--hex] | snapshot [--hex]\n"
        "Filters: --cpu N --kind MASK --event N --module N --severity N --from N --to N --domain N --every N.\n"
        "Task identity is exact: namespace, slot, generation, PID and TID. --own is incompatible.\n"
        "History clear requires both explicit values or queries one CRC-protected bounds snapshot.\n"
        "Concurrent history changes may return stale; the command never expands through or refreshes generation.\n"
        "Trace --every counts event attempts; time filters use source-domain ticks.\n"
        "IRQ timing is per-CPU inclusive ticks. Snapshot rows are serialized, cross-row nonatomic; missing is explicit.\n"
        "Exit: 0 success,1 operation/partial-I/O,2 usage,77 denied,130 interrupted.\n");
    return io_failed?1:0;
}
/* Busy/Again for history are pre-I/O/pre-mutation results. Retrying preserves
 * the same request and bounded interval; a stale generation is never retried. */
static el_i64 backoff(el_i64 error){
    el_u64 now=el_ticks();if(now==~(el_u64)0)return error;
    el_i64 n=el_sleep_until(now+1);return n<0?n:0;
}
static el_i64 read_diag(el_u64 op,el_diag_request *request){
    for(unsigned retry=0;;retry++){
        el_i64 n=el_diag(op,request);
        if((n!=-EL_BUSY&&n!=-EL_AGAIN)||retry==64)return n;
        el_i64 slept=backoff(n);if(slept<0)return slept;
    }
}
static el_i64 history_clear(el_u64 generation,el_u64 through){
    for(unsigned retry=0;;retry++){
        el_i64 n=el_diag_history_clear(generation,through);
        if((n!=-EL_BUSY&&n!=-EL_AGAIN)||retry==64)return n;
        el_i64 slept=backoff(n);if(slept<0)return slept;
    }
}
static int clear_history(el_u64 argc,char **argv){
    el_u64 generation=0,through=0;unsigned seen=0;
    for(el_u64 i=3;i<argc;i+=2){
        el_u64 value;if(i+1>=argc||!parse(argv[i+1],&value))return 2;
        if(el_equal(argv[i],"--generation")&&!(seen&1)){generation=value;seen|=1;}
        else if(el_equal(argv[i],"--through")&&!(seen&2)){through=value;seen|=2;}
        else return 2;
    }
    if(seen!=0&&seen!=3)return 2;
    if(seen==3){if(through>0x7fffffffffffffffULL)return 2;}
    else{
        unsigned char bytes[256];el_diag_request request;el_diag_init(&request,bytes,sizeof(bytes));
        request.words[3]=EL_DIAG_HISTORY_BOUNDS;
        el_i64 n=read_diag(EL_DIAG_HISTORY,&request);if(n<0)return fail(n);
        if(n!=0||el_memcmp(bytes,"ELDS0001",8)||!el_diag_valid(bytes)||el_diag_u64(bytes+8)!=11)return fail(-5);
        el_u64 first=el_diag_u64(bytes+16),latest=el_diag_u64(bytes+24);
        el_u64 capacity=el_diag_u64(bytes+32),floor=el_diag_u64(bytes+40);
        generation=el_diag_u64(bytes+48);
        if(capacity!=128||latest>0x7fffffffffffffffULL||generation>0x7fffffffffffffffULL||!floor||floor>latest+1)return fail(-5);
        for(unsigned i=56;i<252;i++)if(bytes[i])return fail(-5);
        el_u64 earliest=latest>=capacity?latest-capacity+1:1;
        if(earliest<floor)earliest=floor;
        if(first!=earliest)return fail(-5);
        through=latest;
    }
    el_i64 n=history_clear(generation,through);if(n<0)return fail(n);if(n==0)return fail(-5);
    say("history_clear_generation=");number((el_u64)n);
    say(" previous_generation=");number(generation);say(" through=");number(through);say("\n");
    return io_failed?1:0;
}
static int metadata(el_u64 argc,char **argv,int snapshot){
    el_u64 cpu=0;int hex=0,seen=0;
    for(el_u64 i=2;i<argc;i++){
        if(el_equal(argv[i],"--hex")&&!hex){hex=1;continue;}
        if(!snapshot&&el_equal(argv[i],"--cpu")&&!seen&&i+1<argc&&parse(argv[i+1],&cpu)&&cpu<=65535){seen=1;i++;continue;}
        return 2;
    }
    if(!snapshot&&!seen)return 2;
    unsigned char bytes[256];el_diag_request request;el_diag_init(&request,bytes,sizeof(bytes));request.words[1]=cpu;
    for(el_u64 row=0;row<(snapshot?65:1);row++){
        request.words[3]=snapshot?row:4;
        el_i64 n=read_diag(snapshot?EL_DIAG_SNAPSHOT:EL_DIAG_STATS,&request);
        if(n<0)return fail(n);
        if(n!=256||el_memcmp(bytes,"ELDS0001",8)||!el_diag_valid(bytes))return fail(-5);
        el_u64 type=el_diag_u64(bytes+8);
        if(!snapshot){
            if(type!=7||el_diag_u64(bytes+16)!=4||el_diag_u64(bytes+208)>el_diag_u64(bytes+216)||el_diag_u64(bytes+240)>2047)return fail(-5);
            field("irq_cpu=",cpu);field("domain=",el_diag_u64(bytes+24));field("count=",el_diag_u64(bytes+32));
            field("total_ticks=",el_diag_u64(bytes+40));field("min_ticks=",el_diag_u64(bytes+48));field("max_ticks=",el_diag_u64(bytes+56));
            field("depth=",el_diag_u64(bytes+208));field("max_depth=",el_diag_u64(bytes+216));field("nested=",el_diag_u64(bytes+224));
            field("missing=",el_diag_u64(bytes+232));field("flags=",el_diag_u64(bytes+240));say("semantics=inclusive ");
        }else if(type==10){if(row==0)return fail(-5);return io_failed?1:0;}
        else if(type==8&&row==0){
            if(el_diag_u64(bytes+16)>el_diag_u64(bytes+120)||el_diag_u64(bytes+128)!=3||(el_diag_u64(bytes+136)&~(el_u64)7))return fail(-5);
            field("snapshot_summary=",1);field("begin_tick=",el_diag_u64(bytes+16));field("end_tick=",el_diag_u64(bytes+120));
            field("consistency_flags=",el_diag_u64(bytes+128));field("missing=",el_diag_u64(bytes+136));
            say("consistency=serialized-row,cross-row-nonatomic ");
        }else if(type==9&&row>0){
            if(el_diag_u64(bytes+16)!=row||el_diag_u64(bytes+168)>el_diag_u64(bytes+160)||el_diag_u64(bytes+176)!=3||(el_diag_u64(bytes+184)&~(el_u64)12))return fail(-5);
            field("snapshot_row=",row);field("namespace=",el_diag_u64(bytes+24));field("slot=",el_diag_u64(bytes+32));field("generation=",el_diag_u64(bytes+40));
            field("pid=",el_diag_u64(bytes+48));field("tid=",el_diag_u64(bytes+56));field("begin_tick=",el_diag_u64(bytes+168));field("end_tick=",el_diag_u64(bytes+160));
            field("consistency_flags=",el_diag_u64(bytes+176));field("missing=",el_diag_u64(bytes+184));
            say("consistency=serialized-row,cross-row-nonatomic ");
        }else return fail(-5);
        if(hex){say("wire_hex=");wire(bytes);}say("\n");if(io_failed)return 1;
    }
    return snapshot?fail(-5):0;
}
static int start_trace(el_u64 argc,char **argv){
    unsigned char bytes[256];el_diag_request request;el_diag_init(&request,bytes,sizeof(bytes));
    el_u64 task[5]={0,0,0,0,0};unsigned seen=0;
    for(el_u64 i=3;i<argc;i++){
        if(el_equal(argv[i],"--task")){
            if(seen&1||argc-i-1<5)return 2;seen|=1;
            for(unsigned part=0;part<5;part++)if(!parse(argv[++i],&task[part]))return 2;
            continue;
        }
        if(i+1>=argc)return 2;el_u64 value;if(!parse(argv[i+1],&value))return 2;
        unsigned bit=0;
        if(el_equal(argv[i],"--cpu")){bit=2;request.words[1]=value;request.words[6]|=1;}
        else if(el_equal(argv[i],"--kind")){bit=4;request.words[7]=value;}
        else if(el_equal(argv[i],"--event")){bit=8;request.words[15]=value;}
        else if(el_equal(argv[i],"--module")){bit=16;request.words[8]=value;}
        else if(el_equal(argv[i],"--severity")){bit=32;request.words[9]=value;}
        else if(el_equal(argv[i],"--from")){bit=64;request.words[10]=value;request.words[6]|=4;}
        else if(el_equal(argv[i],"--to")){bit=128;request.words[11]=value;request.words[6]|=4;}
        else if(el_equal(argv[i],"--domain")){bit=256;request.words[12]=value;}
        else if(el_equal(argv[i],"--every")){bit=512;request.words[13]=value;}
        else return 2;
        if(seen&bit)return 2;seen|=bit;i++;
    }
    if(!(seen&1)||!task[0]||task[1]>0xffffffffULL||!task[2]||task[2]>0xffffffffULL||!task[3]||!task[4])return 2;
    el_i64 n=el_diag_trace_start_task(&request,task[0],(unsigned)task[1],(unsigned)task[2],task[3],task[4]);
    if(n<0)return fail(n);if(n==0)return fail(-5);
    say("trace_session=");number((el_u64)n);say(" namespace=");number(task[0]);
    say(" slot=");number(task[1]);say(" generation=");number(task[2]);
    say(" pid=");number(task[3]);say(" tid=");number(task[4]);say("\n");
    return io_failed?1:0;
}
int el_main(el_u64 argc,char **argv,char **env){
    for(el_u64 i=0;env[i];i++){
        const char *text=env[i];el_u64 *handle=0;
        if(el_memcmp(text,"ELARA_STDOUT=",13)==0){handle=&output;text+=13;}
        else if(el_memcmp(text,"ELARA_STDERR=",13)==0){handle=&error_output;text+=13;}
        if(handle&&!parse(text,handle))return 2;
    }
    if(!error_output)error_output=output;if(!output)return 1;
    if(argc==1||(argc==2&&(el_equal(argv[1],"help")||el_equal(argv[1],"--help"))))return help();
    if(el_equal(argv[1],"stats"))return metadata(argc,argv,0);
    if(el_equal(argv[1],"snapshot"))return metadata(argc,argv,1);
    if(argc<3)return 2;
    if(el_equal(argv[1],"trace")&&el_equal(argv[2],"start"))return start_trace(argc,argv);
    if(el_equal(argv[1],"history")&&el_equal(argv[2],"clear"))return clear_history(argc,argv);
    return 2;
}
