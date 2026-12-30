/* Production SDK/codec/file I/O; only raw file syscalls are modeled. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,opens,closes,reads,writes,syncs,truncates,live,exists;
static unsigned char disk[4096];
static el_i64 size,open_error,length_error,read_error,write_error,sync_error,close_error,truncate_error;
static int short_read,short_write;
static void check(int yes,const char *why){
    checks++;if(!yes){fprintf(stderr,"MANUAL_IO_NATIVE_FAIL %s\n",why);exit(1);}
}
static void reset(void){
    opens=closes=reads=writes=syncs=truncates=live=exists=0;size=0;
    open_error=length_error=read_error=write_error=sync_error=close_error=truncate_error=0;
    short_read=short_write=0;memset(disk,0,sizeof(disk));
}
static unsigned operations(void){return opens+closes+reads+writes+syncs+truncates;}
el_i64 el_open(const char *path,el_u64 length,el_u64 flags){
    opens++;check(length==17&&el_equal(path,"/data/netd.manual"),"only exact protected manual path");
    check(flags==(EL_READ|EL_CLOEXEC)||flags==(EL_READ|EL_WRITE|EL_CREATE|EL_CLOEXEC),"minimal explicit file rights and close-on-exec");
    if(open_error)return open_error;
    if(!exists&&!(flags&EL_CREATE))return -2;
    check(!live,"no hidden descriptor leak across retry");exists=live=1;return 1032;
}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    check(a==1032&&live,"all file calls use the same live descriptor");
    if(n==13){check(!b&&!c,"length reserved arguments");return length_error?length_error:size;}
    if(n==8){
        closes++;check(!b&&!c,"close reserved arguments");
        if(close_error)return close_error;live=0;return 0;
    }
    if(n==15){syncs++;check(!b&&!c,"sync reserved arguments");return sync_error;}
    if(n==14){
        truncates++;check(!b&&!c&&size>192,"only invalid oversized record may truncate");
        if(truncate_error)return truncate_error;size=0;return 0;
    }
    check(c==192,"one complete fixed-length request per read or write");
    if(n==0){
        reads++;if(read_error)return read_error;
        el_i64 count=short_read?191:192;memcpy((void *)b,disk,(size_t)count);return count;
    }
    check(n==1,"file persistence never calls network control or another syscall");
    writes++;if(write_error)return write_error;
    el_i64 count=short_write?191:192;memcpy(disk,(const void *)b,(size_t)count);size=count;return count;
}
static el_manual_request record(el_manual_request_kind kind){
    const unsigned char ip[]={10,0,2,42},dns[]={10,0,2,3},net[]={0,0,0,0},via[]={10,0,2,2};
    el_manual_config config;el_manual_request request;
    check(el_manual_config_init(&config,ip,24)&&el_manual_config_dns(&config,1,dns)
        &&el_manual_config_route(&config,7,net,0,via,321),"full sparse configuration fixture");
    check(el_manual_request_encode(&request,kind,kind==EL_MANUAL_REQUEST_APPLY?&config:0),"canonical desired record fixture");
    return request;
}
static void seed(const el_manual_request *request){exists=1;size=192;memcpy(disk,request,192);}
static void read_failure(el_manual_file_kind kind,el_i64 error,const char *why){
    el_manual_request out,before;memset(&out,0x71,sizeof(out));before=out;
    el_manual_file_result result=el_manual_request_read(&out);
    check(result.kind==kind&&result.error==error&&!memcmp(&out,&before,192),why);
}
int main(void){
    el_manual_request apply=record(EL_MANUAL_REQUEST_APPLY),clear=record(EL_MANUAL_REQUEST_CLEAR),out;
    reset();read_failure(EL_MANUAL_FILE_MISSING,0,"missing is distinct and preserves output");
    check(opens==1&&!closes&&!reads&&!live,"missing never closes a nonexistent handle");
    for(unsigned kind=1;kind<=2;kind++){
        reset();seed(kind==1?&apply:&clear);
        el_manual_file_result result=el_manual_request_read(&out);
        check(result.kind==EL_MANUAL_FILE_READY&&!result.error&&!memcmp(&out,disk,192)
            &&opens==1&&reads==1&&closes==1&&!live&&!writes,"one full read closes before publishing a validated record");
    }
    for(unsigned length=0;length<=256;length++)if(length!=192){
        reset();seed(&apply);size=length;read_failure(EL_MANUAL_FILE_CORRUPT,0,"all truncated and trailing lengths are corrupt without output");
        check(!reads&&closes==1&&!live,"wrong length is rejected before data read");
    }
    for(unsigned at=0;at<192;at++){
        reset();seed(&apply);disk[at]^=1;
        read_failure(EL_MANUAL_FILE_CORRUPT,0,"damaged disk record cannot become desired configuration");
        check(!live&&closes==1&&!writes,"corrupt record is read-only and closed");
    }
    for(unsigned phase=0;phase<3;phase++){
        reset();seed(&apply);
        if(phase==0)open_error=-EL_AGAIN;if(phase==1)length_error=-EL_AGAIN;if(phase==2)read_error=-EL_AGAIN;
        read_failure(EL_MANUAL_FILE_WAIT,-EL_AGAIN,"open length and read budget denials remain explicit Wait");
        check(!live&&!writes&&closes==(phase?1U:0U),"read backpressure never leaks or writes");
    }
    for(unsigned phase=0;phase<4;phase++){
        reset();seed(&apply);
        if(phase==0)open_error=-13;if(phase==1)length_error=-5;if(phase==2)read_error=-EL_INTR;if(phase==3)close_error=-EL_AGAIN;
        read_failure(EL_MANUAL_FILE_ERROR,phase==0?-13:phase==2?-EL_INTR:phase==3?-EL_AGAIN:-5,"real I/O interruption and close failure are terminal not fallback");
    }
    reset();seed(&apply);short_read=1;read_failure(EL_MANUAL_FILE_ERROR,-5,"partial fixed-length read never publishes");
    check(el_manual_request_read(0).kind==EL_MANUAL_FILE_ERROR&&!live,"null read output is rejected before I/O");
    el_manual_writer writer,unchanged;memset(&writer,0x31,sizeof(writer));unchanged=writer;
    el_manual_request bad=apply;bad.bytes[0]^=1;unsigned count=operations();
    check(!el_manual_writer_init(&writer,&bad)&&!memcmp(&writer,&unchanged,sizeof(writer))
        &&!el_manual_writer_init(0,&apply)&&!el_manual_writer_init(&writer,0)&&operations()==count,"invalid initializer preserves writer before any file effect");
    reset();writer.request=apply;
    check(el_manual_writer_init(&writer,&writer.request)&&!memcmp(&writer.request,&apply,192),"initializer snapshots overlapping request before publication");
    for(unsigned length=0;length<3;length++){
        reset();seed(&apply);size=length==0?0:length==1?192:193;
        check(el_manual_writer_init(&writer,&clear)&&el_manual_writer_step(&writer)==EL_MANUAL_STORE_SAVED
            &&writer.phase==EL_MANUAL_WRITE_SAVED&&!writer.fd_open&&!writer.error&&size==192&&!memcmp(disk,&clear,192)
            &&writes==1&&syncs==1&&closes==1&&truncates==(length==2?1U:0U),"one complete synchronized write preserves valid old length until commit");
        count=operations();
        for(unsigned i=0;i<50;i++)check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_SAVED&&operations()==count,"Saved is terminal and never rewrites the journal");
    }
    reset();seed(&clear);check(el_manual_writer_init(&writer,&apply),"initialize pending sync");sync_error=-EL_AGAIN;
    check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_WAIT&&writer.phase==EL_MANUAL_WRITE_SYNC&&writer.fd_open
        &&live&&writes==1&&!closes,"sync Again retains typed pending bytes and handle");
    apply=clear; /* Caller-owned input changes must not replace pending bytes. */
    for(unsigned i=0;i<100;i++)check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_WAIT
        &&writer.phase==EL_MANUAL_WRITE_SYNC&&opens==1&&writes==1&&!closes&&live,"sync retry never reopens truncates or rewrites");
    sync_error=0;
    check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_SAVED&&syncs==102&&closes==1&&!live
        &&memcmp(disk,&clear,192),"only original pending record is acknowledged after sync completion");
    apply=record(EL_MANUAL_REQUEST_APPLY);
    for(unsigned phase=0;phase<4;phase++){
        reset();seed(&clear);size=phase==3?193:192;check(el_manual_writer_init(&writer,&apply),"initialize precommit budget retry");
        if(phase==0)open_error=-EL_AGAIN;if(phase==1)length_error=-EL_AGAIN;if(phase==2)write_error=-EL_AGAIN;if(phase==3)truncate_error=-EL_AGAIN;
        check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_WAIT&&writer.phase==EL_MANUAL_WRITE_PREPARE&&!live,"uncommitted Again closes descriptor and preserves Prepare");
        open_error=length_error=write_error=truncate_error=0;
        check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_SAVED&&!memcmp(disk,&apply,192)&&!live,"precommit budget recovery eventually saves exact desired record");
    }
    for(unsigned phase=0;phase<8;phase++){
        reset();seed(&clear);size=phase==6?193:192;check(el_manual_writer_init(&writer,&apply),"initialize fatal I/O path");
        if(phase==0)open_error=-13;if(phase==1)length_error=-5;if(phase==2)write_error=-5;if(phase==3)sync_error=-5;
        if(phase==4)close_error=-EL_AGAIN;if(phase==5)short_write=1;if(phase==6)truncate_error=-5;if(phase==7)sync_error=-EL_INTR;
        check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_ERROR&&writer.phase==EL_MANUAL_WRITE_FAILED
            &&writer.error<0,"failed write sync close or partial completion never reports Saved");
        count=operations();
        for(unsigned i=0;i<10;i++)check(el_manual_writer_step(&writer)==EL_MANUAL_STORE_ERROR&&operations()==count,"failed persistence is quarantined without repeated writes");
        if(phase<3)check(!memcmp(disk,&clear,192),"precommit failures preserve prior valid record");
        if(phase==4)check(writer.fd_open&&live,"uncertain close is exposed for original process teardown");
    }
    printf("MANUAL_IO_NATIVE_OK checks=%u file_boundary=modeled ring3=false\n",checks);return 0;
}
