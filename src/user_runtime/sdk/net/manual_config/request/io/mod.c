#include "mod.h"
static const char manual_path[]="/data/netd.manual";
static el_manual_file_result file_result(el_manual_file_kind kind,el_i64 error){
    return (el_manual_file_result){kind,error};
}
el_manual_file_result el_manual_request_read(el_manual_request *out){
    if(!out)return file_result(EL_MANUAL_FILE_ERROR,-EL_INVALID);
    el_i64 fd=el_open(manual_path,sizeof(manual_path)-1,EL_READ|EL_CLOEXEC);
    if(fd==-2)return file_result(EL_MANUAL_FILE_MISSING,0);
    if(fd==-EL_AGAIN)return file_result(EL_MANUAL_FILE_WAIT,fd);
    if(fd<0)return file_result(EL_MANUAL_FILE_ERROR,fd);
    el_i64 size=el_length((el_u64)fd),count=0;el_manual_request record;
    if(size==EL_MANUAL_REQUEST_BYTES)count=el_read((el_u64)fd,record.bytes,EL_MANUAL_REQUEST_BYTES);
    el_i64 closed=el_close((el_u64)fd);
    if(closed)return file_result(EL_MANUAL_FILE_ERROR,closed);
    if(size==-EL_AGAIN||count==-EL_AGAIN)return file_result(EL_MANUAL_FILE_WAIT,-EL_AGAIN);
    if(size<0||count<0)return file_result(EL_MANUAL_FILE_ERROR,size<0?size:count);
    if(size!=EL_MANUAL_REQUEST_BYTES)return file_result(EL_MANUAL_FILE_CORRUPT,0);
    if(count!=EL_MANUAL_REQUEST_BYTES)return file_result(EL_MANUAL_FILE_ERROR,-5);
    el_manual_config config;
    if(el_manual_request_decode(record.bytes,EL_MANUAL_REQUEST_BYTES,&config)==EL_MANUAL_REQUEST_INVALID)
        return file_result(EL_MANUAL_FILE_CORRUPT,0);
    *out=record;return file_result(EL_MANUAL_FILE_READY,0);
}
int el_manual_writer_init(el_manual_writer *out,const el_manual_request *request){
    el_manual_config config;
    if(!out||!request||!el_manual_request_decode(request->bytes,EL_MANUAL_REQUEST_BYTES,&config))return 0;
    el_manual_writer next={.phase=EL_MANUAL_WRITE_PREPARE,.request=*request};
    *out=next;return 1;
}
static el_i64 writer_close(el_manual_writer *state){
    el_i64 result=el_close(state->fd);if(!result){state->fd_open=0;state->fd=0;}return result;
}
static el_manual_store_kind writer_fail(el_manual_writer *state,el_i64 error){
    state->phase=EL_MANUAL_WRITE_FAILED;state->error=error;return EL_MANUAL_STORE_ERROR;
}
el_manual_store_kind el_manual_writer_step(el_manual_writer *state){
    if(!state)return EL_MANUAL_STORE_ERROR;
    if(state->phase==EL_MANUAL_WRITE_SAVED)return EL_MANUAL_STORE_SAVED;
    if(state->phase==EL_MANUAL_WRITE_FAILED)return EL_MANUAL_STORE_ERROR;
    if(state->phase!=EL_MANUAL_WRITE_PREPARE&&state->phase!=EL_MANUAL_WRITE_SYNC)
        return writer_fail(state,-EL_INVALID);
    if(state->phase==EL_MANUAL_WRITE_PREPARE){
        el_i64 fd=el_open(manual_path,sizeof(manual_path)-1,EL_READ|EL_WRITE|EL_CREATE|EL_CLOEXEC);
        if(fd==-EL_AGAIN)return EL_MANUAL_STORE_WAIT;
        if(fd<0)return writer_fail(state,fd);
        state->fd=(el_u64)fd;state->fd_open=1;
        el_i64 result=el_length(state->fd);
        /* A valid old 192-byte record remains intact up to the one full write.
         * Only an already invalid oversized file needs trailing data removed. */
        if(result>EL_MANUAL_REQUEST_BYTES)result=el_truncate(state->fd,0);
        else if(result>=0)result=0;
        if(!result){
            result=el_write(state->fd,state->request.bytes,EL_MANUAL_REQUEST_BYTES);
            if(result==EL_MANUAL_REQUEST_BYTES){state->phase=EL_MANUAL_WRITE_SYNC;result=0;}
            else if(result>=0)result=-5;
        }
        if(result){
            el_i64 closed=writer_close(state);
            if(closed)return writer_fail(state,closed);
            if(result==-EL_AGAIN)return EL_MANUAL_STORE_WAIT;
            return writer_fail(state,result);
        }
    }
    el_i64 result=el_sync(state->fd);
    if(result==-EL_AGAIN)return EL_MANUAL_STORE_WAIT;
    el_i64 closed=writer_close(state);
    if(result||closed)return writer_fail(state,result?result:closed);
    state->phase=EL_MANUAL_WRITE_SAVED;return EL_MANUAL_STORE_SAVED;
}
