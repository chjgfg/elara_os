#include "elara.h"
el_i64 el_open(const char *p,el_u64 n,el_u64 flags){char path[256];el_i64 size=el_path(p,n,path);if(size<0)return size;return el_call(11,(el_u64)path,(el_u64)size,flags);}
el_i64 el_launch_call(el_u64 number,const el_launch *request){char path[256];el_i64 size=el_path(request->path.data,request->path.size,path);if(size<0)return size;el_launch copy=*request;copy.path=(el_string){path,(el_u64)size};return el_call(number,(el_u64)&copy,sizeof(copy),0);}
static void loader_run(el_u64 phase) {
    el_u64 result=0;
    for(;;) {
        el_i64 address=el_call(33,phase,result,0);
        if(address<0)__builtin_trap();
        if(!address)return;
        result=((el_u64 (*)(void))(el_u64)address)();
    }
}
void el_loader_init(void) {loader_run(0);}
__attribute__((noreturn)) void el_exit(int status) {
    el_i64 handle=el_info(3);
    if(handle>0){el_call(36,(el_u64)handle,2,0);el_dlclose((el_u64)handle);}
    loader_run(1);el_call(2,(el_u64)status,0,0);__builtin_trap();
}
static el_i64 dso_run(el_u64 handle,el_u64 phase) {
    el_u64 result=0;
    for(;;){el_i64 address=el_call(37,handle,phase,result);if(address<=0)return address;result=((el_u64 (*)(void))(el_u64)address)();}
}
el_i64 el_dlopen(const char *path) {
    if(!el_runtime_single())return -EL_BUSY;
    char resolved[256];el_i64 size=el_path(path,el_strlen(path),resolved);if(size<0)return size;
    el_i64 h=el_call(34,(el_u64)resolved,(el_u64)size,0);if(h<0)return h;
    el_runtime_tls_refresh();el_i64 status=dso_run((el_u64)h,0);if(status<0)return status;
    return h;
}
void *el_dlsym(el_u64 handle,const char *name) {
    el_i64 value=el_call(35,handle,(el_u64)name,el_strlen(name));if(value<0)return 0;
    if((el_u64)value&(1UL<<62)){
        el_u64 result=((el_u64 (*)(void))((el_u64)value&~(1UL<<62)))();
        value=el_call(37,handle,2,result);if(value<0)return 0;
    }
    return (void *)(el_u64)value;
}
el_i64 el_dlclose(el_u64 handle) {
    if(!el_runtime_single())return -EL_BUSY;
    el_i64 r=el_call(36,handle,0,0);if(r<=0)return r;
    r=dso_run(handle,1);if(r<0)return r;
    r=el_call(36,handle,1,0);if(!r)el_runtime_tls_refresh();return r;
}
el_i64 el_write_all(el_u64 h,const void *p,el_u64 size) {
    const unsigned char *bytes=p;el_u64 done=0;
    while(done<size) {
        el_u64 n=size-done;if(n>256)n=256;
        el_i64 r=el_write_wait(h,bytes+done,n);
        if(r<=0)return done?(el_i64)done:(r?r:-5);
        done+=(el_u64)r;
    }
    return done;
}
void *el_memcpy(void *out,const void *in,el_u64 n) {
    unsigned char *d=out;const unsigned char *s=in;for(el_u64 i=0;i<n;i++)d[i]=s[i];return out;
}
void *el_memmove(void *out,const void *in,el_u64 n) {
    unsigned char *d=out;const unsigned char *s=in;
    if((el_u64)d<(el_u64)s) return el_memcpy(out,in,n);
    while(n){n--;d[n]=s[n];}
    return out;
}
void *el_memset(void *out,int value,el_u64 n) {
    unsigned char *d=out;for(el_u64 i=0;i<n;i++)d[i]=(unsigned char)value;return out;
}
int el_memcmp(const void *a,const void *b,el_u64 n) {
    const unsigned char *x=a,*y=b;for(el_u64 i=0;i<n;i++)if(x[i]!=y[i])return x[i]<y[i]?-1:1;return 0;
}
#include "compiler_memory/mod.h"
/* Metadata stays out of freed mappings. Each allocation is a kernel VMA and
 * charges the existing process/physical budget. No hidden static heap pool. */
static struct {void *pointer;el_u64 bytes;} allocations[EL_SDK_MAX_LIVE_ALLOCATIONS];
void *el_malloc(el_u64 n) {
    if(!n||n>256UL*4096)return 0;
    el_u64 slot=0;while(slot<EL_SDK_MAX_LIVE_ALLOCATIONS&&allocations[slot].pointer)slot++;
    if(slot==EL_SDK_MAX_LIVE_ALLOCATIONS)return 0;
    el_u64 pages=(n+4095)/4096,first=(el_u64)el_info(0);
    for(el_u64 p=first;p+pages*4096<=0x407fb000UL;p+=4096) {
        el_i64 r=el_map(p,pages);
        if(r==(el_i64)p){allocations[slot].pointer=(void *)p;allocations[slot].bytes=n;return (void *)p;}
        if(r==-EL_NOMEM)return 0;
    }
    return 0;
}
el_i64 el_free(void *p) {
    if(!p)return 0;
    for(el_u64 i=0;i<EL_SDK_MAX_LIVE_ALLOCATIONS;i++)if(allocations[i].pointer==p){
        el_i64 r=el_unmap((el_u64)p);if(!r)allocations[i].pointer=0;return r;
    }
    return -EL_INVALID;
}
void *el_calloc(el_u64 count,el_u64 bytes) {
    if(bytes&&count>~0UL/bytes)return 0;
    void *p=el_malloc(count*bytes);if(p)el_memset(p,0,count*bytes);return p;
}
void *el_realloc(void *p,el_u64 bytes) {
    if(!p)return el_malloc(bytes);
    if(!bytes){el_free(p);return 0;}
    for(el_u64 i=0;i<EL_SDK_MAX_LIVE_ALLOCATIONS;i++)if(allocations[i].pointer==p) {
        void *q=el_malloc(bytes);if(!q)return 0;
        el_memcpy(q,p,bytes<allocations[i].bytes?bytes:allocations[i].bytes);
        if(el_free(p)){el_free(q);return 0;}
    return q;
    }
    return 0;
}
/* Eager static TLS DTV used by global-dynamic TLS code in shared libraries. */
void *__tls_get_addr(const el_u64 index[2]) {
    el_u64 *dtv;__asm__("movq %%fs:8,%0":"=r"(dtv));
    if(index[0]==0||index[0]>EL_TLS_MODULES)__builtin_trap();
    el_u64 address=dtv[2+index[0]*2];
    if(!address)__builtin_trap();
    return (void *)(address+index[1]);
}
