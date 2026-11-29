#include "elara.h"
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
/* Metadata stays out of freed mappings. Each allocation is a kernel VMA and
 * charges the existing process/physical budget. No hidden static heap pool. */
static struct {void *pointer;el_u64 bytes;} allocations[64];
void *el_malloc(el_u64 n) {
    if(!n||n>256UL*4096)return 0;
    el_u64 slot=0;while(slot<64&&allocations[slot].pointer)slot++;if(slot==64)return 0;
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
    for(el_u64 i=0;i<64;i++)if(allocations[i].pointer==p){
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
    for(el_u64 i=0;i<64;i++)if(allocations[i].pointer==p) {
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
