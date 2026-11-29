#include "elara.h"
el_i64 el_write_all(el_u64 h,const void *p,el_u64 size) {
    const unsigned char *bytes=p;el_u64 done=0;
    while(done<size) {
        el_u64 n=size-done;if(n>256)n=256;
        el_i64 r=el_write(h,bytes+done,n);
        if(r==-EL_AGAIN){el_yield();continue;}
        if(r<=0)return done?(el_i64)done:(r?r:-5);
        done+=(el_u64)r;
    }return done;
}
/* Eager static TLS DTV used by global-dynamic TLS code in shared libraries. */
void *__tls_get_addr(const el_u64 index[2]) {
    el_u64 *dtv;__asm__("movq %%fs:8,%0":"=r"(dtv));
    if(index[0]==0||index[0]>5)__builtin_trap();
    el_u64 address=dtv[2+index[0]*2];
    if(!address)__builtin_trap();
    return (void *)(address+index[1]);
}
