#include "elara.h"
typedef struct __attribute__((aligned(64))) {el_u64 registers[8];unsigned char fx[832];} context;
_Static_assert(sizeof(context)==896,"thread context ABI");
__attribute__((visibility("hidden"))) el_u64 el_thread_xsave;
enum {EMPTY,READY,RUNNING,DONE};
static struct {context context;el_u64 id,tls;void *stack,*tls_memory;el_i64 (*entry)(void *);void *arg;el_i64 result;int state;el_u64 joined,waiting;} threads[8];
static unsigned char tls_template[8192];
static el_u64 current,next_id=1,has_tls;
extern void el_thread_switch(context *,const context *);
extern void el_thread_save_fp(context *);
void el_runtime_init(void) {
    unsigned a,b,c,d;__asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
    if((c&0x18000000U)==0x18000000U){
        __asm__ volatile("xgetbv":"=a"(a),"=d"(d):"c"(0));el_thread_xsave=(a&7)==7;
    }
    el_u64 tp=(el_u64)el_info(1);has_tls=tp!=0;
    if(has_tls)el_memcpy(tls_template,(const void *)(tp-4096),8192);
    threads[0].id=next_id++;threads[0].tls=tp;threads[0].state=RUNNING;
}
int el_runtime_single(void) {
    for(el_u64 i=1;i<8;i++)if(threads[i].state!=EMPTY)return 0;
    return current==0;
}
void el_runtime_tls_refresh(void) {
    el_u64 tp=(el_u64)el_info(1);if(!tp)return;
    const el_u64 *live=(const el_u64 *)tp;
    if(!has_tls){el_memcpy(tls_template,(const void *)(tp-4096),8192);has_tls=1;}
    else {
        el_u64 *copy=(el_u64 *)(tls_template+4096);
        for(el_u64 m=7;m<=EL_TLS_MODULES;m++) {
            el_u64 address=live[6+m*2];
            el_u64 bytes=live[7+m*2];
            if(address&&address<tp&&tp-address<=4096&&bytes<=tp-address)el_memcpy(tls_template+4096-(tp-address),(const void *)address,bytes);
            copy[6+m*2]=address;
            copy[7+m*2]=bytes;
        }
    }
}
void el_thread_yield(void) {
    el_u64 next=current;
    for(el_u64 n=1;n<=8;n++){el_u64 i=(current+n)%8;if(threads[i].state==READY){next=i;break;}}
    if(next==current){el_yield();return;}
    el_u64 old=current;
    threads[old].tls=(el_u64)el_info(1);
    if(threads[old].state==RUNNING)threads[old].state=READY;
    threads[next].state=RUNNING;current=next;
    if(el_set_tls(threads[next].tls))__builtin_trap();
    el_thread_switch(&threads[old].context,&threads[next].context);
}
__attribute__((noreturn)) static void enter(void) {
    el_i64 result=threads[current].entry(threads[current].arg);
    if(current==0)el_exit((int)result);
    threads[current].result=result;threads[current].state=DONE;
    el_thread_yield();__builtin_trap();
}
el_i64 el_thread_create(el_thread *out,el_i64 (*entry)(void *),void *arg) {
    if(!out||!entry)return -EL_INVALID;
    el_u64 i=1;while(i<8&&threads[i].state!=EMPTY)i++;
    if(i==8||next_id==0x7fffffffffffffffUL)return -EL_AGAIN;
    void *stack=el_malloc(16384);if(!stack)return -EL_NOMEM;
    void *tls=has_tls?el_malloc(8192):0;
    if(has_tls&&!tls){el_free(stack);return -EL_NOMEM;}
    el_memset(&threads[i],0,sizeof(threads[i]));
    if(has_tls){
        el_memcpy(tls,tls_template,8192);el_u64 tp=(el_u64)tls+4096;
        el_u64 old=((const el_u64 *)(tls_template+4096))[0];
        el_u64 *tcb=(el_u64 *)tp;tcb[0]=tp;tcb[1]=tp+32;
        for(el_u64 m=1;m<=EL_TLS_MODULES;m++)if(tcb[6+m*2])tcb[6+m*2]=tp-(old-tcb[6+m*2]);
        threads[i].tls=tp;
    }
    threads[i].id=next_id++;threads[i].stack=stack;threads[i].tls_memory=tls;
    threads[i].entry=entry;threads[i].arg=arg;threads[i].state=READY;
    el_u64 *sp=(el_u64 *)((el_u64)stack+16384-16);*sp=(el_u64)enter;
    threads[i].context.registers[0]=(el_u64)sp;
    el_thread_save_fp(&threads[i].context);
    *out=threads[i].id;return 0;
}
el_i64 el_thread_join(el_thread id,el_i64 *out) {
    el_u64 i=1;while(i<8&&(threads[i].state==EMPTY||threads[i].id!=id))i++;
    if(i==8||i==current||threads[i].joined)return -EL_INVALID;
    el_u64 cursor=i;
    for(el_u64 n=0;n<8;n++) {
        if(cursor==current)return -EL_BUSY;
        el_u64 wait=threads[cursor].waiting;if(!wait)break;
        cursor=0;while(cursor<8&&threads[cursor].id!=wait)cursor++;
        if(cursor==8)return -EL_INVALID;
    }
    threads[i].joined=threads[current].id;threads[current].waiting=id;
    while(threads[i].state!=DONE)el_thread_yield();
    threads[current].waiting=0;
    if(out)*out=threads[i].result;
    el_i64 a=el_free(threads[i].tls_memory),b=el_free(threads[i].stack);
    if(a||b)__builtin_trap();
    threads[i].state=EMPTY;return 0;
}
el_i64 el_thread_cancel(el_thread id) {
    for(el_u64 i=1;i<8;i++)if(threads[i].id==id&&threads[i].state==READY){
        if(threads[i].waiting) {
            for(el_u64 j=1;j<8;j++)if(threads[j].id==threads[i].waiting)threads[j].joined=0;
            threads[i].waiting=0;
        }
        threads[i].result=-EL_INTR;threads[i].state=DONE;return 0;
    }
    return -EL_INVALID;
}

el_i64 el_fork(void) {
    el_i64 child=el_call(19,0,0,0);
    if(child==0) {
        /* Only the calling user thread survives fork. Child mappings are COW;
         * releasing other stacks/TLS here cannot affect the parent's threads. */
        for(el_u64 i=0;i<8;i++)if(i!=current&&threads[i].state!=EMPTY) {
            el_free(threads[i].tls_memory);el_free(threads[i].stack);threads[i].state=EMPTY;
        }
        threads[current].waiting=0;threads[current].joined=0;
        if(current!=0) {
            el_memcpy(&threads[0],&threads[current],sizeof(threads[0]));
            threads[current].state=EMPTY;current=0;
        }
    }
    return child;
}
