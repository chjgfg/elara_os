#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef assert
#define assert(condition) do { if(!(condition)){fprintf(stderr,"TLS_BOUNDARY_RED line=%d: %s\n",__LINE__,#condition);exit(97);} } while(0)
#include "../elara.h"
static el_i64 fake_call(el_u64,el_u64,el_u64,el_u64);
#define EL_ENTROPY_SYSCALL fake_call
#include "platform.h"
static el_u64 pid=1,tid=2,tick;
static unsigned mode,reads,freed;
static _Alignas(16) unsigned char allocation[131072+16*EL_TLS_ALLOCATION_SLOTS];
#define EL_TLS_FRAGMENT_TEST_SLOTS 128U
static size_t allocation_bytes;
static unsigned backing_calls;
static unsigned backing_failure,release_failure;
static el_u64 fake_pid(void){return pid;}
static el_u64 fake_tid(void){return tid;}
static el_u64 fake_ticks(void){return tick;}
static void *fake_calloc(el_u64 count,el_u64 bytes){
    assert(count&&bytes<=sizeof(allocation)/count&&!allocation_bytes);
    if(backing_failure)return NULL;
    allocation_bytes=count*bytes;backing_calls++;
    memset(allocation,0,allocation_bytes);return allocation;
}
static el_i64 fake_free(void *p){
    if(p==allocation&&allocation_bytes){
        for(size_t i=0;i<allocation_bytes;i++)assert(!allocation[i]);
        if(release_failure)return -EL_BUSY;
        allocation_bytes=0;freed++;return 0;
    }
    assert(0);return -1;
}
static el_i64 fake_call(el_u64 call,el_u64 handle,el_u64 out,el_u64 count){
    assert(call==50&&handle==7&&count>=49&&count<=256);reads++;
    unsigned char *p=(unsigned char *)out;memset(p,0,(size_t)count);
    memcpy(p,"ERS1",4);p[4]=1;p[6]=48;p[8]=p[10]=p[12]=1;
    p[16]=3;p[24]=2;p[32]=4;p[40]=(unsigned char)(count-48);
    memset(p+48,0x5a,(size_t)(count-48));
    if(mode==1)return -13;
    if(mode==2)return (el_i64)count-1;
    if(mode==3)p[0]=0;
    if(mode==4)p[12]=0;
    if(mode==5)p[24]=9;
    if(mode==6)tick=100;
    if(mode==7)tid=9;
    return (el_i64)count;
}
#define el_getpid fake_pid
#define el_gettid fake_tid
#define el_ticks fake_ticks
#define el_calloc fake_calloc
#define el_free fake_free
#define el_memset memset
#define el_memcpy memcpy
#include "platform.c"
static void begin(void){
    pid=1;tid=2;tick=0;mode=0;reads=0;freed=0;backing_calls=0;
    backing_failure=release_failure=0;
    assert(!allocation_bytes);
    assert(!el_tls_platform_begin(7,100,1));
}
static el_tls_platform_report end(void){
    el_tls_platform_report r={0};assert(!el_tls_platform_end(&r));return r;
}
static void zeros(const unsigned char *p,size_t n){for(size_t i=0;i<n;i++)assert(!p[i]);}
int main(void){
    unsigned cases=0;unsigned char seed[32];size_t bits;
    begin();memset(seed,0xa5,sizeof(seed));bits=9;
    assert(!mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed)));
    assert(bits==256&&reads==1);for(unsigned i=0;i<32;i++)assert(seed[i]==0x5a);
    el_tls_platform_report r=end();assert(r.calls==1&&r.seed_bytes==32&&r.source.generation==2);cases++;
    for(unsigned failure=1;failure<=7;failure++){
        if(failure==5)continue; /* A first nonzero generation is valid provenance. */
        begin();mode=failure;memset(seed,0xa5,sizeof(seed));bits=9;
        assert(mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed))==PSA_ERROR_INSUFFICIENT_ENTROPY);
        assert(!bits&&reads==1);zeros(seed,sizeof(seed));
        tid=2;r=end();assert(r.source_error<0&&!r.seed_bytes);cases++;
    }
    begin();assert(!mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed)));
    mode=5;memset(seed,0xa5,sizeof(seed));
    assert(mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed))==PSA_ERROR_INSUFFICIENT_ENTROPY);
    zeros(seed,sizeof(seed));r=end();assert(r.source_error==-EL_STALE&&r.seed_bytes==32);cases++;
    begin();for(unsigned i=0;i<4;i++)assert(!mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed)));
    memset(seed,0xa5,sizeof(seed));
    assert(mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed))==PSA_ERROR_INSUFFICIENT_ENTROPY);
    zeros(seed,sizeof(seed));assert(reads==4);r=end();assert(r.calls==4&&r.source_error==-EL_AGAIN);cases++;
    begin();tick=100;memset(seed,0xa5,sizeof(seed));
    assert(mbedtls_platform_get_entropy(0,&bits,seed,sizeof(seed))==PSA_ERROR_INSUFFICIENT_ENTROPY);
    zeros(seed,sizeof(seed));assert(!reads);r=end();assert(r.source_error==-EL_INTR);cases++;
    for(unsigned invalid=0;invalid<3;invalid++){
        begin();if(invalid==0)pid=9;if(invalid==1)tid=9;
        memset(seed,0xa5,sizeof(seed));bits=9;
        assert(mbedtls_platform_get_entropy(invalid==2?1:0,&bits,seed,sizeof(seed))==PSA_ERROR_INSUFFICIENT_ENTROPY);
        zeros(seed,sizeof(seed));assert(!bits&&!reads);pid=1;tid=2;end();cases++;
    }
    begin();void *p=el_tls_calloc(2,32);assert(p&&platform.report.live_bytes==64);
    assert(!el_tls_calloc(1,131073));memset(p,0x5a,64);el_tls_free(p);
    assert(!freed);r=end();assert(freed==1&&!r.live_bytes&&r.peak_bytes==64&&r.allocations==1);cases++;
    begin();void *slots[EL_TLS_ALLOCATION_SLOTS];
    for(unsigned i=0;i<EL_TLS_ALLOCATION_SLOTS;i++){slots[i]=el_tls_calloc(1,1);assert(slots[i]);}
    assert(!el_tls_calloc(1,1)&&platform.report.live_bytes==EL_TLS_ALLOCATION_SLOTS);
    assert(platform.report.active_allocations==EL_TLS_ALLOCATION_SLOTS&&
           platform.report.peak_allocations==EL_TLS_ALLOCATION_SLOTS&&
           platform.report.slot_exhaustions==1);
    for(unsigned i=0;i<EL_TLS_ALLOCATION_SLOTS;i++)el_tls_free(slots[i]);
    r=end();assert(!r.live_bytes&&!r.active_allocations&&r.peak_bytes==EL_TLS_ALLOCATION_SLOTS&&
                   r.peak_allocations==EL_TLS_ALLOCATION_SLOTS&&r.allocations==EL_TLS_ALLOCATION_SLOTS);
    assert(freed==1&&backing_calls==1);cases++;
    begin();p=el_tls_calloc(1,64);memset(p,0x5a,64);tid=9;el_tls_free(p);
    assert(!freed&&allocation[0]==0x5a);tid=2;el_tls_free(p);
    assert(!freed);r=platform.report;assert(r.cleanup_error==-EL_BUSY);
    assert(el_tls_platform_end(&r)==-EL_BUSY);
    el_tls_zeroize(allocation,sizeof(allocation));assert(!fake_free(allocation));
    el_tls_zeroize(&platform,sizeof(platform));cases++;
    begin();
    for(unsigned i=0;i<4096;i++){
        p=el_tls_calloc(1,37);assert(p&&((size_t)p%16)==0);zeros(p,37);
        memset(p,0x5a,37);el_tls_free(p);zeros(p,37);
    }
    r=end();assert(backing_calls==1&&freed==1&&r.allocations==4096&&!r.live_bytes);cases++;
    begin();
    for(unsigned i=0;i<EL_TLS_FRAGMENT_TEST_SLOTS;i++){
        slots[i]=el_tls_calloc(1,1024);assert(slots[i]);memset(slots[i],i+1,1024);
    }
    assert(!el_tls_calloc(1,1));
    for(unsigned i=0;i<EL_TLS_FRAGMENT_TEST_SLOTS;i+=2)el_tls_free(slots[i]);
    for(unsigned i=1;i<EL_TLS_FRAGMENT_TEST_SLOTS;i+=2){
        unsigned char *b=slots[i];for(unsigned j=0;j<1024;j++)assert(b[j]==(unsigned char)(i+1));
        el_tls_free(slots[i]);
    }
    p=el_tls_calloc(1,131072);assert(p);zeros(p,131072);el_tls_free(p);
    r=end();assert(r.peak_bytes==131072&&!r.live_bytes&&backing_calls==1);cases++;
    begin();backing_failure=1;assert(!el_tls_calloc(1,64));
    assert(!platform.report.allocations&&!platform.report.live_bytes);
    backing_failure=0;p=el_tls_calloc(1,64);assert(p);el_tls_free(p);
    r=end();assert(r.allocator_failures==1&&backing_calls==1&&freed==1);cases++;
    begin();p=el_tls_calloc(1,64);assert(p);el_tls_free(p);release_failure=1;
    assert(el_tls_platform_end(&r)==-EL_BUSY&&r.cleanup_error==-EL_BUSY&&platform.active);
    assert(el_tls_platform_begin(7,100,1)==-EL_INVALID);
    release_failure=0;assert(!fake_free(allocation));el_tls_zeroize(&platform,sizeof(platform));cases++;
    begin();
    for(unsigned i=0;i<EL_TLS_FRAGMENT_TEST_SLOTS;i++){
        slots[i]=el_tls_calloc(1,1000);assert(slots[i]);memset(slots[i],0x3c,1000);
    }
    for(unsigned i=0;i<EL_TLS_FRAGMENT_TEST_SLOTS;i+=2)el_tls_free(slots[i]);
    assert(!el_tls_calloc(1,8192)&&platform.report.allocator_failures==1);
    for(unsigned i=0;i<EL_TLS_FRAGMENT_TEST_SLOTS;i+=2){
        slots[i]=el_tls_calloc(1,1000);assert(slots[i]);zeros(slots[i],1000);
    }
    for(unsigned i=1;i<EL_TLS_FRAGMENT_TEST_SLOTS;i+=2){
        unsigned char *b=slots[i];for(unsigned j=0;j<1000;j++)assert(b[j]==0x3c);
    }
    for(unsigned i=0;i<EL_TLS_FRAGMENT_TEST_SLOTS;i++)el_tls_free(slots[i]);
    r=end();assert(!r.live_bytes&&backing_calls==1&&freed==1);cases++;
    printf("TLS_PLATFORM_NATIVE_OK cases=%u transport=modeled_only\n",cases);return 0;
}
