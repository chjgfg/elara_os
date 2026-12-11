#include "platform.h"
#include <psa/crypto.h>
#include <psa/crypto_driver_random.h>
#define TLS_HEAP_LIMIT 131072U
#define TLS_HEAP_ALIGN 16U
/* Alignment slack is backing capacity, never additional live-byte authority. */
#define TLS_HEAP_BYTES (TLS_HEAP_LIMIT + TLS_HEAP_ALIGN * EL_TLS_ALLOCATION_SLOTS)
static struct {
    el_u64 pid,tid,entropy,deadline;
    unsigned active,virtualized;
    unsigned char *heap;
    el_tls_platform_report report;
    struct {void *p;size_t bytes;} allocations[EL_TLS_ALLOCATION_SLOTS];
} platform;
void el_tls_zeroize(void *p,size_t n){
    volatile unsigned char *b=p;while(n--)*b++=0;
    __asm__ volatile("":::"memory");
}
/* The provider's ALT contract still exports the original symbol. */
void mbedtls_platform_zeroize(void *p,size_t n){el_tls_zeroize(p,n);}
size_t strlen(const char *s){return el_strlen(s);}
char *strchr(const char *s,int c){for(;;s++){if(*s==(char)c)return (char *)s;if(!*s)return 0;}}
static int owner(void){
    return platform.active&&platform.pid==el_getpid()&&platform.tid==el_gettid();
}
int el_tls_platform_begin(el_u64 entropy,el_u64 deadline,unsigned virtualized){
    if(platform.active||!entropy||virtualized>1||deadline<=el_ticks())return -EL_INVALID;
    el_memset(&platform,0,sizeof(platform));
    platform.pid=el_getpid();platform.tid=el_gettid();
    if(!platform.pid||!platform.tid)return -EL_INVALID;
    platform.entropy=entropy;platform.deadline=deadline;platform.virtualized=virtualized;
    platform.active=1;return 0;
}
void *el_tls_calloc(size_t count,size_t bytes){
    if(!owner()||!count||!bytes)return 0;
    if(bytes>131072/count){platform.report.byte_limit_exhaustions++;return 0;}
    size_t size=count*bytes;
    if(size>131072-platform.report.live_bytes){platform.report.byte_limit_exhaustions++;return 0;}
    unsigned slot=0;while(slot<EL_TLS_ALLOCATION_SLOTS&&platform.allocations[slot].p)slot++;
    if(slot==EL_TLS_ALLOCATION_SLOTS){platform.report.slot_exhaustions++;return 0;}
    if(!platform.heap){
        platform.heap=el_calloc(1,TLS_HEAP_BYTES);
        if(!platform.heap){platform.report.allocator_failures++;return 0;}
    }
    size_t rounded=(size+TLS_HEAP_ALIGN-1)&~(size_t)(TLS_HEAP_ALIGN-1);
    size_t offset=0;
    /* First fit over the bounded live extents. Move past an intersecting extent;
     * freed neighbours naturally coalesce without in-band headers. */
    for(unsigned pass=0;;++pass){
        if(pass>EL_TLS_ALLOCATION_SLOTS||rounded>TLS_HEAP_BYTES-offset){
            platform.report.allocator_failures++;return 0;
        }
        unsigned overlap=0;
        for(unsigned i=0;i<EL_TLS_ALLOCATION_SLOTS;i++){
            if(!platform.allocations[i].p)continue;
            size_t begin=(size_t)((unsigned char *)platform.allocations[i].p-platform.heap);
            size_t span=(platform.allocations[i].bytes+TLS_HEAP_ALIGN-1)&~(size_t)(TLS_HEAP_ALIGN-1);
            if(offset<begin+span&&begin<offset+rounded){offset=begin+span;overlap=1;break;}
        }
        if(!overlap)break;
    }
    void *p=platform.heap+offset;el_memset(p,0,size);
    platform.allocations[slot].p=p;platform.allocations[slot].bytes=size;
    platform.report.allocations++;platform.report.live_bytes+=size;
    platform.report.active_allocations++;
    if(platform.report.active_allocations>platform.report.peak_allocations)
        platform.report.peak_allocations=platform.report.active_allocations;
    if(platform.report.live_bytes>platform.report.peak_bytes)platform.report.peak_bytes=platform.report.live_bytes;
    return p;
}
void el_tls_free(void *p){
    if(!p)return;
    if(!owner()){platform.report.cleanup_error=-EL_BUSY;return;}
    for(unsigned i=0;i<EL_TLS_ALLOCATION_SLOTS;i++)if(platform.allocations[i].p==p){
        size_t bytes=platform.allocations[i].bytes;el_tls_zeroize(p,bytes);
        platform.report.live_bytes-=bytes;platform.report.active_allocations--;
        platform.allocations[i].p=0;return;
    }
    platform.report.cleanup_error=-EL_INVALID;
}
int el_tls_platform_end(el_tls_platform_report *report){
    if(!report||!owner())return -EL_BUSY;
    *report=platform.report;
    if(report->live_bytes||report->cleanup_error)return -EL_BUSY;
    if(platform.heap){
        el_tls_zeroize(platform.heap,TLS_HEAP_BYTES);
        el_i64 status=el_free(platform.heap);
        if(status){platform.report.cleanup_error=status;*report=platform.report;return status;}
    }
    el_tls_zeroize(&platform,sizeof(platform));return 0;
}
int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags,
        size_t *estimate_bits,unsigned char *output,size_t bytes){
    if(estimate_bits)*estimate_bits=0;
    /* Every supported-size failure leaves no previous or partial seed bytes. */
    if(output&&bytes<=EL_ENTROPY_MAX)el_tls_zeroize(output,bytes);
    if(!output||!estimate_bits||!bytes||bytes>EL_ENTROPY_MAX||flags||!owner())
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    unsigned char seed[EL_ENTROPY_MAX]={0},packet[EL_ENTROPY_PACKET]={0};
    el_entropy_info info={0};
    el_i64 result=-EL_INVALID;
    if(platform.report.source_error)goto failed;
    if(el_ticks()>=platform.deadline){result=-EL_INTR;goto failed;}
    /* Bounded source calls, no busy-loop and no implicit fallback. */
    if(platform.report.calls>=4){result=-EL_AGAIN;goto failed;}
    platform.report.calls++;
    el_u64 count=EL_ENTROPY_HEADER+bytes;
    result=EL_ENTROPY_SYSCALL(50,platform.entropy,(el_u64)packet,count);
    if(result<0)goto failed;
    if(result!=(el_i64)count){result=-EL_INVALID;goto failed;}
    result=el_entropy_decode(packet,count,seed,bytes,&info);
    if(result!=(el_i64)bytes)goto failed;
    if(!owner()){result=-EL_BUSY;goto failed;}
    if(el_ticks()>=platform.deadline){result=-EL_INTR;goto failed;}
    if(info.flags!=platform.virtualized){result=-EL_INVALID;goto failed;}
    if(platform.report.source.instance&&(info.instance!=platform.report.source.instance||
       info.generation!=platform.report.source.generation||info.object!=platform.report.source.object)){
        result=-EL_STALE;goto failed;
    }
    platform.report.source=info;platform.report.seed_bytes+=bytes;
    el_memcpy(output,seed,bytes);el_tls_zeroize(seed,sizeof(seed));
    el_tls_zeroize(packet,sizeof(packet));el_tls_zeroize(&info,sizeof(info));
    *estimate_bits=8*bytes;return 0;
failed:
    el_tls_zeroize(seed,sizeof(seed));el_tls_zeroize(packet,sizeof(packet));
    el_tls_zeroize(&info,sizeof(info));el_tls_zeroize(output,bytes);
    if(!platform.report.source_error)platform.report.source_error=result<0?result:-EL_INVALID;
    return PSA_ERROR_INSUFFICIENT_ENTROPY;
}
