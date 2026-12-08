#ifndef ELARA_TLS_TIME_H
#define ELARA_TLS_TIME_H
#include "../elara.h"
#ifndef EL_TIME_SYSCALL
#define EL_TIME_SYSCALL el_call
#endif
#ifndef EL_TIME_TICKS
#define EL_TIME_TICKS el_ticks
#endif
typedef struct {
    el_u64 instance,generation,object,uncertainty_ns,ticks,expires;
    el_i64 seconds,earliest,latest;
    unsigned nanosecond,source,numerator,denominator,drift_ppm;
    unsigned char provenance[32];
} el_tls_time;
static inline el_u64 el_time_le(const unsigned char *p,unsigned n){
    el_u64 v=0;for(unsigned i=0;i<n;i++)v|=(el_u64)p[i]<<(8*i);return v;
}
/* Only call with a handle supplied by trusted composition. The packet carries
 * an operator assertion, not authentication of an arbitrary network message. */
static inline el_i64 el_tls_time_decode(const unsigned char packet[160],el_u64 max_error,el_tls_time *out){
    if(!packet||!out||el_time_le(packet,8)!=0x00a00001314d5445UL)return -EL_INVALID;
    for(unsigned i=132;i<160;i++)if(packet[i])return -EL_INVALID;
    el_tls_time t={0};
    t.instance=el_time_le(packet+8,8);t.generation=el_time_le(packet+16,8);t.object=el_time_le(packet+24,8);
    t.seconds=(el_i64)el_time_le(packet+32,8);t.nanosecond=(unsigned)el_time_le(packet+40,4);
    t.source=(unsigned)el_time_le(packet+44,4);t.uncertainty_ns=el_time_le(packet+48,8);
    t.ticks=el_time_le(packet+56,8);t.expires=el_time_le(packet+64,8);
    t.numerator=(unsigned)el_time_le(packet+72,4);t.denominator=(unsigned)el_time_le(packet+76,4);
    t.earliest=(el_i64)el_time_le(packet+112,8);t.latest=(el_i64)el_time_le(packet+120,8);
    t.drift_ppm=(unsigned)el_time_le(packet+128,4);
    unsigned any=0;for(unsigned i=0;i<32;i++){t.provenance[i]=packet[80+i];any|=t.provenance[i];}
    if(!t.instance||t.instance>=0x1000000000000000UL||!t.generation||t.object!=(0x5000000000000000UL|t.instance)||
       t.nanosecond>=1000000000||t.source<1||t.source>3||!t.numerator||!t.denominator||!any||
       t.drift_ppm>1000000U||
       t.seconds<(-62135596800L)||t.seconds>253402300799L||
       t.earliest<(-62135596800L)||t.latest>253402300799L||t.earliest>t.seconds||t.latest<t.seconds)return -EL_INVALID;
    /* Recompute the outward-rounded interval; malformed bounds must never
     * shrink an assertion's error. Split seconds/nanoseconds avoids overflow. */
    el_i64 whole=(el_i64)(t.uncertainty_ns/1000000000UL);
    unsigned fraction=(unsigned)(t.uncertainty_ns%1000000000UL);
    el_i64 earliest=t.seconds-whole-(t.nanosecond<fraction);
    el_i64 latest=t.seconds+whole+(t.nanosecond+fraction+999999999U)/1000000000U;
    if(t.earliest!=earliest||t.latest!=latest)return -EL_INVALID;
    if(t.ticks>=t.expires)return -EL_STALE;
    if(t.uncertainty_ns>max_error)return -EL_AGAIN;
    *out=t;return 0;
}
static inline el_i64 el_tls_time_read(el_u64 handle,el_u64 max_error,el_tls_time *out){
    if(!out)return -EL_INVALID;
    unsigned char packet[160]={0};el_i64 result=EL_TIME_SYSCALL(52,handle,(el_u64)packet,160);
    if(result<0)return result;
    if(result!=160)return -EL_INVALID;
    return el_tls_time_decode(packet,max_error,out);
}
/* Return the outward-rounded integer-second interval for a nonnegative error.
 * The caller limits error to INT64_MAX nanoseconds; the calendar seconds in
 * ETM1 are bounded to year 1..9999, so each intermediate signed value stays
 * well inside int64 without constructing an absolute nanosecond timestamp. */
static inline int el_tls_time_bounds(el_i64 seconds,unsigned nanosecond,el_u64 error,
                                     el_i64 *earliest,el_i64 *latest){
    if(!earliest||!latest||nanosecond>=1000000000||error>0x7fffffffffffffffULL)return 0;
    el_u64 error_seconds=error/1000000000ULL;
    unsigned error_nanoseconds=(unsigned)(error%1000000000ULL);
    el_i64 delta=(el_i64)error_seconds;
    el_i64 lower=seconds-delta-(nanosecond<error_nanoseconds);
    unsigned upper_fraction=nanosecond+error_nanoseconds;
    el_i64 upper=seconds+delta+(upper_fraction>=1000000000U);
    upper_fraction%=1000000000U;
    if(upper_fraction)upper++;
    *earliest=lower;*latest=upper;return 1;
}
static inline int el_tls_time_validity(const el_tls_time *t,el_i64 not_before,el_i64 not_after){
    if(!t||not_before>not_after)return 0;
    unsigned provenance=0;for(unsigned i=0;i<32;i++)provenance|=t->provenance[i];
    if(!t->instance||t->instance>=0x1000000000000000ULL||!t->generation||
       t->object!=(0x5000000000000000ULL|t->instance)||t->nanosecond>=1000000000U||
       t->source<1||t->source>3||!t->numerator||!t->denominator||!provenance||
       t->drift_ppm>1000000U||t->seconds<(-62135596800LL)||t->seconds>253402300799LL||
       t->earliest<(-62135596800LL)||t->latest>253402300799LL||
       t->earliest>t->seconds||t->latest<t->seconds)return 0;
    el_i64 base_earliest,base_latest;
    if(!el_tls_time_bounds(t->seconds,t->nanosecond,t->uncertainty_ns,
                           &base_earliest,&base_latest)||
       t->earliest!=base_earliest||t->latest!=base_latest)return 0;
    el_u64 now=EL_TIME_TICKS();
    if(now<t->ticks||now>=t->expires)return 0;
    el_u64 elapsed=now-t->ticks;
    el_u64 lease_ticks=t->expires-t->ticks;
    unsigned __int128 max_ticks=(unsigned __int128)86400U*t->numerator;
    if((unsigned __int128)lease_ticks*t->denominator>max_ticks)return 0;
    unsigned __int128 elapsed_rate=(unsigned __int128)elapsed*t->denominator;
    unsigned __int128 elapsed_ns_numerator=elapsed_rate*1000000000ULL;
    el_u64 elapsed_ns=(el_u64)(elapsed_ns_numerator/t->numerator);
    unsigned __int128 drift_numerator=elapsed_rate*1000U*t->drift_ppm;
    el_u64 drift=(el_u64)((drift_numerator+t->numerator-1)/t->numerator);
    if(drift>0x7fffffffffffffffULL-t->uncertainty_ns)return 0;
    el_u64 error=t->uncertainty_ns+drift;
    if(elapsed_ns_numerator%t->numerator){if(error==0x7fffffffffffffffULL)return 0;error++;}
    el_i64 center_seconds=t->seconds+(el_i64)(elapsed_ns/1000000000ULL);
    unsigned center_nanosecond=t->nanosecond+(unsigned)(elapsed_ns%1000000000ULL);
    if(center_nanosecond>=1000000000U){center_seconds++;center_nanosecond-=1000000000U;}
    if(center_seconds<(-62135596800LL)||center_seconds>253402300799LL)return 0;
    el_i64 earliest,latest;
    if(!el_tls_time_bounds(center_seconds,center_nanosecond,error,&earliest,&latest)||
       earliest<(-62135596800LL)||latest>253402300799LL)return 0;
    return not_before<=earliest&&latest<=not_after;
}
#endif
