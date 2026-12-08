#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../elara.h"
static el_i64 fake_time_call(el_u64,el_u64,el_u64,el_u64);
static el_u64 fake_ticks(void);
#define EL_TIME_SYSCALL fake_time_call
#define EL_TIME_TICKS fake_ticks
#include "time.h"
#define check(x) do{if(!(x)){printf("TLS_TIME_BOUNDARY_RED line=%d",__LINE__);putchar(10);exit(97);}}while(0)
static unsigned char packet[160];
static unsigned calls,mode;
static el_u64 now_ticks;
static el_u64 fake_ticks(void){return now_ticks;}
static void field(unsigned at,el_u64 value,unsigned bytes){
    for(unsigned i=0;i<bytes;i++)packet[at+i]=(unsigned char)(value>>(8*i));
}
static void reset(void){
    memset(packet,0,sizeof(packet));calls=mode=0;now_ticks=7;
    field(0,0x00a00001314d5445ULL,8);field(8,1,8);field(16,2,8);
    field(24,0x5000000000000001ULL,8);field(32,100,8);field(44,2,4);
    field(48,1000000000,8);field(56,7,8);field(64,107,8);
    field(72,1193182,4);field(76,11932,4);field(80,7,1);
    field(112,99,8);field(120,101,8);
}
static el_i64 fake_time_call(el_u64 call,el_u64 handle,el_u64 out,el_u64 bytes){
    check(call==52&&handle==9&&bytes==160);calls++;
    memcpy((void *)out,packet,160);
    if(mode==1)return -13;
    if(mode==2)return 159;
    return 160;
}
static void rejected(el_i64 expected){
    el_tls_time before,out;memset(&out,0xa5,sizeof(out));before=out;
    check(el_tls_time_read(9,5000000000ULL,&out)==expected);
    check(!memcmp(&before,&out,sizeof(out))&&calls==1);
}
int main(void){
    unsigned cases=0;el_tls_time out={0};
    reset();check(!el_tls_time_read(9,1000000000,&out));
    check(out.instance==1&&out.generation==2&&out.ticks==7&&out.source==2);
    check(el_tls_time_validity(&out,99,101));
    check(!el_tls_time_validity(&out,100,101));
    check(!el_tls_time_validity(&out,99,100));
    check(!el_tls_time_validity(&out,101,99));cases++;
    for(unsigned offset=0;offset<8;offset++){reset();packet[offset]^=1;rejected(-EL_INVALID);cases++;}
    for(unsigned offset=132;offset<160;offset++){reset();packet[offset]=1;rejected(-EL_INVALID);cases++;}
    static const struct {unsigned offset,bytes;el_u64 value;} invalid[]={
        {8,8,0},{8,8,0x1000000000000000ULL},{16,8,0},
        {24,8,0x5000000000000002ULL},{40,4,1000000000},{44,4,0},{44,4,4},
        {72,4,0},{76,4,0},{80,1,0},{32,8,253402300800ULL},
        {112,8,100},{120,8,100},{112,8,(el_u64)-62135596801LL},
        {120,8,253402300800ULL},{48,8,~0ULL}
    };
    for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){
        reset();field(invalid[i].offset,invalid[i].value,invalid[i].bytes);rejected(-EL_INVALID);cases++;
    }
    reset();field(64,7,8);rejected(-EL_STALE);cases++;
    reset();field(64,6,8);rejected(-EL_STALE);cases++;
    reset();field(48,5000000001ULL,8);field(112,94,8);field(120,106,8);rejected(-EL_AGAIN);cases++;
    for(unsigned i=1;i<=2;i++){reset();mode=i;rejected(i==1?-13:-EL_INVALID);cases++;}
    reset();check(el_tls_time_read(9,5000000000ULL,0)==-EL_INVALID&&!calls);cases++;
    reset();check(el_tls_time_decode(0,0,&out)==-EL_INVALID);cases++;
    reset();field(32,(el_u64)-1LL,8);field(40,333333333,4);
    field(48,1333333668,8);field(112,(el_u64)-3LL,8);field(120,1,8);
    check(!el_tls_time_read(9,2000000000,&out));check(out.earliest==-3&&out.latest==1);cases++;
    reset();field(48,1,8);field(112,99,8);field(120,101,8);
    check(!el_tls_time_read(9,1,&out));cases++;
    reset();field(48,0,8);field(112,100,8);field(120,100,8);
    check(!el_tls_time_read(9,0,&out));cases++;
    reset();now_ticks=8;field(128,100000,4);field(112,99,8);field(120,101,8);
    check(!el_tls_time_read(9,2000000000,&out));check(el_tls_time_validity(&out,99,102));
    check(!el_tls_time_validity(&out,99,101));cases++;
    reset();field(32,(el_u64)253402300799LL,8);field(40,0,4);
    field(48,0,8);field(112,(el_u64)253402300799LL,8);field(120,(el_u64)253402300799LL,8);
    field(72,1,4);field(76,1,4);
    check(!el_tls_time_read(9,0,&out));check(el_tls_time_validity(&out,253402300799LL,253402300799LL));cases++;
    now_ticks=6;check(!el_tls_time_validity(&out,253402300799LL,253402300799LL));cases++;
    now_ticks=8;check(!el_tls_time_validity(&out,253402300799LL,253402300799LL));cases++;
    reset();field(32,(el_u64)(-62135596800LL),8);field(40,0,4);
    field(48,0,8);field(112,(el_u64)(-62135596800LL),8);field(120,(el_u64)(-62135596800LL),8);
    check(!el_tls_time_read(9,0,&out));check(el_tls_time_validity(&out,-62135596800LL,-62135596800LL));cases++;
    reset();check(!el_tls_time_read(9,5000000000ULL,&out));
    out.expires=out.ticks+8639870ULL;check(!el_tls_time_validity(&out,99,101));cases++;
    reset();check(!el_tls_time_read(9,5000000000ULL,&out));out.drift_ppm=1000001U;
    check(!el_tls_time_validity(&out,99,101));cases++;
    reset();check(!el_tls_time_read(9,5000000000ULL,&out));out.latest++;
    check(!el_tls_time_validity(&out,99,101));cases++;
    reset();check(!el_tls_time_read(9,5000000000ULL,&out));out.seconds=253402300799LL;
    check(!el_tls_time_validity(&out,99,101));cases++;
    reset();field(32,(el_u64)-1LL,8);field(40,333333333,4);field(48,0,8);
    field(72,3,4);field(76,1,4);field(112,(el_u64)-1LL,8);field(120,0,8);
    check(!el_tls_time_read(9,0,&out));now_ticks=8;
    check(el_tls_time_validity(&out,-1,0));
    check(!el_tls_time_validity(&out,-1,-1));check(!el_tls_time_validity(&out,0,0));cases++;
    reset();field(72,0xffffffffU,4);field(76,1,4);now_ticks=6;
    check(!el_tls_time_read(9,5000000000ULL,&out));
    check(!el_tls_time_validity(&out,0,5000000000LL));cases++;
    reset();field(32,(el_u64)-1LL,8);field(40,666666667,4);field(48,0,8);
    field(72,3,4);field(76,1,4);field(112,(el_u64)-1LL,8);field(120,0,8);field(128,0,4);
    check(!el_tls_time_read(9,0,&out));now_ticks=8;
    check(!el_tls_time_validity(&out,0,0));cases++;
    reset();field(32,(el_u64)(253402300798LL),8);field(40,0,4);field(48,0,8);
    field(72,1,4);field(76,1,4);field(112,(el_u64)253402300798LL,8);
    field(120,(el_u64)253402300798LL,8);field(128,1000000,4);now_ticks=8;
    check(!el_tls_time_read(9,0,&out));
    check(!el_tls_time_validity(&out,-62135596800LL,253402300800LL));cases++;
    printf("TLS_TIME_NATIVE_OK cases=%u transport=modeled_only",cases);putchar(10);return 0;
}
