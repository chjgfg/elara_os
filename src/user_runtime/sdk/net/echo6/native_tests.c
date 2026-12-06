#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ELARA_USER_ABI_H
typedef uint64_t el_u64;
typedef int64_t el_i64;
enum { EL_INVALID=22 };
static el_i64 el_call(el_u64,el_u64,el_u64,el_u64);
#include "echo6.h"
static unsigned calls;
static el_u64 operation,size;
static el_i64 result;
static unsigned char sent[1456];
static el_i64 el_call(el_u64 number,el_u64 op,el_u64 ptr,el_u64 bytes) {
    assert(number==49 && bytes==64);const el_u64 *r=(const el_u64 *)(uintptr_t)ptr;
    ++calls;operation=op;size=r[2];
    if(op==0){assert(r[0]==10 && !r[1] && r[2]==UINT64_C(0x20010db812345678) && r[3]==UINT64_C(0x9abcdef013572468) && r[4]==3 && r[5]==1 && !r[6] && !r[7]);return 11;}
    assert((op==1 || op==2) && r[0]==11 && !r[3] && !r[4] && !r[5] && !r[6] && !r[7]);
    if(op==1)memcpy(sent,(const void *)(uintptr_t)r[1],r[2]);
    if(op==2 && result>=4 && (el_u64)result<=r[2]){
        unsigned char *out=(unsigned char *)(uintptr_t)r[1];
        out[0]=0x34;out[1]=0x12;out[2]=0x78;out[3]=0x56;
        for(el_u64 i=4;i<(el_u64)result;i++)out[i]=(unsigned char)(i-4);
    }
    return result;
}
int main(void) {
    const unsigned char address[16]={0x20,1,0x0d,0xb8,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,0x13,0x57,0x24,0x68};
    unsigned char payload[1452],out[1452];for(unsigned i=0;i<1452;i++)payload[i]=(unsigned char)i;
    unsigned short id=0,seq=0;unsigned previous;
    assert(el_icmp6_open(address,3,1)==11);previous=calls;
    assert(el_icmp6_open(0,3,1)==-EL_INVALID && calls==previous);
    result=1456;assert(el_icmp6_send(11,0x5678,payload,1452,0)==1452);
    assert(operation==1 && size==1456 && !memcmp(sent,"\x00\x00\x78\x56",4) && !memcmp(sent+4,payload,1452));
    previous=calls;assert(el_icmp6_send(11,1,payload,1453,0)==-7 && calls==previous);
    assert(el_icmp6_send(11,1,0,1,0)==-EL_INVALID && calls==previous);
    result=4;assert(el_icmp6_send(11,1,0,0,0)==0 && size==4);
    result=5;assert(el_icmp6_send(11,1,payload,1,0)==1 && size==5);
    result=4;assert(el_icmp6_send(11,1,payload,1,0)==-5);
    result=-11;assert(el_icmp6_send(11,1,payload,1,0)==-11);
    memset(out,0xff,sizeof(out));result=-7;
    assert(el_icmp6_receive(11,&id,&seq,out,3,0)==-7 && size==7 && !id && !seq && out[0]==0xff);
    result=1456;assert(el_icmp6_receive(11,&id,&seq,out,UINT64_MAX,0)==1452 && size==1456);
    assert(id==0x1234 && seq==0x5678 && !memcmp(out,payload,1452));
    previous=calls;assert(el_icmp6_receive(11,0,&seq,out,1,0)==-EL_INVALID && calls==previous);
    assert(el_icmp6_receive(11,&id,0,out,1,0)==-EL_INVALID && calls==previous);
    assert(el_icmp6_receive(11,&id,&seq,0,1,0)==-EL_INVALID && calls==previous);
    id=seq=9;result=3;assert(el_icmp6_receive(11,&id,&seq,out,1,0)==-5 && id==9 && seq==9);
    result=6;assert(el_icmp6_receive(11,&id,&seq,out,1,0)==-5 && id==9 && seq==9);
    result=4;assert(el_icmp6_receive(11,&id,&seq,0,0,0)==0 && size==4 && id==0x1234 && seq==0x5678);
    puts("ECHO6_SDK_NATIVE_OK transport=modeled_only payload_limit=1452 metadata=4");
    return 0;
}
