#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ELARA_USER_ABI_H
typedef uint64_t el_u64;
typedef int64_t el_i64;
enum { EL_INVALID=22 };
static el_i64 el_call(el_u64,el_u64,el_u64,el_u64);
#include "echo.h"
static unsigned calls;
static el_u64 operation,size;
static el_i64 result;
static unsigned char sent[1472];
static el_i64 el_call(el_u64 n,el_u64 op,el_u64 ptr,el_u64 bytes) {
    assert(n==49);assert(bytes==64);const el_u64 *r=(const el_u64 *)(uintptr_t)ptr;
    ++calls;operation=op;size=r[2];
    if(op==0){assert(r[0]==9 && r[1]==0 && r[2]==0x7f000001 && r[3]==0 && r[4]==3 && r[5]==1 && !r[6] && !r[7]);return 11;}
    assert(r[0]==11 && r[3]==0 && !r[4] && !r[5] && !r[6] && !r[7]);
    if(op==1)memcpy(sent,(const void *)(uintptr_t)r[1],r[2]);
    if(op==2 && result>=0){assert((el_u64)result<=r[2]);memcpy((void *)(uintptr_t)r[1],"\x34\x12\x01\x00ping",(size_t)result);}
    return result;
}
int main(void) {
    unsigned short id=0,seq=0;unsigned char out[4]={9,9,9,9};
    assert(el_icmp4_open(0x7f000001,3,1)==11);
    result=8;assert(el_icmp4_send(11,1,"ping",4,0)==4);
    assert(operation==1 && size==8 && !memcmp(sent,"\x00\x00\x01\x00ping",8));
    unsigned previous=calls;assert(el_icmp4_send(11,1,0,1469,0)==-7 && calls==previous);
    assert(el_icmp4_send(11,1,0,1,0)==-EL_INVALID && calls==previous);
    result=-7;assert(el_icmp4_receive(11,&id,&seq,out,3,0)==-7 && size==7);
    assert(id==0 && seq==0 && out[0]==9 && out[3]==9);
    result=8;assert(el_icmp4_receive(11,&id,&seq,out,4,0)==4);
    assert(id==0x1234 && seq==1 && !memcmp(out,"ping",4));
    assert(el_icmp4_receive(11,&id,&seq,out,UINT64_MAX,0)==4 && size==1472);
    previous=calls;assert(el_icmp4_receive(11,0,&seq,out,4,0)==-EL_INVALID && calls==previous);
    assert(el_icmp4_receive(11,&id,&seq,0,4,0)==-EL_INVALID && calls==previous);
    result=2;assert(el_icmp4_send(11,1,"ping",4,0)==-5);
    assert(el_icmp4_receive(11,&id,&seq,out,4,0)==-5);
    puts("ECHO_SDK_NATIVE_OK cases=12 transport=modeled_only short_buffer_nonconsuming=1");
    return 0;
}
