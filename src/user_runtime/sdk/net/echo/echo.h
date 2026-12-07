#ifndef ELARA_NET_ECHO_H
#define ELARA_NET_ECHO_H
#include "../../elara.h"
/* Independent ICMPv4 grant, one live capability per interface and one request
 * in flight. Identifier is kernel-owned and never reused. Sequences must
 * increase within a descriptor; close/reopen after timeout. No raw ICMP. */
enum { EL_NET_ECHO_BYTES=1468 };
static inline el_i64 el_icmp4_open(el_u64 ipv4,el_u64 rights,int cloexec) {
    el_u64 r[8]={9,0,ipv4,0,rights,(el_u64)cloexec,0,0};
    return el_call(49,0,(el_u64)r,sizeof(r));
}
/* Successful send/receive return payload bytes, excluding the 4-byte metadata. */
static inline el_i64 el_icmp4_send(el_u64 h,unsigned short sequence,const void *payload,el_u64 n,int blocking) {
    unsigned char packet[1472];if(n>EL_NET_ECHO_BYTES)return -7;
    if(n && !payload)return -EL_INVALID;
    packet[0]=0;packet[1]=0;packet[2]=(unsigned char)sequence;packet[3]=(unsigned char)(sequence>>8);
    const unsigned char *source=payload;for(el_u64 i=0;i<n;i++)packet[4+i]=source[i];
    el_u64 r[8]={h,(el_u64)packet,n+4,(el_u64)blocking,0,0,0,0};
    el_i64 result=el_call(49,1,(el_u64)r,sizeof(r));
    if(result<0)return result;
    return result==(el_i64)(n+4)?result-4:-5;
}
static inline el_i64 el_icmp4_receive(el_u64 h,unsigned short *identifier,unsigned short *sequence,void *payload,el_u64 capacity,int blocking) {
    unsigned char packet[1472];
    if(!identifier || !sequence || (capacity && !payload))return -EL_INVALID;
    el_u64 size=capacity>EL_NET_ECHO_BYTES?1472:capacity+4;
    el_u64 r[8]={h,(el_u64)packet,size,(el_u64)blocking,0,0,0,0};
    el_i64 n=el_call(49,2,(el_u64)r,sizeof(r));if(n<0)return n;
    if(n<4 || (el_u64)n>size)return -5;
    *identifier=(unsigned short)(packet[0]|((unsigned short)packet[1]<<8));
    *sequence=(unsigned short)(packet[2]|((unsigned short)packet[3]<<8));
    unsigned char *target=payload;for(el_u64 i=0;i<(el_u64)n-4;i++)target[i]=packet[4+i];
    return n-4;
}
#endif
