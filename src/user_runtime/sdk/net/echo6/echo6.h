#ifndef ELARA_NET_ECHO6_H
#define ELARA_NET_ECHO6_H
#include "../../elara.h"
/* Independent bounded Echo6 capability; no raw ICMPv6 and no implicit grant.
 * Address is sixteen network-order bytes; request words are little-endian. */
enum { EL_NET_ECHO6_BYTES=1452 };
static inline el_i64 el_icmp6_open(const unsigned char ipv6[16],el_u64 rights,int cloexec) {
    if(!ipv6)return -EL_INVALID;
    el_u64 high=0,low=0;
    for(int i=0;i<8;i++){high=(high<<8)|ipv6[i];low=(low<<8)|ipv6[i+8];}
    el_u64 r[8]={10,0,high,low,rights,(el_u64)cloexec,0,0};
    return el_call(49,0,(el_u64)r,sizeof(r));
}
/* Successful send/receive return payload bytes, excluding the 4-byte metadata. */
static inline el_i64 el_icmp6_send(el_u64 h,unsigned short sequence,const void *payload,el_u64 n,int blocking) {
    unsigned char packet[1456];if(n>EL_NET_ECHO6_BYTES)return -7;
    if(n && !payload)return -EL_INVALID;
    packet[0]=0;packet[1]=0;packet[2]=(unsigned char)sequence;packet[3]=(unsigned char)(sequence>>8);
    const unsigned char *source=payload;for(el_u64 i=0;i<n;i++)packet[4+i]=source[i];
    el_u64 r[8]={h,(el_u64)packet,n+4,(el_u64)blocking,0,0,0,0};
    el_i64 result=el_call(49,1,(el_u64)r,sizeof(r));
    if(result<0)return result;
    return result==(el_i64)(n+4)?result-4:-5;
}
static inline el_i64 el_icmp6_receive(el_u64 h,unsigned short *identifier,unsigned short *sequence,void *payload,el_u64 capacity,int blocking) {
    unsigned char packet[1456];
    if(!identifier || !sequence || (capacity && !payload))return -EL_INVALID;
    el_u64 size=capacity>EL_NET_ECHO6_BYTES?1456:capacity+4;
    el_u64 r[8]={h,(el_u64)packet,size,(el_u64)blocking,0,0,0,0};
    el_i64 n=el_call(49,2,(el_u64)r,sizeof(r));if(n<0)return n;
    if(n<4 || (el_u64)n>size)return -5;
    *identifier=(unsigned short)(packet[0]|((unsigned short)packet[1]<<8));
    *sequence=(unsigned short)(packet[2]|((unsigned short)packet[3]<<8));
    unsigned char *target=payload;for(el_u64 i=0;i<(el_u64)n-4;i++)target[i]=packet[4+i];
    return n-4;
}
#endif
