#ifndef ELARA_ENTROPY_H
#define ELARA_ENTROPY_H
#include "../elara.h"
enum { EL_ENTROPY_HEADER=48, EL_ENTROPY_MAX=208, EL_ENTROPY_PACKET=256 };
typedef struct { el_u64 instance,generation,object; unsigned source,quality,flags; } el_entropy_info;
static inline el_u64 el_entropy_le(const unsigned char *p,unsigned bytes) {
    /* Fixed ERS1 widths stay byte-based, alignment-independent and bounded. */
    if(bytes==2||bytes==4||bytes==8){
        el_u64 value=(el_u64)p[0]|((el_u64)p[1]<<8);if(bytes==2)return value;
        value|=((el_u64)p[2]<<16)|((el_u64)p[3]<<24);if(bytes==4)return value;
        return value|((el_u64)p[4]<<32)|((el_u64)p[5]<<40)|((el_u64)p[6]<<48)|((el_u64)p[7]<<56);
    }
    el_u64 value=0;for(unsigned i=0;i<bytes;i++)value|=(el_u64)p[i]<<(8*i);return value;
}
/* This validates provenance fields, not the physical quality of an entropy
 * source. The kernel must explicitly trust the selected CPU/provider. */
static inline el_i64 el_entropy_decode(const unsigned char *packet,el_u64 packet_bytes,
        void *output,el_u64 bytes,el_entropy_info *info) {
    if(!packet||!output||!info||!bytes||bytes>EL_ENTROPY_MAX||packet_bytes!=EL_ENTROPY_HEADER+bytes)return -EL_INVALID;
    if(el_entropy_le(packet,8)!=0x0030000131535245UL||
       el_entropy_le(packet+8,4)!=0x00010001UL||
       el_entropy_le(packet+12,4)>1||!el_entropy_le(packet+16,8)||
       !el_entropy_le(packet+24,8)||!el_entropy_le(packet+32,8)||el_entropy_le(packet+40,8)!=bytes)return -EL_INVALID;
    el_entropy_info parsed={el_entropy_le(packet+16,8),el_entropy_le(packet+24,8),
        el_entropy_le(packet+32,8),(unsigned)el_entropy_le(packet+8,2),
        (unsigned)el_entropy_le(packet+10,2),(unsigned)el_entropy_le(packet+12,4)};
    for(el_u64 i=0;i<bytes;i++)((unsigned char *)output)[i]=packet[EL_ENTROPY_HEADER+i];
    *info=parsed;return (el_i64)bytes;
}
#ifndef EL_ENTROPY_SYSCALL
#define EL_ENTROPY_SYSCALL el_call
#endif
static inline el_i64 el_entropy_seed(el_u64 handle,void *output,el_u64 bytes,el_entropy_info *info) {
    if(!output||!info||!bytes||bytes>EL_ENTROPY_MAX)return -EL_INVALID;
    unsigned char packet[EL_ENTROPY_PACKET];
    el_u64 count=EL_ENTROPY_HEADER+bytes;
    el_i64 result=EL_ENTROPY_SYSCALL(50,handle,(el_u64)packet,count);
    if(result<0)return result;
    if((el_u64)result!=count)return -5;
    return el_entropy_decode(packet,count,output,bytes,info);
}
#endif
