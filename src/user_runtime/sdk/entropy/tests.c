#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <string.h>
#include "../elara.h"
static el_i64 fake_call(el_u64,el_u64,el_u64,el_u64);
#define EL_ENTROPY_SYSCALL fake_call
#include "entropy.h"
static unsigned char encoded[256];
static el_i64 returned;
static unsigned calls;
static el_i64 fake_call(el_u64 syscall,el_u64 fd,el_u64 out,el_u64 count){
    assert(syscall==50&&fd==7&&count==80);calls++;memcpy((void *)out,encoded,count);return returned;
}
static void valid(void){
    memset(encoded,0,sizeof(encoded));memcpy(encoded,"ERS1",4);encoded[4]=1;encoded[6]=48;
    encoded[8]=1;encoded[10]=1;encoded[12]=1;encoded[16]=3;encoded[24]=2;encoded[32]=4;encoded[40]=32;
    memset(encoded+48,0x5a,32);returned=80;
}
int main(void){
    unsigned char seed[32];el_entropy_info info;unsigned count=0;
    valid();memset(seed,0xa5,sizeof(seed));memset(&info,0,sizeof(info));
    assert(el_entropy_seed(7,seed,32,&info)==32);assert(info.instance==3&&info.generation==2&&info.object==4&&info.source==1&&info.quality==1&&info.flags==1);count++;
    for(unsigned i=0;i<32;i++)assert(seed[i]==0x5a);
    for(unsigned offset=0;offset<48;offset++){
        valid();encoded[offset]^=0x80;memset(seed,0xa5,sizeof(seed));memset(&info,0,sizeof(info));
        /* Nonzero identity fields remain valid provenance, not an allowlist. */
        if(offset>=16&&offset<40)continue;
        assert(el_entropy_seed(7,seed,32,&info)==-EL_INVALID);
        for(unsigned i=0;i<32;i++)assert(seed[i]==0xa5);assert(!info.instance&&!info.generation&&!info.object);count++;
    }
    for(unsigned offset=16;offset<=32;offset+=8){valid();memset(encoded+offset,0,8);memset(seed,0xa5,sizeof(seed));memset(&info,0,sizeof(info));assert(el_entropy_seed(7,seed,32,&info)==-EL_INVALID);count++;}
    for(unsigned mode=0;mode<5;mode++){
        valid();returned=mode==0?-13:mode==1?-38:mode==2?-11:mode==3?0:79;
        memset(seed,0xa5,sizeof(seed));memset(&info,0,sizeof(info));
        assert(el_entropy_seed(7,seed,32,&info)==(returned<0?returned:-5));
        for(unsigned i=0;i<32;i++)assert(seed[i]==0xa5);assert(!info.instance&&!info.generation&&!info.object);count++;
    }
    unsigned before=calls;
    assert(el_entropy_seed(7,seed,0,&info)==-EL_INVALID);assert(el_entropy_seed(7,seed,209,&info)==-EL_INVALID);
    assert(el_entropy_seed(7,0,32,&info)==-EL_INVALID);assert(el_entropy_seed(7,seed,32,0)==-EL_INVALID);assert(calls==before);count+=4;
    return count==37?0:1;
}
