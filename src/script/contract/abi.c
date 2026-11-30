/* Freestanding compiler intrinsics used by the shared no_std parser. */
#include "../../user_runtime/sdk/elara.h"
#include <stddef.h>
void *memcpy(void *out,const void *in,size_t n){return el_memcpy(out,in,(el_u64)n);}
void *memmove(void *out,const void *in,size_t n){return el_memmove(out,in,(el_u64)n);}
void *memset(void *out,int byte,size_t n){return el_memset(out,byte,(el_u64)n);}
int memcmp(const void *a,const void *b,size_t n){return el_memcmp(a,b,(el_u64)n);}
