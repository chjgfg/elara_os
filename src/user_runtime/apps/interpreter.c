/* Self-contained Elara eager-link interpreter, not a Linux ld.so. */
#include "../sdk/elara.h"
extern void _start(void);
static __thread volatile el_u64 loader_tls __attribute__((tls_model("initial-exec")))=37;
static __thread volatile el_u64 loader_zero __attribute__((tls_model("initial-exec")));
static el_u64 anchor=41;
static el_u64 *const relocated=&anchor;
typedef struct { unsigned kind,flags; el_u64 offset,address,physical,bytes,memory,align; } phdr;
_Static_assert(sizeof(phdr)==56,"ELF64 program header");
el_u64 el_interpret(el_u64 *stack) {
    if(((el_u64)stack&15)||stack[0]>32||loader_tls!=37||loader_zero||*relocated!=41)return 0;
    el_u64 *p=stack+stack[0]+2;
    for(unsigned n=0;*p;n++,p++)if(n>=32)return 0;
    el_u64 address=0,count=0,size=0,base=0,entry=0,pages=0,*protocol=0;
    for(p++;*p;p+=2) {
        if(p[0]==3)address=p[1];else if(p[0]==4)size=p[1];
        else if(p[0]==5)count=p[1];else if(p[0]==6)pages=p[1];
        else if(p[0]==7)base=p[1];else if(p[0]==9)entry=p[1];
        else if(p[0]==0x60000001)protocol=p+1;
    }
    if(!protocol||*protocol!=1||base!=0x40500000||size!=sizeof(phdr)||pages!=4096||!count||count>32)return 0;
    if(address<0x40000000||address+count*size>base||entry<0x40000000||entry>=base)return 0;
    if((el_u64)&_start<base||(el_u64)&_start>=base+0x100000)return 0;
    const phdr *headers=(const phdr *)address;
    unsigned interp=0,mapped=0,executable=0;
    for(el_u64 i=0;i<count;i++) {
        const phdr *h=headers+i;
        if(h->kind==3)interp++;
        if(h->kind!=1)continue;
        el_u64 start=0x40000000+h->address;
        if(start<=address&&address+count*size<=start+h->bytes)mapped++;
        if((h->flags&1)&&start<=entry&&entry<start+h->bytes)executable++;
    }
    if(interp!=1||mapped!=1||executable!=1)return 0;
    loader_tls=73;loader_zero=79;
    *protocol=2;
    return entry;
}
