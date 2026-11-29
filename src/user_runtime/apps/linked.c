#include "../sdk/elara.h"
extern long shared_value;
extern long library_step(long);
extern long legacy_step(long);
__asm__(".symver legacy_step,library_step@ELARA_1");
extern long second_step(long);
extern __thread long library_tls;
__thread long private_tls=11;
__thread long zero_tls;
static long *const sealed_pointer=&shared_value;
/* Compiler must retain an actual relocation in .data.rel.ro. */
long *const *relro_address(void) {return &sealed_pointer;}
int el_main(el_u64 argc,char **argv,char **envp) {
    (void)envp;
    if(argc>1&&el_equal(argv[1],"relro")) {
        *(long *volatile *)relro_address()=0;return 98;
    }
    if(private_tls!=11||zero_tls!=0||library_tls!=23)return 91;
    if(*sealed_pointer!=31||library_step(2)!=56||legacy_step(3)!=104||second_step(3)!=10)return 92;
    private_tls=17;zero_tls=19;library_tls=29;
    el_i64 child=el_fork();if(child<0)return 93;
    if(!child) {
        if(private_tls!=17||zero_tls!=19||library_tls!=29)return 94;
        private_tls=101;library_tls=103;return 43;
    }
    if(el_wait(child)!=43||private_tls!=17||zero_tls!=19||library_tls!=29)return 95;
    el_u64 until=el_ticks()+3;
    while(el_ticks()<until) {if(private_tls!=17||library_tls!=29)return 96;}
    return 47;
}
