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
#ifdef ELARA_INTERPRETED
extern long third_step(void),fourth_step(void);
extern void *__tls_get_addr(const el_u64 index[2]);
static el_i64 sixth_module(void *unused) {
    (void)unused;const el_u64 index[]={6,0};
    long *p=__tls_get_addr(index);
    if(*p!=73)return 81;
    *p=83;el_thread_yield();
    return *p==83?77:82;
}
#endif
int el_main(el_u64 argc,char **argv,char **envp) {
#ifdef ELARA_INTERPRETED
    el_u64 *aux=(el_u64 *)envp;
    while(*aux)aux++;
    el_u64 checked=0;
    for(aux++;*aux;aux+=2)if(aux[0]==0x60000001)checked=aux[1];
    if(checked!=2)return 89;
    if(third_step()!=32||fourth_step()!=42)return 84;
    const el_u64 sixth[]={6,0};
    long *loader_value=__tls_get_addr(sixth);
    if(*loader_value!=73)return 85;
    el_thread thread;el_i64 result;
    if(el_thread_create(&thread,sixth_module,0)||el_thread_join(thread,&result)||result!=77||*loader_value!=73)return 86;
#endif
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
#ifdef ELARA_INTERPRETED
    if(argc>1&&el_equal(argv[1],"exec"))return 49;
    const el_string path={"/bin/interpreted",16};
    const el_string args[]={{"interpreted",11},{"exec",4}};
    const el_string env[]={{"INTERP_EXEC=1",13}};
    const el_launch request={path,args,2,env,1,0,0};
    for(;;) {
        el_i64 result=el_exec(&request);
        if(result!=-EL_AGAIN)return 88;
        el_yield();
    }
#else
    return 47;
#endif
}
