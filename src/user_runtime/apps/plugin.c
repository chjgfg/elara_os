#include "../sdk/elara.h"
/* A self-contained RTLD_LOCAL object, including its TLS ABI entry point. */
__thread long plugin_tls=29;
__thread long plugin_zero;
long plugin_state;
el_u64 plugin_output;
__attribute__((visibility("hidden"))) void *__tls_get_addr(const el_u64 index[2]) {
    el_u64 *dtv;__asm__("movq %%fs:8,%0":"=r"(dtv));
    if(!index[0]||index[0]>EL_TLS_MODULES||!dtv[2+index[0]*2])__builtin_trap();
    return (void *)(dtv[2+index[0]*2]+index[1]);
}
__attribute__((constructor)) static void initialize(void){if(plugin_tls!=29||plugin_zero)__builtin_trap();plugin_state=71;}
static long implementation(void){return plugin_state+plugin_tls+plugin_zero;}
static void *choose(void){return implementation;}
long plugin_function(void) __attribute__((ifunc("choose")));
long plugin_call(void){return plugin_function();}
__attribute__((destructor)) static void finalize(void){
    if(plugin_output){const char message[]="DLCLOSE_FINI_RING3_OK\n";el_i64 n;do{n=el_write(plugin_output,message,sizeof(message)-1);if(n==-EL_AGAIN)el_yield();}while(n==-EL_AGAIN);if(n!=sizeof(message)-1)__builtin_trap();}
    plugin_state=0;
}
