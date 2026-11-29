volatile long life_state;
__attribute__((constructor(101))) static void initialize_first(void){life_state=3;}
__attribute__((constructor(102))) static void initialize_second(void){life_state=life_state*10+7;}
static long selected(void){return 53;}
static void *choose(void){return selected;}
long life_ifunc(void) __attribute__((ifunc("choose")));
long life_call(void){return life_ifunc();}
