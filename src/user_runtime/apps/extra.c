/* Two actual DSO TLS modules keep the interpreter at DTV module six. */
#ifndef EXTRA_STEP
#error EXTRA_STEP must name this DSO's entry
#endif
static __thread long value=EXTRA_VALUE;
long EXTRA_STEP(void) { return ++value; }
