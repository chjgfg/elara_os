#ifndef ELARA_COMPILER_MEMORY_H
#define ELARA_COMPILER_MEMORY_H
/* Include only after the definitions in runtime.c: aliases share their exact
 * implementation and cannot pull an unrelated compiler runtime into the ELF.
 * Weak binding preserves existing strong adapters such as the Shell contract;
 * those adapters also delegate to el_mem*. No dynamic libc exports are added. */
extern __typeof__(el_memcpy) memcpy __attribute__((weak, alias("el_memcpy"), visibility("hidden")));
extern __typeof__(el_memmove) memmove __attribute__((weak, alias("el_memmove"), visibility("hidden")));
extern __typeof__(el_memset) memset __attribute__((weak, alias("el_memset"), visibility("hidden")));
extern __typeof__(el_memcmp) memcmp __attribute__((weak, alias("el_memcmp"), visibility("hidden")));
#endif
