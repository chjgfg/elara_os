#ifndef ELARA_TLS_PLATFORM_H
#define ELARA_TLS_PLATFORM_H
#include <stddef.h>
#include "../elara.h"
#include "../entropy/entropy.h"
#define EL_TLS_ALLOCATION_SLOTS 128U
typedef struct {
    el_u64 calls,seed_bytes,allocations,live_bytes,peak_bytes;
    el_u64 active_allocations,peak_allocations,slot_exhaustions,byte_limit_exhaustions,allocator_failures;
    el_i64 source_error,cleanup_error;
    el_entropy_info source;
} el_tls_platform_report;
/* A single synchronous owner; virtualized approval is a trusted composition
 * input, never an environment-granted right. */
int el_tls_platform_begin(el_u64 entropy,el_u64 deadline,unsigned virtualized);
int el_tls_platform_end(el_tls_platform_report *);
void *el_tls_calloc(size_t,size_t);
void el_tls_free(void *);
void el_tls_zeroize(void *,size_t);
#endif
