#ifndef ELARA_TLS_ROOT_STORE_API_H
#define ELARA_TLS_ROOT_STORE_API_H

#include "../../elara.h"
#include <psa/crypto.h>

#define EL_TLS_ROOT_STORE_PATH "/etc/tls/server-auth-roots.bin"
#define EL_TLS_ROOT_STORE_MAGIC0 'E'
#define EL_TLS_ROOT_STORE_MAGIC1 'T'
#define EL_TLS_ROOT_STORE_MAGIC2 'B'
#define EL_TLS_ROOT_STORE_MAGIC3 '1'
#define EL_TLS_ROOT_STORE_MAX_BYTES 131072U
#define EL_TLS_ROOT_STORE_MAX_ROOTS 113U
#define EL_TLS_ROOT_DER_MAX 2048U

typedef struct {
    el_i64 handle;
    el_u64 deadline;
    el_u64 length;
    el_u64 count;
    el_u64 index;
    psa_hash_operation_t hash;
    unsigned hash_active;
} el_tls_root_store;

typedef struct {
    unsigned char sha256[32];
    el_u64 distrust_after;
    el_u64 der_length;
} el_tls_root_entry;

/* The file is a read-only boot-archive object. No /data fallback is allowed. */
el_i64 el_tls_root_store_open(el_tls_root_store *, el_u64 deadline);
el_i64 el_tls_root_store_next(el_tls_root_store *, el_tls_root_entry *,
                              unsigned char *der, el_u64 capacity);
el_i64 el_tls_root_store_close(el_tls_root_store *);

#endif
