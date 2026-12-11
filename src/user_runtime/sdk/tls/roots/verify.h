#ifndef ELARA_TLS_ROOT_VERIFY_H
#define ELARA_TLS_ROOT_VERIFY_H

#include "../time.h"
#include "store.h"
#include "root_store.h"
#include <mbedtls/x509_crt.h>
#include <mbedtls/ssl.h>

#define EL_TLS_ROOT_CANDIDATES_MAX 16U
#define EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX 8U
#define EL_TLS_ROOT_ISSUER_KEY_MAX 512U
#define EL_TLS_ROOT_CA_TRACE_MAX 4U

typedef struct {
    unsigned char sha256[32];
    el_u64 distrust_after;
    unsigned short subject_key_length;
    unsigned char subject_key_sha256[32];
} el_tls_root_metadata;
_Static_assert(sizeof(el_tls_root_metadata) <= 80, "bounded root-name index");

typedef struct {
    el_u64 time_handle;
    el_u64 deadline;
    el_u64 max_error_ns;
    unsigned candidate_count;
    struct {
        unsigned char sha256[32];
        el_u64 distrust_after;
    } candidates[EL_TLS_ROOT_CANDIDATES_MAX];
    unsigned issuer_miss_count;
    unsigned short issuer_key_lengths[EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX];
    unsigned char (*issuer_miss_cache)[EL_TLS_ROOT_ISSUER_KEY_MAX];
    el_tls_root_metadata *prepared_roots;
    unsigned prepared_root_count;
    unsigned prepared_roots_ready;
    unsigned issuer_fallback_scans;
    unsigned issuer_fallback_roots;
    el_i64 last_error;
    unsigned failure_stage;
    int failure_depth;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    unsigned ca_callback_count;
    unsigned ca_candidate_total;
    unsigned ca_candidate_peak;
    unsigned issuer_fallback_hits;
    unsigned ca_trace_count;
    unsigned short ca_trace_key_lengths[EL_TLS_ROOT_CA_TRACE_MAX];
    unsigned ca_trace_candidate_counts[EL_TLS_ROOT_CA_TRACE_MAX];
    unsigned ca_trace_child_der_lengths[EL_TLS_ROOT_CA_TRACE_MAX];
    unsigned char ca_trace_keys[EL_TLS_ROOT_CA_TRACE_MAX][EL_TLS_ROOT_ISSUER_KEY_MAX];
    unsigned char ca_trace_candidate_sha256[EL_TLS_ROOT_CA_TRACE_MAX][32];
    unsigned char ca_trace_child_der_sha256[EL_TLS_ROOT_CA_TRACE_MAX][32];
    el_u64 ca_callback_begin_tick;
    el_u64 ca_callback_end_tick;
    el_u64 root_entries_read;
    el_u64 root_entries_hashed;
    el_u64 root_entries_parsed;
#endif
} el_tls_root_verify;

void el_tls_root_verify_init(el_tls_root_verify *, el_u64 time_handle,
                             el_u64 deadline, el_u64 max_error_ns);
void el_tls_root_verify_free(el_tls_root_verify *);
int el_tls_root_verify_prepare(el_tls_root_verify *);
int el_tls_root_ca_callback(void *, const mbedtls_x509_crt *, mbedtls_x509_crt **);
int el_tls_root_time_callback(void *, mbedtls_x509_crt *, int, uint32_t *);
int el_tls_root_server_usage(const mbedtls_x509_crt *leaf);
int el_tls_root_ssl_config(mbedtls_ssl_config *, el_tls_root_verify *);

#endif
