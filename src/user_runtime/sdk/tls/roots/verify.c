#include "verify.h"
#include "root_store.h"
#include "../platform.h"
#include <mbedtls/platform.h>
#include <mbedtls/oid.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

static const int secure_ciphersuites[] = {
    MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    0,
};

static const uint16_t secure_signature_algorithms[] = {
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA512,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA384,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_PSS_SHA512,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_PSS_SHA384,
    MBEDTLS_TLS1_3_SIG_RSA_PSS_PSS_SHA256,
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP521R1_SHA512,
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP384R1_SHA384,
    MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256,
    MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA512,
    MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA384,
    MBEDTLS_TLS1_3_SIG_RSA_PKCS1_SHA256,
    MBEDTLS_TLS1_3_SIG_NONE,
};

#if defined(MBEDTLS_SSL_ALPN)
static const char *const https_alpn_protocols[] = {
    "http/1.1",
    NULL,
};
#endif

typedef struct {
    mbedtls_x509_crt *head;
    mbedtls_x509_crt *tail;
    unsigned count;
} candidate_list;

static void zero(void *p, size_t n) { el_tls_zeroize(p, n); }

static void record_ca_trace(el_tls_root_verify *context, const mbedtls_x509_crt *child,
                            const unsigned char *key, size_t key_length) {
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    unsigned index = context->ca_trace_count;
    if (index < EL_TLS_ROOT_CA_TRACE_MAX) {
        if (key_length > EL_TLS_ROOT_ISSUER_KEY_MAX) key_length = 0;
        context->ca_trace_key_lengths[index] = (unsigned short)key_length;
        if (key_length) el_memcpy(context->ca_trace_keys[index], key, key_length);
        context->ca_trace_child_der_lengths[index] =
            child->raw.len <= 65535U ? (unsigned)child->raw.len : 0;
        size_t digest_length = 0;
        if (child->raw.len > 0 && child->raw.len <= 65535U &&
            psa_hash_compute(PSA_ALG_SHA_256, child->raw.p, child->raw.len,
                             context->ca_trace_child_der_sha256[index], 32,
                             &digest_length) != PSA_SUCCESS) {
            context->ca_trace_child_der_lengths[index] = 0;
            zero(context->ca_trace_child_der_sha256[index],
                 sizeof(context->ca_trace_child_der_sha256[index]));
        }
        context->ca_trace_candidate_counts[index] = context->candidate_count;
        if (context->candidate_count)
            el_memcpy(context->ca_trace_candidate_sha256[index],
                      context->candidates[0].sha256,
                      sizeof(context->ca_trace_candidate_sha256[index]));
        ++context->ca_trace_count;
    }
#else
    (void)context; (void)child; (void)key; (void)key_length;
#endif
}

static int bytes_equal(const unsigned char *a, const unsigned char *b, size_t n) {
    unsigned char difference = 0;
    for (size_t i = 0; i < n; ++i) difference |= (unsigned char)(a[i] ^ b[i]);
    return difference == 0;
}

static int ascii_lower(unsigned char c) {
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

/* This is a superset of Mbed TLS 4.1.2 x509_name_cmp: omitting RDN grouping
 * can add candidates, while ordered OID/value checks cannot drop a provider match. */
static int name_may_match(const mbedtls_x509_name *a, const mbedtls_x509_name *b) {
    while (a && b) {
        if (a->oid.tag != b->oid.tag || a->oid.len != b->oid.len ||
            !bytes_equal(a->oid.p, b->oid.p, a->oid.len) || a->val.len != b->val.len) return 0;
        if (a->val.tag == b->val.tag) {
            if (!bytes_equal(a->val.p, b->val.p, a->val.len)) return 0;
        } else {
            unsigned at = a->val.tag, bt = b->val.tag;
            if (!((at == MBEDTLS_ASN1_UTF8_STRING || at == MBEDTLS_ASN1_PRINTABLE_STRING) &&
                  (bt == MBEDTLS_ASN1_UTF8_STRING || bt == MBEDTLS_ASN1_PRINTABLE_STRING))) return 0;
            for (size_t i = 0; i < a->val.len; ++i)
                if (ascii_lower(a->val.p[i]) != ascii_lower(b->val.p[i])) return 0;
        }
        a = a->next;
        b = b->next;
    }
    return !a && !b;
}

static int hash_der(const unsigned char *der, size_t length, unsigned char output[32]) {
    size_t output_length = 0;
    return psa_hash_compute(PSA_ALG_SHA_256, der, length, output, 32, &output_length) == PSA_SUCCESS
        && output_length == 32;
}

static int add_candidate(candidate_list *list, const unsigned char *der, size_t length) {
    if (list->count == EL_TLS_ROOT_CANDIDATES_MAX) return -1;
    if (!list->head) {
        list->head = mbedtls_calloc(1, sizeof(*list->head));
        if (!list->head) return -1;
        mbedtls_x509_crt_init(list->head);
    }
    if (mbedtls_x509_crt_parse_der(list->head, der, length) != 0) return -1;
    list->tail = list->head;
    while (list->tail->next) list->tail = list->tail->next;
    ++list->count;
    return 0;
}

static size_t issuer_key(const mbedtls_x509_name *name, unsigned char *output, size_t capacity);

void el_tls_root_verify_init(el_tls_root_verify *context, el_u64 time_handle,
                             el_u64 deadline, el_u64 max_error_ns) {
    if (!context) return;
    el_memset(context, 0, sizeof(*context));
    context->time_handle = time_handle;
    context->deadline = deadline;
    context->max_error_ns = max_error_ns;
}

void el_tls_root_verify_free(el_tls_root_verify *context) {
    if (!context) return;
    if (context->prepared_roots) {
        zero(context->prepared_roots,
             sizeof(*context->prepared_roots) * EL_TLS_ROOT_STORE_MAX_ROOTS);
        mbedtls_free(context->prepared_roots);
    }
    context->prepared_roots = NULL;
    context->prepared_root_count = 0;
    context->prepared_roots_ready = 0;
    if (context->issuer_miss_cache) {
        zero(context->issuer_miss_cache,
             sizeof(*context->issuer_miss_cache) * EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX);
        mbedtls_free(context->issuer_miss_cache);
    }
    context->issuer_miss_cache = NULL;
    context->issuer_miss_count = 0;
    zero(context->issuer_key_lengths, sizeof(context->issuer_key_lengths));
}

int el_tls_root_verify_prepare(el_tls_root_verify *context) {
    if (!context || !context->time_handle || !context->deadline ||
        el_ticks() >= context->deadline) return MBEDTLS_ERR_X509_FATAL_ERROR;
    if (context->prepared_roots_ready) return 0;
    el_tls_root_store store = {.handle = -1};
    el_tls_root_entry entry;
    unsigned char der[EL_TLS_ROOT_DER_MAX], fingerprint[32];
    el_i64 status = 0;
    status = el_tls_root_store_open(&store, context->deadline);
    if (status < 0) goto failed;
    context->prepared_roots = mbedtls_calloc(EL_TLS_ROOT_STORE_MAX_ROOTS,
                                              sizeof(*context->prepared_roots));
    if (!context->prepared_roots) { status = -EL_NOMEM; goto failed; }
    for (;;) {
        status = el_tls_root_store_next(&store, &entry, der, sizeof(der));
        if (status == 0) break;
        if (status < 0 || context->prepared_root_count >= EL_TLS_ROOT_STORE_MAX_ROOTS)
            goto failed;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
        ++context->root_entries_read;
        ++context->root_entries_hashed;
        ++context->root_entries_parsed;
#endif
        if (!hash_der(der, (size_t)status, fingerprint) ||
            !bytes_equal(fingerprint, entry.sha256, sizeof(fingerprint))) {
            status = -EL_INVALID; goto failed;
        }
        mbedtls_x509_crt parsed;
        mbedtls_x509_crt_init(&parsed);
        int parse_status = mbedtls_x509_crt_parse_der_nocopy(&parsed, der,
                                                             (size_t)status);
        if (parse_status != 0) {
            mbedtls_x509_crt_free(&parsed);
            status = parse_status; goto failed;
        }
        if (parsed.next) {
            mbedtls_x509_crt_free(&parsed); status = -EL_INVALID; goto failed;
        }
        unsigned root_index = context->prepared_root_count++;
        el_memcpy(context->prepared_roots[root_index].sha256, entry.sha256,
                  sizeof(entry.sha256));
        context->prepared_roots[root_index].distrust_after = entry.distrust_after;
        unsigned char subject_key[EL_TLS_ROOT_ISSUER_KEY_MAX];
        size_t key_length = issuer_key(&parsed.subject, subject_key, sizeof(subject_key));
        if (!key_length || !hash_der(subject_key, key_length,
                context->prepared_roots[root_index].subject_key_sha256)) {
            zero(subject_key, sizeof(subject_key));
            mbedtls_x509_crt_free(&parsed); status = -EL_INVALID; goto failed;
        }
        zero(subject_key, sizeof(subject_key));
        context->prepared_roots[root_index].subject_key_length = (unsigned short)key_length;
        mbedtls_x509_crt_free(&parsed);
        zero(der, (size_t)status);
        if (el_ticks() >= context->deadline) { status = -EL_INTR; goto failed; }
    }
    if (el_tls_root_store_close(&store) < 0 ||
        context->prepared_root_count != EL_TLS_ROOT_COUNT) {
        status = -EL_INVALID; goto failed;
    }
    zero(der, sizeof(der));
    zero(fingerprint, sizeof(fingerprint));
    context->prepared_roots_ready = 1;
    return 0;

failed:
    context->last_error = status < 0 ? status : -EL_INVALID;
    context->failure_stage = 4;
    context->prepared_root_count = 0;
    context->prepared_roots_ready = 0;
    (void)el_tls_root_store_close(&store);
    if (context->prepared_roots) {
        zero(context->prepared_roots,
             sizeof(*context->prepared_roots) * EL_TLS_ROOT_STORE_MAX_ROOTS);
        mbedtls_free(context->prepared_roots);
        context->prepared_roots = NULL;
    }
    zero(der, sizeof(der));
    zero(fingerprint, sizeof(fingerprint));
    return MBEDTLS_ERR_X509_FATAL_ERROR;
}

static size_t issuer_key(const mbedtls_x509_name *name, unsigned char *output, size_t capacity) {
    size_t used = 0;
    for (const mbedtls_x509_name *item = name; item; item = item->next) {
        size_t needed = 7 + item->oid.len + item->val.len;
        if (item->oid.len > 65535 || item->val.len > 65535 || needed > capacity - used) return 0;
        output[used++] = (unsigned char)(item->oid.tag >> 8);
        output[used++] = (unsigned char)item->oid.tag;
        output[used++] = (unsigned char)(item->oid.len >> 8);
        output[used++] = (unsigned char)item->oid.len;
        el_memcpy(output + used, item->oid.p, item->oid.len); used += item->oid.len;
        unsigned string = item->val.tag == MBEDTLS_ASN1_UTF8_STRING ||
                          item->val.tag == MBEDTLS_ASN1_PRINTABLE_STRING;
        output[used++] = string ? 0x7f : item->val.tag;
        output[used++] = (unsigned char)(item->val.len >> 8);
        output[used++] = (unsigned char)item->val.len;
        for (size_t i = 0; i < item->val.len; ++i)
            output[used++] = string ? (unsigned char)ascii_lower(item->val.p[i]) : item->val.p[i];
    }
    return used;
}

int el_tls_root_ca_callback(void *opaque, const mbedtls_x509_crt *child,
                            mbedtls_x509_crt **candidate_cas) {
    el_tls_root_verify *context = opaque;
    if (!context || !child || !candidate_cas || !context->time_handle ||
        !context->deadline || el_ticks() >= context->deadline) return MBEDTLS_ERR_X509_FATAL_ERROR;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    ++context->ca_callback_count;
    context->ca_callback_begin_tick = el_ticks();
#endif
    *candidate_cas = NULL;
    context->candidate_count = 0;
    candidate_list list = {0};
    unsigned char key[EL_TLS_ROOT_ISSUER_KEY_MAX];
    size_t key_length = issuer_key(&child->issuer, key, sizeof(key));
    if (key_length) {
        for (unsigned i = 0; i < context->issuer_miss_count; ++i) {
            if (context->issuer_key_lengths[i] == key_length &&
                bytes_equal(context->issuer_miss_cache[i], key, key_length)) {
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
                context->ca_callback_end_tick = el_ticks();
#endif
                record_ca_trace(context, child, key, key_length);
                zero(key, sizeof(key));
                return 0;
            }
        }
    }
    el_tls_root_store store = {.handle = -1};
    el_tls_root_entry entry;
    unsigned char der[EL_TLS_ROOT_DER_MAX], fingerprint[32];
    el_i64 status = 0;
    if (context->prepared_roots_ready && key_length) {
        /* This digest selects candidates only. The provider still verifies
         * issuer names, signatures, constraints and the complete trust chain. */
        unsigned char key_sha256[32];
        if (!hash_der(key, key_length, key_sha256)) { status = -EL_INVALID; goto failed; }
        status = el_tls_root_store_open(&store, context->deadline);
        if (status < 0) goto failed;
        unsigned root_index = 0;
        for (;;) {
            status = el_tls_root_store_next(&store, &entry, der, sizeof(der));
            if (status == 0) break;
            if (status < 0 || root_index >= context->prepared_root_count) goto failed;
            if (key_length == context->prepared_roots[root_index].subject_key_length &&
                bytes_equal(key_sha256, context->prepared_roots[root_index].subject_key_sha256,
                            sizeof(key_sha256))) {
                if (context->candidate_count == EL_TLS_ROOT_CANDIDATES_MAX ||
                    add_candidate(&list, der, (size_t)status) != 0) {
                    status = -EL_NOMEM; goto failed;
                }
                unsigned index = context->candidate_count++;
                el_memcpy(context->candidates[index].sha256,
                          context->prepared_roots[root_index].sha256, sizeof(fingerprint));
                context->candidates[index].distrust_after =
                    context->prepared_roots[root_index].distrust_after;
            }
            ++root_index;
        }
        if (root_index != context->prepared_root_count || el_tls_root_store_close(&store) < 0) {
            status = -EL_INVALID; goto failed;
        }
        if (context->candidate_count == 0) {
            status = el_tls_root_store_open(&store, context->deadline);
            if (status < 0) goto failed;
            ++context->issuer_fallback_scans;
            root_index = 0;
            for (;;) {
                status = el_tls_root_store_next(&store, &entry, der, sizeof(der));
                if (status == 0) break;
                if (status < 0 || root_index >= context->prepared_root_count) goto failed;
                if (!hash_der(der, (size_t)status, fingerprint) ||
                    !bytes_equal(fingerprint, entry.sha256, sizeof(fingerprint)) ||
                    !bytes_equal(entry.sha256, context->prepared_roots[root_index].sha256,
                                 sizeof(entry.sha256))) {
                    status = -EL_INVALID; goto failed;
                }
                size_t der_length = (size_t)status;
                mbedtls_x509_crt parsed;
                mbedtls_x509_crt_init(&parsed);
                int parse_status = mbedtls_x509_crt_parse_der(&parsed, der, der_length);
                if (parse_status != 0 || parsed.next) {
                    mbedtls_x509_crt_free(&parsed); status = -EL_INVALID; goto failed;
                }
                if (name_may_match(&child->issuer, &parsed.subject)) {
                    if (context->candidate_count == EL_TLS_ROOT_CANDIDATES_MAX ||
                        add_candidate(&list, der, der_length) != 0) {
                        mbedtls_x509_crt_free(&parsed); status = -EL_NOMEM; goto failed;
                    }
                    unsigned index = context->candidate_count++;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
                    ++context->issuer_fallback_hits;
#endif
                    el_memcpy(context->candidates[index].sha256, context->prepared_roots[root_index].sha256,
                              sizeof(fingerprint));
                    context->candidates[index].distrust_after =
                        context->prepared_roots[root_index].distrust_after;
                }
                mbedtls_x509_crt_free(&parsed);
                zero(der, der_length);
                ++root_index;
                ++context->issuer_fallback_roots;
                if (el_ticks() >= context->deadline) { status = -EL_INTR; goto failed; }
            }
            if (root_index != context->prepared_root_count ||
                el_tls_root_store_close(&store) < 0) {
                status = -EL_INVALID; goto failed;
            }
        }
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
        context->ca_candidate_total += context->candidate_count;
        if (context->candidate_count > context->ca_candidate_peak)
            context->ca_candidate_peak = context->candidate_count;
        context->ca_callback_end_tick = el_ticks();
#endif
        if (context->candidate_count == 0 && key_length &&
            context->issuer_miss_count < EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX) {
            if (!context->issuer_miss_cache)
                context->issuer_miss_cache = mbedtls_calloc(EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX,
                                                            EL_TLS_ROOT_ISSUER_KEY_MAX);
            if (context->issuer_miss_cache) {
                unsigned index = context->issuer_miss_count++;
                el_memcpy(context->issuer_miss_cache[index], key, key_length);
                context->issuer_key_lengths[index] = (unsigned short)key_length;
            }
        }
        record_ca_trace(context, child, key, key_length);
        zero(der, sizeof(der)); zero(fingerprint, sizeof(fingerprint));
        zero(key, sizeof(key));
        *candidate_cas = list.head;
        return 0;
    }
    status = el_tls_root_store_open(&store, context->deadline);
    if (status < 0) goto failed;
    for (;;) {
        status = el_tls_root_store_next(&store, &entry, der, sizeof(der));
        if (status == 0) break;
        if (status < 0) goto failed;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
        ++context->root_entries_read;
        ++context->root_entries_hashed;
#endif
        if (!hash_der(der, (size_t)status, fingerprint) ||
            !bytes_equal(fingerprint, entry.sha256, sizeof(fingerprint))) {
            status = -EL_INVALID; goto failed;
        }
        size_t der_length = (size_t)status;
        mbedtls_x509_crt parsed; mbedtls_x509_crt_init(&parsed);
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
        ++context->root_entries_parsed;
#endif
        int parsed_result = mbedtls_x509_crt_parse_der(&parsed, der, der_length);
        if (parsed_result != 0 || parsed.next != NULL) {
            mbedtls_x509_crt_free(&parsed); status = -EL_INVALID; goto failed;
        }
        if (name_may_match(&child->issuer, &parsed.subject)) {
            if (context->candidate_count == EL_TLS_ROOT_CANDIDATES_MAX ||
                add_candidate(&list, der, der_length) != 0) {
                mbedtls_x509_crt_free(&parsed); status = -EL_NOMEM; goto failed;
            }
            unsigned index = context->candidate_count++;
            el_memcpy(context->candidates[index].sha256, fingerprint, sizeof(fingerprint));
            context->candidates[index].distrust_after = entry.distrust_after;
        }
        mbedtls_x509_crt_free(&parsed); zero(der, der_length);
        if (el_ticks() >= context->deadline) { status = -EL_INTR; goto failed; }
    }
    if (el_tls_root_store_close(&store) < 0) { status = -EL_INVALID; goto failed; }
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    context->ca_callback_end_tick = el_ticks();
#endif
    zero(der, sizeof(der)); zero(fingerprint, sizeof(fingerprint));
    if (context->candidate_count == 0 && key_length &&
        context->issuer_miss_count < EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX) {
        if (!context->issuer_miss_cache)
            context->issuer_miss_cache = mbedtls_calloc(EL_TLS_ROOT_ISSUER_MISS_CACHE_MAX,
                                                        EL_TLS_ROOT_ISSUER_KEY_MAX);
        if (context->issuer_miss_cache) {
            unsigned index = context->issuer_miss_count++;
            el_memcpy(context->issuer_miss_cache[index], key, key_length);
            context->issuer_key_lengths[index] = (unsigned short)key_length;
        }
    }
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    context->ca_candidate_total += context->candidate_count;
    if (context->candidate_count > context->ca_candidate_peak)
        context->ca_candidate_peak = context->candidate_count;
#endif
    record_ca_trace(context, child, key, key_length);
    zero(key, sizeof(key));
    *candidate_cas = list.head;
    return 0;

failed:
    record_ca_trace(context, child, key, key_length);
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    context->ca_callback_end_tick = el_ticks();
#endif
    context->last_error = status;
    context->failure_stage = 4;
    context->candidate_count = 0;
    zero(context->candidates, sizeof(context->candidates));
    (void)el_tls_root_store_close(&store);
    zero(der, sizeof(der)); zero(fingerprint, sizeof(fingerprint)); zero(key, sizeof(key));
    if (list.head) {
        mbedtls_x509_crt_free(list.head);
        mbedtls_free(list.head);
    }
    return MBEDTLS_ERR_X509_FATAL_ERROR;
}

static int leap(int year) {
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

static int calendar_seconds(const mbedtls_x509_time *time, el_i64 *seconds) {
    static const unsigned short days_before_month[12] =
        {0,31,59,90,120,151,181,212,243,273,304,334};
    if (!time || !seconds || time->year < 1 || time->year > 9999 ||
        time->mon < 1 || time->mon > 12 || time->day < 1 || time->hour < 0 ||
        time->hour > 23 || time->min < 0 || time->min > 59 || time->sec < 0 || time->sec > 59)
        return 0;
    static const unsigned char month_lengths[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    unsigned month_days = month_lengths[time->mon - 1] +
        (unsigned)(time->mon == 2 && leap(time->year));
    if ((unsigned)time->day > month_days) return 0;
    el_i64 year = time->year - 1;
    el_i64 days = year * 365 + year / 4 - year / 100 + year / 400;
    days += days_before_month[time->mon - 1] + (time->mon > 2 && leap(time->year));
    days += time->day - 1;
    *seconds = (days - 719162) * 86400 + time->hour * 3600 + time->min * 60 + time->sec;
    return 1;
}

int el_tls_root_time_callback(void *opaque, mbedtls_x509_crt *certificate,
                              int depth, uint32_t *flags) {
    el_tls_root_verify *context = opaque;
    if (!context || !certificate || !flags || el_ticks() >= context->deadline)
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    context->failure_stage = 0;
    context->failure_depth = depth;
    el_tls_time snapshot;
    el_i64 time_status = el_tls_time_read(context->time_handle, context->max_error_ns, &snapshot);
    if (time_status < 0) {
        context->last_error = time_status;
        context->failure_stage = 1;
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    el_i64 from, to;
    if (!calendar_seconds(&certificate->valid_from, &from) ||
        !calendar_seconds(&certificate->valid_to, &to) || from > to) {
        context->last_error = -EL_INVALID;
        context->failure_stage = 2;
        zero(&snapshot, sizeof(snapshot));
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    if (!el_tls_time_validity(&snapshot, from, to)) {
        if (snapshot.latest < from) *flags |= MBEDTLS_X509_BADCERT_FUTURE;
        else if (snapshot.earliest > to) *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
        else *flags |= MBEDTLS_X509_BADCERT_OTHER;
    }
    if (depth == 0 && mbedtls_x509_crt_check_extended_key_usage(
            certificate, MBEDTLS_OID_SERVER_AUTH,
            MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)) != 0)
        *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    unsigned char fingerprint[32];
    if (!hash_der(certificate->raw.p, certificate->raw.len, fingerprint)) {
        context->last_error = -EL_INVALID;
        context->failure_stage = 3;
        zero(&snapshot, sizeof(snapshot));
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    for (unsigned i = 0; i < context->candidate_count; ++i) {
        if (bytes_equal(fingerprint, context->candidates[i].sha256, sizeof(fingerprint)) &&
            context->candidates[i].distrust_after != 0 &&
            snapshot.latest >= (el_i64)context->candidates[i].distrust_after)
            *flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    }
    zero(fingerprint, sizeof(fingerprint));
    zero(&snapshot, sizeof(snapshot));
    return 0;
}

int el_tls_root_server_usage(const mbedtls_x509_crt *leaf) {
    if (!leaf || mbedtls_x509_crt_check_extended_key_usage(
            leaf, MBEDTLS_OID_SERVER_AUTH, MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)) != 0)
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    return 0;
}

int el_tls_root_ssl_config(mbedtls_ssl_config *config, el_tls_root_verify *context) {
    if (!config || !context || !context->time_handle || !context->deadline ||
        el_ticks() >= context->deadline) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    mbedtls_ssl_conf_authmode(config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_cb(config, el_tls_root_ca_callback, context);
    mbedtls_ssl_conf_verify(config, el_tls_root_time_callback, context);
    mbedtls_ssl_conf_cert_profile(config, &mbedtls_x509_crt_profile_default);
    mbedtls_ssl_conf_ciphersuites(config, secure_ciphersuites);
    mbedtls_ssl_conf_sig_algs(config, secure_signature_algorithms);
#if defined(MBEDTLS_SSL_ALPN)
    if (mbedtls_ssl_conf_alpn_protocols(config, https_alpn_protocols) != 0)
        return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
#endif
    return 0;
}
