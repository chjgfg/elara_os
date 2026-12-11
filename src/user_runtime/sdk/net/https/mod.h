#ifndef ELARA_NET_HTTPS_H
#define ELARA_NET_HTTPS_H

#include "../../tls/transport.h"
#include "../net.h"

typedef enum {
    EL_NET_HTTPS_OK,
    EL_NET_HTTPS_INVALID,
    EL_NET_HTTPS_CONNECT,
    EL_NET_HTTPS_ENTROPY,
    EL_NET_HTTPS_CRYPTO,
    EL_NET_HTTPS_TLS,
    EL_NET_HTTPS_VERIFY,
    EL_NET_HTTPS_TIMEOUT,
    EL_NET_HTTPS_CANCELLED,
    EL_NET_HTTPS_IO,
    EL_NET_HTTPS_TOO_BIG,
    EL_NET_HTTPS_CLOSE,
    EL_NET_HTTPS_PERMISSION,
    EL_NET_HTTPS_TIME,
    EL_NET_HTTPS_ROOTS,
    EL_NET_HTTPS_TRUNCATED,
    EL_NET_HTTPS_HTTP,
    EL_NET_HTTPS_PORT_EXHAUSTED
} el_net_https_result;

typedef struct {
    volatile unsigned cancelled;
} el_net_https_cancel_token;

typedef struct {
    el_u64 ipv4;
    el_u64 local_port;
    el_u64 deadline;
    el_u64 entropy_handle;
    el_u64 time_handle;
    el_u64 max_time_error_ns;
    unsigned virtualized_entropy;
    el_net_https_cancel_token *cancel;
} el_net_https_config;

typedef struct {
    el_net_https_result result;
    el_net_https_result transfer_result;
    el_net_http_info response;
    el_u64 response_bytes;
    el_u64 handshake_steps;
#if defined(EL_NET_HTTPS_TRACE) && EL_NET_HTTPS_TRACE
    el_u64 trace_count;
    struct { el_u64 state, begin, end; el_i64 result; } trace[32];
#endif
    el_u64 writes;
    el_u64 reads;
    el_u64 sent_bytes;
    el_u64 received_bytes;
    el_u64 transport_sends;
    el_u64 transport_receives;
    el_u64 transport_sent_bytes;
    el_u64 transport_received_bytes;
    el_u64 connect_tick;
    el_u64 handshake_tick;
    el_u64 cleanup_tick;
    el_u64 transport_error_tick;
    el_i64 diagnostic_error;
    el_u64 diagnostic_tcp_state;
    el_u64 diagnostic_tcp_count;
    el_i64 tcp_handle;
    el_i64 tls_error;
    el_i64 system_error;
    el_i64 verify_last_error;
    unsigned verify_failure_stage;
    int verify_failure_depth;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    el_u64 verify_flags;
    unsigned ca_callback_count;
    unsigned ca_candidate_total;
    unsigned ca_candidate_peak;
    unsigned issuer_fallback_scans;
    unsigned issuer_fallback_roots;
    unsigned issuer_fallback_hits;
    unsigned ca_trace_count;
    unsigned short ca_trace_key_lengths[4];
    unsigned ca_trace_candidate_counts[4];
    unsigned ca_trace_child_der_lengths[4];
    unsigned char ca_trace_keys[4][512];
    unsigned char ca_trace_candidate_sha256[4][32];
    unsigned char ca_trace_child_der_sha256[4][32];
    el_u64 ca_callback_begin_tick;
    el_u64 ca_callback_end_tick;
    el_u64 root_entries_read;
    el_u64 root_entries_hashed;
    el_u64 root_entries_parsed;
    unsigned root_candidate_count;
#endif
    el_i64 close_error;
    el_i64 cleanup_error;
    el_i64 entropy_error;
    el_u64 live_bytes;
    el_u64 peak_bytes;
    el_u64 provider_allocations;
    el_u64 provider_peak_allocations;
    el_u64 provider_slot_exhaustions;
    el_u64 provider_byte_limit_exhaustions;
    el_u64 provider_allocator_failures;
    el_u64 active_allocations;
    unsigned verified;
    unsigned closed;
    unsigned peer_notify;
    unsigned fin_acknowledged;
} el_net_https_report;

/* One bounded HTTPS/1.1 request. The caller resolves host to ipv4 through
 * the existing NSS/DNS path; this function never falls back to plaintext or
 * changes the target port. The response buffer is borrowed until return. */
el_net_https_result el_net_https_get(const char *, const char *,
    const el_net_https_config *, unsigned char *, el_u64, el_u64 *,
    el_net_https_report *);

/* Select within [config->local_port,last] using the existing syscall49 op12
 * policy. One absolute deadline and one connect attempt; no explicit-port
 * fallback. At most 32 candidates, all covered by one original grant.
 * Exhaustion is explicit and never clears transport port history. */
el_net_https_result el_net_https_get_ports(const char *, const char *,
    const el_net_https_config *, el_u64 last, unsigned char *, el_u64,
    el_u64 *, el_net_https_report *);

#endif
