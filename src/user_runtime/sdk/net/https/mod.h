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
    EL_NET_HTTPS_HTTP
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
    el_u64 writes;
    el_u64 reads;
    el_u64 sent_bytes;
    el_u64 received_bytes;
    el_i64 tcp_handle;
    el_i64 tls_error;
    el_i64 system_error;
    el_i64 close_error;
    el_i64 cleanup_error;
    el_i64 entropy_error;
    el_u64 live_bytes;
    el_u64 peak_bytes;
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

#endif
