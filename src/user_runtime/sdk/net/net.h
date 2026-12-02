#ifndef ELARA_NET_H
#define ELARA_NET_H
#include "../elara.h"
/* Bounded user-mode NET. All transport uses Elara syscall 49; no host libc. */
enum { EL_NET_TRANSFER_BYTES=1472 };
typedef enum { EL_NET_OK, EL_NET_MORE, EL_NET_INVALID, EL_NET_MISMATCH,
    EL_NET_NO_ADDRESS, EL_NET_UNSUPPORTED, EL_NET_TOO_BIG, EL_NET_TIMEOUT,
    EL_NET_IO, EL_NET_TRUNCATED, EL_NET_PERMISSION } el_net_result;
typedef enum { EL_NET_DNS_UDP_ONLY, EL_NET_DNS_TCP_ON_TC } el_net_dns_fallback;
typedef enum { EL_NET_DNS_NONE, EL_NET_DNS_UDP, EL_NET_DNS_TCP } el_net_dns_transport;
typedef struct {
    el_u64 server, udp_port, tcp_port, deadline;
    unsigned nonce;
    el_net_dns_fallback fallback;
} el_net_dns_config;
typedef struct {
    el_net_dns_transport transport;
    unsigned fallback_attempted, udp_attempts;
    el_i64 system_error;
    el_u64 tcp_reads, tcp_writes, tcp_read_bytes, tcp_write_bytes;
} el_net_dns_report;
typedef struct {
    unsigned status;
    el_u64 header_bytes, content_bytes;
    int has_length;
} el_net_http_info;
el_net_result el_net_dns_query(const char *, unsigned, unsigned char *, el_u64, el_u64 *);
el_net_result el_net_dns_answer(const char *, unsigned, const unsigned char *, el_u64, el_u64 *);
/* TCP messages omit their two-byte length here. The UDP entry stays <=512. */
el_net_result el_net_dns_answer_tcp(const char *, unsigned, const unsigned char *, el_u64, el_u64 *);
/* OK only for a TC response matching the complete question and transaction. */
el_net_result el_net_dns_truncated(const char *, unsigned, const unsigned char *, el_u64);
/* Explicit nonce is caller input, not a claim of system entropy. Borrowed
 * scratch=512..65535; both transports share one absolute deadline. TCP53
 * requires its own service grant. close is abort, not acknowledged FIN. */
el_net_result el_net_resolve_config(const char *, const el_net_dns_config *,
    unsigned char *, el_u64, el_u64 *, el_net_dns_report *);
el_net_result el_net_http_request(const char *, const char *, unsigned char *, el_u64, el_u64 *);
el_net_result el_net_http_head(const unsigned char *, el_u64, el_net_http_info *);
el_net_result el_net_resolve(const char *, el_u64, el_u64, el_u64, el_u64 *);
el_net_result el_net_http_get(const char *, const char *, el_u64, el_u64, el_u64,
    unsigned char *, el_u64, el_u64 *, el_net_http_info *);
#endif
