#ifndef ELARA_NET_H
#define ELARA_NET_H
#include "../elara.h"
/* Bounded user-mode NET. All transport uses Elara syscall 49; no host libc. */
enum { EL_NET_TRANSFER_BYTES=1472 };
typedef enum { EL_NET_OK, EL_NET_MORE, EL_NET_INVALID, EL_NET_MISMATCH,
    EL_NET_NO_ADDRESS, EL_NET_UNSUPPORTED, EL_NET_TOO_BIG, EL_NET_TIMEOUT,
    EL_NET_IO, EL_NET_TRUNCATED, EL_NET_PERMISSION, EL_NET_BUSY, EL_NET_CANCELLED } el_net_result;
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
typedef enum { EL_NET_NSS_NONE, EL_NET_NSS_LITERAL, EL_NET_NSS_FILES, EL_NET_NSS_DNS } el_net_nss_source;
typedef enum { EL_NET_NSS_NO_FILE, EL_NET_NSS_SWITCH_FILE, EL_NET_NSS_HOSTS_FILE, EL_NET_NSS_RESOLV_FILE, EL_NET_NSS_SELECT_FILE } el_net_nss_file;
enum { EL_NET_NSS_NAMES=16, EL_NET_NSS_NAME_BYTES=254 };
typedef struct { char name[EL_NET_NSS_NAME_BYTES];el_u64 ipv4; } el_net_nss_host;
typedef struct {
    el_net_dns_config dns;
    el_net_nss_host hosts[EL_NET_NSS_NAMES];
    el_net_nss_source order[2];
    unsigned sources,names,ready;
} el_net_nss_config;
typedef struct {
    el_net_nss_source source;
    el_net_nss_file config_file;
    el_i64 system_error;
    unsigned files_opened;
    el_net_dns_report dns;
} el_net_nss_report;
/* Reads only fixed Elara /etc/{nsswitch.conf,hosts,resolv.conf} via original
 * VFS authority. No environment, host files or privileged fallback. Input
 * transport.server must be 0; resolv.conf supplies the explicit DNS peer.
 * Scratch=512..4096; failed loads are unusable, permissions fail closed. */
el_net_result el_net_nss_load(const el_net_dns_config *,el_net_nss_config *,
    unsigned char *,el_u64,el_net_nss_report *);
el_net_result el_net_nss_resolve(const char *,const el_net_nss_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_report *);
/* Explicit legacy UDP-only NSS; rejects any other fallback policy before
 * literal/hosts lookup. Uses the same source-order and configuration worker. */
el_net_result el_net_nss_resolve_udp_only(const char *,const el_net_nss_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_report *);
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
/* Explicit EDNS(0), separate from the byte-identical legacy 512-byte API.
 * DO requests DNSSEC records only; neither DO nor a response AD bit verifies
 * signatures. Unknown option values are opaque and bounded, never trusted. */
enum { EL_NET_DNS_EDNS_MAX_UDP=1232, EL_NET_DNS_EDNS_OPTIONS=16 };
typedef struct { unsigned udp_payload, dnssec_ok; } el_net_dns_edns;
typedef struct { unsigned opt_present, udp_payload, rcode, version, flags; } el_net_dns_edns_reply;
el_net_result el_net_dns_query_edns(const char *,unsigned,const el_net_dns_edns *,
    unsigned char *,el_u64,el_u64 *);
el_net_result el_net_dns_answer_edns(const char *,unsigned,const el_net_dns_edns *,
    const unsigned char *,el_u64,el_u64 *,el_net_dns_edns_reply *);
el_net_result el_net_dns_answer_tcp_edns(const char *,unsigned,const el_net_dns_edns *,
    const unsigned char *,el_u64,el_u64 *,el_net_dns_edns_reply *);
el_net_result el_net_dns_truncated_edns(const char *,unsigned,const el_net_dns_edns *,
    const unsigned char *,el_u64);
/* Explicit nonce is caller input, not a claim of system entropy. Borrowed
 * scratch=512..65535; both transports share one absolute deadline. TCP53
 * requires its own service grant. close is abort, not acknowledged FIN. */
el_net_result el_net_resolve_config(const char *, const el_net_dns_config *,
    unsigned char *, el_u64, el_u64 *, el_net_dns_report *);
/* Same legacy UDP worker, but TCP_ON_TC is invalid rather than downgraded.
 * This entry need not retain the generic TCP or EDNS code in a small ELF. */
el_net_result el_net_resolve_udp_only_config(const char *,const el_net_dns_config *,
    unsigned char *,el_u64,el_u64 *,el_net_dns_report *);
/* Explicit EDNS transport, preserving the legacy six-field configuration.
 * Scratch must hold the advertised 512..1232-byte UDP payload. No automatic
 * downgrade to plain DNS; DO/AD are not DNSSEC validation. */
typedef struct { el_net_dns_config transport; el_net_dns_edns edns; } el_net_dns_edns_config;
typedef struct { el_net_dns_report transport; el_net_dns_edns_reply edns; } el_net_dns_edns_report;
el_net_result el_net_resolve_edns_config(const char *,const el_net_dns_edns_config *,
    unsigned char *,el_u64,el_u64 *,el_net_dns_edns_report *);
/* Explicit NSS EDNS: source configuration still comes from the original fixed
 * VFS files. No legacy-EDNS downgrade or extra socket authority is implied. */
typedef struct { el_net_nss_config sources;el_net_dns_edns edns; } el_net_nss_edns_config;
typedef struct { el_net_nss_report transport;el_net_dns_edns_reply edns; } el_net_nss_edns_report;
el_net_result el_net_nss_edns_load(const el_net_dns_edns_config *,
    el_net_nss_edns_config *,unsigned char *,el_u64,el_net_nss_edns_report *);
el_net_result el_net_nss_edns_resolve(const char *,const el_net_nss_edns_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_edns_report *);
/* Explicit caller-owned TCP53 connection; serialize calls, initialize with {0}.
 * Four pending/unconsumed answers, strictly increasing IDs per connection.
 * run borrows scratch only for the call; no worker, reconnect or grant fallback. */
enum { EL_NET_DNS_PIPE_SLOTS=4, EL_NET_DNS_PIPE_NAME_BYTES=254 };
typedef enum { EL_NET_DNS_PIPE_EMPTY, EL_NET_DNS_PIPE_OPEN, EL_NET_DNS_PIPE_CLOSED,
    EL_NET_DNS_PIPE_FAILED, EL_NET_DNS_PIPE_CANCELLED, EL_NET_DNS_PIPE_CLOSE_PENDING } el_net_dns_pipe_state;
typedef enum { EL_NET_DNS_SLOT_FREE, EL_NET_DNS_SLOT_QUEUED, EL_NET_DNS_SLOT_ACTIVE,
    EL_NET_DNS_SLOT_READY } el_net_dns_slot_state;
typedef struct {
    char host[EL_NET_DNS_PIPE_NAME_BYTES];
    unsigned id;
    el_net_dns_slot_state state;
    el_net_result result;
    el_u64 ipv4;
} el_net_dns_pipe_slot;
typedef struct { unsigned id; el_net_result result; el_u64 ipv4; } el_net_dns_pipe_answer;
typedef struct {
    el_net_dns_pipe_state state, after_close;
    el_i64 fd, system_error, close_error;
    el_net_result terminal_result;
    unsigned ids_used, last_id;
    el_u64 reads, writes, read_bytes, write_bytes, responses;
    el_net_dns_pipe_slot slots[EL_NET_DNS_PIPE_SLOTS];
} el_net_dns_pipeline;
el_net_result el_net_dns_pipeline_open(el_net_dns_pipeline *,el_u64,el_u64,el_u64);
el_net_result el_net_dns_pipeline_submit(el_net_dns_pipeline *,const char *,unsigned);
el_net_result el_net_dns_pipeline_run(el_net_dns_pipeline *,unsigned char *,el_u64,el_u64);
el_net_result el_net_dns_pipeline_take(el_net_dns_pipeline *,unsigned,el_net_dns_pipe_answer *);
/* Close is abort, not acknowledged FIN. CLOSE_PENDING retains fd for close retry. */
el_net_result el_net_dns_pipeline_close(el_net_dns_pipeline *);
el_net_result el_net_dns_pipeline_cancel(el_net_dns_pipeline *);
/* Explicit EDNS TCP pipeline. Legacy structures and entry points are unchanged.
 * Configuration is copied on open; replies belong to their original slots.
 * TCP scratch stays 512..65535 regardless of the advertised UDP size. */
typedef struct {
    el_net_dns_pipeline transport;
    el_net_dns_edns edns;
    el_net_dns_edns_reply replies[EL_NET_DNS_PIPE_SLOTS];
} el_net_dns_edns_pipeline;

typedef struct {
    el_net_dns_pipe_answer transport;
    el_net_dns_edns_reply edns;
} el_net_dns_edns_pipe_answer;

el_net_result el_net_dns_edns_pipeline_open(el_net_dns_edns_pipeline *,el_u64,
    el_u64,el_u64,const el_net_dns_edns *);
el_net_result el_net_dns_edns_pipeline_submit(el_net_dns_edns_pipeline *,
    const char *,unsigned);
el_net_result el_net_dns_edns_pipeline_run(el_net_dns_edns_pipeline *,
    unsigned char *,el_u64,el_u64);
el_net_result el_net_dns_edns_pipeline_take(el_net_dns_edns_pipeline *,
    unsigned,el_net_dns_edns_pipe_answer *);
el_net_result el_net_dns_edns_pipeline_close(el_net_dns_edns_pipeline *);
el_net_result el_net_dns_edns_pipeline_cancel(el_net_dns_edns_pipeline *);
el_net_result el_net_http_request(const char *, const char *, unsigned char *, el_u64, el_u64 *);
el_net_result el_net_http_head(const unsigned char *, el_u64, el_net_http_info *);
el_net_result el_net_resolve(const char *, el_u64, el_u64, el_u64, el_u64 *);
el_net_result el_net_http_get(const char *, const char *, el_u64, el_u64, el_u64,
    unsigned char *, el_u64, el_u64 *, el_net_http_info *);
#endif
