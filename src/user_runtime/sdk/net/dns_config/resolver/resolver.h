#ifndef ELARA_DHCP_DNS_RESOLVER_H
#define ELARA_DHCP_DNS_RESOLVER_H
#include "../dns_binding.h"
#include "../../net.h"
/* Caller-owned one-shot UDP/A adapter, not system NSS. No fallback. */
typedef enum {
    EL_DNS_LOOKUP_ADDRESS, EL_DNS_LOOKUP_INVALID, EL_DNS_LOOKUP_CONFIG_ERROR,
    EL_DNS_LOOKUP_UNAVAILABLE, EL_DNS_LOOKUP_BLOCKED, EL_DNS_LOOKUP_STALE,
    EL_DNS_LOOKUP_FOREIGN_SERVICE, EL_DNS_LOOKUP_NO_SERVER,
    EL_DNS_LOOKUP_TRANSPORT_ERROR, EL_DNS_LOOKUP_DNS_ERROR,
    EL_DNS_LOOKUP_TIMEOUT, EL_DNS_LOOKUP_CLOCK_REVERSED,
    EL_DNS_LOOKUP_CLEANUP_FAILED
} el_dns_lookup_kind;
typedef enum {
    EL_DNS_STAGE_INPUT, EL_DNS_STAGE_INITIAL, EL_DNS_STAGE_BEFORE_OPEN,
    EL_DNS_STAGE_OPEN, EL_DNS_STAGE_BEFORE_SEND, EL_DNS_STAGE_SEND,
    EL_DNS_STAGE_RECEIVE, EL_DNS_STAGE_SLEEP, EL_DNS_STAGE_BEFORE_RESULT,
    EL_DNS_STAGE_AFTER_CLOSE
} el_dns_lookup_stage;
typedef enum { EL_DNS_NOT_OPENED, EL_DNS_CLOSED, EL_DNS_CLOSE_FAILED } el_dns_lookup_retirement;
/* op10 independently checks the query grant and UDP Policy against one full
 * InterfaceId, then locks this descriptor to the exact applied publication. */
typedef enum { EL_DNS_SOCKET_INTERFACE_UNPROVEN,
               EL_DNS_SOCKET_APPLIED_PUBLICATION } el_dns_lookup_binding;
typedef struct {
    unsigned interface_index, dns_slot, nonce, attempts;
    const char *host;
    el_u64 local_port, deadline_ticks, retry_ticks;
} el_dns_lookup_request;
typedef struct {
    el_dns_lookup_kind kind, cause;
    el_dns_lookup_stage stage;
    el_dns_lookup_retirement retirement;
    el_dns_lookup_binding binding;
    el_net_result dns_result;
    /* Original negative errno, plus raw operation/close returns. A short
     * positive datagram result is INVALID, with the raw count preserved. */
    el_i64 error, operation_return, close_return;
    el_u64 config_state, config_detail, server, address;
    el_u64 binding_state, binding_detail, binding_retirement;
    el_dns_identity identity;
    unsigned config_calls, binding_calls, sends, datagrams, receives;
} el_dns_lookup_result;
/* dns_slot=0/1 is explicit: an absent selected server never selects another.
 * nonce is supplied by the caller, not claimed to be trusted entropy.
 * attempts=1..8, retry_ticks>0, one original absolute deadline.
 * Only kind=ADDRESS has a usable address; cleanup failure clears it and
 * preserves the original kind in cause. No persistent socket/cache escapes.
 * Exact checks precede open, every send (including AGAIN and retransmit),
 * and closing the terminal DNS socket. A final configuration/deadline check
 * follows successful close without accessing the retired handle. The kernel
 * binding gate revalidates the publication atomically for actual UDP sends.
 * Input/storage must remain live and unmodified during the call. */
el_dns_lookup_result el_dns_lookup_applied(const el_dns_lookup_request *);
#endif
