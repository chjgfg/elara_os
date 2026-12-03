#ifndef ELARA_NET_DNS_BINDING_H
#define ELARA_NET_DNS_BINDING_H
#include "dns_config.h"

enum {
    EL_DNS_BINDING_STATUS_BYTES=128,
    EL_DNS_BINDING_READY=1,
    EL_DNS_BINDING_UNAVAILABLE=2,
    EL_DNS_BINDING_BLOCKED=3,
    EL_DNS_BINDING_STALE=4,
    EL_DNS_BINDING_FOREIGN_SERVICE=5,
    EL_DNS_BINDING_INTERFACE_MISMATCH=6,
    EL_DNS_BINDING_NO_SERVER=7,
    EL_DNS_BINDING_OPEN_FAILED=8,
    EL_DNS_BINDING_NOT_OPENED=0,
    EL_DNS_BINDING_ACTIVE=1,
    EL_DNS_BINDING_PENDING=2,
    EL_DNS_BINDING_CLOSED=3,
    EL_DNS_BINDING_RETIRE_FAILED=4
};

typedef struct {
    unsigned char bytes[EL_DNS_BINDING_STATUS_BYTES];
} el_dns_binding_snapshot;

typedef struct {
    el_dns_identity identity;
    unsigned dns_slot,local_port,rights,cloexec;
} el_dns_binding_request;

_Static_assert(sizeof(el_dns_binding_snapshot)==128,"DNS binding status ABI");

/* syscall49 op10. rights is EL_READ|EL_WRITE; returns a positive owned handle
 * or the original negative errno. The ticket is not a UDP grant by itself. */
el_i64 el_dns_binding_open(const el_dns_binding_request *);

/* syscall49 op11. The handle must be a readable DNS-bound UDP handle.
 * Returns zero after strict validation or the original negative errno. */
el_i64 el_dns_binding_status_query(el_u64 handle,el_dns_binding_snapshot *);

el_u64 el_dns_binding_word(const unsigned char *,unsigned);
int el_dns_binding_valid(const el_dns_binding_snapshot *);

#endif
