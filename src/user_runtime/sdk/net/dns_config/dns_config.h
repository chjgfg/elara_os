#ifndef ELARA_NET_DNS_CONFIG_H
#define ELARA_NET_DNS_CONFIG_H
#include "../../elara.h"
/* syscall49 op9 request: [1,index_pair,publisher,instance,if_generation,
 * publication_generation,out_ptr,128]. Identity all zero means initial read;
 * otherwise all four words must be nonzero. index_pair low32 selects the
 * display index; high32 is the expected ticket index (zero for initial read).
 * Both indexes are 1..4 when present. Existing query grant only.
 * Fixed LE-u64 header: version0,bytes8,index16,identity24..55,state56,
 * detail64,Service_now_ms72. Identity exists only in Ready.
 * Ready payload: DNS1[4]80,DNS2[4]84,source[4]88,prefix92,
 * DNS-presence-bits93,source-kind94 (DHCP0/manual1),zero95,
 * obtained96,renew104,rebind112,expires120 (all zero for manual).
 * Manual requires stable detail0; it is not an infinite DHCP lease.
 * Non-Ready identity and payload are zero. No DNS fallback is supplied.
 * Ready detail: stable0,renewing1,rebinding2,candidate-blocked3.
 * Unavailable: disabled1,no-servers2,pending0x101..0x10a (DHCP phase),
 * lost0x201..0x204 (expired/NAK/conflict/stopped),
 * failed0x301..0x303 (attempts/identity/clock).
 * Blocked: interface1,link2,unapplied3,address4,expiry5,clock6,generation7.
 * Stale/ForeignService detail=0; no replacement identity is adopted.
 * Token revalidation does not close the read-to-send TOCTOU interval,
 * revoke existing resolver channels, grant sockets, or install NSS policy. */
enum { EL_DNS_CONFIG_BYTES=128, EL_DNS_READY=1, EL_DNS_UNAVAILABLE=2,
       EL_DNS_BLOCKED=3, EL_DNS_STALE=4, EL_DNS_FOREIGN_SERVICE=5 };
enum { EL_DNS_SOURCE_DHCP=0, EL_DNS_SOURCE_MANUAL=1 };
typedef struct { unsigned char bytes[EL_DNS_CONFIG_BYTES]; } el_dns_config;
typedef struct { el_u64 interface_index,words[4]; } el_dns_identity;
_Static_assert(sizeof(el_dns_config)==128,"DNS configuration ABI");
el_u64 el_dns_config_word(const unsigned char *,unsigned);
int el_dns_config_valid(const el_dns_config *);
/* Returns zero on invalid/non-Ready input; never fabricates an identity. */
int el_dns_config_identity(const el_dns_config *,el_dns_identity *);
/* NULL expected reads initial state. Negative errno means output unusable.
 * Zero means a validated snapshot, whose explicit state must still be checked. */
el_i64 el_dns_config_query(unsigned index,const el_dns_identity *expected,el_dns_config *out);
#endif
