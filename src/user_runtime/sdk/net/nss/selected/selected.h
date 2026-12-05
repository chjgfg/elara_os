#ifndef ELARA_NSS_SELECTED_H
#define ELARA_NSS_SELECTED_H
#include "../../dns_config/resolver/resolver.h"
typedef enum { EL_NET_NSS_UNSELECTED, EL_NET_NSS_FIXED, EL_NET_NSS_DHCP } el_net_nss_mode;
typedef struct {
    el_net_dns_config dns;
    unsigned attempts;
    el_u64 retry_ticks;
} el_net_nss_selected_transport;
typedef struct {
    el_net_nss_config sources;
    el_net_nss_mode mode;
    unsigned interface_index,dns_slot,attempts;
    el_u64 retry_ticks;
} el_net_nss_selected_config;
typedef struct {
    el_net_nss_report sources;
    el_dns_lookup_result lookup;
    el_net_nss_mode mode;
    unsigned lookup_attempted;
} el_net_nss_selected_report;
/* Explicit /etc/nss-dns.conf: fixed OR dhcp IF SLOT, <=64 ASCII bytes.
 * No missing-file/default/slot fallback. DHCP preserves the entire original
 * lookup result. literal/files open no DNS handle and mint no ticket. */
el_net_result el_net_nss_selected_load(const el_net_nss_selected_transport *,
    el_net_nss_selected_config *,unsigned char *,el_u64,el_net_nss_selected_report *);
/* DHCP-only image keeps the shared loader but rejects fixed before sources. */
el_net_result el_net_nss_selected_load_dhcp(const el_net_nss_selected_transport *,
    el_net_nss_selected_config *,unsigned char *,el_u64,el_net_nss_selected_report *);
el_net_result el_net_nss_selected_resolve(const char *,const el_net_nss_selected_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_selected_report *);
/* Small executable entry: rejects TCP policy instead of silently downgrading. */
el_net_result el_net_nss_selected_resolve_udp_only(const char *,const el_net_nss_selected_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_selected_report *);
/* Bounded DHCP worker entry: explicitly rejects a fixed-mode configuration. */
el_net_result el_net_nss_selected_resolve_dhcp(const char *,const el_net_nss_selected_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_selected_report *);
/* Same DHCP-only source order; the DNS branch alone consumes the authorized
 * atomic 16-byte seed, sharing the original absolute deadline. */
el_net_result el_net_nss_selected_resolve_dhcp_seeded(const char *,const el_net_nss_selected_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_selected_report *,el_u64);
#endif
