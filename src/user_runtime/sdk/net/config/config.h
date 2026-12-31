#ifndef ELARA_NET_CONFIG_H
#define ELARA_NET_CONFIG_H
#include "../../elara.h"
/* syscall49 op7 v1: one coherent, read-only view of explicitly granted
 * interfaces. No default grant, socket rights, or configuration mutation.
 * LE u64 header: version, interface_count, IPv4_route_count, total_bytes.
 * Four 96-byte interface slots start at32, eight 48-byte routes at416.
 * Interface: index/link/up/mtu(u64), MAC6 at32, IPv4/prefix/enabled at40/44/45,
 * IPv6 at48, prefix/state/gateway_present at64/65/66, gateway16 at72.
 * State6: 0=absent,1=tentative,2=preferred,3=duplicate,4=clock exhausted.
 * Route: interface index(u64), network4 at8, prefix/present at12/13,
 * metric(LEu16) at14, gateway4 at16. All other/unused bytes are zero.
 * The display index is not a handle. Kernel authority retains the complete
 * interface instance and generation and checks them on every query. */
enum { EL_NET_CONFIG_BYTES=1024, EL_NET_CONFIG_INTERFACES=4, EL_NET_CONFIG_ROUTES=8 };
typedef struct { unsigned char bytes[EL_NET_CONFIG_BYTES]; } el_net_config;
el_u64 el_net_config_word(const unsigned char *, unsigned);
int el_net_config_valid(const el_net_config *);
/* 0=success; negative Elara errno. Output must not be used after failure. */
el_i64 el_net_config_read(el_net_config *);

/* syscall49 op16 v1 [1,ptr,1024,index,0,0,0,0]. Separate per-interface
 * opt-in above op7. No implicit rights to observe other links or mutate.
 * LE64 version/size/index/network clock (ms). Octets at 32: up, RA, NUD,
 * SLAAC state, retirement reason, RS state, RS accepted, router/prefix/NUD
 * counts, static prefix, gateway present. RS retry at 48, retired generation
 * at 56 and retired address at 64; static gateway at 80.
 * Lifetime kind 1 = absolute ms, 2 = infinite (time field zero).
 * Two 64-byte addresses at 96: static, autonomous. IPv6, generation, DAD
 * deadline, preferred/valid deadlines, then DAD/activated/preferred kind/
 * valid kind at 48. Activation alone does not imply DAD or preference.
 * Two 32-byte default routers at 224, four 32-byte on-link prefixes at 288:
 * address, deadline, kind at 24, prefix length at 25 (prefix rows only).
 * Eight 48-byte NUD records at 416: target, state/router/phase/accepted,
 * deadline at 24, MAC at 32. Unused bytes and unused rows must be zero.
 * Ordinals (each list starts at 0):
 * SLAAC: disabled, awaiting discovery/control/prefix, tentative, preferred,
 *   deprecated, duplicate, clock exhausted, retired.
 * Retirement: none, expired, withdrawn, policy, discovery disabled, link cycle.
 * RS: disabled, awaiting address, static gateway, ready, queued, submitted,
 *   waiting, exhausted, router received, clock exhausted.
 * DAD: absent, needed, queued, submitted, waiting, passed, duplicate, clock exhausted.
 * NUD: absent, incomplete, reachable, stale, delay, probe, failed.
 * Phase: none, ready, queued, submitted, waiting. */
typedef struct { unsigned char bytes[EL_NET_CONFIG_BYTES]; } el_net_status6;
int el_net_status6_valid(const el_net_status6 *,el_u64 index);
el_i64 el_net_status6_read(el_net_status6 *,el_u64 index);
#endif
