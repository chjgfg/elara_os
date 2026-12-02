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
#endif
