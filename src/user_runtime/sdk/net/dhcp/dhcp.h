#ifndef ELARA_NET_DHCP_H
#define ELARA_NET_DHCP_H
#include "../../elara.h"
/* syscall49 op8, fixed request [1,action,out_ptr,256,preferred,0,0,0].
 * action status0/start1/stop2/poll3 requires its own trusted grant; user values
 * cannot name an interface or weaken DHCP/ARP timing. status never polls.
 * preferred must be zero except action4, described below.
 * All integers are LE u64. Header: version/bytes/display_index/service_now_ms.
 * State at32: active,phase,xid,transmissions,next_at_ms,loss,failure,progress.
 * phase: 1 selecting,2 requesting,3 probing,4 bound,5 renewing,6 rebinding,
 * 7 declining,8 backoff,9 apply-blocked,10 failed; zero only when disabled.
 * loss: 0 none,1 expired,2 NAK,3 conflict,4 stopped,5 physical link down; failure 0 none,
 * 1 attempts,2 identity,3 clock. progress 0 snapshot,1 queued,2 backend-wait,
 * 3 time-wait,4 neighbour-resolving,5 bound,6 apply-blocked,7 failed,
 * 8 physical-link-down (recoverable; retry Poll).
 * Lease at96 and candidate at176, each80: present(u64),address4,prefix(u8),
 * flags(u8:router1/DNS1=2/DNS2=4),zero2,router4,DNS1_4,DNS2_4,server4,
 * obtained/renew/rebind/expires_ms(u64),zero16. Unused records are all zero.
 * DNS values are lease candidates, never proof of an installed NSS policy.
 * The display index is not a usable kernel handle. Exit removes the process
 * grant, not a shared lease. Failed admitted calls retain original I/O cost. */
enum { EL_DHCP_BYTES=256, EL_DHCP_STATUS=0, EL_DHCP_START=1, EL_DHCP_STOP=2, EL_DHCP_POLL=3 };
typedef struct { unsigned char bytes[EL_DHCP_BYTES]; } el_dhcp_status;
el_u64 el_dhcp_word(const unsigned char *,unsigned);
int el_dhcp_valid(const el_dhcp_status *);
/* Zero on success; negative Elara errno. Never read output after failure. */
el_i64 el_dhcp_control(unsigned action,el_dhcp_status *);
/* Saved address preference only: fresh DORA and conflict probing are mandatory.
 * op8 action4 uses request word4 as network-order IPv4 integer; no saved clock,
 * DNS or route can be installed through this call. Same independent grant. */
el_i64 el_dhcp_start_preferred(el_u64 ipv4,el_dhcp_status *);
/* syscall49 op14: independent exact-process policy grant, never inherited.
 * Header [1,read0/apply1,out,256,delay,retry,probe,decline|metric<<32|attempts<<48].
 * Reply: version/size/display-index/service-ms, then delay/retry/attempts/probe/
 * decline/metric at32..80, zero rest. Different active policy returns Busy. */
typedef struct {
    el_u64 initial_delay_ms,retry_ms,max_attempts,probe_wait_ms,decline_wait_ms,route_metric;
} el_dhcp_policy;
int el_dhcp_policy_valid(const el_dhcp_policy *);
el_i64 el_dhcp_policy_control(unsigned apply,el_dhcp_policy *);
#endif
