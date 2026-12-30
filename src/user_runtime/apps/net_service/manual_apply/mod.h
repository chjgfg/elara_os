#ifndef ELARA_NETD_MANUAL_APPLY_H
#define ELARA_NETD_MANUAL_APPLY_H
#include "../service.h"
typedef enum {
    NETD_APPLY_DHCP, NETD_APPLY_HOLD, NETD_APPLY_WAIT, NETD_APPLY_FINISH, NETD_APPLY_FATAL
} netd_apply_decision;
/* One original Read + protected desired read + at most one original mutation.
 * No new Runtime, authority, clock or DHCP operation lives in this library. */
__attribute__((visibility("default")))
netd_apply_decision netd_manual_apply_step(netd_state *,int,el_u64);
#endif
