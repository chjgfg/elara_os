#ifndef ELARA_NET_SERVICE_H
#define ELARA_NET_SERVICE_H
#include "../../sdk/net/dhcp/dhcp.h"
/* Pure policy. Kernel milliseconds and Runtime ticks remain separate clocks. */
typedef enum {
    NETD_DISABLED, NETD_SELECTING, NETD_REQUESTING, NETD_PROBING, NETD_BOUND,
    NETD_RENEWING, NETD_REBINDING, NETD_DECLINING, NETD_BACKOFF, NETD_APPLY_BLOCKED,
    NETD_ATTEMPTS_EXHAUSTED, NETD_IDENTITY_EXHAUSTED, NETD_SERVICE_CLOCK_EXHAUSTED,
    NETD_BUDGET_WAIT, NETD_START_RACE, NETD_CONTROL_ERROR, NETD_INTERRUPTED,
    NETD_TICK_REVERSED, NETD_SERVICE_REVERSED, NETD_TICK_EXHAUSTED,
    NETD_SLEEP_STALLED, NETD_SLEEP_ERROR, NETD_STOPPED, NETD_LINK_DOWN,
    NETD_MANUAL_APPLIED, NETD_MANUAL_RETIRING_APPLY, NETD_MANUAL_RETIRING_CLEAR
} netd_mode;
typedef enum { NETD_CONTINUE, NETD_FINISH, NETD_ABORT } netd_decision;
typedef struct {
    unsigned action, have_tick, have_service;
    el_u64 tick, service_ms;
    netd_mode mode;
    int exit_code;
} netd_state;
void netd_init(netd_state *);
netd_decision netd_clock(netd_state *, el_u64, int, el_u64);
netd_decision netd_observe(netd_state *, el_i64, const el_dhcp_status *);
netd_decision netd_wake(netd_state *, int, el_u64, el_u64 *);
netd_decision netd_slept(netd_state *, el_i64, el_u64, el_u64, int, el_u64);
const char *netd_mode_name(netd_mode);
#endif
