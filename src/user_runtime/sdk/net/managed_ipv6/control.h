#ifndef ELARA_MANAGED_IPV6_CONTROL_H
#define ELARA_MANAGED_IPV6_CONTROL_H
#include "../../elara.h"

/* syscall49 op17: exact supervised root; no interface or IID input. The
 * reply is 32 LE words: version, size, display index, service ms, phase,
 * zero padding. Start is idempotent intent, not proof of connectivity. */
enum { EL_V6_STATUS, EL_V6_START, EL_V6_STOP };
typedef enum {
    EL_V6_STOPPED, EL_V6_LINK_DOWN, EL_V6_CONTROL_DAD, EL_V6_AWAIT_POLICY,
    EL_V6_DISCOVERING, EL_V6_CANDIDATE_DAD, EL_V6_PREFERRED, EL_V6_DEPRECATED,
    EL_V6_DUPLICATE, EL_V6_CLOCK_EXHAUSTED, EL_V6_AWAIT_ACTIVATION
} el_v6_phase;
typedef struct { el_u64 index, service_ms; el_v6_phase phase; } el_v6_status;

static inline el_i64 el_managed_ipv6(unsigned action, el_v6_status *out) {
    if (!out || action > EL_V6_STOP) return -EL_INVALID;
    el_u64 words[32] = {0};
    el_u64 request[8] = {1, action, (el_u64)words, sizeof(words), 0, 0, 0, 0};
    el_i64 result = el_call(49, 17, (el_u64)request, sizeof(request));
    if (result < 0) return result;
    if (result != 256 || words[0] != 1 || words[1] != 256 || !words[2] || words[2] > 4 ||
        words[4] > EL_V6_AWAIT_ACTIVATION ||
        (action == EL_V6_START && !words[4]) || (action == EL_V6_STOP && words[4]))
        return -EL_INVALID;
    for (unsigned i = 5; i < 32; ++i) if (words[i]) return -EL_INVALID;
    *out = (el_v6_status){words[2], words[3], (el_v6_phase)words[4]};
    return 0;
}
#endif
