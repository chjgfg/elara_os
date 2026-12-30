#ifndef ELARA_MANUAL_REQUEST_RECONCILE_H
#define ELARA_MANUAL_REQUEST_RECONCILE_H
#include "../request.h"
typedef enum {
    EL_MANUAL_RECONCILE_APPLIED, EL_MANUAL_RECONCILE_DHCP,
    EL_MANUAL_RECONCILE_RETIRING, EL_MANUAL_RECONCILE_SUPERSEDED,
    EL_MANUAL_RECONCILE_WAIT, EL_MANUAL_RECONCILE_REJECTED,
    EL_MANUAL_RECONCILE_ERROR
} el_manual_reconcile_kind;
typedef struct { el_manual_reconcile_kind kind; el_i64 error; } el_manual_reconcile_result;
/* Caller first obtains a valid op15 Read and a validated full desired record.
 * One step makes at most one original op15 Apply/Clear; never DHCP, a new
 * Runtime, user clock or interface selection. Permission is still kernel-owned.
 *
 * RETIRING is not Applied. When a newer desired record supersedes an in-flight
 * transaction, complete ONLY the original pending operation, then report
 * SUPERSEDED. Caller must re-read both live state and the latest desired file
 * before acting again. No user sequence/FNV is treated as a request identity.
 *
 * Output changes only after validated observation or successful control.
 * WAIT/REJECTED/ERROR cannot be interpreted as permission to start DHCP. */
el_manual_reconcile_result el_manual_request_reconcile(
    const el_manual_request *,const el_manual_status *,el_manual_status *);
#endif
