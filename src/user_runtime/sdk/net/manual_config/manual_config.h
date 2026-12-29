#ifndef ELARA_MANUAL_CONFIG_H
#define ELARA_MANUAL_CONFIG_H
#include "../../elara.h"
/* Wire layouts and authority contract: user_runtime/sockets/manual_config/README.md.
 * This SDK grants no authority and never polls/retries/starts a new service.
 * A zero control return means a validated response, NOT necessarily Applied.
 * RetiringTcp requires the original worker to poll its original pool, then the
 * caller retries the identical request. Old descriptors are never restored. */
enum { EL_MANUAL_CONFIG_BYTES=160, EL_MANUAL_CONTROL_BYTES=256, EL_MANUAL_ROUTES=8 };
enum { EL_MANUAL_READ=0, EL_MANUAL_APPLY=1, EL_MANUAL_CLEAR=2 };
enum { EL_MANUAL_INACTIVE=0, EL_MANUAL_APPLIED=1, EL_MANUAL_RETIRING_APPLY=2, EL_MANUAL_RETIRING_CLEAR=3 };
enum { EL_MANUAL_PROGRESS_READ=0, EL_MANUAL_PROGRESS_APPLIED=1, EL_MANUAL_PROGRESS_RETIRING_TCP=2 };
typedef struct { unsigned char bytes[EL_MANUAL_CONFIG_BYTES]; } el_manual_config;
typedef struct { unsigned char bytes[EL_MANUAL_CONTROL_BYTES]; } el_manual_status;
_Static_assert(sizeof(el_manual_config)==160,"manual configuration wire size");
_Static_assert(sizeof(el_manual_status)==256,"manual status wire size");
el_u64 el_manual_word(const unsigned char *,unsigned);
/* Syntax/canonical encoding only; kernel topology and capacity gates remain mandatory. */
int el_manual_config_valid(const el_manual_config *);
int el_manual_status_valid(const el_manual_status *);
/* Helpers return 1 on success, 0 on invalid input; failure preserves the object.
 * NULL DNS clears that slot. NULL network clears a route only when all other
 * arguments are zero/NULL. IPv4 byte arrays always use network byte order. */
int el_manual_config_init(el_manual_config *,const unsigned char address[4],unsigned prefix);
int el_manual_config_dns(el_manual_config *,unsigned slot,const unsigned char address[4]);
int el_manual_config_route(el_manual_config *,unsigned slot,const unsigned char network[4],
                           unsigned prefix,const unsigned char gateway[4],unsigned metric);
/* Apply requires a valid input; Read/Clear require NULL. Negative errno makes
 * output unusable. Input/output aliasing is safe: input is snapshotted first. */
el_i64 el_manual_control(unsigned action,const el_manual_config *input,el_manual_status *output);
#endif
