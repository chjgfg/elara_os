#ifndef ELARA_MANUAL_REQUEST_H
#define ELARA_MANUAL_REQUEST_H
#include "../manual_config.h"
/* Desired configuration, never an acknowledgement of applied state.
 * The protected VFS path supplies authority; FNV detects damage, not forgery.
 * No PID/interface, lease, monotonic deadline or cached DNS identity is saved.
 * Byte contract and failure boundaries are in README.md beside this header. */
enum { EL_MANUAL_REQUEST_BYTES=192 };
typedef enum {
    EL_MANUAL_REQUEST_INVALID=0, EL_MANUAL_REQUEST_APPLY=1, EL_MANUAL_REQUEST_CLEAR=2
} el_manual_request_kind;
typedef struct { unsigned char bytes[EL_MANUAL_REQUEST_BYTES]; } el_manual_request;
_Static_assert(sizeof(el_manual_request)==192,"manual desired record wire size");
/* Invalid arguments/data preserve output; input/output aliases are supported.
 * Apply requires config; Clear requires NULL and decodes an all-zero config.
 * Full kernel validation is still mandatory before changing live networking. */
int el_manual_request_encode(el_manual_request *,el_manual_request_kind,const el_manual_config *);
el_manual_request_kind el_manual_request_decode(const unsigned char *,el_u64,el_manual_config *);
#endif
