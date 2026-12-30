#ifndef ELARA_MANUAL_REQUEST_IO_H
#define ELARA_MANUAL_REQUEST_IO_H
#include "../request.h"
/* The only path is the existing independently protected journal file.
 * This API neither obtains op15 authority nor acknowledges live networking. */
typedef enum {
    EL_MANUAL_FILE_READY, EL_MANUAL_FILE_MISSING, EL_MANUAL_FILE_CORRUPT,
    EL_MANUAL_FILE_WAIT, EL_MANUAL_FILE_ERROR
} el_manual_file_kind;
typedef struct { el_manual_file_kind kind; el_i64 error; } el_manual_file_result;
/* Output changes only on READY. ERROR is terminal for a daemon/CLI caller:
 * an unsuccessful close may leave a handle until original process teardown. */
el_manual_file_result el_manual_request_read(el_manual_request *);
typedef enum {
    EL_MANUAL_WRITE_PREPARE, EL_MANUAL_WRITE_SYNC,
    EL_MANUAL_WRITE_SAVED, EL_MANUAL_WRITE_FAILED
} el_manual_write_phase;
typedef struct {
    el_manual_write_phase phase;
    el_manual_request request;
    el_u64 fd;
    el_i64 error;
    unsigned fd_open;
} el_manual_writer;
typedef enum {
    EL_MANUAL_STORE_SAVED, EL_MANUAL_STORE_WAIT, EL_MANUAL_STORE_ERROR
} el_manual_store_kind;
/* Initialize once on fresh storage, not over a writer owning a descriptor.
 * Invalid records preserve output and never open/truncate/write. */
int el_manual_writer_init(el_manual_writer *,const el_manual_request *);
/* A WAIT in SYNC retains the same descriptor and bytes: only sync is retried.
 * Terminal calls are idempotent, with no further I/O. SAVED means desired
 * bytes synchronized and closed, never Applied. No implicit fallback/retry. */
el_manual_store_kind el_manual_writer_step(el_manual_writer *);
#endif
