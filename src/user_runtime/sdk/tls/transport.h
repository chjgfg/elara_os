#ifndef ELARA_TLS_TRANSPORT_H
#define ELARA_TLS_TRANSPORT_H

#include "../elara.h"
#include <mbedtls/ssl.h>
#include <stddef.h>

/* syscall 49 accepts at most one MTU-sized stream operation. The BIO is
 * deliberately allowed to return short writes/reads so Mbed TLS retries with
 * the same connection and the same absolute deadline. */
#define EL_TLS_TRANSPORT_IO_BYTES 1472U
#define EL_TLS_TRANSPORT_CANCELLED (-0x7a00)

typedef struct {
    el_i64 handle;
    el_u64 deadline;
    unsigned cancelled;
    unsigned closed;
    el_i64 last_error;
    el_i64 close_error;
    el_u64 sends;
    el_u64 receives;
    el_u64 sent_bytes;
    el_u64 received_bytes;
    el_u64 error_tick;
    el_u64 send_again;
    el_u64 receive_again;
    el_u64 deadline_hits;
    el_u64 cancel_hits;
} el_tls_transport;

int el_tls_transport_init(el_tls_transport *, el_i64 handle, el_u64 deadline);
void el_tls_transport_cancel(el_tls_transport *);
int el_tls_transport_wait(el_tls_transport *, int want_write);
int el_tls_transport_close(el_tls_transport *);
void el_tls_transport_bind(mbedtls_ssl_context *, el_tls_transport *);

int el_tls_transport_send(void *, const unsigned char *, size_t);
int el_tls_transport_receive(void *, unsigned char *, size_t);

#endif
