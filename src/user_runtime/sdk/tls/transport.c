#include "transport.h"

#ifndef EL_TLS_TRANSPORT_TICKS
#define EL_TLS_TRANSPORT_TICKS el_ticks
#endif
#ifndef EL_TLS_TRANSPORT_SLEEP_UNTIL
#define EL_TLS_TRANSPORT_SLEEP_UNTIL el_sleep_until
#endif
#ifndef EL_TLS_TRANSPORT_TCP_SEND
#define EL_TLS_TRANSPORT_TCP_SEND el_tcp_send
#endif
#ifndef EL_TLS_TRANSPORT_TCP_RECEIVE
#define EL_TLS_TRANSPORT_TCP_RECEIVE el_tcp_receive
#endif
#ifndef EL_TLS_TRANSPORT_CLOSE
#define EL_TLS_TRANSPORT_CLOSE el_close
#endif

static int transport_expired(el_tls_transport *transport) {
    if (!transport || transport->closed) return 1;
    if (transport->cancelled) {
        transport->cancel_hits++;
        transport->last_error = EL_TLS_TRANSPORT_CANCELLED;
        return 1;
    }
    if (EL_TLS_TRANSPORT_TICKS() >= transport->deadline) {
        transport->deadline_hits++;
        transport->last_error = -EL_INTR;
        return 1;
    }
    return 0;
}

int el_tls_transport_init(el_tls_transport *transport, el_i64 handle, el_u64 deadline) {
    if (!transport || handle < 0 || deadline <= EL_TLS_TRANSPORT_TICKS())
        return -EL_INVALID;
    *transport = (el_tls_transport){
        .handle = handle,
        .deadline = deadline,
    };
    return 0;
}

void el_tls_transport_cancel(el_tls_transport *transport) {
    if (transport) transport->cancelled = 1;
}

int el_tls_transport_send(void *opaque, const unsigned char *buffer, size_t length) {
    el_tls_transport *transport = opaque;
    if (!transport || (!buffer && length)) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    if (!length) return 0;
    if (transport_expired(transport)) {
        return transport->cancelled ? EL_TLS_TRANSPORT_CANCELLED
                                     : MBEDTLS_ERR_SSL_TIMEOUT;
    }
    size_t request = length > EL_TLS_TRANSPORT_IO_BYTES
        ? EL_TLS_TRANSPORT_IO_BYTES
        : length;
    el_i64 result = EL_TLS_TRANSPORT_TCP_SEND(
        (el_u64)transport->handle, buffer, (el_u64)request, 0);
    transport->sends++;
    if (result > 0 && (size_t)result <= request) {
        transport->sent_bytes += (el_u64)result;
        return (int)result;
    }
    if (result == -EL_AGAIN) {
        transport->send_again++;
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    transport->last_error = result ? result : -EL_AGAIN;
    transport->error_tick = EL_TLS_TRANSPORT_TICKS();
    return result == -EL_INTR ? MBEDTLS_ERR_SSL_TIMEOUT
                              : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

int el_tls_transport_receive(void *opaque, unsigned char *buffer, size_t length) {
    el_tls_transport *transport = opaque;
    if (!transport || (!buffer && length)) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    if (!length) return 0;
    if (transport_expired(transport)) {
        return transport->cancelled ? EL_TLS_TRANSPORT_CANCELLED
                                     : MBEDTLS_ERR_SSL_TIMEOUT;
    }
    size_t request = length > EL_TLS_TRANSPORT_IO_BYTES
        ? EL_TLS_TRANSPORT_IO_BYTES
        : length;
    el_i64 result = EL_TLS_TRANSPORT_TCP_RECEIVE(
        (el_u64)transport->handle, buffer, (el_u64)request, 0);
    transport->receives++;
    if (result >= 0 && (size_t)result <= request) {
        transport->received_bytes += (el_u64)result;
        return (int)result;
    }
    if (result == -EL_AGAIN) {
        transport->receive_again++;
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    transport->last_error = result ? result : -EL_INVALID;
    return result == -EL_INTR ? MBEDTLS_ERR_SSL_TIMEOUT
                              : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

int el_tls_transport_wait(el_tls_transport *transport, int want_write) {
    (void)want_write;
    if (!transport) return -EL_INVALID;
    if (transport_expired(transport))
        return transport->cancelled ? EL_TLS_TRANSPORT_CANCELLED : -EL_INTR;
    el_u64 now = EL_TLS_TRANSPORT_TICKS();
    if (EL_TLS_TRANSPORT_SLEEP_UNTIL(now + 1)) {
        transport->last_error = -EL_INTR;
        return -EL_INTR;
    }
    return 0;
}

int el_tls_transport_close(el_tls_transport *transport) {
    if (!transport) return -EL_INVALID;
    if (transport->closed) return transport->close_error;
    el_i64 result = EL_TLS_TRANSPORT_CLOSE((el_u64)transport->handle);
    transport->close_error = result;
    if (!result) {
        transport->handle = -1;
        transport->closed = 1;
    }
    return result;
}

void el_tls_transport_bind(mbedtls_ssl_context *ssl, el_tls_transport *transport) {
    if (!ssl) return;
    mbedtls_ssl_set_bio(ssl, transport, el_tls_transport_send,
                        el_tls_transport_receive, NULL);
}
