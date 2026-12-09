#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef assert
#define assert(condition) do { if (!(condition)) { \
    fprintf(stderr, "TLS_TRANSPORT_RED line=%d: %s\n", __LINE__, #condition); \
    exit(97); \
} } while (0)

#include "../elara.h"
#include <mbedtls/ssl.h>

static void fake_set_bio(mbedtls_ssl_context *ssl, void *opaque,
                         mbedtls_ssl_send_t *send, mbedtls_ssl_recv_t *receive,
                         mbedtls_ssl_recv_timeout_t *timeout) {
    (void)ssl; (void)opaque; (void)send; (void)receive; (void)timeout;
}
#define mbedtls_ssl_set_bio fake_set_bio
#include "transport.h"

static el_u64 tick;
static el_i64 send_result, receive_result, close_result;
static unsigned send_calls, receive_calls, close_calls;
static size_t last_send_length, last_receive_length;
static unsigned char receive_byte;

static el_u64 fake_ticks(void) { return tick; }
static el_i64 fake_sleep(el_u64 deadline) { tick = deadline; return 0; }
static el_i64 fake_send(el_u64 handle, const void *buffer, el_u64 length, int blocking) {
    (void)buffer;
    assert(handle == 7 && !blocking);
    send_calls++; last_send_length = (size_t)length;
    return send_result;
}
static el_i64 fake_receive(el_u64 handle, void *buffer, el_u64 length, int blocking) {
    assert(handle == 7 && !blocking);
    receive_calls++; last_receive_length = (size_t)length;
    if (receive_result > 0) {
        assert(length >= 1);
        *(unsigned char *)buffer = receive_byte;
    }
    return receive_result;
}
static el_i64 fake_close(el_u64 handle) {
    assert(handle == 7); close_calls++; return close_result;
}

#define EL_TLS_TRANSPORT_TICKS fake_ticks
#define EL_TLS_TRANSPORT_SLEEP_UNTIL fake_sleep
#define EL_TLS_TRANSPORT_TCP_SEND fake_send
#define EL_TLS_TRANSPORT_TCP_RECEIVE fake_receive
#define EL_TLS_TRANSPORT_CLOSE fake_close
#include "transport.c"

static void reset(void) {
    tick = 10; send_result = receive_result = close_result = -EL_AGAIN;
    send_calls = receive_calls = close_calls = 0;
    last_send_length = last_receive_length = 0; receive_byte = 0;
}

int main(void) {
    unsigned cases = 0; unsigned char bytes[2048]; el_tls_transport transport;
    reset();
    assert(el_tls_transport_init(&transport, 7, 20) == 0);
    assert(el_tls_transport_init(&transport, -1, 20) == -EL_INVALID); cases++;

    send_result = 5;
    assert(el_tls_transport_send(&transport, bytes, sizeof(bytes)) == 5);
    assert(last_send_length == EL_TLS_TRANSPORT_IO_BYTES && transport.sent_bytes == 5); cases++;
    assert(el_tls_transport_send(&transport, bytes, 0) == 0); cases++;

    send_result = -EL_AGAIN;
    assert(el_tls_transport_send(&transport, bytes, 1) == MBEDTLS_ERR_SSL_WANT_WRITE);
    assert(transport.send_again == 1); cases++;

    receive_result = 1; receive_byte = 0xa5;
    assert(el_tls_transport_receive(&transport, bytes, sizeof(bytes)) == 1);
    assert(last_receive_length == EL_TLS_TRANSPORT_IO_BYTES && bytes[0] == 0xa5); cases++;
    receive_result = -EL_AGAIN;
    assert(el_tls_transport_receive(&transport, bytes, 1) == MBEDTLS_ERR_SSL_WANT_READ);
    assert(transport.receive_again == 1); cases++;

    tick = 20; send_calls = receive_calls = 0;
    assert(el_tls_transport_send(&transport, bytes, 1) == MBEDTLS_ERR_SSL_TIMEOUT);
    assert(send_calls == 0 && receive_calls == 0 && transport.deadline_hits == 1); cases++;
    reset(); assert(el_tls_transport_init(&transport, 7, 20) == 0);
    el_tls_transport_cancel(&transport);
    assert(el_tls_transport_receive(&transport, bytes, 1) == EL_TLS_TRANSPORT_CANCELLED);
    assert(receive_calls == 0 && transport.cancel_hits == 1); cases++;

    reset(); assert(el_tls_transport_init(&transport, 7, 20) == 0);
    assert(el_tls_transport_wait(&transport, 0) == 0 && tick == 11); cases++;
    tick = 20; assert(el_tls_transport_wait(&transport, 1) == -EL_INTR); cases++;

    reset(); assert(el_tls_transport_init(&transport, 7, 20) == 0);
    close_result = 0; assert(el_tls_transport_close(&transport) == 0);
    assert(transport.closed && transport.handle == -1 && close_calls == 1);
    assert(el_tls_transport_close(&transport) == 0 && close_calls == 1); cases++;
    reset(); assert(el_tls_transport_init(&transport, 7, 20) == 0);
    close_result = -EL_BUSY; assert(el_tls_transport_close(&transport) == -EL_BUSY);
    assert(!transport.closed && transport.handle == 7); cases++;

    printf("TLS_TRANSPORT_NATIVE_OK cases=%u io_cap=%u cancel=%d\n",
           cases, EL_TLS_TRANSPORT_IO_BYTES, EL_TLS_TRANSPORT_CANCELLED);
    return 0;
}
