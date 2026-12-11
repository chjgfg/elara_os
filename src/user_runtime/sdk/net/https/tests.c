/* Same-source orchestration tests. TLS calls are scripted, not cryptography. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mod.h"
#include "../ports/ports.h"
#include "../../tls/platform.h"
#include "../../tls/roots/verify.h"
#include <psa/crypto.h>
#undef assert
#define assert(c) do { if (!(c)) { \
    fprintf(stderr, "HTTPS_BOUNDARY_RED case=%s line=%d: %s\n", case_name, __LINE__, #c); \
    exit(97); } } while (0)

static const char *case_name = "startup";
static struct {
    el_u64 tick;
    el_i64 connect_error, close_error, shutdown_error, quiescence;
    int begin_error, crypto_error, defaults_error, root_error, prepare_error, setup_error, host_error;
    int handshake_error, write_error, read_error, notify_error, end_error;
    unsigned failure_stage, verify_flags, connects, closes, shutdowns, waits;
    unsigned explicit_connects, bounded_connects;
    unsigned ssl_live, config_live, crypto_live, root_live, platform_live;
    unsigned ssl_frees, config_frees, crypto_frees, root_frees, platform_ends;
    unsigned handshake_calls, write_calls, read_calls, notify_calls, eof_calls;
    unsigned connect_expire, connect_cancel, cancel_wait, want_forever;
    unsigned leak, short_io;
    el_i64 entropy_error;
    const char *wire;
    size_t offset, sent;
    char request[2048];
    el_tls_root_verify *verify;
    el_net_https_cancel_token cancel;
} f;
static unsigned use_bounded;
static el_u64 last_port;

void *el_memcpy(void *p, const void *q, el_u64 n) { return memcpy(p, q, (size_t)n); }
void *el_memset(void *p, int c, el_u64 n) { return memset(p, c, (size_t)n); }
static el_u64 fake_ticks(void) { return f.tick; }
static el_i64 fake_sleep(el_u64 until) {
    assert(until == f.tick + 1); f.tick = until; f.waits++;
    if (f.cancel_wait) f.cancel.cancelled = 1;
    return 0;
}
static el_i64 connect_common(el_u64 local, el_u64 ip, el_u64 port, el_u64 rights, int cloexec) {
    assert(local == 54000 && ip == 0x0a00020f && port == 443);
    assert(rights == (EL_READ | EL_WRITE) && cloexec == 1); f.connects++;
    if (f.connect_expire) f.tick = 100;
    if (f.connect_cancel) f.cancel.cancelled = 1;
    return f.connect_error ? f.connect_error : 7;
}
static el_i64 fake_connect(el_u64 local, el_u64 ip, el_u64 port, el_u64 rights, int cloexec) {
    f.explicit_connects++; return connect_common(local,ip,port,rights,cloexec);
}
static el_tcp_port_connection fake_ports(el_u64 first, el_u64 last,
    el_u64 ip, el_u64 port, el_u64 rights, int cloexec) {
    assert(first == 54000 && last == last_port); f.bounded_connects++;
    el_i64 fd=connect_common(first,ip,port,rights,cloexec);
    return (el_tcp_port_connection){fd>0 ? EL_TCP_PORT_CONNECTED :
        fd==-99 ? EL_TCP_PORT_EXHAUSTED : EL_TCP_PORT_FAILED,
        fd>0 ? fd : -1, fd>0 ? 0 : fd};
}
static el_i64 fake_close(el_u64 handle) {
    assert(handle == 7); f.closes++; return f.close_error;
}
static el_i64 fake_shutdown(el_u64 handle) {
    assert(handle == 7); f.shutdowns++; return f.shutdown_error;
}
static el_i64 fake_quiescence(el_u64 handle) { assert(handle == 7); return f.quiescence; }
static el_i64 unused_send(el_u64 h, const void *p, el_u64 n, int b) {
    (void)h; (void)p; (void)n; (void)b; assert(0); return -EL_INVALID;
}
static el_i64 unused_receive(el_u64 h, void *p, el_u64 n, int b) {
    (void)h; (void)p; (void)n; (void)b; assert(0); return -EL_INVALID;
}

int el_tls_platform_begin(el_u64 entropy, el_u64 deadline, unsigned virtualized) {
    assert(entropy == 11 && deadline == 100 && virtualized == 1);
    if (f.begin_error) return f.begin_error;
    f.platform_live = 1; return 0;
}
int el_tls_platform_end(el_tls_platform_report *report) {
    assert(f.platform_live && !f.ssl_live && !f.config_live && !f.crypto_live && !f.root_live);
    f.platform_ends++;
    *report = (el_tls_platform_report){.live_bytes=f.leak ? 64 : 0,
        .active_allocations=f.leak, .peak_bytes=1024, .source_error=f.entropy_error};
    if (!f.end_error && !f.leak) f.platform_live = 0;
    return f.end_error ? f.end_error : f.leak ? -EL_BUSY : 0;
}
psa_status_t psa_crypto_init(void) { f.crypto_live = 1; return f.crypto_error; }
void mbedtls_psa_crypto_free(void) {
    assert(!f.ssl_live && !f.config_live && !f.root_live);
    f.crypto_live = 0; f.crypto_frees++;
}
void mbedtls_ssl_init(mbedtls_ssl_context *s) { (void)s; f.ssl_live = 1; }
void mbedtls_ssl_free(mbedtls_ssl_context *s) { (void)s; f.ssl_live = 0; f.ssl_frees++; }
void mbedtls_ssl_config_init(mbedtls_ssl_config *s) { (void)s; f.config_live = 1; }
void mbedtls_ssl_config_free(mbedtls_ssl_config *s) {
    (void)s; assert(!f.ssl_live); f.config_live = 0; f.config_frees++;
}
int mbedtls_ssl_config_defaults(mbedtls_ssl_config *s, int endpoint, int transport, int preset) {
    (void)s; assert(endpoint == MBEDTLS_SSL_IS_CLIENT && transport == MBEDTLS_SSL_TRANSPORT_STREAM);
    assert(preset == MBEDTLS_SSL_PRESET_DEFAULT); return f.defaults_error;
}
void el_tls_root_verify_init(el_tls_root_verify *v, el_u64 time, el_u64 deadline, el_u64 error) {
    assert(time == 12 && deadline == 100 && error == 1000000);
    memset(v, 0, sizeof(*v)); f.verify = v; f.root_live = 1;
}
void el_tls_root_verify_free(el_tls_root_verify *v) {
    (void)v; assert(!f.ssl_live && !f.config_live); f.root_live = 0; f.root_frees++;
}
int el_tls_root_verify_prepare(el_tls_root_verify *v) {
    assert(v == f.verify && f.root_live && !f.connects);
    if (f.prepare_error) { v->failure_stage = 4; v->last_error = -EL_INVALID; }
    return f.prepare_error;
}
int el_tls_root_ssl_config(mbedtls_ssl_config *s, el_tls_root_verify *v) {
    (void)s; assert(v == f.verify); return f.root_error;
}
int mbedtls_ssl_setup(mbedtls_ssl_context *s, const mbedtls_ssl_config *c) {
    (void)s; (void)c; assert(f.root_live); return f.setup_error;
}
int mbedtls_ssl_set_hostname(mbedtls_ssl_context *s, const char *host) {
    (void)s; assert(!strcmp(host, "www.baidu.com")); return f.host_error;
}
void mbedtls_ssl_set_bio(mbedtls_ssl_context *s, void *p, mbedtls_ssl_send_t *send,
                         mbedtls_ssl_recv_t *receive, mbedtls_ssl_recv_timeout_t *timeout) {
    (void)s; assert(p && send && receive && !timeout);
}
int mbedtls_ssl_handshake(mbedtls_ssl_context *s) {
    (void)s; f.handshake_calls++;
    f.verify->failure_stage = f.failure_stage;
    if (f.handshake_error) return f.handshake_error;
    return f.want_forever || f.handshake_calls == 1 ? MBEDTLS_ERR_SSL_WANT_READ : 0;
}
uint32_t mbedtls_ssl_get_verify_result(const mbedtls_ssl_context *s) { (void)s; return f.verify_flags; }
int mbedtls_ssl_write(mbedtls_ssl_context *s, const unsigned char *p, size_t n) {
    (void)s; f.write_calls++;
    if (f.write_error) return f.write_error;
    if (f.write_calls == 1) return MBEDTLS_ERR_SSL_WANT_WRITE;
    if (f.short_io && n > 7) n = 7;
    assert(f.sent + n < sizeof(f.request));
    memcpy(f.request + f.sent, p, n); f.sent += n; f.request[f.sent] = 0; return (int)n;
}
int mbedtls_ssl_read(mbedtls_ssl_context *s, unsigned char *p, size_t n) {
    (void)s; f.read_calls++;
    if (f.read_error) return f.read_error;
    if (f.read_calls == 1) return MBEDTLS_ERR_SSL_WANT_READ;
    size_t remain = strlen(f.wire) - f.offset;
    if (!remain) { f.eof_calls++; assert(f.eof_calls == 1); return f.notify_error; }
    if (n > remain) n = remain;
    if (f.short_io && n > 3) n = 3;
    memcpy(p, f.wire + f.offset, n); f.offset += n; return (int)n;
}
int mbedtls_ssl_close_notify(mbedtls_ssl_context *s) {
    (void)s; f.notify_calls++;
    if (f.notify_error != 0 && f.notify_error != MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return f.notify_error;
    return f.notify_calls == 1 ? MBEDTLS_ERR_SSL_WANT_WRITE : 0;
}

#define EL_TLS_TRANSPORT_TICKS fake_ticks
#define EL_TLS_TRANSPORT_SLEEP_UNTIL fake_sleep
#define EL_TLS_TRANSPORT_TCP_SEND unused_send
#define EL_TLS_TRANSPORT_TCP_RECEIVE unused_receive
#define EL_TLS_TRANSPORT_CLOSE fake_close
#include "../../tls/transport.c"
#define EL_NET_HTTPS_TICKS fake_ticks
#define EL_NET_HTTPS_TCP_CONNECT fake_connect
#define EL_NET_HTTPS_TCP_CONNECT_PORTS fake_ports
#define EL_NET_HTTPS_TCP_SHUTDOWN_WRITE fake_shutdown
#define EL_NET_HTTPS_TCP_QUIESCENCE fake_quiescence
#include "mod.c"
#include "../http/mod.c"

static unsigned cases;
static unsigned char response[40960];
static el_u64 used;
static el_net_https_report report;
static el_net_https_config config;
static void reset(const char *name) {
    case_name = name; memset(&f, 0, sizeof(f));
    use_bounded=0;last_port=54015;
    f.tick = 10; f.quiescence = EL_TCP_FIN_ACKNOWLEDGED;
    f.notify_error = MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    f.wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    config = (el_net_https_config){.ipv4=0x0a00020f, .local_port=54000, .deadline=100,
        .entropy_handle=11, .time_handle=12, .max_time_error_ns=1000000,
        .virtualized_entropy=1, .cancel=&f.cancel};
}
static void check(el_net_https_result expected) {
    el_net_https_result r = use_bounded ? el_net_https_get_ports("www.baidu.com", "/robots.txt",
        &config, last_port, response, sizeof(response), &used, &report) :
        el_net_https_get("www.baidu.com", "/robots.txt", &config,
            response, sizeof(response), &used, &report);
    assert(r == expected && report.result == expected);
    assert(use_bounded ? !f.explicit_connects && f.bounded_connects==f.connects :
        !f.bounded_connects && f.explicit_connects==f.connects);
    assert(!f.ssl_live && !f.config_live && !f.crypto_live && !f.root_live);
    if (!f.leak && !f.end_error) assert(!f.platform_live && !report.live_bytes && !report.active_allocations);
    if (f.connects && !f.connect_error) {
        assert(f.closes == 1);
        if (!f.close_error) assert(report.closed && report.tcp_handle == -1);
        else assert(!report.closed && report.tcp_handle == 7 && report.close_error == f.close_error);
    } else assert(!f.closes);
    if (expected == EL_NET_HTTPS_OK) {
        assert(report.verified && report.fin_acknowledged && report.response.status == 200);
        assert(report.response.content_bytes == 5 && used == report.response_bytes);
        assert(!memcmp(response + report.response.header_bytes, "hello", 5));
        assert(strstr(f.request, "GET /robots.txt HTTP/1.1\r\nHost: www.baidu.com\r\n"));
        assert(!strcmp(f.request, "GET /robots.txt HTTP/1.1\r\nHost: www.baidu.com\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n"));
        assert(f.waits >= 4 && f.shutdowns && report.sent_bytes == f.sent);
    }
    cases++; printf("HTTPS_CASE_OK %s\n", case_name);
}

int main(void) {
    reset("content-length"); check(EL_NET_HTTPS_OK);
    reset("short-io"); f.short_io = 1; check(EL_NET_HTTPS_OK); assert(report.writes > 3 && report.reads > 5);
    reset("chunked"); f.wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n"; check(EL_NET_HTTPS_OK);
    reset("authenticated-eof"); f.wire = "HTTP/1.1 200 OK\r\n\r\nhello"; check(EL_NET_HTTPS_OK); assert(report.peer_notify && f.eof_calls == 1);
    reset("unauthenticated-eof"); f.wire = "HTTP/1.1 200 OK\r\n\r\nhello"; f.notify_error = 0; check(EL_NET_HTTPS_TRUNCATED);
    reset("truncated-length"); f.wire = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello"; check(EL_NET_HTTPS_TRUNCATED);
    reset("truncated-chunk"); f.wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello"; check(EL_NET_HTTPS_TRUNCATED);
    reset("bad-http"); f.wire = "BAD/1.1 200 OK\r\n\r\n"; check(EL_NET_HTTPS_HTTP);
    reset("oversize"); f.wire = "HTTP/1.1 200 OK\r\nContent-Length: 32769\r\n\r\n"; check(EL_NET_HTTPS_TOO_BIG);
    reset("extra-after-response"); f.wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhellox"; check(EL_NET_HTTPS_HTTP);
    reset("connect-denied"); f.connect_error = -13; check(EL_NET_HTTPS_PERMISSION);
    assert(report.transfer_result == EL_NET_HTTPS_PERMISSION && report.system_error == -13 &&
           report.tcp_handle == -1 && report.closed);
    reset("connect-failed"); f.connect_error = -EL_BUSY; check(EL_NET_HTTPS_CONNECT);
    reset("missing-entropy"); config.entropy_handle = 0; check(EL_NET_HTTPS_ENTROPY); assert(!f.connects);
    reset("missing-time"); config.time_handle = 0; check(EL_NET_HTTPS_TIME); assert(!f.connects);
    reset("cancel-before-connect"); f.cancel.cancelled = 1; check(EL_NET_HTTPS_CANCELLED); assert(!f.connects);
    reset("deadline-before-connect"); f.tick = 100; check(EL_NET_HTTPS_TIMEOUT); assert(!f.connects);
    reset("deadline-during-connect"); f.connect_expire = 1; check(EL_NET_HTTPS_TIMEOUT); assert(f.platform_ends == 1);
    reset("cancel-during-connect"); f.connect_cancel = 1; check(EL_NET_HTTPS_CANCELLED); assert(!report.writes);
    reset("provider-begin"); f.begin_error = -EL_BUSY; check(EL_NET_HTTPS_ENTROPY);
    reset("partial-psa-init"); f.crypto_error = PSA_ERROR_INSUFFICIENT_MEMORY; check(EL_NET_HTTPS_CRYPTO); assert(f.crypto_frees == 1);
    reset("config-defaults"); f.defaults_error = -1; check(EL_NET_HTTPS_TLS); assert(report.tls_error == -1);
    reset("root-config"); f.root_error = -2; check(EL_NET_HTTPS_TLS); assert(report.tls_error == -2);
    reset("root-prepare"); f.prepare_error = MBEDTLS_ERR_X509_FATAL_ERROR; f.failure_stage = 4;
    check(EL_NET_HTTPS_ROOTS); assert(!f.connects && report.verify_failure_stage == 4);
    reset("ssl-setup"); f.setup_error = -3; check(EL_NET_HTTPS_TLS); assert(report.tls_error == -3);
    reset("hostname-setup"); f.host_error = -4; check(EL_NET_HTTPS_TLS); assert(report.tls_error == -4);
    reset("time-callback-error"); f.failure_stage = 1; f.handshake_error = MBEDTLS_ERR_X509_FATAL_ERROR; check(EL_NET_HTTPS_TIME);
    reset("invalid-certificate-calendar"); f.failure_stage = 2; f.handshake_error = MBEDTLS_ERR_X509_FATAL_ERROR; check(EL_NET_HTTPS_VERIFY);
    reset("certificate-hash-error"); f.failure_stage = 3; f.handshake_error = MBEDTLS_ERR_X509_FATAL_ERROR; check(EL_NET_HTTPS_ROOTS);
    reset("root-store-error"); f.failure_stage = 4; f.handshake_error = MBEDTLS_ERR_X509_FATAL_ERROR; check(EL_NET_HTTPS_ROOTS);
    reset("certificate-rejected"); f.handshake_error = MBEDTLS_ERR_X509_CERT_VERIFY_FAILED; check(EL_NET_HTTPS_VERIFY); assert(!report.writes);
    reset("verify-flags"); f.verify_flags = 1; check(EL_NET_HTTPS_VERIFY); assert(!report.verified && !report.writes);
    reset("damaged-handshake"); f.handshake_error = MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE; check(EL_NET_HTTPS_TLS);
    reset("entropy-during-handshake"); f.handshake_error = -1; f.entropy_error = -13; check(EL_NET_HTTPS_ENTROPY); assert(report.entropy_error == -13);
    reset("handshake-deadline"); f.want_forever = 1; check(EL_NET_HTTPS_TIMEOUT); assert(f.tick == 100 && f.waits == 90);
    reset("cancel-on-wait"); f.cancel_wait = 1; check(EL_NET_HTTPS_CANCELLED); assert(!report.writes);
    reset("write-error"); f.write_error = MBEDTLS_ERR_SSL_INTERNAL_ERROR; check(EL_NET_HTTPS_TLS);
    reset("read-error"); f.read_error = MBEDTLS_ERR_SSL_INTERNAL_ERROR; check(EL_NET_HTTPS_TLS);
    reset("close-notify-error"); f.notify_error = MBEDTLS_ERR_SSL_INTERNAL_ERROR; check(EL_NET_HTTPS_TLS); assert(!f.shutdowns);
    reset("shutdown-error"); f.shutdown_error = -13; check(EL_NET_HTTPS_PERMISSION); assert(report.system_error == -13);
    reset("shutdown-again-deadline"); f.shutdown_error = -EL_AGAIN; check(EL_NET_HTTPS_TIMEOUT); assert(f.tick == 100);
    reset("fin-unconfirmed"); f.quiescence = EL_TCP_PENDING; check(EL_NET_HTTPS_TIMEOUT); assert(!report.fin_acknowledged);
    reset("quiescence-error"); f.quiescence = -EL_INVALID; check(EL_NET_HTTPS_IO);
    reset("tcp-close-error"); f.close_error = -EL_BUSY; check(EL_NET_HTTPS_CLOSE); assert(report.transfer_result == EL_NET_HTTPS_OK);
    reset("primary-and-close-error"); f.close_error = -EL_BUSY; f.handshake_error = -1; check(EL_NET_HTTPS_CLOSE); assert(report.transfer_result == EL_NET_HTTPS_TLS);
    reset("live-allocation"); f.leak = 1; check(EL_NET_HTTPS_IO); assert(report.live_bytes == 64 && report.active_allocations == 1 && report.cleanup_error == -EL_BUSY);
    reset("cleanup-error"); f.end_error = -EL_BUSY; check(EL_NET_HTTPS_IO); assert(report.cleanup_error == -EL_BUSY);
    reset("invalid-capacity");
    assert(el_net_https_get("www.baidu.com", "/", &config, response, 40961, &used, &report) == EL_NET_HTTPS_INVALID);
    assert(!f.connects && !used); cases++;
    reset("bounded-content-length");use_bounded=1;check(EL_NET_HTTPS_OK);
    reset("bounded-one-port");use_bounded=1;last_port=54000;check(EL_NET_HTTPS_OK);
    reset("bounded-exhausted");use_bounded=1;f.connect_error=-99;check(EL_NET_HTTPS_PORT_EXHAUSTED);
    assert(report.system_error==-99&&report.closed&&report.tcp_handle==-1&&!report.handshake_steps);
    reset("bounded-denied");use_bounded=1;f.connect_error=-13;check(EL_NET_HTTPS_PERMISSION);
    reset("bounded-deadline");use_bounded=1;f.connect_expire=1;check(EL_NET_HTTPS_TIMEOUT);
    reset("bounded-cancel");use_bounded=1;f.connect_cancel=1;check(EL_NET_HTTPS_CANCELLED);
    reset("bounded-inverted");use_bounded=1;last_port=53999;check(EL_NET_HTTPS_INVALID);assert(!f.connects&&!f.platform_ends);
    reset("bounded-too-wide");use_bounded=1;last_port=54032;check(EL_NET_HTTPS_INVALID);assert(!f.connects&&!f.platform_ends);
    reset("bounded-out-of-range");use_bounded=1;last_port=65536;check(EL_NET_HTTPS_INVALID);assert(!f.connects&&!f.platform_ends);
    reset("bounded-no-entropy");use_bounded=1;config.entropy_handle=0;check(EL_NET_HTTPS_ENTROPY);assert(!f.connects);
    printf("HTTPS_NATIVE_OK cases=%u tls=scripted http=production transport=production\n", cases);
    return 0;
}
