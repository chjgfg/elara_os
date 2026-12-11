#include "mod.h"
#include "../../tls/platform.h"
#include "../../tls/roots/verify.h"
#include "../ports/ports.h"
#if EL_NET_HTTPS_DIAGNOSTICS
#include "../diagnostic/diagnostic.h"
#endif
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

#ifndef EL_NET_HTTPS_TCP_CONNECT
#define EL_NET_HTTPS_TCP_CONNECT el_tcp_connect
#endif
#ifndef EL_NET_HTTPS_TCP_CONNECT_PORTS
#define EL_NET_HTTPS_TCP_CONNECT_PORTS el_tcp_connect_ports
#endif
#ifndef EL_NET_HTTPS_TICKS
#define EL_NET_HTTPS_TICKS el_ticks
#endif
#ifndef EL_NET_HTTPS_TCP_SHUTDOWN_WRITE
#define EL_NET_HTTPS_TCP_SHUTDOWN_WRITE el_tcp_shutdown_write
#endif
#ifndef EL_NET_HTTPS_TCP_QUIESCENCE
#define EL_NET_HTTPS_TCP_QUIESCENCE el_tcp_quiescence
#endif

typedef struct {
    el_tls_transport transport;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    el_tls_root_verify verify;
    el_net_https_cancel_token *cancel;
    el_tls_platform_report platform;
    el_i64 tcp_handle;
    el_u64 local_port;
    el_u64 local_port_last;
    unsigned platform_started;
    unsigned crypto_started;
    unsigned ssl_initialized;
    unsigned config_initialized;
    unsigned peer_eof;
} https_session;

static int cancelled(https_session *session) {
    if (!session || !session->cancel || !session->cancel->cancelled) return 0;
    el_tls_transport_cancel(&session->transport);
    return 1;
}

static int wait_io(https_session *session, int want_write) {
    if (cancelled(session)) return EL_TLS_TRANSPORT_CANCELLED;
    int result = el_tls_transport_wait(&session->transport, want_write);
    if (result == EL_TLS_TRANSPORT_CANCELLED) return result;
    return result ? MBEDTLS_ERR_SSL_TIMEOUT : 0;
}

static int want(int result) {
    return result == MBEDTLS_ERR_SSL_WANT_READ ||
           result == MBEDTLS_ERR_SSL_WANT_WRITE;
}

static el_net_https_result map_errno(el_i64 result) {
    if (result == -13) return EL_NET_HTTPS_PERMISSION;
    if (result == -EL_INTR) return EL_NET_HTTPS_TIMEOUT;
    return EL_NET_HTTPS_IO;
}

static el_net_https_result map_tls_error(https_session *session, int result) {
    if (result == MBEDTLS_ERR_SSL_TIMEOUT ||
        (session && session->transport.last_error == -EL_INTR))
        return EL_NET_HTTPS_TIMEOUT;
    if (result == EL_TLS_TRANSPORT_CANCELLED) return EL_NET_HTTPS_CANCELLED;
    if (session && session->transport.last_error == -13)
        return EL_NET_HTTPS_PERMISSION;
    if (session && session->verify.failure_stage == 1)
        return EL_NET_HTTPS_TIME;
    if (session && session->verify.failure_stage >= 3)
        return EL_NET_HTTPS_ROOTS;
    if ((session && session->verify.failure_stage == 2) ||
        result == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED ||
        result == MBEDTLS_ERR_X509_FATAL_ERROR) return EL_NET_HTTPS_VERIFY;
    return EL_NET_HTTPS_TLS;
}

static el_net_https_result close_transport(https_session *session,
                                            el_net_https_report *report,
                                            el_net_https_result result) {
    if (!session || !report) return EL_NET_HTTPS_CLOSE;
    if (session->transport.handle < 0) {
        session->transport.closed = 1;
        report->tcp_handle = -1;
        report->closed = 1;
        return result;
    }
    if (!session->transport.closed) {
        report->close_error = el_tls_transport_close(&session->transport);
        if (report->close_error) {
            report->tcp_handle = session->transport.handle;
            return EL_NET_HTTPS_CLOSE;
        }
    }
    report->tcp_handle = -1;
    report->closed = 1;
    return result;
}

static el_net_https_result cleanup(https_session *session,
                                   el_net_https_report *report,
                                   el_net_https_result result) {
    if (!session || !report) return EL_NET_HTTPS_CLOSE;
    report->cleanup_tick = EL_NET_HTTPS_TICKS();
    report->transport_sends = session->transport.sends;
    report->transport_receives = session->transport.receives;
    report->transport_sent_bytes = session->transport.sent_bytes;
    report->transport_received_bytes = session->transport.received_bytes;
    report->transport_error_tick = session->transport.error_tick;
    report->verify_failure_stage = session->verify.failure_stage;
    report->verify_failure_depth = session->verify.failure_depth;
    report->verify_last_error = session->verify.last_error;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
    report->ca_callback_count = session->verify.ca_callback_count;
    report->ca_candidate_total = session->verify.ca_candidate_total;
    report->ca_candidate_peak = session->verify.ca_candidate_peak;
    report->issuer_fallback_scans = session->verify.issuer_fallback_scans;
    report->issuer_fallback_roots = session->verify.issuer_fallback_roots;
    report->issuer_fallback_hits = session->verify.issuer_fallback_hits;
    report->ca_trace_count = session->verify.ca_trace_count;
    el_memcpy(report->ca_trace_key_lengths, session->verify.ca_trace_key_lengths,
              sizeof(report->ca_trace_key_lengths));
    el_memcpy(report->ca_trace_candidate_counts, session->verify.ca_trace_candidate_counts,
              sizeof(report->ca_trace_candidate_counts));
    el_memcpy(report->ca_trace_child_der_lengths,
              session->verify.ca_trace_child_der_lengths,
              sizeof(report->ca_trace_child_der_lengths));
    el_memcpy(report->ca_trace_keys, session->verify.ca_trace_keys,
              sizeof(report->ca_trace_keys));
    el_memcpy(report->ca_trace_candidate_sha256, session->verify.ca_trace_candidate_sha256,
              sizeof(report->ca_trace_candidate_sha256));
    el_memcpy(report->ca_trace_child_der_sha256, session->verify.ca_trace_child_der_sha256,
              sizeof(report->ca_trace_child_der_sha256));
    report->ca_callback_begin_tick = session->verify.ca_callback_begin_tick;
    report->ca_callback_end_tick = session->verify.ca_callback_end_tick;
    report->root_entries_read = session->verify.root_entries_read;
    report->root_entries_hashed = session->verify.root_entries_hashed;
    report->root_entries_parsed = session->verify.root_entries_parsed;
    report->root_candidate_count = session->verify.candidate_count;
#endif
#if EL_NET_HTTPS_DIAGNOSTICS
    if (result != EL_NET_HTTPS_OK) {
        el_net_diagnostic snapshot;
        report->diagnostic_error = el_net_diagnostic_read(&snapshot);
        if (!report->diagnostic_error) {
            report->diagnostic_tcp_count = el_net_diagnostic_word(snapshot.bytes, 16);
            for (unsigned i = 0; i < report->diagnostic_tcp_count; ++i) {
                const unsigned char *row = snapshot.bytes + EL_NET_DIAGNOSTIC_HEADER +
                    i * EL_NET_DIAGNOSTIC_RECORD;
                if (el_net_diagnostic_word(row, 0) == 2 &&
                    el_net_diagnostic_port(row, 32) >= session->local_port &&
                    el_net_diagnostic_port(row, 32) <= session->local_port_last &&
                    el_net_diagnostic_port(row, 34) == 443) {
                    report->diagnostic_tcp_state = el_net_diagnostic_word(row, 8);
                    break;
                }
            }
        }
    }
#endif
    if (session->ssl_initialized) {
        mbedtls_ssl_free(&session->ssl);
    }
    if (session->config_initialized) {
        mbedtls_ssl_config_free(&session->config);
        session->config_initialized = 0;
    }
    session->ssl_initialized = 0;
    el_tls_root_verify_free(&session->verify);
    if (session->crypto_started) {
        mbedtls_psa_crypto_free();
        session->crypto_started = 0;
    }
    if (session->platform_started) {
        report->cleanup_error = el_tls_platform_end(&session->platform);
        report->entropy_error = session->platform.source_error;
        report->live_bytes = session->platform.live_bytes;
        report->peak_bytes = session->platform.peak_bytes;
        report->provider_allocations = session->platform.allocations;
        report->provider_peak_allocations = session->platform.peak_allocations;
        report->provider_slot_exhaustions = session->platform.slot_exhaustions;
        report->provider_byte_limit_exhaustions = session->platform.byte_limit_exhaustions;
        report->provider_allocator_failures = session->platform.allocator_failures;
        report->active_allocations = session->platform.active_allocations;
        session->platform_started = 0;
        if (report->entropy_error &&
            (result == EL_NET_HTTPS_TLS || result == EL_NET_HTTPS_CRYPTO))
            result = EL_NET_HTTPS_ENTROPY;
        if (report->cleanup_error && result == EL_NET_HTTPS_OK)
            result = EL_NET_HTTPS_IO;
    }
    if (!report->system_error) report->system_error = session->transport.last_error;
    if (!report->system_error) report->system_error = session->verify.last_error;
    report->transfer_result = result;
    return close_transport(session, report, result);
}

static el_net_https_result shutdown_tls(https_session *session,
                                        el_net_https_report *report) {
    while (EL_NET_HTTPS_TICKS() < session->transport.deadline) {
        if (cancelled(session)) return EL_NET_HTTPS_CANCELLED;
        int result = mbedtls_ssl_close_notify(&session->ssl);
        if (result == 0) return EL_NET_HTTPS_OK;
        if (!want(result)) {
            report->tls_error = result;
            return map_tls_error(session, result);
        }
        report->handshake_steps++;
        int waited = wait_io(session, result == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (waited) {
            report->tls_error = waited;
            return waited == EL_TLS_TRANSPORT_CANCELLED
                ? EL_NET_HTTPS_CANCELLED : EL_NET_HTTPS_TIMEOUT;
        }
    }
    return EL_NET_HTTPS_TIMEOUT;
}

/* Complete the same bounded TCP close contract as the plain HTTP client. */
static el_net_https_result graceful_close(https_session *session,
                                          el_net_https_report *report) {
    el_net_https_result result = shutdown_tls(session, report);
    if (result != EL_NET_HTTPS_OK) return result;
    unsigned shutdown = 0;
    unsigned char packet[EL_TLS_TRANSPORT_IO_BYTES];
    while (EL_NET_HTTPS_TICKS() < session->transport.deadline) {
        if (cancelled(session)) return EL_NET_HTTPS_CANCELLED;
        el_i64 count = -EL_AGAIN;
        if (!shutdown) {
            count = EL_NET_HTTPS_TCP_SHUTDOWN_WRITE((el_u64)session->transport.handle);
            if (!count) shutdown = 1;
            else if (count != -EL_AGAIN) {
                report->system_error = count;
                return map_errno(count);
            }
        } else if (!session->peer_eof) {
            int read = mbedtls_ssl_read(&session->ssl, packet, sizeof(packet));
            report->reads++;
            if (read == 0 || read == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                session->peer_eof = 1;
                report->peer_notify = read == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
            } else if (read > 0) {
                report->received_bytes += (el_u64)read;
                report->tls_error = MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE;
                return EL_NET_HTTPS_CLOSE;
            } else if (want(read)) {
                int waited = wait_io(session, read == MBEDTLS_ERR_SSL_WANT_WRITE);
                if (waited) return waited == EL_TLS_TRANSPORT_CANCELLED
                    ? EL_NET_HTTPS_CANCELLED : EL_NET_HTTPS_TIMEOUT;
                continue;
            } else {
                report->tls_error = read;
                return map_tls_error(session, read);
            }
        } else {
            count = EL_NET_HTTPS_TCP_QUIESCENCE((el_u64)session->transport.handle);
            if (count == EL_TCP_FIN_ACKNOWLEDGED) {
                report->fin_acknowledged = 1;
                return EL_NET_HTTPS_OK;
            }
            if (count != EL_TCP_PENDING && count != -EL_AGAIN) {
                report->system_error = count;
                return map_errno(count);
            }
        }
        int waited = wait_io(session, 0);
        if (waited) return waited == EL_TLS_TRANSPORT_CANCELLED
            ? EL_NET_HTTPS_CANCELLED : EL_NET_HTTPS_TIMEOUT;
    }
    return EL_NET_HTTPS_TIMEOUT;
}

static el_net_https_result handshake(https_session *session,
                                     el_net_https_report *report) {
    while (EL_NET_HTTPS_TICKS() < session->transport.deadline) {
        if (cancelled(session)) return EL_NET_HTTPS_CANCELLED;
#if defined(EL_NET_HTTPS_TRACE) && EL_NET_HTTPS_TRACE
        /* Pinned-provider development observation only; state does not drive
         * policy. Completion uses the public handshake-over predicate. */
        el_u64 state = (el_u64)session->ssl.MBEDTLS_PRIVATE(state);
        el_u64 begin = EL_NET_HTTPS_TICKS();
        int result = mbedtls_ssl_handshake_step(&session->ssl);
        if (report->trace_count < 32) {
            el_u64 at = report->trace_count++;
            report->trace[at].state = state;
            report->trace[at].begin = begin;
            report->trace[at].end = EL_NET_HTTPS_TICKS();
            report->trace[at].result = result;
        }
#else
        int result = mbedtls_ssl_handshake(&session->ssl);
#endif
        report->handshake_steps++;
        if (result == 0) {
#if defined(EL_NET_HTTPS_TRACE) && EL_NET_HTTPS_TRACE
            if (!mbedtls_ssl_is_handshake_over(&session->ssl)) continue;
#endif
            if (mbedtls_ssl_get_verify_result(&session->ssl) != 0) {
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
                report->verify_flags = mbedtls_ssl_get_verify_result(&session->ssl);
#endif
                return EL_NET_HTTPS_VERIFY;
            }
            report->verified = 1;
            return EL_NET_HTTPS_OK;
        }
        if (!want(result)) {
            report->tls_error = result;
#if defined(EL_NET_HTTPS_DIAGNOSTICS) && EL_NET_HTTPS_DIAGNOSTICS
            report->verify_flags = mbedtls_ssl_get_verify_result(&session->ssl);
#endif
            return map_tls_error(session, result);
        }
        int waited = wait_io(session, result == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (waited) {
            report->tls_error = waited;
            return waited == EL_TLS_TRANSPORT_CANCELLED
                ? EL_NET_HTTPS_CANCELLED : EL_NET_HTTPS_TIMEOUT;
        }
    }
    return EL_NET_HTTPS_TIMEOUT;
}

static el_net_https_result write_all(https_session *session,
                                     const unsigned char *buffer, el_u64 length,
                                     el_net_https_report *report) {
    el_u64 sent = 0;
    while (sent < length && EL_NET_HTTPS_TICKS() < session->transport.deadline) {
        if (cancelled(session)) return EL_NET_HTTPS_CANCELLED;
        int result = mbedtls_ssl_write(&session->ssl, buffer + sent,
                                       (size_t)(length - sent));
        report->writes++;
        if (result > 0) {
            sent += (el_u64)result; report->sent_bytes += (el_u64)result; continue;
        }
        if (!want(result)) {
            report->tls_error = result; return map_tls_error(session, result);
        }
        int waited = wait_io(session, result == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (waited) return waited == EL_TLS_TRANSPORT_CANCELLED
            ? EL_NET_HTTPS_CANCELLED : EL_NET_HTTPS_TIMEOUT;
    }
    return sent == length ? EL_NET_HTTPS_OK : EL_NET_HTTPS_TIMEOUT;
}

static el_net_https_result read_response(https_session *session,
                                         unsigned char *response, el_u64 capacity,
                                         el_u64 *used, el_net_https_report *report) {
    el_net_http11_decoder decoder;
    const el_net_http11_limits limits = { 32768, 4096, 128, 4096 };
    if (el_net_http11_init(&decoder, response, capacity, &limits) != EL_NET_MORE)
        return EL_NET_HTTPS_INVALID;
    unsigned char chunk[EL_TLS_TRANSPORT_IO_BYTES];
    while (EL_NET_HTTPS_TICKS() < session->transport.deadline) {
        if (cancelled(session)) return EL_NET_HTTPS_CANCELLED;
        int result = mbedtls_ssl_read(&session->ssl, chunk, sizeof(chunk));
        report->reads++;
        if (result > 0) {
            report->received_bytes += (el_u64)result;
            el_net_result parsed = el_net_http11_feed(&decoder, chunk, (el_u64)result, 0);
            if (parsed == EL_NET_OK) {
                if (used) *used = decoder.used;
                report->response = decoder.info.response;
                report->response_bytes = decoder.used;
                return EL_NET_HTTPS_OK;
            }
            if (parsed != EL_NET_MORE) return parsed == EL_NET_TOO_BIG
                ? EL_NET_HTTPS_TOO_BIG : EL_NET_HTTPS_HTTP;
            continue;
        }
        if (result == 0 || result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            session->peer_eof = 1;
            report->peer_notify = result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
            /* EOF-framed HTTPS needs the authenticated TLS terminator. A raw
             * TCP EOF could otherwise turn a truncated body into success. */
            if (!report->peer_notify && decoder.info.framing == EL_NET_HTTP_UNTIL_EOF)
                return EL_NET_HTTPS_TRUNCATED;
            el_net_result parsed = el_net_http11_feed(&decoder, NULL, 0, 1);
            if (parsed == EL_NET_OK) {
                if (used) *used = decoder.used;
                report->response = decoder.info.response;
                report->response_bytes = decoder.used;
                return EL_NET_HTTPS_OK;
            }
            if (parsed == EL_NET_TOO_BIG) return EL_NET_HTTPS_TOO_BIG;
            if (parsed == EL_NET_TRUNCATED) return EL_NET_HTTPS_TRUNCATED;
            return EL_NET_HTTPS_HTTP;
        }
        if (!want(result)) {
            report->tls_error = result; return map_tls_error(session, result);
        }
        int waited = wait_io(session, result == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (waited) return waited == EL_TLS_TRANSPORT_CANCELLED
            ? EL_NET_HTTPS_CANCELLED : EL_NET_HTTPS_TIMEOUT;
    }
    return EL_NET_HTTPS_TIMEOUT;
}

static el_net_https_result get(const char *host, const char *path,
                                     const el_net_https_config *config,
                                     unsigned char *response, el_u64 capacity,
                                     el_u64 *used, el_net_https_report *report,
                                     el_u64 last, unsigned bounded) {
    https_session session;
    if (used) *used = 0;
    if (!report) return EL_NET_HTTPS_INVALID;
    *report = (el_net_https_report){ .result = EL_NET_HTTPS_INVALID,
                                    .tcp_handle = -1 };
    if (!host || !path || !config || !response || !used || !capacity ||
        !config->ipv4 || config->ipv4 > 0xffffffffUL || !config->local_port ||
        config->local_port > 65535 || !config->deadline ||
        (bounded && (last < config->local_port || last > 65535 ||
                     last - config->local_port >= 32)) ||
        capacity < 16 || capacity > 40960 ||
        !config->max_time_error_ns || config->virtualized_entropy > 1 ||
        el_net_http11_request(host, path, response, capacity, used) != EL_NET_OK)
        return EL_NET_HTTPS_INVALID;
    el_u64 request_bytes = *used;
    *used = 0;
    if (!config->entropy_handle) return report->result = EL_NET_HTTPS_ENTROPY;
    if (!config->time_handle) return report->result = EL_NET_HTTPS_TIME;
    if (config->cancel && config->cancel->cancelled)
        return report->result = EL_NET_HTTPS_CANCELLED;
    if (EL_NET_HTTPS_TICKS() >= config->deadline)
        return report->result = EL_NET_HTTPS_TIMEOUT;
    el_memset(&session, 0, sizeof(session));
    session.local_port = config->local_port;
    session.local_port_last = bounded ? last : config->local_port;
    session.cancel = config->cancel;
    session.transport.handle = -1;
    session.transport.deadline = config->deadline;
    if (el_tls_platform_begin(config->entropy_handle, config->deadline,
                              config->virtualized_entropy))
        goto entropy;
    session.platform_started = 1;
    session.crypto_started = 1;
    if (psa_crypto_init() != PSA_SUCCESS) goto crypto;
    mbedtls_ssl_init(&session.ssl); session.ssl_initialized = 1;
    mbedtls_ssl_config_init(&session.config); session.config_initialized = 1;
    int status = mbedtls_ssl_config_defaults(&session.config, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT);
    if (status) goto tls;
    el_tls_root_verify_init(&session.verify, config->time_handle, config->deadline,
                            config->max_time_error_ns);
    status = el_tls_root_verify_prepare(&session.verify);
    if (status) goto tls;
    status = el_tls_root_ssl_config(&session.config, &session.verify);
    if (status) goto tls;
    status = mbedtls_ssl_setup(&session.ssl, &session.config);
    if (status) goto tls;
    status = mbedtls_ssl_set_hostname(&session.ssl, host);
    if (status) goto tls;
    el_net_https_result connect_result = EL_NET_HTTPS_CONNECT;
    if (bounded) {
        el_tcp_port_connection connection = EL_NET_HTTPS_TCP_CONNECT_PORTS(
            config->local_port, last, config->ipv4, 443, EL_READ | EL_WRITE, 1);
        session.tcp_handle = connection.state == EL_TCP_PORT_CONNECTED
            ? connection.handle : connection.system_error;
        if (connection.state == EL_TCP_PORT_EXHAUSTED)
            connect_result = EL_NET_HTTPS_PORT_EXHAUSTED;
    } else {
        session.tcp_handle = EL_NET_HTTPS_TCP_CONNECT(config->local_port, config->ipv4,
                                                      443, EL_READ | EL_WRITE, 1);
    }
    report->connect_tick = EL_NET_HTTPS_TICKS();
    report->tcp_handle = session.tcp_handle;
    if (session.tcp_handle < 0) {
        report->system_error = session.tcp_handle;
        report->result = cleanup(&session, report, session.tcp_handle == -13
            ? EL_NET_HTTPS_PERMISSION : connect_result);
        return report->result;
    }
    /* Own the returned handle even if init rejects an expired deadline. */
    session.transport.handle = session.tcp_handle;
    if (el_tls_transport_init(&session.transport, session.tcp_handle, config->deadline))
        goto timeout;
    el_tls_transport_bind(&session.ssl, &session.transport);
    report->handshake_tick = EL_NET_HTTPS_TICKS();
    {
        el_net_https_result result = handshake(&session, report);
        if (result != EL_NET_HTTPS_OK) {
            report->result = cleanup(&session, report, result);
            return report->result;
        }
        result = write_all(&session, response, request_bytes, report);
        if (result != EL_NET_HTTPS_OK) {
            report->result = cleanup(&session, report, result);
            return report->result;
        }
        *used = 0;
        result = read_response(&session, response, capacity, used, report);
        if (result != EL_NET_HTTPS_OK) {
            report->result = cleanup(&session, report, result);
            return report->result;
        }
        result = graceful_close(&session, report);
        if (result != EL_NET_HTTPS_OK) {
            report->result = cleanup(&session, report, result);
            return report->result;
        }
        report->result = cleanup(&session, report, EL_NET_HTTPS_OK);
        return report->result;
    }
tls:
    report->tls_error = status;
    report->result = cleanup(&session, report, map_tls_error(&session, status));
    return report->result;
crypto:
    report->result = cleanup(&session, report, EL_NET_HTTPS_CRYPTO);
    return report->result;
entropy:
    report->result = cleanup(&session, report, EL_NET_HTTPS_ENTROPY);
    return report->result;
timeout:
    report->result = cleanup(&session, report, EL_NET_HTTPS_TIMEOUT);
    return report->result;
}

el_net_https_result el_net_https_get(const char *host, const char *path,
    const el_net_https_config *config, unsigned char *response, el_u64 capacity,
    el_u64 *used, el_net_https_report *report) {
    return get(host, path, config, response, capacity, used, report, 0, 0);
}

el_net_https_result el_net_https_get_ports(const char *host, const char *path,
    const el_net_https_config *config, el_u64 last, unsigned char *response,
    el_u64 capacity, el_u64 *used, el_net_https_report *report) {
    return get(host, path, config, response, capacity, used, report, last, 1);
}
