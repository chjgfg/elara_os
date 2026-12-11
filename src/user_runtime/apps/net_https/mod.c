#include "../../sdk/net/https/mod.h"
#include "../../sdk/tls/time.h"

/* The immutable image profile, never argv/env, selects the entropy provenance
 * and local port. The original syscall capabilities remain authoritative. */
#ifndef EL_NET_HTTPS_VIRTUALIZED_ENTROPY
#define EL_NET_HTTPS_VIRTUALIZED_ENTROPY 1U
#endif
#ifndef EL_NET_HTTPS_TCP_PORT_FIRST
#define EL_NET_HTTPS_TCP_PORT_FIRST 54000U
#endif
#ifndef EL_NET_HTTPS_TCP_PORT_LAST
#define EL_NET_HTTPS_TCP_PORT_LAST 54015U
#endif
#ifndef EL_NET_HTTPS_DIAGNOSTICS
#define EL_NET_HTTPS_DIAGNOSTICS 0
#endif
#define EL_NET_HTTPS_DEADLINE_TICKS 32000UL
_Static_assert(EL_NET_HTTPS_VIRTUALIZED_ENTROPY <= 1, "entropy profile");
_Static_assert(EL_NET_HTTPS_TCP_PORT_FIRST > 0 &&
    EL_NET_HTTPS_TCP_PORT_FIRST <= EL_NET_HTTPS_TCP_PORT_LAST &&
    EL_NET_HTTPS_TCP_PORT_LAST <= 65535 &&
    EL_NET_HTTPS_TCP_PORT_LAST - EL_NET_HTTPS_TCP_PORT_FIRST < 32, "local ports");

static unsigned char response[40960];
static int equal(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static int prefix(const char *a, const char *b) {
    while (*b) if (*a++ != *b++) return 0;
    return 1;
}
static int decimal(const char *p, el_u64 *out) {
    if (!p || !*p) return 0;
    el_u64 n = 0; unsigned digits = 0;
    while (*p) {
        unsigned d = (unsigned char)*p++ - '0';
        if (++digits > 20 || d > 9 || n > (~(el_u64)0 - d) / 10) return 0;
        n = n * 10 + d;
    }
    *out = n; return 1;
}
static int target(const char *host, const char *path) {
    if (!host || !path || *path != '/') return 0;
    el_u64 label = 0, n = 0;
    for (; host[n]; ++n) {
        unsigned c = (unsigned char)host[n];
        if (n == 254) return 0;
        if (c == '.') {
            if (!label || label > 63 || host[n - 1] == '-') return 0;
            if (!host[n + 1]) break;
            label = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || (c == '-' && label))) return 0;
            ++label;
        }
    }
    if (!n || n > 253 || !label || label > 63 || host[n - 1] == '-') return 0;
    for (n = 0; path[n]; ++n) {
        unsigned c = (unsigned char)path[n];
        if (n == 1024 || c <= 32 || c >= 127 || c == '#') return 0;
    }
    return 1;
}
static int emit(el_u64 fd, const void *p, el_u64 n) {
    return el_write_all(fd, p, n) == (el_i64)n;
}
#if EL_NET_HTTPS_DIAGNOSTICS
static int emit_number(el_u64 fd, el_u64 value) {
    char digits[20]; unsigned count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (count) if (!emit(fd, &digits[--count], 1)) return 0;
    return 1;
}
static int emit_signed(el_u64 fd, el_i64 value) {
    if (value < 0) {
        if (!emit(fd, "-", 1)) return 0;
        return emit_number(fd, (el_u64)0 - (el_u64)value);
    }
    return emit_number(fd, (el_u64)value);
}
static int emit_hex(el_u64 fd, const unsigned char *bytes, el_u64 length) {
    static const char digits[] = "0123456789abcdef";
    for (el_u64 i = 0; i < length; ++i) {
        char pair[2] = {digits[bytes[i] >> 4], digits[bytes[i] & 15]};
        if (!emit(fd, pair, sizeof(pair))) return 0;
    }
    return 1;
}
static int diagnostic(el_u64 fd, const el_net_https_report *report) {
#if defined(EL_NET_HTTPS_TRACE) && EL_NET_HTTPS_TRACE
    for (el_u64 i = 0; i < report->trace_count && i < 32; ++i) {
        if (!(emit(fd, "net: tls step state=", sizeof("net: tls step state=") - 1) &&
            emit_number(fd, report->trace[i].state) && emit(fd, " begin=", 7) &&
            emit_number(fd, report->trace[i].begin) && emit(fd, " end=", 5) &&
            emit_number(fd, report->trace[i].end) && emit(fd, " result=", 8) &&
            emit_signed(fd, report->trace[i].result) && emit(fd, "\n", 1))) return 0;
    }
#endif
    if (!(emit(fd, "net: https detail result=", 25) &&
        emit_number(fd, report->result) && emit(fd, " transfer=", 10) &&
        emit_number(fd, report->transfer_result) && emit(fd, " tls=", 5) &&
        emit_signed(fd, report->tls_error) && emit(fd, " system=", 8) &&
        emit_signed(fd, report->system_error) && emit(fd, " cleanup=", 9) &&
        emit_signed(fd, report->cleanup_error) && emit(fd, " entropy=", 9) &&
        emit_signed(fd, report->entropy_error) &&
        emit(fd, " verify_stage=", sizeof(" verify_stage=") - 1) &&
        emit_number(fd, report->verify_failure_stage) &&
        emit(fd, " verify_depth=", sizeof(" verify_depth=") - 1) &&
        emit_signed(fd, report->verify_failure_depth) &&
        emit(fd, " verify_error=", sizeof(" verify_error=") - 1) &&
        emit_signed(fd, report->verify_last_error) &&
        emit(fd, " verify_flags=", sizeof(" verify_flags=") - 1) &&
        emit_number(fd, report->verify_flags) &&
        emit(fd, " ca_calls=", sizeof(" ca_calls=") - 1) &&
        emit_number(fd, report->ca_callback_count) &&
        emit(fd, " ca_candidate_total=", sizeof(" ca_candidate_total=") - 1) &&
        emit_number(fd, report->ca_candidate_total) &&
        emit(fd, " ca_candidate_peak=", sizeof(" ca_candidate_peak=") - 1) &&
        emit_number(fd, report->ca_candidate_peak) &&
        emit(fd, " issuer_fallback_scans=", sizeof(" issuer_fallback_scans=") - 1) &&
        emit_number(fd, report->issuer_fallback_scans) &&
        emit(fd, " issuer_fallback_roots=", sizeof(" issuer_fallback_roots=") - 1) &&
        emit_number(fd, report->issuer_fallback_roots) &&
        emit(fd, " issuer_fallback_hits=", sizeof(" issuer_fallback_hits=") - 1) &&
        emit_number(fd, report->issuer_fallback_hits) &&
        emit(fd, " ca_begin=", sizeof(" ca_begin=") - 1) &&
        emit_number(fd, report->ca_callback_begin_tick) &&
        emit(fd, " ca_end=", sizeof(" ca_end=") - 1) &&
        emit_number(fd, report->ca_callback_end_tick) &&
        emit(fd, " roots_read=", sizeof(" roots_read=") - 1) &&
        emit_number(fd, report->root_entries_read) &&
        emit(fd, " roots_hashed=", sizeof(" roots_hashed=") - 1) &&
        emit_number(fd, report->root_entries_hashed) &&
        emit(fd, " roots_parsed=", sizeof(" roots_parsed=") - 1) &&
        emit_number(fd, report->root_entries_parsed) &&
        emit(fd, " candidates=", sizeof(" candidates=") - 1) &&
        emit_number(fd, report->root_candidate_count) && emit(fd, " steps=", 7) &&
        emit_number(fd, report->handshake_steps) && emit(fd, " reads=", 7) &&
        emit_number(fd, report->reads) && emit(fd, " writes=", 8) &&
        emit_number(fd, report->writes) && emit(fd, " tcp_send=", 10) &&
        emit_number(fd, report->transport_sends) && emit(fd, " tcp_recv=", 10) &&
        emit_number(fd, report->transport_receives) && emit(fd, " tcp_sent=", 10) &&
        emit_number(fd, report->transport_sent_bytes) && emit(fd, " tcp_received=", 14) &&
        emit_number(fd, report->transport_received_bytes) && emit(fd, " diag_error=", 12) &&
        emit_signed(fd, report->diagnostic_error) && emit(fd, " diag_state=", 12) &&
        emit_number(fd, report->diagnostic_tcp_state) && emit(fd, " diag_count=", 12) &&
        emit_number(fd, report->diagnostic_tcp_count) && emit(fd, " connect_tick=", 14) &&
        emit_number(fd, report->connect_tick) && emit(fd, " handshake_tick=", 16) &&
        emit_number(fd, report->handshake_tick) && emit(fd, " cleanup_tick=", 14) &&
        emit_number(fd, report->cleanup_tick) && emit(fd, " error_tick=", 12) &&
        emit_number(fd, report->transport_error_tick) &&
        emit(fd, " allocations=", sizeof(" allocations=") - 1) &&
        emit_number(fd, report->provider_allocations) &&
        emit(fd, " peak_allocations=", sizeof(" peak_allocations=") - 1) &&
        emit_number(fd, report->provider_peak_allocations) &&
        emit(fd, " peak_bytes=", sizeof(" peak_bytes=") - 1) &&
        emit_number(fd, report->peak_bytes) &&
        emit(fd, " live_bytes=", sizeof(" live_bytes=") - 1) &&
        emit_number(fd, report->live_bytes) &&
        emit(fd, " slot_exhaustions=", sizeof(" slot_exhaustions=") - 1) &&
        emit_number(fd, report->provider_slot_exhaustions) &&
        emit(fd, " byte_limit_exhaustions=", sizeof(" byte_limit_exhaustions=") - 1) &&
        emit_number(fd, report->provider_byte_limit_exhaustions) &&
        emit(fd, " allocator_failures=", sizeof(" allocator_failures=") - 1) &&
        emit_number(fd, report->provider_allocator_failures) && emit(fd, "\n", 1))) return 0;
    for (el_u64 i = 0; i < report->ca_trace_count && i < 4; ++i) {
        if (!emit(fd, "net: tls ca index=", sizeof("net: tls ca index=") - 1) ||
            !emit_number(fd, i) || !emit(fd, " issuer=", sizeof(" issuer=") - 1) ||
            !emit_hex(fd, report->ca_trace_keys[i], report->ca_trace_key_lengths[i]) ||
            !emit(fd, " candidates=", sizeof(" candidates=") - 1) ||
            !emit_number(fd, report->ca_trace_candidate_counts[i]) ||
            !emit(fd, " sha256=", sizeof(" sha256=") - 1) ||
            !emit_hex(fd, report->ca_trace_candidate_sha256[i], 32) ||
            !emit(fd, " child_bytes=", sizeof(" child_bytes=") - 1) ||
            !emit_number(fd, report->ca_trace_child_der_lengths[i]) ||
            !emit(fd, " child_sha256=", sizeof(" child_sha256=") - 1) ||
            !emit_hex(fd, report->ca_trace_child_der_sha256[i], 32) ||
            !emit(fd, "\n", 1)) return 0;
    }
    return 1;
}
#endif
static int failure(el_u64 err, el_net_https_result r) {
    char digits[3]; unsigned n = 0;
    if (r >= 10) digits[n++] = (char)('0' + r / 10);
    digits[n++] = (char)('0' + r % 10); digits[n++] = '\n';
    if (!emit(err, "net: https error=", 17) || !emit(err, digits, n)) return 23;
    return r == EL_NET_HTTPS_TIMEOUT ? 28 : r == EL_NET_HTTPS_TOO_BIG ? 63 : 1;
}
int el_main(el_u64 argc, char **argv, char **env) {
    if (argc != 6 || !argv) return 2;
    for (unsigned i = 0; i < 6; ++i) if (!argv[i]) return 2;
    el_u64 ip, deadline, values[4] = {0}; unsigned seen = 0;
    if (!equal(argv[0], "/lib/net-https") || !target(argv[1], argv[2]) ||
        !decimal(argv[3], &ip) || !ip || ip > 0xffffffffUL ||
        !decimal(argv[4], &deadline) || !deadline ||
        (!equal(argv[5], "0") && !equal(argv[5], "1"))) return 2;
    const char *keys[] = {"ELARA_STDOUT=", "ELARA_STDERR=", "ELARA_ENTROPY=", "ELARA_TLS_TIME="};
    for (; env && *env; ++env) {
        unsigned at = 0;
        while (at < 4 && !prefix(*env, keys[at])) ++at;
        if (at == 4 || (seen & (1U << at)) ||
            !decimal(*env + el_strlen(keys[at]), &values[at]) || !values[at]) return 2;
        seen |= 1U << at;
    }
    if ((seen & 3U) != 3U) return 2;
    el_u64 now = el_ticks();
    if (deadline > now && deadline - now > EL_NET_HTTPS_DEADLINE_TICKS) return 2;
    if (now >= deadline) return failure(values[1], EL_NET_HTTPS_TIMEOUT);
    if (!(seen & 4U)) return failure(values[1], EL_NET_HTTPS_ENTROPY);
    if (!(seen & 8U)) return failure(values[1], EL_NET_HTTPS_TIME);
    /* Fail before TCP, entropy or provider initialization if time is not
     * currently approved. Numeric environment values alone confer no right. */
    el_tls_time time;
    if (el_tls_time_read(values[3], 5000000000UL, &time))
        return failure(values[1], EL_NET_HTTPS_TIME);
    if (el_ticks() >= deadline) return failure(values[1], EL_NET_HTTPS_TIMEOUT);
    const el_net_https_config config = {ip, EL_NET_HTTPS_TCP_PORT_FIRST, deadline,
        values[2], values[3], 5000000000UL, EL_NET_HTTPS_VIRTUALIZED_ENTROPY, 0};
    el_net_https_report report = {0}; el_u64 used = 0;
    el_net_https_result result = el_net_https_get_ports(argv[1], argv[2], &config,
        EL_NET_HTTPS_TCP_PORT_LAST,
        response, sizeof(response), &used, &report);
    if (result != EL_NET_HTTPS_OK) {
#if EL_NET_HTTPS_DIAGNOSTICS
        (void)diagnostic(values[1], &report);
#endif
        return failure(values[1], result);
    }
#if EL_NET_HTTPS_DIAGNOSTICS
    (void)diagnostic(values[1], &report);
#endif
    /* Treat success metadata as a boundary too: never publish a partial or
     * unverified response, a live handle or leaked provider memory. */
    if (report.result != EL_NET_HTTPS_OK || report.transfer_result != EL_NET_HTTPS_OK ||
        !report.verified || !report.closed || !report.fin_acknowledged ||
        report.tcp_handle != -1 || report.close_error || report.cleanup_error ||
        report.entropy_error || report.live_bytes || report.active_allocations ||
        used > sizeof(response) || report.response_bytes != used ||
        report.response.header_bytes > used || el_ticks() >= deadline)
        return failure(values[1], EL_NET_HTTPS_IO);
    el_u64 begin = equal(argv[5], "1") ? 0 : report.response.header_bytes;
    return emit(values[0], response + begin, used - begin) ? 0 : 23;
}
