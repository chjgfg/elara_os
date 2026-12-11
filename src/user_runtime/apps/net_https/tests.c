/* Production helper, modeled syscall time packet and HTTPS boundary. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../sdk/net/https/mod.h"
static el_u64 tick;
static el_i64 time_error;
static unsigned calls, time_reads, cases, metadata, late;
static el_net_https_result sdk_result;
static char printed[8192];
static el_u64 printed_size;
static unsigned short_output;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "HTTPS_HELPER_RED line=%d: %s\n", __LINE__, #x); exit(97); } } while (0)
#define CASE(x) do { ++cases; CHECK(x); } while (0)
static el_u64 fake_ticks(void) { return tick; }
static void put(unsigned char *p, el_u64 v, unsigned size) {
    for (unsigned i = 0; i < size; ++i) p[i] = (unsigned char)(v >> (8 * i));
}
static el_i64 fake_time(el_u64 n, el_u64 handle, el_u64 address, el_u64 size) {
    CHECK(n == 52 && handle == 14 && size == 160); ++time_reads;
    if (time_error) return time_error;
    unsigned char *p = (unsigned char *)address; memset(p, 0, 160);
    put(p, 0x00a00001314d5445ULL, 8); put(p + 8, 1, 8); put(p + 16, 1, 8);
    put(p + 24, 0x5000000000000001ULL, 8); put(p + 32, 1796860800, 8);
    put(p + 44, 1, 4); put(p + 48, 1000000000, 8);
    put(p + 56, 100, 8); put(p + 64, 32100, 8);
    put(p + 72, 100, 4); put(p + 76, 1, 4); p[80] = 1;
    put(p + 112, 1796860799, 8); put(p + 120, 1796860801, 8);
    if (late == 1) tick = 32100;
    return 160;
}
#define EL_TIME_SYSCALL fake_time
#define EL_TIME_TICKS fake_ticks
#define el_ticks fake_ticks
#define el_main https_helper_main
#include "mod.c"
#undef el_main
el_i64 el_write_all(el_u64 fd, const void *p, el_u64 size) {
    CHECK(fd == 11 || fd == 12); CHECK(printed_size + size < sizeof(printed));
    if (short_output) return -5;
    memcpy(printed + printed_size, p, (size_t)size); printed_size += size;
    printed[printed_size] = 0; return (el_i64)size;
}
el_net_https_result el_net_https_get_ports(const char *host, const char *path,
        const el_net_https_config *c, el_u64 last, unsigned char *p, el_u64 cap,
        el_u64 *used, el_net_https_report *r) {
    CHECK(!strcmp(host, "www.baidu.com") && !strcmp(path, "/robots.txt"));
    CHECK(c->ipv4 == 0x01020304 && c->local_port == 54000 && c->deadline == 32100);
    CHECK(last == 54015);
    CHECK(c->entropy_handle == 13 && c->time_handle == 14 && c->max_time_error_ns == 5000000000ULL);
    CHECK(c->virtualized_entropy == 1 && !c->cancel && cap == 40960); ++calls;
    const char bytes[] = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    *used = sizeof(bytes) - 1; memcpy(p, bytes, sizeof(bytes) - 1);
    *r = (el_net_https_report){.result = sdk_result, .transfer_result = sdk_result,
        .response = {200, sizeof(bytes) - 5, 4, 1}, .response_bytes = *used,
        .tcp_handle = -1, .verified = 1, .closed = 1, .fin_acknowledged = 1};
    switch (metadata) {
    case 1: r->verified = 0; break;
    case 2: r->closed = 0; break;
    case 3: r->fin_acknowledged = 0; break;
    case 4: r->tcp_handle = 7; break;
    case 5: r->close_error = -1; break;
    case 6: r->cleanup_error = -1; break;
    case 7: r->entropy_error = -1; break;
    case 8: r->live_bytes = 1; break;
    case 9: r->active_allocations = 1; break;
    case 10: r->response_bytes++; break;
    case 11: r->response.header_bytes = *used + 1; break;
    case 12: *used = cap + 1; break;
    case 13: r->result = EL_NET_HTTPS_VERIFY; break;
    case 14: r->transfer_result = EL_NET_HTTPS_TLS; break;
    }
    if (late == 2) tick = 32100;
    return sdk_result;
}
static int run(el_u64 argc, char **argv, char **env) {
    calls = time_reads = 0; printed_size = 0; printed[0] = 0;
    return https_helper_main(argc, argv, env);
}
int main(void) {
    tick = 100;
    char *argv[] = {"/lib/net-https", "www.baidu.com", "/robots.txt", "16909060", "32100", "0", 0};
    char *env[] = {"ELARA_STDOUT=11", "ELARA_STDERR=12", "ELARA_ENTROPY=13", "ELARA_TLS_TIME=14", 0};
    CASE(run(6, argv, env) == 0 && calls == 1 && time_reads == 1 && !strcmp(printed, "body"));
    argv[5] = "1"; CASE(run(6, argv, env) == 0 && strstr(printed, "HTTP/1.1 200 OK\r\n")); argv[5] = "0";
    for (unsigned n = 0; n < 9; ++n) if (n != 6) CASE(run(n, argv, env) == 2 && !calls && !time_reads);
    CASE(run(6, 0, env) == 2 && !calls && !time_reads);
    for (unsigned i = 0; i < 6; ++i) {
        char *old = argv[i]; argv[i] = 0; CASE(run(6, argv, env) == 2 && !calls && !time_reads); argv[i] = old;
    }
    const struct {unsigned at; const char *value;} invalid[] = {
        {0,"/lib/net-http"},{0,"net-https"},{1,""},{1,"-bad"},{1,"bad-"},{1,"a..b"},
        {1,"www.baidu.com:443"},{1,"a\rInjected"},{2,"robots"},{2,"/#fragment"},{2,"/bad path"},
        {3,"0"},{3,"4294967296"},{3,"-1"},{3,"1x"},{3,"18446744073709551616"},
        {4,"0"},{4,"32101"},{4,"18446744073709551615"},{5,"2"},{5,""}};
    for (unsigned i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
        unsigned at = invalid[i].at; char *old = argv[at]; argv[at] = (char *)invalid[i].value;
        CASE(run(6, argv, env) == 2 && !calls && !time_reads); argv[at] = old;
    }
    CASE(run(6, argv, 0) == 2 && !calls && !time_reads);
    for (unsigned i = 0; i < 4; ++i) {
        char *changed[6] = {env[0], env[1], env[2], env[3], env[i], 0};
        CASE(run(6, argv, changed) == 2 && !calls && !time_reads);
    }
    const char *bad_env[] = {"X=1","ELARA_STDOUT=0","ELARA_STDERR=x","ELARA_ENTROPY=0","ELARA_TLS_TIME=-1","ELARA_TLS_TIME=18446744073709551616"};
    for (unsigned i = 0; i < sizeof(bad_env)/sizeof(bad_env[0]); ++i) {
        char *changed[] = {env[0],env[1],env[2],env[3],(char *)bad_env[i],0};
        CASE(run(6,argv,changed) == 2 && !calls && !time_reads);
    }
    char *no_entropy[] = {env[0],env[1],env[3],0};
    CASE(run(6,argv,no_entropy) == 1 && !calls && !time_reads && !strcmp(printed,"net: https error=3\n"));
    char *no_time[] = {env[0],env[1],env[2],0};
    CASE(run(6,argv,no_time) == 1 && !calls && !time_reads && !strcmp(printed,"net: https error=13\n"));
    const el_i64 errors[] = {-9,-13,-EL_STALE,-EL_AGAIN,-EL_INVALID};
    for (unsigned i = 0; i < sizeof(errors)/sizeof(errors[0]); ++i) {
        time_error = errors[i]; CASE(run(6,argv,env) == 1 && time_reads == 1 && !calls && !strcmp(printed,"net: https error=13\n"));
    }
    time_error = 0; late = 1; CASE(run(6,argv,env) == 28 && time_reads == 1 && !calls);
    late = 0; CASE(run(6,argv,env) == 28 && !time_reads && !calls); tick = 100;
    for (unsigned i = 1; i <= EL_NET_HTTPS_PORT_EXHAUSTED; ++i) {
        sdk_result = (el_net_https_result)i; int expected = i == EL_NET_HTTPS_TIMEOUT ? 28 : i == EL_NET_HTTPS_TOO_BIG ? 63 : 1;
        CASE(run(6,argv,env) == expected && calls == 1 && !strstr(printed,"body"));
        if(i==EL_NET_HTTPS_PORT_EXHAUSTED)CHECK(!strcmp(printed,"net: https error=17\n"));
    }
    sdk_result = EL_NET_HTTPS_OK;
    for (metadata = 1; metadata <= 14; ++metadata)
        CASE(run(6,argv,env) == 1 && calls == 1 && !strstr(printed,"body"));
    metadata = 0; late = 2; CASE(run(6,argv,env) == 1 && !strstr(printed,"body"));
    late = 0; tick = 100; short_output = 1; CASE(run(6,argv,env) == 23 && calls == 1);
    printf("HTTPS_HELPER_NATIVE_OK cases=%u tls=modeled time=production_decode\n", cases); return 0;
}
