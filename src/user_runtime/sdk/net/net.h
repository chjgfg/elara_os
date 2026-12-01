#ifndef ELARA_NET_H
#define ELARA_NET_H
#include "../elara.h"
/* Bounded user-mode NET. All transport uses Elara syscall 49; no host libc. */
enum { EL_NET_TRANSFER_BYTES=1472 };
typedef enum { EL_NET_OK, EL_NET_MORE, EL_NET_INVALID, EL_NET_MISMATCH,
    EL_NET_NO_ADDRESS, EL_NET_UNSUPPORTED, EL_NET_TOO_BIG, EL_NET_TIMEOUT,
    EL_NET_IO, EL_NET_TRUNCATED } el_net_result;
typedef struct {
    unsigned status;
    el_u64 header_bytes, content_bytes;
    int has_length;
} el_net_http_info;
el_net_result el_net_dns_query(const char *, unsigned, unsigned char *, el_u64, el_u64 *);
el_net_result el_net_dns_answer(const char *, unsigned, const unsigned char *, el_u64, el_u64 *);
el_net_result el_net_http_request(const char *, const char *, unsigned char *, el_u64, el_u64 *);
el_net_result el_net_http_head(const unsigned char *, el_u64, el_net_http_info *);
el_net_result el_net_resolve(const char *, el_u64, el_u64, el_u64, el_u64 *);
el_net_result el_net_http_get(const char *, const char *, el_u64, el_u64, el_u64,
    unsigned char *, el_u64, el_u64 *, el_net_http_info *);
#endif
