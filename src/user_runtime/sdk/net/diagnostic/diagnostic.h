#ifndef ELARA_NET_DIAGNOSTIC_H
#define ELARA_NET_DIAGNOSTIC_H
#include "../../elara.h"
/* Independent syscall49 op13. Numeric IPv4 connected UDP and active TCP only.
 * This grants no socket, configuration or old op7 authority. The interface
 * display index is not a handle; the provider retains exact instance/generation.
 * A displayed UDP endpoint does not prove that DNS or transmission is usable. */
enum { EL_NET_DIAGNOSTIC_BYTES=1024, EL_NET_DIAGNOSTIC_MAX=16,
       EL_NET_DIAGNOSTIC_RECORD=40, EL_NET_DIAGNOSTIC_HEADER=64 };
typedef struct { unsigned char bytes[EL_NET_DIAGNOSTIC_BYTES]; } el_net_diagnostic;
el_u64 el_net_diagnostic_word(const unsigned char *,unsigned);
unsigned el_net_diagnostic_port(const unsigned char *,unsigned);
int el_net_diagnostic_valid(const el_net_diagnostic *);
/* 0=success, negative Elara errno; no output is usable on failure. */
el_i64 el_net_diagnostic_read(el_net_diagnostic *);
#endif
