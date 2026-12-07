#ifndef ELARA_EDNS_PROBE_H
#define ELARA_EDNS_PROBE_H
#include "../../sdk/net/net.h"
enum { E_CASES=10, E_TIMEOUT=7, E_LEGACY=8, E_TCP=9 };
const char *e_host(unsigned);
el_net_result e_expected(unsigned);
el_net_result e_question(unsigned,unsigned char *,el_u64,el_u64 *);
el_net_result e_response(unsigned,int,unsigned char *,el_u64,el_u64 *);
#endif
