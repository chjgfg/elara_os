#ifndef ELARA_NET_TCP_PORTS_H
#define ELARA_NET_TCP_PORTS_H
#include "../../elara.h"

/* syscall49 op12. This does not enlarge the caller's original TCP grant.
 * Every candidate must fit one existing full local/peer/direction policy.
 * Released ports remain consumed for the original transport's lifetime.
 * There is no retry, clock read, fresh deadline, or old-open fallback here;
 * transfer callers keep their original single absolute ticks deadline. */
typedef enum {
    EL_TCP_PORT_CONNECTED,
    EL_TCP_PORT_EXHAUSTED,
    EL_TCP_PORT_FAILED
} el_tcp_port_state;

typedef struct {
    el_tcp_port_state state;
    el_i64 handle;
    el_i64 system_error;
} el_tcp_port_connection;

static inline el_tcp_port_connection el_tcp_connect_ports(
    el_u64 first, el_u64 last, el_u64 ipv4, el_u64 peer,
    el_u64 rights, int cloexec) {
    el_tcp_port_connection out={EL_TCP_PORT_FAILED,-1,-EL_INVALID};
    if(!first||first>last||last>65535||last-first>=32||ipv4>0xffffffffUL||
       !peer||peer>65535||!rights||rights>3||(cloexec!=0&&cloexec!=1))return out;
    el_u64 request[8]={1,first|(last<<16),ipv4,peer,rights,(el_u64)cloexec,0,0};
    el_i64 result=el_call(49,12,(el_u64)request,sizeof(request));
    if(result>0){out.state=EL_TCP_PORT_CONNECTED;out.handle=result;out.system_error=0;}
    else {out.state=result==-99?EL_TCP_PORT_EXHAUSTED:EL_TCP_PORT_FAILED;
          out.system_error=result<0?result:-EL_INVALID;}
    return out;
}
#endif
