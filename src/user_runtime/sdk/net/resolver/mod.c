#include "../net.h"
/* Keep shared error/close paths out of each retry and fallback branch. */
static __attribute__((noinline)) el_net_result failed(el_i64 error,el_net_dns_report *r){
    if(!r->system_error)r->system_error=error;
    return error==-13?EL_NET_PERMISSION:EL_NET_IO;
}
static __attribute__((noinline)) el_net_result closed(el_i64 fd,el_net_result result,el_net_dns_report *r){
    el_i64 error=el_close((el_u64)fd);
    return error<0?failed(error,r):result;
}
static int wait_tick(el_u64 deadline){
    el_u64 now=el_ticks();
    return now<deadline&&el_sleep_until(now+1)==0;
}
typedef enum { DNS_WIRE_LEGACY, DNS_WIRE_EDNS } dns_wire_mode;
typedef struct dns_wire dns_wire;
struct dns_wire {
    dns_wire_mode mode;el_net_dns_edns edns;
    el_net_result (*query)(const char *,unsigned,const dns_wire *,unsigned char *,el_u64,el_u64 *);
    el_net_result (*answer)(const char *,unsigned,const dns_wire *,el_net_dns_transport,
        const unsigned char *,el_u64,el_u64 *,el_net_dns_edns_reply *);
    el_net_result (*truncated)(const char *,unsigned,const dns_wire *,const unsigned char *,el_u64);
    el_net_result (*fallback)(const char *,const el_net_dns_config *,unsigned char *,el_u64,
        el_u64 *,el_net_dns_report *,const dns_wire *,el_net_dns_edns_reply *);
};
/* Select callbacks at the public entry so an unused wire format is link-dead. */
static el_net_result query_legacy_for(const char *host,unsigned id,const dns_wire *wire,
    unsigned char *p,el_u64 cap,el_u64 *size){
    (void)wire;return el_net_dns_query(host,id,p,cap,size);
}
static el_net_result query_edns_for(const char *host,unsigned id,const dns_wire *wire,
    unsigned char *p,el_u64 cap,el_u64 *size){
    return el_net_dns_query_edns(host,id,&wire->edns,p,cap,size);
}
static el_net_result answer_legacy_for(const char *host,unsigned id,const dns_wire *wire,
    el_net_dns_transport transport,const unsigned char *p,el_u64 size,el_u64 *ip,el_net_dns_edns_reply *reply){
    (void)wire;(void)reply;
    return transport==EL_NET_DNS_TCP?el_net_dns_answer_tcp(host,id,p,size,ip):el_net_dns_answer(host,id,p,size,ip);
}
static el_net_result answer_udp_for(const char *host,unsigned id,const dns_wire *wire,
    el_net_dns_transport transport,const unsigned char *p,el_u64 size,el_u64 *ip,el_net_dns_edns_reply *reply){
    (void)wire;(void)transport;(void)reply;
    return el_net_dns_answer(host,id,p,size,ip);
}
static el_net_result answer_edns_for(const char *host,unsigned id,const dns_wire *wire,
    el_net_dns_transport transport,const unsigned char *p,el_u64 size,el_u64 *ip,el_net_dns_edns_reply *reply){
    return transport==EL_NET_DNS_TCP
        ?el_net_dns_answer_tcp_edns(host,id,&wire->edns,p,size,ip,reply)
        :el_net_dns_answer_edns(host,id,&wire->edns,p,size,ip,reply);
}
static el_net_result answer_udp_edns_for(const char *host,unsigned id,const dns_wire *wire,
    el_net_dns_transport transport,const unsigned char *p,el_u64 size,el_u64 *ip,el_net_dns_edns_reply *reply){
    (void)transport;return el_net_dns_answer_edns(host,id,&wire->edns,p,size,ip,reply);
}
static el_net_result truncated_legacy_for(const char *host,unsigned id,const dns_wire *wire,
    const unsigned char *p,el_u64 size){
    (void)wire;return el_net_dns_truncated(host,id,p,size);
}
static el_net_result truncated_edns_for(const char *host,unsigned id,const dns_wire *wire,
    const unsigned char *p,el_u64 size){
    return el_net_dns_truncated_edns(host,id,&wire->edns,p,size);
}
static el_net_result query_for(const char *host,unsigned id,const dns_wire *wire,
    unsigned char *p,el_u64 cap,el_u64 *size){
    return wire->query(host,id,wire,p,cap,size);
}
static el_net_result answer_for(const char *host,unsigned id,const dns_wire *wire,
    el_net_dns_transport transport,const unsigned char *p,el_u64 size,el_u64 *ip,el_net_dns_edns_reply *reply){
    return wire->answer(host,id,wire,transport,p,size,ip,reply);
}
static el_net_result truncated_for(const char *host,unsigned id,const dns_wire *wire,
    const unsigned char *p,el_u64 size){
    return wire->truncated(host,id,wire,p,size);
}
static el_net_result stream(el_i64 fd,unsigned char *p,el_u64 n,int sending,
    el_u64 deadline,el_net_dns_report *r){
    el_u64 at=0;
    while(at<n){
        if(el_ticks()>=deadline)return EL_NET_TIMEOUT;
        el_u64 chunk=n-at;if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;
        el_i64 count;
        if(sending){r->tcp_writes++;count=el_tcp_send((el_u64)fd,p+at,chunk,0);}
        else{r->tcp_reads++;count=el_tcp_receive((el_u64)fd,p+at,chunk,0);}
        if(count>0&&(el_u64)count<=chunk){
            at+=(el_u64)count;
            if(sending)r->tcp_write_bytes+=(el_u64)count;else r->tcp_read_bytes+=(el_u64)count;
            continue;
        }
        if(!count)return sending?EL_NET_IO:EL_NET_TRUNCATED;
        if(count!=-EL_AGAIN)return count<0?failed(count,r):EL_NET_IO;
        if(!wait_tick(deadline))return EL_NET_TIMEOUT;
    }
    return el_ticks()<deadline?EL_NET_OK:EL_NET_TIMEOUT;
}
static el_net_result tcp(const char *host,const el_net_dns_config *c,unsigned char *p,
    el_u64 cap,el_u64 *ip,el_net_dns_report *r,const dns_wire *wire,el_net_dns_edns_reply *reply){
    if(el_ticks()>=c->deadline)return EL_NET_TIMEOUT;
    el_i64 fd=el_tcp_connect(c->tcp_port,c->server,53,EL_READ|EL_WRITE,1);
    if(fd<0)return failed(fd,r);
    r->transport=EL_NET_DNS_TCP;el_u64 size=0;
    el_net_result result=query_for(host,c->nonce,wire,p+2,cap-2,&size);
    if(result!=EL_NET_OK)return closed(fd,result,r);
    p[0]=(unsigned char)(size>>8);p[1]=(unsigned char)size;
    result=stream(fd,p,size+2,1,c->deadline,r);
    if(result!=EL_NET_OK)return closed(fd,result,r);
    unsigned char prefix[2];
    result=stream(fd,prefix,2,0,c->deadline,r);
    if(result!=EL_NET_OK)return closed(fd,result,r);
    size=((el_u64)prefix[0]<<8)|prefix[1];
    if(size<12)return closed(fd,EL_NET_INVALID,r);
    if(size>cap)return closed(fd,EL_NET_TOO_BIG,r);
    result=stream(fd,p,size,0,c->deadline,r);
    if(result==EL_NET_OK)result=answer_for(host,c->nonce,wire,EL_NET_DNS_TCP,p,size,ip,reply);
    return closed(fd,result,r);
}
static el_net_result resolve_wire(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_dns_report *r,const dns_wire *wire,el_net_dns_edns_reply *reply){
    if(!r)return EL_NET_INVALID;
    *r=(el_net_dns_report){0};
    if(!c||!p||!ip||cap<512||cap>65535||!c->server||c->server>0xffffffffUL
       ||!c->udp_port||c->udp_port>65535||c->nonce>65535
       ||(c->fallback!=EL_NET_DNS_UDP_ONLY&&c->fallback!=EL_NET_DNS_TCP_ON_TC)
       ||(c->fallback==EL_NET_DNS_TCP_ON_TC&&(!wire->fallback||!c->tcp_port||c->tcp_port>65535)))return EL_NET_INVALID;
    el_u64 udp_cap=512;
    if(wire->mode==DNS_WIRE_EDNS){
        udp_cap=wire->edns.udp_payload;
        if(udp_cap<512||udp_cap>EL_NET_DNS_EDNS_MAX_UDP||udp_cap>EL_NET_TRANSFER_BYTES
            ||wire->edns.dnssec_ok>1)return EL_NET_INVALID;
        if(cap<udp_cap)return EL_NET_TOO_BIG;
    }
    el_u64 size=0;
    el_net_result result=query_for(host,c->nonce,wire,p,udp_cap,&size);
    if(result!=EL_NET_OK)return result;
    if(el_ticks()>=c->deadline)return EL_NET_TIMEOUT;
    el_i64 fd=el_udp_open(c->udp_port,c->server,53,EL_READ|EL_WRITE,1);
    if(fd<0)return failed(fd,r);
    r->transport=EL_NET_DNS_UDP;el_u64 sent_at=0;int sent=0;
    while(el_ticks()<c->deadline){
        if(!sent){
            if(r->udp_attempts==3)return closed(fd,EL_NET_TIMEOUT,r);
            result=query_for(host,c->nonce,wire,p,udp_cap,&size);
            if(result!=EL_NET_OK)return closed(fd,result,r);
            el_i64 count=el_udp_send((el_u64)fd,p,size,0);
            if(count==(el_i64)size){sent=1;sent_at=el_ticks();r->udp_attempts++;}
            else if(count!=-EL_AGAIN)return closed(fd,count<0?failed(count,r):EL_NET_IO,r);
        }
        if(sent){
            if(el_ticks()>=c->deadline)return closed(fd,EL_NET_TIMEOUT,r);
            el_i64 count=el_udp_receive((el_u64)fd,p,udp_cap,0);
            if(count>=0){
                if(el_ticks()>=c->deadline)return closed(fd,EL_NET_TIMEOUT,r);
                if((el_u64)count>udp_cap)return closed(fd,EL_NET_IO,r);
                result=answer_for(host,c->nonce,wire,EL_NET_DNS_UDP,p,(el_u64)count,ip,reply);
                if(result==EL_NET_TRUNCATED&&c->fallback==EL_NET_DNS_TCP_ON_TC){
                    el_net_result identity=truncated_for(host,c->nonce,wire,p,(el_u64)count);
                    if(identity==EL_NET_OK){
                        r->fallback_attempted=1;result=closed(fd,EL_NET_OK,r);
                        if(result!=EL_NET_OK)return result;
                        return wire->fallback(host,c,p,cap,ip,r,wire,reply);
                    }
                    result=identity;
                }
                if(result!=EL_NET_MISMATCH)return closed(fd,result,r);
            }else if(count!=-EL_AGAIN)return closed(fd,failed(count,r),r);
            if(el_ticks()-sent_at>=100)sent=0;
        }
        if(!wait_tick(c->deadline))return closed(fd,EL_NET_TIMEOUT,r);
    }
    return closed(fd,EL_NET_TIMEOUT,r);
}
el_net_result el_net_resolve_config(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_dns_report *r){
    const dns_wire wire={DNS_WIRE_LEGACY,{0,0},query_legacy_for,answer_legacy_for,truncated_legacy_for,tcp};
    el_net_dns_edns_reply ignored={0};
    return resolve_wire(host,c,p,cap,ip,r,&wire,&ignored);
}
el_net_result el_net_resolve_edns_config(const char *host,const el_net_dns_edns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_dns_edns_report *r){
    if(!r)return EL_NET_INVALID;
    *r=(el_net_dns_edns_report){0};if(!c)return EL_NET_INVALID;
    const dns_wire wire={DNS_WIRE_EDNS,c->edns,query_edns_for,answer_edns_for,truncated_edns_for,tcp};
    return resolve_wire(host,&c->transport,p,cap,ip,&r->transport,&wire,&r->edns);
}
el_net_result el_net_resolve_udp_only_config(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_dns_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_dns_report){0};
    if(!c||c->fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;
    const dns_wire wire={DNS_WIRE_LEGACY,{0,0},query_legacy_for,answer_udp_for,0,0};
    el_net_dns_edns_reply ignored={0};
    return resolve_wire(host,c,p,cap,ip,r,&wire,&ignored);
}
/* Private shared destination: NSS borrows its existing transport/reply fields. */
el_net_result el_net_resolve_edns_udp_only_into(const char *host,const el_net_dns_config *c,
    const el_net_dns_edns *edns,unsigned char *p,el_u64 cap,el_u64 *ip,
    el_net_dns_report *r,el_net_dns_edns_reply *reply){
    if(!c||!edns||c->fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;
    const dns_wire wire={DNS_WIRE_EDNS,*edns,query_edns_for,answer_udp_edns_for,0,0};
    return resolve_wire(host,c,p,cap,ip,r,&wire,reply);
}
el_net_result el_net_resolve_edns_udp_only_config(const char *host,const el_net_dns_edns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_dns_edns_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_dns_edns_report){0};
    if(!c)return EL_NET_INVALID;
    return el_net_resolve_edns_udp_only_into(host,&c->transport,&c->edns,p,cap,ip,&r->transport,&r->edns);
}
