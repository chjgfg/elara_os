#include "../net.h"
static el_net_result failed(el_i64 error,el_net_dns_report *r){
    if(!r->system_error)r->system_error=error;
    return error==-13?EL_NET_PERMISSION:EL_NET_IO;
}
static el_net_result closed(el_i64 fd,el_net_result result,el_net_dns_report *r){
    el_i64 error=el_close((el_u64)fd);
    return error<0?failed(error,r):result;
}
static int wait_tick(el_u64 deadline){
    el_u64 now=el_ticks();
    return now<deadline&&el_sleep_until(now+1)==0;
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
    el_u64 cap,el_u64 *ip,el_net_dns_report *r){
    if(el_ticks()>=c->deadline)return EL_NET_TIMEOUT;
    el_i64 fd=el_tcp_connect(c->tcp_port,c->server,53,EL_READ|EL_WRITE,1);
    if(fd<0)return failed(fd,r);
    r->transport=EL_NET_DNS_TCP;el_u64 size=0;
    el_net_result result=el_net_dns_query(host,c->nonce,p+2,cap-2,&size);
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
    if(result==EL_NET_OK)result=el_net_dns_answer_tcp(host,c->nonce,p,size,ip);
    return closed(fd,result,r);
}
el_net_result el_net_resolve_config(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_dns_report *r){
    if(!r)return EL_NET_INVALID;
    *r=(el_net_dns_report){0};
    if(!c||!p||!ip||cap<512||cap>65535||!c->server||c->server>0xffffffffUL
       ||!c->udp_port||c->udp_port>65535||c->nonce>65535
       ||(c->fallback!=EL_NET_DNS_UDP_ONLY&&c->fallback!=EL_NET_DNS_TCP_ON_TC)
       ||(c->fallback==EL_NET_DNS_TCP_ON_TC&&(!c->tcp_port||c->tcp_port>65535)))return EL_NET_INVALID;
    el_u64 size=0;
    el_net_result result=el_net_dns_query(host,c->nonce,p,512,&size);
    if(result!=EL_NET_OK)return result;
    if(el_ticks()>=c->deadline)return EL_NET_TIMEOUT;
    el_i64 fd=el_udp_open(c->udp_port,c->server,53,EL_READ|EL_WRITE,1);
    if(fd<0)return failed(fd,r);
    r->transport=EL_NET_DNS_UDP;el_u64 sent_at=0;int sent=0;
    while(el_ticks()<c->deadline){
        if(!sent){
            if(r->udp_attempts==3)return closed(fd,EL_NET_TIMEOUT,r);
            result=el_net_dns_query(host,c->nonce,p,512,&size);
            if(result!=EL_NET_OK)return closed(fd,result,r);
            el_i64 count=el_udp_send((el_u64)fd,p,size,0);
            if(count==(el_i64)size){sent=1;sent_at=el_ticks();r->udp_attempts++;}
            else if(count!=-EL_AGAIN)return closed(fd,count<0?failed(count,r):EL_NET_IO,r);
        }
        if(sent){
            el_i64 count=el_udp_receive((el_u64)fd,p,512,0);
            if(count>=0){
                if(count>512)return closed(fd,EL_NET_IO,r);
                result=el_net_dns_answer(host,c->nonce,p,(el_u64)count,ip);
                if(result==EL_NET_TRUNCATED&&c->fallback==EL_NET_DNS_TCP_ON_TC){
                    el_net_result identity=el_net_dns_truncated(host,c->nonce,p,(el_u64)count);
                    if(identity==EL_NET_OK){
                        r->fallback_attempted=1;result=closed(fd,EL_NET_OK,r);
                        if(result!=EL_NET_OK)return result;
                        return tcp(host,c,p,cap,ip,r);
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
