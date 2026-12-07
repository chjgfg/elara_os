#include "../net.h"
#include "../ports/ports.h"
static int pause_until(el_u64 deadline){
    el_u64 now=el_ticks();
    return now<deadline&&el_sleep_until(now+1)==0;
}
/* Reuse the same close path across the bounded HTTP transfer exits. */
static __attribute__((noinline)) el_net_result finish(el_i64 fd,el_net_result result){
    return el_close((el_u64)fd)==0?result:EL_NET_IO;
}
el_net_result el_net_resolve(const char *host,el_u64 server,el_u64 local,el_u64 deadline,el_u64 *ip){
    unsigned char packet[512];el_u64 size=0;
    unsigned id=(unsigned)((el_ticks()^el_getpid())&65535);
    el_net_result result=el_net_dns_query(host,id,packet,sizeof(packet),&size);
    if(result!=EL_NET_OK||!ip||!server||server>0xffffffffUL||local==0||local>65535)return result==EL_NET_OK?EL_NET_INVALID:result;
    el_i64 fd=el_udp_open(local,server,53,EL_READ|EL_WRITE,1);
    if(fd<0)return EL_NET_IO;
    el_u64 sent_at=0;unsigned attempts=0;int sent=0;
    while(el_ticks()<deadline){
        if(!sent){
            if(attempts==3)return finish(fd,EL_NET_TIMEOUT);
            result=el_net_dns_query(host,id,packet,sizeof(packet),&size);
            if(result!=EL_NET_OK)return finish(fd,result);
            el_i64 count=el_udp_send((el_u64)fd,packet,size,0);
            if(count==(el_i64)size){sent=1;sent_at=el_ticks();attempts++;}
            else if(count!=-EL_AGAIN)return finish(fd,EL_NET_IO);
        }
        if(sent){
            el_i64 count=el_udp_receive((el_u64)fd,packet,sizeof(packet),0);
            if(count>=0){
                result=el_net_dns_answer(host,id,packet,(el_u64)count,ip);
                if(result!=EL_NET_MISMATCH)return finish(fd,result);
            }else if(count!=-EL_AGAIN)return finish(fd,EL_NET_IO);
            if(el_ticks()-sent_at>=100)sent=0;
        }
        if(!pause_until(deadline))return finish(fd,EL_NET_TIMEOUT);
    }
    return finish(fd,EL_NET_TIMEOUT);
}
static el_net_result h11_close(el_i64 fd,el_net_result result,el_u64 deadline,
    el_net_http11_decoder *d,el_u64 *used,el_net_http11_report *report){
    report->info=d->info;report->transfer_result=result;
    report->close_error=el_close((el_u64)fd);
    if(!report->close_error)report->handle=-1;
    if(report->close_error)return EL_NET_IO;
    if(result==EL_NET_OK&&el_ticks()>=deadline)return EL_NET_TIMEOUT;
    if(result==EL_NET_OK)*used=d->used;return result;
}
/* A decoded response alone is not a completed TCP close. Keep the original
 * deadline while sending FIN, rejecting trailing bytes, observing peer EOF
 * and waiting for acknowledgement of our FIN. No local close proves wire FIN. */
static el_net_result h11_complete(el_i64 fd,el_u64 deadline,el_net_http11_decoder *d,
    el_u64 *used,el_net_http11_report *report){
    int shutdown=0,eof=0;unsigned char packet[EL_NET_TRANSFER_BYTES];
    while(el_ticks()<deadline){
        el_i64 count;
        if(!shutdown){
            count=el_tcp_shutdown_write((el_u64)fd);
            if(!count)shutdown=1;
            else if(count!=-EL_AGAIN){report->system_error=count;return h11_close(fd,count==-13?EL_NET_PERMISSION:EL_NET_IO,deadline,d,used,report);}
        }else if(!eof){
            count=el_tcp_receive((el_u64)fd,packet,sizeof(packet),0);report->reads++;
            if(el_ticks()>=deadline)return h11_close(fd,EL_NET_TIMEOUT,deadline,d,used,report);
            if(!count)eof=1;
            else if(count>0){
                if((el_u64)count>sizeof(packet))return h11_close(fd,EL_NET_IO,deadline,d,used,report);
                report->read_bytes+=(el_u64)count;
                return h11_close(fd,EL_NET_INVALID,deadline,d,used,report);
            }else if(count!=-EL_AGAIN){report->system_error=count;return h11_close(fd,count==-13?EL_NET_PERMISSION:EL_NET_IO,deadline,d,used,report);}
        }else{
            count=el_tcp_quiescence((el_u64)fd);
            if(el_ticks()>=deadline)return h11_close(fd,EL_NET_TIMEOUT,deadline,d,used,report);
            if(count==EL_TCP_FIN_ACKNOWLEDGED)return h11_close(fd,EL_NET_OK,deadline,d,used,report);
            if(count!=EL_TCP_PENDING&&count!=-EL_AGAIN){report->system_error=count;return h11_close(fd,EL_NET_IO,deadline,d,used,report);}
        }
        if((count==-EL_AGAIN||eof)&&!pause_until(deadline))break;
    }
    return h11_close(fd,EL_NET_TIMEOUT,deadline,d,used,report);
}
static el_net_result h11_get(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,
    const el_net_http11_limits *limits,unsigned char *response,el_u64 cap,el_u64 *used,el_net_http11_report *report,
    el_u64 last,unsigned protocol,el_net_http_port_state *selection){
    if(used)*used=0;if(!report)return EL_NET_INVALID;
    *report=(el_net_http11_report){0};report->handle=-1;report->transfer_result=EL_NET_INVALID;
    if(!used||!ip||ip>0xffffffffUL||!local||local>65535||protocol>1||
       (selection&&(local>last||last>65535||last-local>=32)))return EL_NET_INVALID;
    el_net_http11_decoder decoder;
    el_net_result r=el_net_http11_init(&decoder,response,cap,limits);
    if(r!=EL_NET_MORE){report->transfer_result=r;return r;}
    unsigned char request[1536],packet[EL_NET_TRANSFER_BYTES];el_u64 size=0,sent=0;
    r=protocol?el_net_http11_request(host,path,request,sizeof(request),&size):
        el_net_http_request(host,path,request,sizeof(request),&size);
    if(r!=EL_NET_OK){report->transfer_result=r;return r;}
    if(el_ticks()>=deadline){report->transfer_result=EL_NET_TIMEOUT;return EL_NET_TIMEOUT;}
    el_i64 fd;
    if(selection){
        el_tcp_port_connection opened=el_tcp_connect_ports(local,last,ip,80,EL_READ|EL_WRITE,1);
        *selection=opened.state==EL_TCP_PORT_CONNECTED?EL_NET_HTTP_PORT_CONNECTED:
            opened.state==EL_TCP_PORT_EXHAUSTED?EL_NET_HTTP_PORT_EXHAUSTED:EL_NET_HTTP_PORT_FAILED;
        fd=opened.state==EL_TCP_PORT_CONNECTED?opened.handle:opened.system_error;
        if(opened.state==EL_TCP_PORT_EXHAUSTED){report->system_error=fd;report->transfer_result=EL_NET_PORT_EXHAUSTED;return EL_NET_PORT_EXHAUSTED;}
    }else fd=el_tcp_connect(local,ip,80,EL_READ|EL_WRITE,1);
    if(fd<0){report->system_error=fd;report->transfer_result=fd==-13?EL_NET_PERMISSION:EL_NET_IO;return report->transfer_result;}
    report->handle=fd;
    while(el_ticks()<deadline){
        el_i64 count;
        if(sent<size){
            el_u64 chunk=size-sent;if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;
            count=el_tcp_send((el_u64)fd,request+sent,chunk,0);report->writes++;
            if(count>0&&(el_u64)count<=chunk){sent+=(el_u64)count;report->write_bytes+=(el_u64)count;}
            else if(count!=-EL_AGAIN){report->system_error=count;return h11_close(fd,count==-13?EL_NET_PERMISSION:EL_NET_IO,deadline,&decoder,used,report);}
        }else{
            count=el_tcp_receive((el_u64)fd,packet,sizeof(packet),0);report->reads++;
            if(count>=0){
                if((el_u64)count>sizeof(packet))return h11_close(fd,EL_NET_IO,deadline,&decoder,used,report);
                report->read_bytes+=(el_u64)count;
                if(el_ticks()>=deadline)return h11_close(fd,EL_NET_TIMEOUT,deadline,&decoder,used,report);
                r=el_net_http11_feed(&decoder,packet,(el_u64)count,count==0);
                if(r==EL_NET_OK)return h11_complete(fd,deadline,&decoder,used,report);
                if(r!=EL_NET_MORE)return h11_close(fd,r,deadline,&decoder,used,report);
            }else if(count!=-EL_AGAIN){report->system_error=count;return h11_close(fd,count==-13?EL_NET_PERMISSION:EL_NET_IO,deadline,&decoder,used,report);}
        }
        if(count==-EL_AGAIN&&!pause_until(deadline))break;
    }
    return h11_close(fd,EL_NET_TIMEOUT,deadline,&decoder,used,report);
}
el_net_result el_net_http11_get(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,
    const el_net_http11_limits *limits,unsigned char *response,el_u64 cap,el_u64 *used,el_net_http11_report *report){
    return h11_get(host,path,ip,local,deadline,limits,response,cap,used,report,local,1,0);
}
el_net_result el_net_http_get_ports(const char *host,const char *path,el_u64 ip,el_u64 first,el_u64 last,
    el_u64 deadline,unsigned protocol,const el_net_http11_limits *limits,unsigned char *response,
    el_u64 cap,el_u64 *used,el_net_http_ports_report *report){
    if(used)*used=0;if(!report)return EL_NET_INVALID;
    *report=(el_net_http_ports_report){0};
    return h11_get(host,path,ip,first,deadline,limits,response,cap,used,&report->transfer,last,protocol,&report->selection);
}
el_net_result el_net_http_get(const char *host,const char *path,el_u64 ip,el_u64 local,el_u64 deadline,
    unsigned char *response,el_u64 cap,el_u64 *used,el_net_http_info *info){
    unsigned char request[1536];el_u64 size=0;
    el_net_result result=el_net_http_request(host,path,request,sizeof(request),&size);
    if(result!=EL_NET_OK)return result;
    if(!response||!used||!info||cap<16||cap>40960||ip==0||ip>0xffffffffUL||local==0||local>65535)return EL_NET_INVALID;
    *used=0;
    el_i64 fd=el_tcp_connect(local,ip,80,EL_READ|EL_WRITE,1);
    if(fd<0)return EL_NET_IO;
    el_u64 sent=0;int parsed=0;
    while(el_ticks()<deadline){
        if(sent<size){
            el_u64 chunk=size-sent;if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;
            el_i64 count=el_tcp_send((el_u64)fd,request+sent,chunk,0);
            if(count>0&&(el_u64)count<=chunk)sent+=(el_u64)count;
            else if(count!=-EL_AGAIN)return finish(fd,EL_NET_IO);
        }else{
            if(*used==cap)return finish(fd,EL_NET_TOO_BIG);
            el_u64 chunk=cap-*used;if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;
            el_i64 count=el_tcp_receive((el_u64)fd,response+*used,chunk,0);
            if(count>=0){
                if((el_u64)count>chunk)return finish(fd,EL_NET_IO);
                *used+=(el_u64)count;
                if(!parsed){
                    result=el_net_http_head(response,*used,info);
                    if(result==EL_NET_OK)parsed=1;
                    else if(result!=EL_NET_MORE)return finish(fd,result);
                }
                if(parsed&&info->has_length){
                    if(info->header_bytes+info->content_bytes>cap)return finish(fd,EL_NET_TOO_BIG);
                    if(*used>info->header_bytes+info->content_bytes)return finish(fd,EL_NET_INVALID);
                    if(*used==info->header_bytes+info->content_bytes)return finish(fd,EL_NET_OK);
                }
                if(count==0){
                    if(!parsed||(info->has_length&&*used-info->header_bytes!=info->content_bytes))return finish(fd,EL_NET_TRUNCATED);
                    info->content_bytes=*used-info->header_bytes;return finish(fd,EL_NET_OK);
                }
            }else if(count!=-EL_AGAIN)return finish(fd,EL_NET_IO);
        }
        if(!pause_until(deadline))return finish(fd,EL_NET_TIMEOUT);
    }
    return finish(fd,EL_NET_TIMEOUT);
}
