#include "../net.h"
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
