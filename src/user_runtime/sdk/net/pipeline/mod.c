#include "../net.h"
static el_net_result error(el_i64 value){return value==-13?EL_NET_PERMISSION:EL_NET_IO;}
static el_net_result release(el_net_dns_pipeline *p){
    if(p->fd>=0){
        el_i64 value=el_close((el_u64)p->fd);
        if(value<0){p->close_error=value;p->state=EL_NET_DNS_PIPE_CLOSE_PENDING;return error(value);}
        p->fd=-1;
    }
    p->state=p->after_close;return EL_NET_OK;
}
static el_net_result finish(el_net_dns_pipeline *p,el_net_result result,el_net_dns_pipe_state state){
    p->terminal_result=result;p->after_close=state;
    for(unsigned i=0;i<EL_NET_DNS_PIPE_SLOTS;i++){
        el_net_dns_pipe_slot *s=&p->slots[i];
        if(s->state==EL_NET_DNS_SLOT_QUEUED||s->state==EL_NET_DNS_SLOT_ACTIVE){
            s->state=EL_NET_DNS_SLOT_READY;s->result=result;s->ipv4=0;
        }
    }
    el_net_result closed=release(p);return result==EL_NET_OK?closed:result;
}
static el_net_result failed(el_net_dns_pipeline *p,el_net_result result){return finish(p,result,EL_NET_DNS_PIPE_FAILED);}
static el_net_result system_failure(el_net_dns_pipeline *p,el_i64 value){p->system_error=value;return error(value);}
static el_net_result wait_tick(el_net_dns_pipeline *p,el_u64 deadline){
    el_u64 now=el_ticks();if(now>=deadline)return EL_NET_TIMEOUT;
    el_i64 value=el_sleep_until(now+1);return value?system_failure(p,value):EL_NET_OK;
}
static el_net_result transfer(el_net_dns_pipeline *p,unsigned char *bytes,el_u64 size,int sending,el_u64 deadline){
    el_u64 at=0;
    while(at<size){
        if(el_ticks()>=deadline)return EL_NET_TIMEOUT;
        el_u64 chunk=size-at;if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;
        el_i64 got;
        if(sending){p->writes++;got=el_tcp_send((el_u64)p->fd,bytes+at,chunk,0);}
        else{p->reads++;got=el_tcp_receive((el_u64)p->fd,bytes+at,chunk,0);}
        if(got>0&&(el_u64)got<=chunk){
            at+=(el_u64)got;if(sending)p->write_bytes+=(el_u64)got;else p->read_bytes+=(el_u64)got;continue;
        }
        if(!got)return sending?EL_NET_IO:EL_NET_TRUNCATED;
        if(got!=-EL_AGAIN)return got<0?system_failure(p,got):EL_NET_IO;
        el_net_result waited=wait_tick(p,deadline);if(waited!=EL_NET_OK)return waited;
    }
    return el_ticks()<deadline?EL_NET_OK:EL_NET_TIMEOUT;
}
el_net_result el_net_dns_pipeline_open(el_net_dns_pipeline *p,el_u64 server,el_u64 local_port,el_u64 deadline){
    if(!p||!server||server>0xffffffffUL||!local_port||local_port>65535)return EL_NET_INVALID;
    if(p->state==EL_NET_DNS_PIPE_OPEN||p->state==EL_NET_DNS_PIPE_CLOSE_PENDING)return EL_NET_BUSY;
    for(unsigned i=0;i<EL_NET_DNS_PIPE_SLOTS;i++)if(p->slots[i].state!=EL_NET_DNS_SLOT_FREE)return EL_NET_BUSY;
    *p=(el_net_dns_pipeline){0};p->fd=-1;
    if(el_ticks()>=deadline)return failed(p,EL_NET_TIMEOUT);
    el_i64 fd=el_tcp_connect(local_port,server,53,EL_READ|EL_WRITE,1);
    if(fd<0)return failed(p,system_failure(p,fd));
    p->fd=fd;p->state=EL_NET_DNS_PIPE_OPEN;
    if(el_ticks()>=deadline)return failed(p,EL_NET_TIMEOUT);
    return EL_NET_OK;
}
static el_net_result submit_for(el_net_dns_pipeline *p,const char *host,unsigned id,
    const el_net_dns_edns *edns,el_net_dns_edns_reply *replies){
    if(!p||!host||id>65535)return EL_NET_INVALID;
    if(p->state!=EL_NET_DNS_PIPE_OPEN)return EL_NET_INVALID;
    if(p->ids_used&&id<=p->last_id)return EL_NET_MISMATCH;
    unsigned at=0;while(host[at])if(++at>=EL_NET_DNS_PIPE_NAME_BYTES)return EL_NET_INVALID;
    unsigned char query[283];el_u64 used;el_net_result result;
    if(edns)result=el_net_dns_query_edns(host,id,edns,query,sizeof(query),&used);
    else result=el_net_dns_query(host,id,query,sizeof(query),&used);
    if(result!=EL_NET_OK)return result;
    unsigned slot=0;while(slot<EL_NET_DNS_PIPE_SLOTS&&p->slots[slot].state!=EL_NET_DNS_SLOT_FREE)slot++;
    if(slot==EL_NET_DNS_PIPE_SLOTS)return EL_NET_BUSY;
    el_net_dns_pipe_slot *s=&p->slots[slot];
    el_memcpy(s->host,host,at+1);s->id=id;s->state=EL_NET_DNS_SLOT_QUEUED;s->result=EL_NET_MORE;s->ipv4=0;
    if(replies)replies[slot]=(el_net_dns_edns_reply){0};
    p->ids_used=1;p->last_id=id;return EL_NET_OK;
}
el_net_result el_net_dns_pipeline_submit(el_net_dns_pipeline *p,const char *host,unsigned id){
    return submit_for(p,host,id,0,0);
}
static el_net_result run_for(el_net_dns_pipeline *p,unsigned char *bytes,el_u64 cap,el_u64 deadline,
    const el_net_dns_edns *edns,el_net_dns_edns_reply *replies){
    if(!p||!bytes||cap<512||cap>65535||p->state!=EL_NET_DNS_PIPE_OPEN)return EL_NET_INVALID;
    if(el_ticks()>=deadline)return failed(p,EL_NET_TIMEOUT);
    unsigned pending=0;
    for(unsigned i=0;i<EL_NET_DNS_PIPE_SLOTS;i++){
        el_net_dns_pipe_slot *s=&p->slots[i];if(s->state!=EL_NET_DNS_SLOT_QUEUED)continue;
        el_u64 used=0;el_net_result result;
        if(edns)result=el_net_dns_query_edns(s->host,s->id,edns,bytes+2,cap-2,&used);
        else result=el_net_dns_query(s->host,s->id,bytes+2,cap-2,&used);
        if(result!=EL_NET_OK)return failed(p,result);
        bytes[0]=(unsigned char)(used>>8);bytes[1]=(unsigned char)used;
        result=transfer(p,bytes,used+2,1,deadline);if(result!=EL_NET_OK)return failed(p,result);
        s->state=EL_NET_DNS_SLOT_ACTIVE;pending++;
    }
    while(pending){
        unsigned char prefix[2];el_net_result result=transfer(p,prefix,2,0,deadline);
        if(result!=EL_NET_OK)return failed(p,result);
        el_u64 size=((el_u64)prefix[0]<<8)|prefix[1];
        if(size<12)return failed(p,EL_NET_INVALID);
        if(size>cap)return failed(p,EL_NET_TOO_BIG);
        result=transfer(p,bytes,size,0,deadline);if(result!=EL_NET_OK)return failed(p,result);
        unsigned id=((unsigned)bytes[0]<<8)|bytes[1],slot=0;
        while(slot<EL_NET_DNS_PIPE_SLOTS&&(p->slots[slot].state!=EL_NET_DNS_SLOT_ACTIVE||p->slots[slot].id!=id))slot++;
        if(slot==EL_NET_DNS_PIPE_SLOTS)return failed(p,EL_NET_MISMATCH);
        el_net_dns_pipe_slot *s=&p->slots[slot];el_u64 ip=0;
        if(edns)result=el_net_dns_answer_tcp_edns(s->host,s->id,edns,bytes,size,&ip,&replies[slot]);
        else result=el_net_dns_answer_tcp(s->host,s->id,bytes,size,&ip);
        if(result!=EL_NET_OK&&result!=EL_NET_NO_ADDRESS)return failed(p,result);
        s->state=EL_NET_DNS_SLOT_READY;s->result=result;s->ipv4=ip;p->responses++;pending--;
    }
    return EL_NET_OK;
}
el_net_result el_net_dns_pipeline_run(el_net_dns_pipeline *p,unsigned char *bytes,el_u64 cap,el_u64 deadline){
    return run_for(p,bytes,cap,deadline,0,0);
}
el_net_result el_net_dns_pipeline_take(el_net_dns_pipeline *p,unsigned id,el_net_dns_pipe_answer *answer){
    if(!p||!answer||id>65535)return EL_NET_INVALID;
    for(unsigned i=0;i<EL_NET_DNS_PIPE_SLOTS;i++){
        el_net_dns_pipe_slot *s=&p->slots[i];
        if(s->state==EL_NET_DNS_SLOT_FREE||s->id!=id)continue;
        if(s->state!=EL_NET_DNS_SLOT_READY)return EL_NET_MORE;
        *answer=(el_net_dns_pipe_answer){s->id,s->result,s->ipv4};s->state=EL_NET_DNS_SLOT_FREE;return EL_NET_OK;
    }return EL_NET_MISMATCH;
}
el_net_result el_net_dns_pipeline_close(el_net_dns_pipeline *p){
    if(!p)return EL_NET_INVALID;
    if(p->state==EL_NET_DNS_PIPE_EMPTY){p->fd=-1;p->state=p->after_close=EL_NET_DNS_PIPE_CLOSED;return EL_NET_OK;}
    if(p->state==EL_NET_DNS_PIPE_CLOSE_PENDING)return release(p);
    if(p->state!=EL_NET_DNS_PIPE_OPEN)return EL_NET_OK;
    finish(p,EL_NET_CANCELLED,EL_NET_DNS_PIPE_CLOSED);
    return p->state==EL_NET_DNS_PIPE_CLOSE_PENDING?error(p->close_error):EL_NET_OK;
}
el_net_result el_net_dns_pipeline_cancel(el_net_dns_pipeline *p){
    if(!p)return EL_NET_INVALID;
    if(p->state==EL_NET_DNS_PIPE_CANCELLED)return EL_NET_CANCELLED;
    if(p->state!=EL_NET_DNS_PIPE_OPEN)return EL_NET_INVALID;
    return finish(p,EL_NET_CANCELLED,EL_NET_DNS_PIPE_CANCELLED);
}
static int pipeline_edns_valid(const el_net_dns_edns *edns){
    return edns&&edns->udp_payload>=512&&edns->udp_payload<=EL_NET_DNS_EDNS_MAX_UDP
        &&edns->dnssec_ok<=1;
}
el_net_result el_net_dns_edns_pipeline_open(el_net_dns_edns_pipeline *p,el_u64 server,
    el_u64 local_port,el_u64 deadline,const el_net_dns_edns *edns){
    if(!p||!pipeline_edns_valid(edns))return EL_NET_INVALID;
    el_net_dns_edns config=*edns;
    el_net_result result=el_net_dns_pipeline_open(&p->transport,server,local_port,deadline);
    if(result!=EL_NET_OK)return result;
    p->edns=config;
    for(unsigned i=0;i<EL_NET_DNS_PIPE_SLOTS;i++)p->replies[i]=(el_net_dns_edns_reply){0};
    return EL_NET_OK;
}
el_net_result el_net_dns_edns_pipeline_submit(el_net_dns_edns_pipeline *p,const char *host,unsigned id){
    if(!p||!pipeline_edns_valid(&p->edns))return EL_NET_INVALID;
    return submit_for(&p->transport,host,id,&p->edns,p->replies);
}
el_net_result el_net_dns_edns_pipeline_run(el_net_dns_edns_pipeline *p,unsigned char *bytes,el_u64 cap,el_u64 deadline){
    if(!p||!pipeline_edns_valid(&p->edns))return EL_NET_INVALID;
    return run_for(&p->transport,bytes,cap,deadline,&p->edns,p->replies);
}
el_net_result el_net_dns_edns_pipeline_take(el_net_dns_edns_pipeline *p,unsigned id,el_net_dns_edns_pipe_answer *answer){
    if(!p||!answer)return EL_NET_INVALID;
    unsigned slot=0;
    while(slot<EL_NET_DNS_PIPE_SLOTS&&(p->transport.slots[slot].state==EL_NET_DNS_SLOT_FREE
        ||p->transport.slots[slot].id!=id))slot++;
    el_net_result result=el_net_dns_pipeline_take(&p->transport,id,&answer->transport);
    if(result!=EL_NET_OK)return result;
    answer->edns=p->replies[slot];p->replies[slot]=(el_net_dns_edns_reply){0};return EL_NET_OK;
}
el_net_result el_net_dns_edns_pipeline_close(el_net_dns_edns_pipeline *p){
    return p?el_net_dns_pipeline_close(&p->transport):EL_NET_INVALID;
}
el_net_result el_net_dns_edns_pipeline_cancel(el_net_dns_edns_pipeline *p){
    return p?el_net_dns_pipeline_cancel(&p->transport):EL_NET_INVALID;
}
