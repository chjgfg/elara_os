#include "resolver.h"
typedef struct {
    el_dns_lookup_request request;
    el_dns_lookup_result result;
    el_u64 tick;
    el_u64 handle;
} lookup;
static int timely(lookup *w,el_dns_lookup_stage stage){
    el_u64 now=el_ticks();
    w->result.stage=stage;
    if(now<w->tick){w->result.kind=EL_DNS_LOOKUP_CLOCK_REVERSED;return 0;}
    w->tick=now;
    if(now>=w->request.deadline_ticks){w->result.kind=EL_DNS_LOOKUP_TIMEOUT;return 0;}
    return 1;
}
static void transport_error(lookup *w,el_i64 raw){
    w->result.kind=EL_DNS_LOOKUP_TRANSPORT_ERROR;
    w->result.operation_return=raw;
    w->result.error=raw<0?raw:-EL_INVALID;
}
static int configuration(lookup *w,const el_dns_identity *expected,el_dns_lookup_stage stage,el_dns_config *out){
    if(!timely(w,stage))return 0;
    w->result.config_calls++;
    w->result.config_state=0;w->result.config_detail=0;
    el_i64 code=el_dns_config_query(w->request.interface_index,expected,out);
    if(code){
        w->result.kind=EL_DNS_LOOKUP_CONFIG_ERROR;
        w->result.error=code;w->result.operation_return=code;return 0;
    }
    w->result.config_state=el_dns_config_word(out->bytes,56);
    w->result.config_detail=el_dns_config_word(out->bytes,64);
    switch(w->result.config_state){
    case EL_DNS_READY:break;
    case EL_DNS_UNAVAILABLE:w->result.kind=EL_DNS_LOOKUP_UNAVAILABLE;return 0;
    case EL_DNS_BLOCKED:w->result.kind=EL_DNS_LOOKUP_BLOCKED;return 0;
    case EL_DNS_STALE:w->result.kind=EL_DNS_LOOKUP_STALE;return 0;
    case EL_DNS_FOREIGN_SERVICE:w->result.kind=EL_DNS_LOOKUP_FOREIGN_SERVICE;return 0;
    default:w->result.kind=EL_DNS_LOOKUP_CONFIG_ERROR;w->result.error=-EL_INVALID;return 0;
    }
    return timely(w,stage);
}
static int exact(lookup *w,el_dns_lookup_stage stage){
    el_dns_config snapshot;
    if(!configuration(w,&w->result.identity,stage,&snapshot))return 0;
    if(!timely(w,stage))return 0;
    if(!w->handle)return 1;
    el_dns_binding_snapshot binding;
    w->result.binding_calls++;
    el_i64 code=el_dns_binding_status_query(w->handle,&binding);
    if(code){
        w->result.kind=EL_DNS_LOOKUP_TRANSPORT_ERROR;
        w->result.error=code;w->result.operation_return=code;return 0;
    }
    w->result.binding_state=el_dns_binding_word(binding.bytes,56);
    w->result.binding_detail=el_dns_binding_word(binding.bytes,64);
    w->result.binding_retirement=el_dns_binding_word(binding.bytes,72);
    if(w->result.binding_state!=EL_DNS_BINDING_READY
       ||w->result.binding_retirement!=EL_DNS_BINDING_ACTIVE){
        switch(w->result.binding_state){
        case EL_DNS_BINDING_UNAVAILABLE:w->result.kind=EL_DNS_LOOKUP_UNAVAILABLE;break;
        case EL_DNS_BINDING_BLOCKED:w->result.kind=EL_DNS_LOOKUP_BLOCKED;break;
        case EL_DNS_BINDING_FOREIGN_SERVICE:w->result.kind=EL_DNS_LOOKUP_FOREIGN_SERVICE;break;
        case EL_DNS_BINDING_STALE:w->result.kind=EL_DNS_LOOKUP_STALE;break;
        default:w->result.kind=EL_DNS_LOOKUP_STALE;break;
        }
        return 0;
    }
    if(el_dns_binding_word(binding.bytes,16)!=w->result.identity.interface_index
       ||el_dns_binding_word(binding.bytes,88)!=w->request.dns_slot){
        w->result.kind=EL_DNS_LOOKUP_STALE;return 0;
    }
    for(unsigned i=0;i<4;i++)if(el_dns_binding_word(binding.bytes,24+i*8)!=w->result.identity.words[i]){
        w->result.kind=i==0?EL_DNS_LOOKUP_FOREIGN_SERVICE:EL_DNS_LOOKUP_STALE;return 0;
    }
    el_u64 server=0;
    for(unsigned i=0;i<4;i++)server=(server<<8)|binding.bytes[96+i];
    if(server!=w->result.server){w->result.kind=EL_DNS_LOOKUP_STALE;return 0;}
    return timely(w,stage);
}
static el_dns_lookup_result finished(lookup *w,el_i64 fd){
    w->result.cause=w->result.kind;
    if(fd>=0){
        w->result.close_return=el_close((el_u64)fd);
        if(w->result.close_return){
            w->result.retirement=EL_DNS_CLOSE_FAILED;
            w->result.kind=EL_DNS_LOOKUP_CLEANUP_FAILED;
        }else w->result.retirement=EL_DNS_CLOSED;
    }
    if(w->result.kind!=EL_DNS_LOOKUP_ADDRESS)w->result.address=0;
    return w->result;
}
el_dns_lookup_result el_dns_lookup_applied(const el_dns_lookup_request *request){
    lookup w={0};
    w.result.kind=EL_DNS_LOOKUP_INVALID;
    w.result.cause=EL_DNS_LOOKUP_INVALID;
    w.result.binding=EL_DNS_SOCKET_INTERFACE_UNPROVEN;
    w.result.dns_result=EL_NET_INVALID;
    if(!request)return finished(&w,-1);
    w.request=*request;
    request=&w.request;
    if(!request->interface_index||request->interface_index>4||request->dns_slot>1||
       request->nonce>65535||!request->attempts||request->attempts>8||
       !request->local_port||request->local_port>65535||!request->retry_ticks) return finished(&w,-1);
    unsigned char packet[512];el_u64 size=0;
    w.result.dns_result=el_net_dns_query(request->host,request->nonce,packet,sizeof(packet),&size);
    if(w.result.dns_result!=EL_NET_OK)return finished(&w,-1);
    el_dns_config snapshot;
    if(!configuration(&w,0,EL_DNS_STAGE_INITIAL,&snapshot))return finished(&w,-1);
    if(!(snapshot.bytes[93]&(1U<<request->dns_slot))){
        w.result.kind=EL_DNS_LOOKUP_NO_SERVER;return finished(&w,-1);
    }
    if(!el_dns_config_identity(&snapshot,&w.result.identity)){
        w.result.kind=EL_DNS_LOOKUP_CONFIG_ERROR;w.result.error=-EL_INVALID;return finished(&w,-1);
    }
    const unsigned char *server=snapshot.bytes+80+request->dns_slot*4;
    for(unsigned i=0;i<4;i++)w.result.server=(w.result.server<<8)|server[i];
    if(!exact(&w,EL_DNS_STAGE_BEFORE_OPEN))return finished(&w,-1);
    w.result.stage=EL_DNS_STAGE_OPEN;
    el_dns_binding_request binding={w.result.identity,request->dns_slot,
                                    (unsigned)request->local_port,EL_READ|EL_WRITE,1};
    el_i64 fd=el_dns_binding_open(&binding);
    if(fd<0){transport_error(&w,fd);return finished(&w,-1);}
    w.handle=(el_u64)fd;
    w.result.binding=EL_DNS_SOCKET_APPLIED_PUBLICATION;
    if(!timely(&w,EL_DNS_STAGE_OPEN))return finished(&w,fd);
    el_u64 sent_at=0;unsigned attempts=0;int sent=0;
    for(;;){
        if(!timely(&w,EL_DNS_STAGE_RECEIVE))return finished(&w,fd);
        if(!sent){
            if(attempts==request->attempts){w.result.kind=EL_DNS_LOOKUP_TIMEOUT;return finished(&w,fd);}
            w.result.dns_result=el_net_dns_query(request->host,request->nonce,packet,sizeof(packet),&size);
            if(w.result.dns_result!=EL_NET_OK){w.result.kind=EL_DNS_LOOKUP_DNS_ERROR;return finished(&w,fd);}
            if(!exact(&w,EL_DNS_STAGE_BEFORE_SEND))return finished(&w,fd);
            w.result.stage=EL_DNS_STAGE_SEND;w.result.sends++;
            el_i64 count=el_udp_send((el_u64)fd,packet,size,0);
            if(count!=(el_i64)size&&count!=-EL_AGAIN){transport_error(&w,count);return finished(&w,fd);}
            if(!timely(&w,EL_DNS_STAGE_SEND))return finished(&w,fd);
            if(count==(el_i64)size){sent=1;sent_at=w.tick;attempts++;w.result.datagrams++;}
        }
        if(sent){
            if(!timely(&w,EL_DNS_STAGE_RECEIVE))return finished(&w,fd);
            w.result.receives++;
            el_i64 count=el_udp_receive((el_u64)fd,packet,sizeof(packet),0);
            if(count<0&&count!=-EL_AGAIN){transport_error(&w,count);return finished(&w,fd);}
            if(count>(el_i64)sizeof(packet)){transport_error(&w,count);return finished(&w,fd);}
            if(!timely(&w,EL_DNS_STAGE_RECEIVE))return finished(&w,fd);
            if(count>=0){
                el_u64 address=0;
                w.result.dns_result=el_net_dns_answer(request->host,request->nonce,packet,(el_u64)count,&address);
                if(w.result.dns_result!=EL_NET_MISMATCH){
                    w.result.kind=w.result.dns_result==EL_NET_OK?EL_DNS_LOOKUP_ADDRESS:EL_DNS_LOOKUP_DNS_ERROR;
                    w.result.address=address;
                    // Validate the still-live exact socket before closing it.
                    // Closing first makes the binding check fail with BadHandle
                    // and incorrectly discards every otherwise valid answer.
                    if(!exact(&w,EL_DNS_STAGE_BEFORE_RESULT))return finished(&w,fd);
                    el_dns_lookup_result result=finished(&w,fd);
                    if(result.kind==EL_DNS_LOOKUP_CLEANUP_FAILED)return result;
                    // Close can block or yield: recheck the original deadline
                    // and publication, without querying the retired handle.
                    if(!configuration(&w,&w.result.identity,EL_DNS_STAGE_AFTER_CLOSE,&snapshot))
                        return finished(&w,-1);
                    return finished(&w,-1);
                }
            }
            if(w.tick-sent_at>=request->retry_ticks)sent=0;
        }
        if(!timely(&w,EL_DNS_STAGE_SLEEP))return finished(&w,fd);
        el_i64 slept=el_sleep_until(w.tick+1);
        if(slept){transport_error(&w,slept);return finished(&w,fd);}
    }
}
