#include "selected.h"
/* These private entry points remain in the one original NSS translation unit. */
el_net_result el_net_nss_read_selection(unsigned char *,el_u64 *,el_u64,el_net_nss_report *);
el_net_result el_net_nss_load_sources(const el_net_dns_config *,el_net_nss_config *,
    unsigned char *,el_u64,el_net_nss_report *,int);
el_net_result el_net_nss_load_dhcp_sources(const el_net_dns_config *,el_net_nss_config *,
    unsigned char *,el_u64,el_net_nss_report *);
el_net_result el_net_nss_resolve_custom(const char *,const el_net_nss_config *,
    unsigned char *,el_u64,el_u64 *,el_net_nss_report *,
    el_net_result (*)(void *,const char *,const el_net_dns_config *,
        unsigned char *,el_u64,el_u64 *,el_net_nss_report *),void *);
el_net_result el_net_nss_seed_nonce(el_u64,el_u64,unsigned *,el_net_nss_report *);
int el_net_nss_transport_valid(const el_net_dns_config *,const unsigned char *,el_u64);
static int selected_space(unsigned char c){return c==' '||c=='\t';}
static int selection(const unsigned char *p,el_u64 n,el_net_nss_selected_config *c){
    if(n&&p[n-1]=='\n'){n--;if(n&&p[n-1]=='\r')n--;}
    while(n&&selected_space(*p)){p++;n--;}
    while(n&&selected_space(p[n-1]))n--;
    if(n==5&&!el_memcmp(p,"fixed",5)){c->mode=EL_NET_NSS_FIXED;return 1;}
    if(n<8||el_memcmp(p,"dhcp",4)||!selected_space(p[4]))return 0;
    el_u64 at=4;while(at<n&&selected_space(p[at]))at++;
    if(at==n||p[at]<'1'||p[at]>'4')return 0;c->interface_index=p[at++]-'0';
    if(at==n||!selected_space(p[at]))return 0;
    while(at<n&&selected_space(p[at]))at++;
    if(at==n||p[at]<'0'||p[at]>'1')return 0;c->dns_slot=p[at++]-'0';
    if(at!=n)return 0;c->mode=EL_NET_NSS_DHCP;return 1;
}
static __attribute__((always_inline)) inline el_net_result selected_load(const el_net_nss_selected_transport *transport,
    el_net_nss_selected_config *c,unsigned char *p,el_u64 cap,el_net_nss_selected_report *r,int dhcp_only){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_selected_report){0};
    if(!c)return EL_NET_INVALID;el_memset(c,0,sizeof(*c));
    if(!transport||!el_net_nss_transport_valid(&transport->dns,p,cap))return EL_NET_INVALID;
    el_u64 size=0;el_net_result result=el_net_nss_read_selection(p,&size,transport->dns.deadline,&r->sources);
    if(result!=EL_NET_OK)return result;
    if(!selection(p,size,c))return EL_NET_INVALID;r->mode=c->mode;
    if(dhcp_only&&c->mode!=EL_NET_NSS_DHCP)return EL_NET_INVALID;
    if(c->mode==EL_NET_NSS_DHCP&&(!transport->attempts||transport->attempts>8||!transport->retry_ticks
       ||transport->dns.fallback!=EL_NET_DNS_UDP_ONLY))return EL_NET_INVALID;
    unsigned opened=r->sources.files_opened;
    result=dhcp_only?el_net_nss_load_dhcp_sources(&transport->dns,&c->sources,p,cap,&r->sources)
        :el_net_nss_load_sources(&transport->dns,&c->sources,p,cap,&r->sources,c->mode==EL_NET_NSS_FIXED);
    r->sources.files_opened+=opened;
    if(result!=EL_NET_OK)return result;
    c->attempts=transport->attempts;c->retry_ticks=transport->retry_ticks;return EL_NET_OK;
}
el_net_result el_net_nss_selected_load(const el_net_nss_selected_transport *transport,
    el_net_nss_selected_config *c,unsigned char *p,el_u64 cap,el_net_nss_selected_report *r){
    return selected_load(transport,c,p,cap,r,0);
}
el_net_result el_net_nss_selected_load_dhcp(const el_net_nss_selected_transport *transport,
    el_net_nss_selected_config *c,unsigned char *p,el_u64 cap,el_net_nss_selected_report *r){
    return selected_load(transport,c,p,cap,r,1);
}
typedef struct { const el_net_nss_selected_config *config;el_net_nss_selected_report *report;el_u64 entropy; } selected_context;
static el_net_result selected_query(selected_context *context,const char *host,const el_net_dns_config *dns,
    unsigned nonce,el_u64 *ip,el_net_nss_report *r){
    const el_net_nss_selected_config *c=context->config;
    el_dns_lookup_request request={c->interface_index,c->dns_slot,nonce,c->attempts,host,
        dns->udp_port,dns->deadline,c->retry_ticks};
    context->report->lookup_attempted=1;
    context->report->lookup=el_dns_lookup_applied(&request);
    const el_dns_lookup_result *lookup=&context->report->lookup;
    r->dns.system_error=lookup->error;
    r->dns.transport=lookup->binding==EL_DNS_SOCKET_APPLIED_PUBLICATION?EL_NET_DNS_UDP:EL_NET_DNS_NONE;
    r->dns.udp_attempts=lookup->datagrams;
    switch(lookup->kind){
    case EL_DNS_LOOKUP_ADDRESS:
        if(lookup->retirement!=EL_DNS_CLOSED||lookup->binding!=EL_DNS_SOCKET_APPLIED_PUBLICATION)return EL_NET_IO;
        *ip=lookup->address;return EL_NET_OK;
    case EL_DNS_LOOKUP_DNS_ERROR:return lookup->dns_result==EL_NET_OK?EL_NET_INVALID:lookup->dns_result;
    case EL_DNS_LOOKUP_TIMEOUT:return EL_NET_TIMEOUT;
    case EL_DNS_LOOKUP_INVALID:return EL_NET_INVALID;
    case EL_DNS_LOOKUP_STALE:return EL_NET_CANCELLED;
    case EL_DNS_LOOKUP_BLOCKED:return EL_NET_PERMISSION;
    case EL_DNS_LOOKUP_CONFIG_ERROR:
    case EL_DNS_LOOKUP_TRANSPORT_ERROR:return lookup->error==-13?EL_NET_PERMISSION:EL_NET_IO;
    default:return EL_NET_IO;
    }
}
static el_net_result selected_dns(void *opaque,const char *host,const el_net_dns_config *dns,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r){
    (void)p;(void)cap;return selected_query(opaque,host,dns,dns->nonce,ip,r);
}
static el_net_result selected_seeded_dns(void *opaque,const char *host,const el_net_dns_config *dns,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r){
    (void)p;(void)cap;selected_context *context=opaque;unsigned nonce;
    el_net_result result=el_net_nss_seed_nonce(context->entropy,dns->deadline,&nonce,r);
    return result==EL_NET_OK?selected_query(context,host,dns,nonce,ip,r):result;
}
static el_net_result selected_resolve_for(const char *host,const el_net_nss_selected_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r,
    el_net_result (*fixed)(const char *,const el_net_nss_config *,unsigned char *,el_u64,el_u64 *,el_net_nss_report *)){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_selected_report){0};
    if(!c)return EL_NET_INVALID;r->mode=c->mode;
    if(c->mode==EL_NET_NSS_FIXED)return fixed?fixed(host,&c->sources,p,cap,ip,&r->sources):EL_NET_INVALID;
    if(c->mode!=EL_NET_NSS_DHCP||!c->interface_index||c->interface_index>4||c->dns_slot>1
       ||!c->attempts||c->attempts>8||!c->retry_ticks||c->sources.dns.fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;
    selected_context context={c,r,0};
    return el_net_nss_resolve_custom(host,&c->sources,p,cap,ip,&r->sources,selected_dns,&context);
}
el_net_result el_net_nss_selected_resolve(const char *host,const el_net_nss_selected_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r){
    return selected_resolve_for(host,c,p,cap,ip,r,el_net_nss_resolve);
}
el_net_result el_net_nss_selected_resolve_udp_only(const char *host,const el_net_nss_selected_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_selected_report){0};
    if(!c||c->sources.dns.fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;
    return selected_resolve_for(host,c,p,cap,ip,r,el_net_nss_resolve_udp_only);
}
el_net_result el_net_nss_selected_resolve_dhcp(const char *host,const el_net_nss_selected_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_selected_report){0};
    if(!c||c->mode!=EL_NET_NSS_DHCP)return EL_NET_INVALID;
    return selected_resolve_for(host,c,p,cap,ip,r,0);
}
el_net_result el_net_nss_selected_resolve_dhcp_seeded(const char *host,const el_net_nss_selected_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_selected_report *r,el_u64 handle){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_selected_report){0};
    if(!c)return EL_NET_INVALID;r->mode=c->mode;
    if(c->mode!=EL_NET_NSS_DHCP||!c->interface_index||c->interface_index>4||c->dns_slot>1
       ||!c->attempts||c->attempts>8||!c->retry_ticks||c->sources.dns.fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;
    selected_context context={c,r,handle};
    return el_net_nss_resolve_custom(host,&c->sources,p,cap,ip,&r->sources,selected_seeded_dns,&context);
}
