#include "../net.h"
typedef struct {const unsigned char *p;el_u64 n;} span;
static int blank(unsigned c){return c==' '||c=='\t'||c=='\r';}
static int same(span s,const char *t){el_u64 i=0;while(i<s.n&&t[i]&&s.p[i]==(unsigned char)t[i])i++;return i==s.n&&!t[i];}
static span token(span *s){
    while(s->n&&blank(*s->p)){s->p++;s->n--;}
    span out={s->p,0};
    while(s->n&&!blank(*s->p)&&*s->p!='#'){s->p++;s->n--;out.n++;}
    if(s->n&&*s->p=='#')s->n=0;
    return out;
}
static int line(const unsigned char *p,el_u64 n,el_u64 *at,span *out){
    if(*at==n)return 0;
    el_u64 start=*at;
    while(*at<n&&p[*at]!='\n'){
        if((p[*at]<32&&!blank(p[*at]))||p[*at]>=127)return -1;
        (*at)++;
    }
    *out=(span){p+start,*at-start};if(*at<n)(*at)++;return 1;
}
static int address(span s,el_u64 *ip){
    el_u64 at=0,value=0;
    for(unsigned octet=0;octet<4;octet++){
        unsigned part=0,digits=0;el_u64 first=at;
        while(at<s.n&&s.p[at]>='0'&&s.p[at]<='9'){
            part=part*10+(unsigned)(s.p[at++]-'0');if(++digits>3||part>255)return 0;
        }
        if(!digits||(digits>1&&s.p[first]=='0'))return 0;
        value=(value<<8)|part;
        if(octet<3&&(at==s.n||s.p[at++]!='.'))return 0;
    }
    if(at!=s.n||!(value>>24)||(value>>24)>=224)return 0;*ip=value;return 1;
}
static el_net_result canonical(span s,char out[EL_NET_NSS_NAME_BYTES]){
    if(!s.n||s.n>=EL_NET_NSS_NAME_BYTES)return EL_NET_INVALID;
    for(el_u64 i=0;i<s.n;i++){unsigned c=s.p[i];out[i]=(char)(c>='A'&&c<='Z'?c+32:c);}out[s.n]=0;
    unsigned char query[272];el_u64 used;
    /* Validate the original label structure before removing one root dot. */
    el_net_result result=el_net_dns_query(out,0,query,sizeof(query),&used);
    if(result!=EL_NET_OK)return result;
    if(out[s.n-1]=='.')out[s.n-1]=0;
    return EL_NET_OK;
}
static el_net_result failure(el_i64 e,el_net_nss_report *r){r->system_error=e;return e==-13?EL_NET_PERMISSION:EL_NET_IO;}
/* Shared VFS cleanup avoids copying close/error handling into each reader exit. */
static __attribute__((noinline)) el_net_result close_file(el_i64 fd,el_net_result result,el_net_nss_report *r){
    el_i64 e=el_close((el_u64)fd);return e<0?failure(e,r):result;
}
static int wait_file(el_u64 deadline){el_u64 now=el_ticks();return now<deadline&&el_sleep_until(now+1)==0;}
static el_net_result read_file(const char *path,el_net_nss_file which,unsigned char *p,
    el_u64 cap,el_u64 *used,el_u64 deadline,el_net_nss_report *r){
    r->config_file=which;el_i64 fd;*used=0;
    for(;;){
        if(el_ticks()>=deadline)return EL_NET_TIMEOUT;
        fd=el_open(path,el_strlen(path),EL_READ|EL_CLOEXEC);
        if(fd!=-EL_AGAIN)break;if(!wait_file(deadline))return EL_NET_TIMEOUT;
    }
    if(fd<0)return failure(fd,r);r->files_opened++;
    for(;;){
        if(el_ticks()>=deadline)return close_file(fd,EL_NET_TIMEOUT,r);
        /* Regular VFS syscall 0 is bounded to 256, independently of sockets. */
        unsigned char extra;el_u64 count=cap-*used;if(count>256)count=256;
        el_i64 got=el_read((el_u64)fd,count?p+*used:&extra,count?count:1);
        if(got==0)return close_file(fd,EL_NET_OK,r);
        if(got>0){
            if(!count)return close_file(fd,EL_NET_TOO_BIG,r);
            if((el_u64)got>count)return close_file(fd,EL_NET_IO,r);
            *used+=(el_u64)got;continue;
        }
        if(got!=-EL_AGAIN)return close_file(fd,failure(got,r),r);
        if(!wait_file(deadline))return close_file(fd,EL_NET_TIMEOUT,r);
    }
}
static el_net_result switches(const unsigned char *p,el_u64 n,el_net_nss_config *c){
    el_u64 at=0;span s;int state;unsigned found=0;
    while((state=line(p,n,&at,&s))>0){
        span key=token(&s);if(!key.n||!same(key,"hosts:"))continue;
        if(found++)return EL_NET_INVALID;
        span t;while((t=token(&s)).n){
            el_net_nss_source source=same(t,"files")?EL_NET_NSS_FILES:same(t,"dns")?EL_NET_NSS_DNS:EL_NET_NSS_NONE;
            if(source==EL_NET_NSS_NONE)return EL_NET_UNSUPPORTED;
            if(c->sources==2||(c->sources&&c->order[0]==source))return EL_NET_INVALID;
            c->order[c->sources++]=source;
        }
    }
    return state<0||!found||!c->sources?EL_NET_INVALID:EL_NET_OK;
}
static el_net_result hosts(const unsigned char *p,el_u64 n,el_net_nss_config *c){
    el_u64 at=0;span s;int state;
    while((state=line(p,n,&at,&s))>0){
        span t=token(&s);if(!t.n)continue;el_u64 ip;
        if(!address(t,&ip))return EL_NET_UNSUPPORTED;unsigned names=0;
        while((t=token(&s)).n){
            char name[EL_NET_NSS_NAME_BYTES];el_net_result result=canonical(t,name);
            if(result!=EL_NET_OK)return result;names++;unsigned index=0;
            while(index<c->names&&!el_equal(c->hosts[index].name,name))index++;
            if(index<c->names){if(c->hosts[index].ipv4!=ip)return EL_NET_INVALID;continue;}
            if(c->names==EL_NET_NSS_NAMES)return EL_NET_TOO_BIG;
            el_memcpy(c->hosts[index].name,name,el_strlen(name)+1);c->hosts[index].ipv4=ip;c->names++;
        }
        if(!names)return EL_NET_INVALID;
    }return state<0?EL_NET_INVALID:EL_NET_OK;
}
static el_net_result resolvers(const unsigned char *p,el_u64 n,el_net_nss_config *c){
    el_u64 at=0;span s;int state;unsigned found=0;
    while((state=line(p,n,&at,&s))>0){
        span key=token(&s);if(!key.n)continue;
        if(!same(key,"nameserver"))return EL_NET_UNSUPPORTED;
        if(found++)return EL_NET_UNSUPPORTED;span ip=token(&s);
        if(!address(ip,&c->dns.server)||token(&s).n)return EL_NET_INVALID;
    }return state<0||!found?EL_NET_INVALID:EL_NET_OK;
}
/* Private shared workers: selected NSS never duplicates VFS or source order. */
el_net_result el_net_nss_read_selection(unsigned char *p,el_u64 *used,
    el_u64 deadline,el_net_nss_report *r){
    return read_file("/etc/nss-dns.conf",EL_NET_NSS_SELECT_FILE,p,64,used,deadline,r);
}
static __attribute__((always_inline)) inline el_net_result load_sources(const el_net_dns_config *transport,el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_net_nss_report *r,
    el_net_result (*resolv)(const unsigned char *,el_u64,el_net_nss_config *)){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_report){0};
    if(!c)return EL_NET_INVALID;el_memset(c,0,sizeof(*c));
    if(!transport||!p||cap<512||cap>4096||transport->server||!transport->udp_port||transport->udp_port>65535
       ||transport->nonce>65535||(transport->fallback!=EL_NET_DNS_UDP_ONLY&&transport->fallback!=EL_NET_DNS_TCP_ON_TC)
       ||(transport->fallback==EL_NET_DNS_TCP_ON_TC&&(!transport->tcp_port||transport->tcp_port>65535)))return EL_NET_INVALID;
    c->dns=*transport;el_u64 size;
    el_net_result result=read_file("/etc/nsswitch.conf",EL_NET_NSS_SWITCH_FILE,p,cap,&size,transport->deadline,r);
    if(result==EL_NET_OK)result=switches(p,size,c);if(result!=EL_NET_OK)return result;
    for(unsigned i=0;i<c->sources;i++){
        int files=c->order[i]==EL_NET_NSS_FILES;
        if(!files&&!resolv)continue;
        result=read_file(files?"/etc/hosts":"/etc/resolv.conf",files?EL_NET_NSS_HOSTS_FILE:EL_NET_NSS_RESOLV_FILE,
                         p,cap,&size,transport->deadline,r);
        if(result==EL_NET_OK)result=files?hosts(p,size,c):resolv(p,size,c);
        if(result!=EL_NET_OK)return result;
    }
    c->ready=1;r->config_file=EL_NET_NSS_NO_FILE;return EL_NET_OK;
}
el_net_result el_net_nss_load_sources(const el_net_dns_config *transport,el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_net_nss_report *r,int read_resolvers){
    return load_sources(transport,c,p,cap,r,read_resolvers?resolvers:0);
}
el_net_result el_net_nss_load_dhcp_sources(const el_net_dns_config *transport,el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_net_nss_report *r){
    return load_sources(transport,c,p,cap,r,0);
}
el_net_result el_net_nss_load(const el_net_dns_config *transport,el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_net_nss_report *r){
    return el_net_nss_load_sources(transport,c,p,cap,r,1);
}
typedef struct nss_dns nss_dns;
struct nss_dns {
    el_net_result (*resolve)(const char *,const el_net_dns_config *,unsigned char *,el_u64,
        el_u64 *,el_net_nss_report *,const nss_dns *,el_net_dns_edns_reply *);
    /* Each resolver uses exactly one transport-specific argument variant. */
    union {
        el_net_dns_edns edns;
        struct {
            el_net_result (*callback)(void *,const char *,const el_net_dns_config *,
                unsigned char *,el_u64,el_u64 *,el_net_nss_report *);
            void *context;
        } selected;
    } args;
};
static el_net_result nss_legacy_resolve_for(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r,
    const nss_dns *dns,el_net_dns_edns_reply *reply){
    (void)dns;(void)reply;return el_net_resolve_config(host,c,p,cap,ip,&r->dns);
}
static el_net_result nss_udp_resolve_for(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r,
    const nss_dns *dns,el_net_dns_edns_reply *reply){
    (void)dns;(void)reply;return el_net_resolve_udp_only_config(host,c,p,cap,ip,&r->dns);
}
static el_net_result nss_edns_resolve_for(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r,
    const nss_dns *dns,el_net_dns_edns_reply *reply){
    const el_net_dns_edns_config config={*c,dns->args.edns};
    el_net_dns_edns_report report;
    el_net_result result=el_net_resolve_edns_config(host,&config,p,cap,ip,&report);
    r->dns=report.transport;*reply=report.edns;return result;
}
static el_net_result resolve_for(const char *host,const el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r,
    const nss_dns *dns,el_net_dns_edns_reply *reply){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_report){0};
    if(!host||!c||!c->ready||!p||!ip||cap<512||cap>65535||!c->sources||c->sources>2||c->names>EL_NET_NSS_NAMES)return EL_NET_INVALID;
    el_u64 length=0;while(host[length])if(++length>=EL_NET_NSS_NAME_BYTES)return EL_NET_INVALID;
    span name={(const unsigned char *)host,length};
    if(address(name,ip)){r->source=EL_NET_NSS_LITERAL;return EL_NET_OK;}
    unsigned numeric=1;for(el_u64 i=0;i<length;i++)if((host[i]<'0'||host[i]>'9')&&host[i]!='.')numeric=0;
    if(numeric)return EL_NET_INVALID;
    char key[EL_NET_NSS_NAME_BYTES];el_net_result result=canonical(name,key);if(result!=EL_NET_OK)return result;
    for(unsigned i=0;i<c->sources;i++){
        r->source=c->order[i];
        if(c->order[i]==EL_NET_NSS_FILES){
            for(unsigned j=0;j<c->names;j++)if(el_equal(key,c->hosts[j].name)){*ip=c->hosts[j].ipv4;return EL_NET_OK;}
        }else if(c->order[i]==EL_NET_NSS_DNS){
            result=dns->resolve(key,&c->dns,p,cap,ip,r,dns,reply);
            r->system_error=r->dns.system_error;
            if(result!=EL_NET_NO_ADDRESS)return result;
        }else return EL_NET_INVALID;
    }return EL_NET_NO_ADDRESS;
}
el_net_result el_net_nss_resolve(const char *host,const el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r){
    const nss_dns dns={.resolve=nss_legacy_resolve_for};el_net_dns_edns_reply ignored={0};
    return resolve_for(host,c,p,cap,ip,r,&dns,&ignored);
}
el_net_result el_net_nss_resolve_udp_only(const char *host,const el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_report){0};
    if(!c||c->dns.fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;
    const nss_dns dns={.resolve=nss_udp_resolve_for};el_net_dns_edns_reply ignored={0};
    return resolve_for(host,c,p,cap,ip,r,&dns,&ignored);
}
static int nss_edns_valid(const el_net_dns_edns *edns){
    return edns->udp_payload>=512&&edns->udp_payload<=EL_NET_DNS_EDNS_MAX_UDP
        &&edns->dnssec_ok<=1;
}
el_net_result el_net_nss_edns_load(const el_net_dns_edns_config *transport,
    el_net_nss_edns_config *c,unsigned char *p,el_u64 cap,el_net_nss_edns_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_edns_report){0};
    if(!c)return EL_NET_INVALID;el_memset(c,0,sizeof(*c));
    if(!transport||!nss_edns_valid(&transport->edns))return EL_NET_INVALID;
    const el_net_dns_edns selected=transport->edns;
    el_net_result result=el_net_nss_load(&transport->transport,&c->sources,p,cap,&r->transport);
    if(result==EL_NET_OK)c->edns=selected;
    return result;
}
el_net_result el_net_nss_edns_resolve(const char *host,const el_net_nss_edns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_edns_report *r){
    if(!r)return EL_NET_INVALID;*r=(el_net_nss_edns_report){0};
    if(!c||!nss_edns_valid(&c->edns))return EL_NET_INVALID;
    const nss_dns dns={.resolve=nss_edns_resolve_for,.args.edns=c->edns};
    return resolve_for(host,&c->sources,p,cap,ip,&r->transport,&dns,&r->edns);
}
static el_net_result nss_selected_resolve_for(const char *host,const el_net_dns_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r,
    const nss_dns *dns,el_net_dns_edns_reply *reply){
    (void)reply;return dns->args.selected.callback(dns->args.selected.context,host,c,p,cap,ip,r);
}
el_net_result el_net_nss_resolve_custom(const char *host,const el_net_nss_config *c,
    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_report *r,
    el_net_result (*callback)(void *,const char *,const el_net_dns_config *,
        unsigned char *,el_u64,el_u64 *,el_net_nss_report *),void *context){
    if(!callback)return EL_NET_INVALID;
    const nss_dns dns={.resolve=nss_selected_resolve_for,.args.selected={callback,context}};
    el_net_dns_edns_reply ignored={0};return resolve_for(host,c,p,cap,ip,r,&dns,&ignored);
}
