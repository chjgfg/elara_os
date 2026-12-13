#ifndef ELARA_NETD_CONFIG_H
#define ELARA_NETD_CONFIG_H
#include "persist.h"
/* The guest console stages one policy for the next cold start. The journal's
 * snapshot sequence orders updates. Neither a lease nor an identity is stored. */
#define NETD_POLICY_PATH "/data/netd.policy"
typedef enum { POLICY_MISSING, POLICY_CORRUPT, POLICY_SAVED, POLICY_WAIT, POLICY_IO } policy_source;
static el_dhcp_policy policy_default(void){return (el_dhcp_policy){0,4000,4,1000,10000,100};}
static void policy_encode(unsigned char b[160],const el_dhcp_policy *p){
    const el_u64 fields[]={p->initial_delay_ms,p->retry_ms,p->max_attempts,p->probe_wait_ms,p->decline_wait_ms,p->route_metric};
    const char magic[]="ENDP0001";
    for(unsigned i=0;i<160;i++)b[i]=i<8?(unsigned char)magic[i]:0;
    netd_saved_put(b+8,160);
    for(unsigned i=0;i<6;i++)netd_saved_put(b+16+8*i,fields[i]);
    netd_saved_put(b+152,netd_saved_hash(b));
}
static policy_source policy_decode(const unsigned char b[160],el_dhcp_policy *out){
    const char magic[]="ENDP0001";
    for(unsigned i=0;i<8;i++)if(b[i]!=(unsigned char)magic[i])return POLICY_CORRUPT;
    if(el_dhcp_word(b,8)!=160||!netd_saved_zero(b+64,88)||
       netd_saved_hash(b)!=el_dhcp_word(b,152))return POLICY_CORRUPT;
    el_dhcp_policy p={el_dhcp_word(b,16),el_dhcp_word(b,24),el_dhcp_word(b,32),
                      el_dhcp_word(b,40),el_dhcp_word(b,48),el_dhcp_word(b,56)};
    if(!el_dhcp_policy_valid(&p))return POLICY_CORRUPT;
    *out=p;return POLICY_SAVED;
}
static policy_source policy_load(el_dhcp_policy *out){
    *out=policy_default();
    el_i64 fd=el_open(NETD_POLICY_PATH,sizeof(NETD_POLICY_PATH)-1,EL_READ);
    if(fd==-2)return POLICY_MISSING;
    if(fd==-EL_AGAIN)return POLICY_WAIT;
    if(fd<0)return POLICY_IO;
    unsigned char bytes[160];el_i64 size=el_length(fd),n=0;
    if(size==160)n=el_read(fd,bytes,160);
    if(el_close(fd))return POLICY_IO;
    if(size==-EL_AGAIN||n==-EL_AGAIN)return POLICY_WAIT;
    if(size<0||(size==160&&n!=160))return POLICY_IO;
    return size==160?policy_decode(bytes,out):POLICY_CORRUPT;
}
static int policy_store(const el_dhcp_policy *p){
    if(!el_dhcp_policy_valid(p))return 2;
    unsigned char bytes[160];policy_encode(bytes,p);
    el_i64 fd=el_open(NETD_POLICY_PATH,sizeof(NETD_POLICY_PATH)-1,EL_WRITE|EL_CREATE);
    if(fd<0)return 78;
    el_i64 size=el_length(fd);
    /* A valid prior record stays intact up to the single full write. Only an
     * already invalid oversized record needs its trailing bytes removed. */
    int ok=size>=0&&(size<=160||!el_truncate(fd,0))&&el_write(fd,bytes,160)==160&&!el_sync(fd);
    if(el_close(fd))return 78;
    return ok?0:78;
}
#endif
