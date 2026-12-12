#ifndef ELARA_NETD_PERSIST_H
#define ELARA_NETD_PERSIST_H
#include "service.h"
/* One 160-byte write is one existing /data journal transaction. Old monotonic
 * lease deadlines are historical bytes only. A recovered address always needs
 * a fresh DISCOVER/OFFER/REQUEST/ACK and the kernel's original ARP probe. */
enum { NETD_SAVED_BYTES=160 };
enum { NETD_SAVED_ABSENT=1, NETD_SAVED_CORRUPT,
       NETD_SAVED_EMPTY, NETD_SAVED_RECONFIRM, NETD_SAVED_IO };
typedef enum { NETD_SAVE_IDLE, NETD_SAVE_SYNC, NETD_SAVE_FAILED } netd_save_phase;
typedef struct {
    unsigned char bytes[NETD_SAVED_BYTES];
    unsigned char pending[NETD_SAVED_BYTES];
    el_u64 sequence,preferred,fd;
    unsigned disposition,loaded;
    netd_save_phase phase;
} netd_saved;
static void netd_saved_put(unsigned char *p,el_u64 value){
    for(unsigned i=0;i<8;i++)p[i]=(unsigned char)(value>>(8*i));
}
static el_u64 netd_saved_hash(const unsigned char *p){
    el_u64 hash=0xcbf29ce484222325UL;
    for(unsigned i=0;i<152;i++)hash=(hash^p[i])*0x100000001b3UL;
    return hash;
}
static int netd_saved_zero(const unsigned char *p,unsigned n){
    for(unsigned i=0;i<n;i++)if(p[i])return 0;return 1;
}
static unsigned netd_saved_decode(netd_saved *state,el_u64 interface){
    const unsigned char *b=state->bytes;const char magic[8]={'E','N','D','L','0','0','0','1'};
    for(unsigned i=0;i<8;i++)if(b[i]!=(unsigned char)magic[i])return NETD_SAVED_CORRUPT;
    el_u64 sequence=el_dhcp_word(b,16),enabled=el_dhcp_word(b,40);
    if(el_dhcp_word(b,8)!=160||!sequence||el_dhcp_word(b,24)!=interface||
       el_dhcp_word(b,32)!=1||enabled>1||!netd_saved_zero(b+128,24)||
       el_dhcp_word(b,152)!=netd_saved_hash(b))return NETD_SAVED_CORRUPT;
    if(!enabled){
        if(!netd_saved_zero(b+48,80))return NETD_SAVED_CORRUPT;
        state->sequence=sequence;return NETD_SAVED_EMPTY;
    }
    el_dhcp_status snapshot={0};
    netd_saved_put(snapshot.bytes,1);netd_saved_put(snapshot.bytes+8,256);
    netd_saved_put(snapshot.bytes+16,interface);netd_saved_put(snapshot.bytes+32,1);
    netd_saved_put(snapshot.bytes+40,4);netd_saved_put(snapshot.bytes+48,1);
    for(unsigned i=0;i<80;i++)snapshot.bytes[96+i]=b[48+i];
    el_u64 address=0;for(unsigned i=0;i<4;i++)address=(address<<8)|b[56+i];
    unsigned first=(unsigned)(address>>24);
    if(!el_dhcp_valid(&snapshot)||!first||first==127||first>=224)return NETD_SAVED_CORRUPT;
    state->sequence=sequence;state->preferred=address;return NETD_SAVED_RECONFIRM;
}
static unsigned netd_saved_load(netd_saved *state,el_u64 interface){
    *state=(netd_saved){0};
    const char *path="/data/netd.lease";
    el_i64 fd=el_open(path,el_strlen(path),EL_READ);
    if(fd==-EL_AGAIN)return 0;
    state->loaded=1;
    if(fd==-2)return state->disposition=NETD_SAVED_ABSENT;
    if(fd<0)return state->disposition=NETD_SAVED_IO;
    el_i64 size=el_length((el_u64)fd),result=0;
    if(size==160)result=el_read((el_u64)fd,state->bytes,160);
    el_i64 closed=el_close((el_u64)fd);
    if(closed<0)return state->disposition=NETD_SAVED_IO;
    if(size==-EL_AGAIN||(size==160&&result==-EL_AGAIN)){state->loaded=0;return 0;}
    if(size<0||(size==160&&result!=160))return state->disposition=NETD_SAVED_IO;
    if(size!=160)return state->disposition=NETD_SAVED_CORRUPT;
    return state->disposition=netd_saved_decode(state,interface);
}
static el_i64 netd_saved_finish(netd_saved *state){
    el_i64 result=el_sync(state->fd);
    if(result==-EL_AGAIN)return result;
    el_i64 closed=el_close(state->fd);state->fd=0;
    if(!result&&closed)result=closed;
    if(result){state->phase=NETD_SAVE_FAILED;return result;}
    for(unsigned i=0;i<160;i++)state->bytes[i]=state->pending[i];
    state->sequence=el_dhcp_word(state->bytes,16);state->phase=NETD_SAVE_IDLE;return 0;
}
static el_i64 netd_saved_store(netd_saved *state,const el_dhcp_status *snapshot){
    if(state->phase==NETD_SAVE_FAILED)return -5;
    if(state->phase==NETD_SAVE_SYNC){
        el_i64 result=netd_saved_finish(state);if(result)return result;
    }
    el_u64 present=el_dhcp_word(snapshot->bytes,96),interface=el_dhcp_word(snapshot->bytes,16);
    if(!el_dhcp_valid(snapshot)||!interface)return -EL_INVALID;
    if(!present&&!state->sequence)return 0;
    if(state->sequence&&el_dhcp_word(state->bytes,40)==present){
        unsigned same=1;for(unsigned i=0;i<80;i++)if(state->bytes[48+i]!=snapshot->bytes[96+i])same=0;
        if(same)return 0;
    }
    if(state->sequence==~(el_u64)0){state->phase=NETD_SAVE_FAILED;return -5;}
    unsigned char bytes[160]={0};const char magic[8]={'E','N','D','L','0','0','0','1'};
    for(unsigned i=0;i<8;i++)bytes[i]=(unsigned char)magic[i];
    netd_saved_put(bytes+8,160);netd_saved_put(bytes+16,state->sequence+1);
    netd_saved_put(bytes+24,interface);netd_saved_put(bytes+32,1);netd_saved_put(bytes+40,present);
    if(present)for(unsigned i=0;i<80;i++)bytes[48+i]=snapshot->bytes[96+i];
    netd_saved_put(bytes+152,netd_saved_hash(bytes));
    const char *path="/data/netd.lease";
    el_i64 fd=el_open(path,el_strlen(path),EL_READ|EL_WRITE|EL_CREATE);
    if(fd==-EL_AGAIN)return fd;
    if(fd<0){state->phase=NETD_SAVE_FAILED;return fd;}
    el_i64 size=el_length((el_u64)fd),result=0;
    /* A malformed-length record has no recoverable lease. Normal updates never
     * truncate: their complete fixed-length write is the journal commit. */
    if(size<0)result=size;
    else if(size!=0&&size!=160)result=el_truncate((el_u64)fd,0);
    if(!result){
        result=el_write((el_u64)fd,bytes,160);
        if(result==160){
            for(unsigned i=0;i<160;i++)state->pending[i]=bytes[i];
            state->fd=(el_u64)fd;state->phase=NETD_SAVE_SYNC;
            return netd_saved_finish(state);
        }
        if(result>=0)result=-5;
    }
    el_i64 closed=el_close((el_u64)fd);
    if(closed){state->phase=NETD_SAVE_FAILED;return closed;}
    if(result==-EL_AGAIN)return result;
    state->phase=NETD_SAVE_FAILED;return result;
}
#endif
