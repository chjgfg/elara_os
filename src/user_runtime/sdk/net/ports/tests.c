/* Native ABI model: not a transport or guest-wire acceptance. */
#include <stdio.h>
#include <stdlib.h>
#define ELARA_USER_ABI_H
typedef unsigned long long el_u64;
typedef long long el_i64;
enum { EL_INVALID=22 };
static unsigned calls,mismatches;
static el_i64 answer;
static el_i64 el_call(el_u64 call,el_u64 op,el_u64 address,el_u64 size){
    const el_u64 *r=(const el_u64 *)address;
    calls++;
    if(call!=49||op!=12||size!=64||r[0]!=1||r[1]!=(54000UL|(54015UL<<16))||
       r[2]!=0x0a000202||r[3]!=80||r[4]!=3||r[5]!=1||r[6]||r[7]){mismatches++;return -EL_INVALID;}
    return answer;
}
#include "ports.h"
#define CHECK(c) do { if(!(c)){fprintf(stderr,"TCP_PORT_SDK_ASSERT %s line=%d\n",#c,__LINE__);return 1;} }while(0)
int main(void){
    for(unsigned i=0;i<3;i++){
        answer=20001+i;
        el_tcp_port_connection r=el_tcp_connect_ports(54000,54015,0x0a000202,80,3,1);
        CHECK(r.state==EL_TCP_PORT_CONNECTED&&r.handle==answer&&!r.system_error);
    }
    answer=-99;
    el_tcp_port_connection r=el_tcp_connect_ports(54000,54015,0x0a000202,80,3,1);
    CHECK(r.state==EL_TCP_PORT_EXHAUSTED&&r.handle==-1&&r.system_error==-99);
    const el_i64 errors[]={-13,-11,-38,0};
    for(unsigned i=0;i<sizeof(errors)/sizeof(errors[0]);i++){
        answer=errors[i];r=el_tcp_connect_ports(54000,54015,0x0a000202,80,3,1);
        CHECK(r.state==EL_TCP_PORT_FAILED&&r.handle==-1&&r.system_error==(answer?answer:-EL_INVALID));
    }
    unsigned before=calls;
    const el_u64 invalid[][6]={{0,1,1,80,3,1},{2,1,1,80,3,1},{1,65536,1,80,3,1},{1,33,1,80,3,1},{1,1,0x100000000UL,80,3,1},{1,1,1,0,3,1},{1,1,1,65536,3,1},{1,1,1,80,0,1},{1,1,1,80,4,1},{1,1,1,80,3,2}};
    for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){
        const el_u64 *v=invalid[i];r=el_tcp_connect_ports(v[0],v[1],v[2],v[3],v[4],(int)v[5]);
        CHECK(r.state==EL_TCP_PORT_FAILED&&r.handle==-1&&r.system_error==-EL_INVALID);
    }
    CHECK(calls==before);CHECK(!mismatches);
    printf("TCP_PORT_SDK_OK connected=3 exhausted=1 failures=4 invalid=10 syscalls=%u fallback=0\n",calls);
    return 0;
}
