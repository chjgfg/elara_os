#include <stdio.h>
#include <stdlib.h>
static unsigned assertions;
#define CHECK(x) do { assertions++; if(!(x)){ \
    fprintf(stderr,"EDNS_FIXTURE_ASSERT %s\n",#x);return 1;} } while(0)
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    (void)n;(void)a;(void)b;(void)c;return -1;
}
void *el_memset(void *p,int value,el_u64 count){
    unsigned char *out=p;for(el_u64 i=0;i<count;i++)out[i]=(unsigned char)value;return p;
}
int main(void){
    unsigned char query[1232],response[2048];el_u64 size=0,ip=0;
    const el_net_dns_edns config={1232,1};el_net_dns_edns_reply reply;
    for(unsigned i=0;i<E_CASES;i++){
        CHECK(e_question(i,query,sizeof(query),&size)==EL_NET_OK);
        CHECK(size==(i&1?33:31)+(i==E_LEGACY?0:11));
        CHECK(query[11]==(i==E_LEGACY?0:1));
        if(i==E_TIMEOUT){
            CHECK(e_response(i,0,response,sizeof(response),&size)==EL_NET_INVALID);
            continue;
        }
        CHECK(e_response(i,0,response,sizeof(response),&size)==EL_NET_OK);
        el_net_result result=el_net_dns_answer_edns(e_host(i),0x1234+i,
            &config,response,size,&ip,&reply);
        CHECK(result==(i==E_TCP?EL_NET_TRUNCATED:e_expected(i)));
        if(result==EL_NET_OK)CHECK(ip==0xcb007107);
        CHECK(reply.opt_present==(i==1||i==E_LEGACY?0:1));
        if(i==3)CHECK(reply.rcode==16);
        if(i==4)CHECK(reply.version==1);
        if(i==0){CHECK(size>512&&size<=1232);CHECK(reply.flags==0x8000);}
        if(i>=2&&i<=5){
            el_net_result tc=el_net_dns_truncated_edns(e_host(i),0x1234+i,&config,response,size);
            CHECK(tc==(i==2?EL_NET_OK:e_expected(i)));
        }
    }
    CHECK(e_response(E_TCP,1,response,sizeof(response),&size)==EL_NET_OK);
    CHECK(el_net_dns_answer_tcp_edns(e_host(E_TCP),0x1234+E_TCP,&config,
        response,size,&ip,&reply)==EL_NET_OK&&ip==0xcb007107&&size>512);
    CHECK(e_question(E_CASES,query,sizeof(query),&size)==EL_NET_INVALID);
    printf("EDNS_FIXTURE_NATIVE_OK cases=10 assertions=%u modeled_only=1\n",assertions);
    return 0;
}
