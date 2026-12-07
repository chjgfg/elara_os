#include "probe.h"
static el_u64 output;
static unsigned char scratch[2048],expected[512];
static char record[256];static unsigned used;static int bad_output;
static void text(const char *s){
    while(*s&&!bad_output){
        if(used==sizeof(record)){bad_output=1;return;}record[used++]=*s;
        if(*s=='\n'){
            if(el_write_wait(output,record,used)!=(el_i64)used)bad_output=1;used=0;
        }s++;
    }
}
static void decimal(el_u64 n){
    char digits[24],out[24];unsigned count=0,at=0;
    do{digits[count++]=(char)('0'+n%10);n/=10;}while(n);
    while(count)out[at++]=digits[--count];out[at]=0;text(out);
}
static el_u64 number(const char *p){
    el_u64 n=0;while(*p>='0'&&*p<='9')n=n*10+(el_u64)(*p++-'0');return *p?0:n;
}
static int gate(el_u64 fd,int sending,unsigned char wanted){
    unsigned char b=wanted;
    return sending?el_write_wait(fd,&b,1)==1
        :el_read_wait(fd,&b,1)==1&&b==wanted;
}
static int stream(el_u64 fd,unsigned char *p,el_u64 size,int sending){
    el_u64 at=0;while(at<size){
        el_u64 count=size-at;if(count>73)count=73;
        el_i64 n=sending?el_tcp_send(fd,p+at,count,1):el_tcp_receive(fd,p+at,count,1);
        if(n<=0||(el_u64)n>count)return 0;at+=(el_u64)n;
        if(sending&&el_sleep_until(el_ticks()+1))return 0;
    }return 1;
}
static int server(el_u64 ready,int denied){
    if(denied){
        if(!gate(ready,0,'L')||!gate(ready,1,'R')||!gate(ready,0,'D'))return 200;
    }else for(unsigned i=0;i<E_CASES;i++){
        if(!gate(ready,0,'L'))return 201;
        el_i64 udp=el_udp_open(53,0x0a000001,53000,3,1);
        el_i64 tcp=i==E_TCP?el_tcp_listen(53,3,1):-1;
        if(udp<0||(i==E_TCP&&tcp<0)||!gate(ready,1,'R'))return 202;
        el_u64 size=0;
        if(e_question(i,expected,sizeof(expected),&size)!=EL_NET_OK
            ||el_udp_receive((el_u64)udp,scratch,1232,1)!=(el_i64)size
            ||el_memcmp(scratch,expected,size))return 203;
        if(i!=E_TIMEOUT){
            if(e_response(i,0,scratch,sizeof(scratch),&size)!=EL_NET_OK
                ||el_udp_send((el_u64)udp,scratch,size,1)!=(el_i64)size)return 204;
        }
        if(i==E_TCP){
            if(e_question(i,expected,sizeof(expected),&size)!=EL_NET_OK
                ||!stream((el_u64)tcp,scratch,2,0)
                ||(((el_u64)scratch[0]<<8)|scratch[1])!=size
                ||!stream((el_u64)tcp,scratch,size,0)
                ||el_memcmp(scratch,expected,size))return 205;
            if(e_response(i,1,scratch+2,sizeof(scratch)-2,&size)!=EL_NET_OK)return 206;
            scratch[0]=(unsigned char)(size>>8);scratch[1]=(unsigned char)size;
            if(!stream((el_u64)tcp,scratch,size+2,1))return 207;
        }
        if(!gate(ready,0,'D')||el_close((el_u64)udp)
            ||(tcp>=0&&el_close((el_u64)tcp)))return 208;
    }
    if(el_close(ready))return 209;
    text(denied?"RING3_EDNS_SERVER_OK denied=1 fixture_only=1\n"
        :"RING3_EDNS_SERVER_OK cases=10 fixture_only=1\n");return 80;
}
static void report(unsigned i,el_net_result result,const el_net_dns_edns_config *c,
    const el_net_dns_edns_report *r,el_u64 before,el_u64 after){
    text("RING3_EDNS_CASE index=");decimal(i);text(" code=");decimal(result);
    text(" transport=");decimal(r->transport.transport);
    text(" fallback=");decimal(r->transport.fallback_attempted);
    text(" attempts=");decimal(r->transport.udp_attempts);
    text(" opt=");decimal(r->edns.opt_present);text(" rcode=");decimal(r->edns.rcode);
    text(" version=");decimal(r->edns.version);text(" read=");decimal(r->transport.tcp_read_bytes);
    text(" write=");decimal(r->transport.tcp_write_bytes);
    text(" begin=");decimal(before);text(" end=");decimal(after);
    text(" deadline=");decimal(c->transport.deadline);text("\n");
}
static int client(el_u64 ready,int denied){
    if(denied){
        if(!gate(ready,1,'L')||!gate(ready,0,'R'))return 220;
        el_net_dns_edns_config c={{0x0a000002,53000,54000,el_ticks()+200,1,EL_NET_DNS_TCP_ON_TC},{1232,1}};
        el_net_dns_edns_report r;el_u64 ip=0;
        if(el_net_resolve_edns_config(e_host(0),&c,scratch,sizeof(scratch),&ip,&r)
            !=EL_NET_PERMISSION||r.transport.system_error!=-13||r.transport.udp_attempts
            ||r.transport.tcp_reads||r.transport.tcp_writes)return 221;
        text("RING3_EDNS_DENIED_OK errno=-13 udp=0 tcp=0 no_nic=1\n");
        if(!gate(ready,1,'D'))return 222;
    }else for(unsigned i=0;i<E_CASES;i++){
        if(!gate(ready,1,'L')||!gate(ready,0,'R'))return 223;
        el_u64 before=el_ticks(),ip=0;
        el_net_dns_edns_config c={{0x0a000002,53000,54000,
            before+(i==E_TIMEOUT?20:1000),0x1234+i,
            i==2?EL_NET_DNS_UDP_ONLY:EL_NET_DNS_TCP_ON_TC},{1232,1}};
        el_net_dns_edns_report r={0};
        el_net_result result=i==E_LEGACY
            ?el_net_resolve_config(e_host(i),&c.transport,scratch,sizeof(scratch),&ip,&r.transport)
            :el_net_resolve_edns_config(e_host(i),&c,scratch,sizeof(scratch),&ip,&r);
        el_u64 after=el_ticks();report(i,result,&c,&r,before,after);
        if(result!=e_expected(i)||(result==EL_NET_OK&&ip!=0xcb007107)
            ||r.transport.udp_attempts!=1
            ||r.transport.fallback_attempted!=(i==E_TCP))return 224;
        if(i==E_TCP){
            if(r.transport.transport!=EL_NET_DNS_TCP||r.transport.tcp_read_bytes<=512
                ||r.transport.tcp_write_bytes!=46||!r.edns.opt_present)return 225;
        }else if(r.transport.tcp_reads||r.transport.tcp_writes)return 226;
        if(i==E_TIMEOUT){if(after<c.transport.deadline)return 227;}
        else if(after>=c.transport.deadline)return 228;
        if(!gate(ready,1,'D'))return 229;
    }
    if(el_close(ready))return 230;
    text(denied?"RING3_EDNS_CLIENT_OK denied=1 dnssec_validated=0\n"
        :"RING3_EDNS_CLIENT_OK cases=10 dnssec_validated=0 fixture_only=1\n");return 80;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=5||!el_equal(argv[1],"dns-user")
        ||(!el_equal(argv[2],"0")&&!el_equal(argv[2],"1"))||!number(argv[3]))return 240;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=number(*env+13);
    if(!output)return 241;
    int denied=el_equal(argv[4],"1");
    int result=argv[2][0]=='0'?client(number(argv[3]),denied):server(number(argv[3]),denied);
    return bad_output||used?242:result;
}
