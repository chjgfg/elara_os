#include "probe.h"
static el_u64 output;
static unsigned char scratch[2048],expected[512];
static char record[256];static unsigned used;static int bad_output;
static el_net_dns_edns_pipeline connection;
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
        el_u64 count=size-at;if(count>257)count=257;
        el_i64 n=sending?el_tcp_send(fd,p+at,count,1):el_tcp_receive(fd,p+at,count,1);
        if(n<=0||(el_u64)n>count)return 0;at+=(el_u64)n;
        if(sending&&el_sleep_until(el_ticks()+1))return 0;
    }return 1;
}
static int receive_question(el_u64 fd,unsigned index){
    const el_net_dns_edns edns={1232,1};el_u64 size=0;
    if(el_net_dns_query_edns(e_host(index),0x1234+index,&edns,
        expected,sizeof(expected),&size)!=EL_NET_OK)return 0;
    if(!stream(fd,scratch,2,0)||(((el_u64)scratch[0]<<8)|scratch[1])!=size)return 0;
    return stream(fd,scratch,size,0)&&!el_memcmp(scratch,expected,size);
}
static int answer_frame(unsigned index,unsigned char *p,el_u64 cap,el_u64 *used_bytes){
    el_u64 size=0;
    if(cap<2||e_response(index,1,p+2,cap-2,&size)!=EL_NET_OK)return 0;
    if(index==9)p[2+size-5]=1;
    p[0]=(unsigned char)(size>>8);p[1]=(unsigned char)size;*used_bytes=size+2;return 1;
}
static int server(el_u64 ready,int denied){
    if(!gate(ready,0,'L'))return 200;
    el_i64 fd=denied?-1:el_tcp_listen(53,3,1);
    if((!denied&&fd<0)||!gate(ready,1,'R'))return 201;
    if(!denied){
        if(!receive_question((el_u64)fd,0)||!receive_question((el_u64)fd,1))return 202;
        el_u64 first=0,second=0;
        if(!answer_frame(1,scratch,sizeof(scratch),&first)
            ||!answer_frame(0,scratch+first,sizeof(scratch)-first,&second)
            ||!stream((el_u64)fd,scratch,1,1)
            ||!stream((el_u64)fd,scratch+1,first+second-1,1))return 203;
        if(!receive_question((el_u64)fd,8)
            ||!answer_frame(8,scratch,sizeof(scratch),&first)
            ||!stream((el_u64)fd,scratch,first,1))return 204;
        if(!receive_question((el_u64)fd,9)||!receive_question((el_u64)fd,10)
            ||!answer_frame(9,scratch,sizeof(scratch),&first)
            ||!stream((el_u64)fd,scratch,first,1))return 205;
    }
    if(!gate(ready,0,'D')||(fd>=0&&el_close((el_u64)fd))||el_close(ready))return 206;
    text(denied?"RING3_EDNS_PIPE_SERVER_OK denied=1 fixture_only=1\n"
        :"RING3_EDNS_PIPE_SERVER_OK queries=5 responses=4 connection=1 fixture_only=1\n");return 80;
}
static int submit(unsigned index){
    return el_net_dns_edns_pipeline_submit(&connection,e_host(index),0x1234+index)==EL_NET_OK;
}
static int take(unsigned index){
    el_net_dns_edns_pipe_answer answer;
    if(el_net_dns_edns_pipeline_take(&connection,0x1234+index,&answer)!=EL_NET_OK)return 0;
    unsigned opt=index==0||index==9,version=index==9;
    el_net_result wanted=index>=9?EL_NET_UNSUPPORTED:EL_NET_OK;
    if(answer.transport.id!=0x1234+index||answer.transport.result!=wanted
        ||answer.transport.ipv4!=(wanted==EL_NET_OK?0xcb007107:0)
        ||answer.edns.opt_present!=opt||answer.edns.version!=version
        ||answer.edns.udp_payload!=(opt?1232:0)||answer.edns.rcode
        ||answer.edns.flags!=(opt?0x8000:0))return 0;
    text("RING3_EDNS_PIPE_ANSWER index=");decimal(index);
    text(" code=");decimal(answer.transport.result);text(" opt=");decimal(opt);
    text(" version=");decimal(version);text(" payload=");decimal(answer.edns.udp_payload);
    text(" ipv4=");decimal(answer.transport.ipv4);text("\n");return 1;
}
static void batch(unsigned index){
    text("RING3_EDNS_PIPE_BATCH batch=");decimal(index);
    text(" responses=");decimal(connection.transport.responses);
    text(" read=");decimal(connection.transport.read_bytes);
    text(" write=");decimal(connection.transport.write_bytes);text(" fd_same=1\n");
}
static int client(el_u64 ready,int denied){
    if(!gate(ready,1,'L')||!gate(ready,0,'R'))return 220;
    el_u64 before=el_ticks(),deadline=before+2000;el_net_dns_edns config={1232,1};
    el_net_result result=el_net_dns_edns_pipeline_open(&connection,0x0a000002,54000,deadline,&config);
    if(denied){
        if(result!=EL_NET_PERMISSION||connection.transport.system_error!=-13
            ||connection.transport.fd!=-1||connection.transport.reads||connection.transport.writes)return 221;
        text("RING3_EDNS_PIPE_DENIED_OK errno=-13 udp=0 tcp=0 no_nic=1\n");
    }else{
        if(result!=EL_NET_OK)return 222;el_i64 fd=connection.transport.fd;
        config=(el_net_dns_edns){512,0};
        if(!submit(0)||!submit(1)
            ||el_net_dns_edns_pipeline_run(&connection,scratch,sizeof(scratch),deadline)!=EL_NET_OK
            ||connection.transport.fd!=fd||connection.transport.responses!=2)return 223;
        batch(1);if(!take(0)||!take(1))return 224;
        if(!submit(8)||el_net_dns_edns_pipeline_run(&connection,scratch,sizeof(scratch),deadline)!=EL_NET_OK
            ||connection.transport.fd!=fd||connection.transport.responses!=3)return 225;
        batch(2);
        if(!submit(9)||!submit(10))return 226;
        result=el_net_dns_edns_pipeline_run(&connection,scratch,sizeof(scratch),deadline);
        el_u64 after=el_ticks();
        if(result!=EL_NET_UNSUPPORTED||connection.transport.fd!=-1
            ||connection.transport.state!=EL_NET_DNS_PIPE_FAILED
            ||connection.transport.responses!=3||after>=deadline)return 227;
        if(!take(8)||!take(9)||!take(10)
            ||el_net_dns_edns_pipeline_close(&connection)!=EL_NET_OK)return 228;
        text("RING3_EDNS_PIPE_RESULT code=");decimal(result);
        text(" responses=3 fd_closed=1 read=");decimal(connection.transport.read_bytes);
        text(" write=");decimal(connection.transport.write_bytes);
        text(" begin=");decimal(before);text(" end=");decimal(after);
        text(" deadline=");decimal(deadline);text("\n");
        text("RING3_EDNS_PIPE_CLIENT_OK queries=5 ready_preserved=1 copied_opt=1 dnssec_validated=0\n");
    }
    if(!gate(ready,1,'D')||el_close(ready))return 229;return 80;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=5||!el_equal(argv[1],"dns-user")
        ||(!el_equal(argv[2],"0")&&!el_equal(argv[2],"1"))||!number(argv[3]))return 240;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=number(*env+13);
    if(!output)return 241;
    int result=argv[2][0]=='0'?client(number(argv[3]),el_equal(argv[4],"1"))
        :server(number(argv[3]),el_equal(argv[4],"1"));
    return bad_output||used?242:result;
}
