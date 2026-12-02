#include "../../sdk/net/net.h"
static const char *const names[]={"www.baidu.com","www.youtube.com","www.baidu.com"};
static const el_u64 addresses[]={0xcb007107,0xcb007108,0xcb007109};
/* Original stdout syscall bounds each write to 256 bytes. Never retry a line
 * tail: a partial diagnostic is failure, not an invitation to interleave it. */
typedef struct {char bytes[256];el_u64 used;int valid;} log_record;
static void log_text(log_record *r,const char *text){
    if(!r->valid)return;
    while(*text){if(r->used==sizeof(r->bytes)){r->valid=0;return;}r->bytes[r->used++]=*text++;}
}
static void log_number(log_record *r,el_u64 value){
    char reversed[20];unsigned size=0;
    do{reversed[size++]=(char)('0'+value%10);value/=10;}while(value);
    while(size){char byte[2]={reversed[--size],0};log_text(r,byte);}
}
static int log_emit(el_u64 fd,const log_record *r){
    if(!r->valid||!r->used||r->used>sizeof(r->bytes)||r->bytes[r->used-1]!='\n')return 0;
    return el_write_wait(fd,r->bytes,r->used)==(el_i64)r->used;
}
static el_net_result question(unsigned index,unsigned char *bytes,el_u64 cap,el_u64 *used){
    if(index>=3)return EL_NET_INVALID;
    return el_net_dns_query(names[index],0x1234+index,bytes,cap,used);
}
static el_net_result answer_frame(unsigned index,unsigned char *bytes,el_u64 cap,el_u64 *used){
    if(!bytes||!used||index>=3)return EL_NET_INVALID;
    if(cap<2)return EL_NET_TOO_BIG;
    el_u64 size=0;el_net_result result=question(index,bytes+2,cap-2,&size);
    if(result!=EL_NET_OK)return result;if(cap<size+18)return EL_NET_TOO_BIG;
    unsigned char *p=bytes+2;p[2]=0x81;p[3]=0x80;p[7]=1;
    const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,0};
    el_memcpy(p+size,a,sizeof(a));p[size+15]=(unsigned char)addresses[index];size+=16;
    bytes[0]=(unsigned char)(size>>8);bytes[1]=(unsigned char)size;*used=size+2;return EL_NET_OK;
}
#ifndef EL_DNS_PIPE_FIXTURE_NATIVE
static el_u64 output;
static unsigned char scratch[1024],expected[272];
static el_net_dns_pipeline connection;
static void trace(const char *s){log_record r={.valid=1};log_text(&r,s);if(!log_emit(output,&r))el_exit(242);}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static int gate(el_u64 fd,int sending,unsigned char value){
    unsigned char byte=value;return sending?el_write_wait(fd,&byte,1)==1:el_read_wait(fd,&byte,1)==1&&byte==value;
}
static int transfer(el_u64 fd,unsigned char *bytes,el_u64 size,int sending){
    el_u64 at=0;while(at<size){
        el_u64 chunk=size-at;if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;
        el_i64 n=sending?el_tcp_send(fd,bytes+at,chunk,1):el_tcp_receive(fd,bytes+at,chunk,1);
        if(n<=0||(el_u64)n>chunk)return 0;at+=(el_u64)n;
    }return 1;
}
static int receive_question(el_u64 fd,unsigned index){
    el_u64 used=0;if(question(index,expected,sizeof(expected),&used)!=EL_NET_OK)return 0;
    if(!transfer(fd,scratch,2,0)||(((el_u64)scratch[0]<<8)|scratch[1])!=used)return 0;
    return transfer(fd,scratch,used,0)&&!el_memcmp(scratch,expected,used);
}
static void diagnostic_bytes(void){for(unsigned i=0;i<160;i++)scratch[i]='P';}
static int udp_control(int role){
    el_i64 fd=el_udp_open(role?53:53000,role?0x0a000001:0x0a000002,role?53000:53,EL_READ|EL_WRITE,1);
    if(fd<0)return 0;
    if(!role){diagnostic_bytes();if(el_udp_send((el_u64)fd,scratch,160,1)!=160)return 0;}
    if(el_udp_receive((el_u64)fd,scratch,160,1)!=160)return 0;
    for(unsigned i=0;i<160;i++)if(scratch[i]!='P')return 0;
    if(role&&el_udp_send((el_u64)fd,scratch,160,1)!=160)return 0;
    return !el_close((el_u64)fd);
}
static int server(el_u64 ready,int deny){
    if(!gate(ready,0,'L'))return 201;
    if(deny){
        /* UDP open precedes R so the bounded negative-control datagram cannot race bind. */
        el_i64 udp=el_udp_open(53,0x0a000001,53000,EL_READ|EL_WRITE,1);
        if(udp<0||!gate(ready,1,'R')||el_udp_receive((el_u64)udp,scratch,160,1)!=160)return 202;
        for(unsigned i=0;i<160;i++)if(scratch[i]!='P')return 203;
        /* send only queues: keep UDP alive until the client confirms its echo. */
        if(el_udp_send((el_u64)udp,scratch,160,1)!=160||!gate(ready,0,'D')||el_close((el_u64)udp))return 204;
        trace("RING3_DNS_PIPE_SERVER_OK tcp=denied udp_control=160\n");
    }else{
        el_i64 tcp=el_tcp_listen(53,EL_READ|EL_WRITE,1);
        if(tcp<0||!gate(ready,1,'R'))return 205;
        /* Neither response exists until both first-batch questions were read and checked. */
        if(!receive_question((el_u64)tcp,0)||!receive_question((el_u64)tcp,1))return 206;
        el_u64 first=0,second=0;
        if(answer_frame(1,scratch,sizeof(scratch),&first)!=EL_NET_OK
           ||answer_frame(0,scratch+first,sizeof(scratch)-first,&second)!=EL_NET_OK)return 207;
        if(!transfer((el_u64)tcp,scratch,1,1)||el_sleep_until(el_ticks()+2)
           ||!transfer((el_u64)tcp,scratch+1,first+second-1,1))return 208;
        if(!receive_question((el_u64)tcp,2)||answer_frame(2,scratch,sizeof(scratch),&first)!=EL_NET_OK
           ||!transfer((el_u64)tcp,scratch,first,1))return 209;
        if(!gate(ready,0,'D')||el_close((el_u64)tcp))return 210;
        trace("RING3_DNS_PIPE_SERVER_OK queries=3 replies=3 connection=1\n");
    }
    if(el_close(ready))return 212;return 80;
}
static int take_answer(unsigned index){
    el_net_dns_pipe_answer answer;
    if(el_net_dns_pipeline_take(&connection,0x1234+index,&answer)!=EL_NET_OK
       ||answer.result!=EL_NET_OK||answer.ipv4!=addresses[index])return 0;
    log_record r={.valid=1};log_text(&r,"RING3_DNS_PIPE_ANSWER id=");log_number(&r,answer.id);
    log_text(&r," ipv4=203.0.113.");log_number(&r,addresses[index]&255);log_text(&r," fixture_only=1\n");
    if(!log_emit(output,&r))el_exit(242);return 1;
}
static void batch(unsigned value){
    log_record r={.valid=1};log_text(&r,"RING3_DNS_PIPE_BATCH batch=");log_number(&r,value);
    log_text(&r," responses=");log_number(&r,connection.responses);log_text(&r," fd_same=1 tcp_read=");
    log_number(&r,connection.read_bytes);log_text(&r," tcp_write=");log_number(&r,connection.write_bytes);log_text(&r,"\n");
    if(!log_emit(output,&r))el_exit(242);
}
static int client(el_u64 ready,int deny){
    if(!gate(ready,1,'L')||!gate(ready,0,'R'))return 220;
    el_u64 deadline=el_ticks()+2000;
    el_net_result result=el_net_dns_pipeline_open(&connection,0x0a000002,54000,deadline);
    if(deny){
        if(result!=EL_NET_PERMISSION||connection.system_error!=-13||connection.fd!=-1
           ||connection.state!=EL_NET_DNS_PIPE_FAILED||connection.reads||connection.writes)return 221;
        trace("RING3_DNS_PIPE_DENIED_OK errno=-13 no_tcp=1\n");
        trace("RING3_DNS_PIPE_UDP_CONTROL_BEGIN\n");
        if(!udp_control(0))return 222;
        trace("RING3_DNS_PIPE_UDP_CONTROL_OK bytes=160\n");
    }else{
        if(result!=EL_NET_OK)return 223;el_i64 fd=connection.fd;
        for(unsigned i=0;i<2;i++)if(el_net_dns_pipeline_submit(&connection,names[i],0x1234+i)!=EL_NET_OK)return 224;
        if(el_net_dns_pipeline_run(&connection,scratch,sizeof(scratch),deadline)!=EL_NET_OK
           ||connection.fd!=fd||connection.responses!=2||connection.state!=EL_NET_DNS_PIPE_OPEN)return 225;
        batch(1);if(!take_answer(0)||!take_answer(1))return 226;
        if(el_net_dns_pipeline_submit(&connection,names[2],0x1236)!=EL_NET_OK
           ||el_net_dns_pipeline_run(&connection,scratch,sizeof(scratch),deadline)!=EL_NET_OK
           ||connection.fd!=fd||connection.responses!=3||connection.state!=EL_NET_DNS_PIPE_OPEN)return 227;
        batch(2);if(!take_answer(2))return 228;
        el_u64 reads=connection.read_bytes,writes=connection.write_bytes;el_net_dns_pipe_answer answer;
        if(el_net_dns_pipeline_submit(&connection,"www.youtube.com",0x1237)!=EL_NET_OK
           ||el_net_dns_pipeline_cancel(&connection)!=EL_NET_CANCELLED
           ||el_net_dns_pipeline_take(&connection,0x1237,&answer)!=EL_NET_OK
           ||answer.result!=EL_NET_CANCELLED||answer.ipv4||connection.fd!=-1
           ||connection.state!=EL_NET_DNS_PIPE_CANCELLED||connection.read_bytes!=reads
           ||connection.write_bytes!=writes||el_net_dns_pipeline_close(&connection)!=EL_NET_OK)return 229;
        trace("RING3_DNS_PIPE_CANCEL_OK id=4663 unsent=1 fd_closed=1\n");
        trace("RING3_DNS_PIPE_CLIENT_OK responses=3 connection=1 fixture_only=1\n");
    }
    if(!gate(ready,1,'D')||el_close(ready))return 230;return 80;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=5||!el_equal(argv[1],"dns-pipeline")||(!el_equal(argv[2],"0")&&!el_equal(argv[2],"1"))
       ||!number(argv[3])||(!el_equal(argv[4],"0")&&!el_equal(argv[4],"1")))return 240;
    for(;*env;env++)if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=number(*env+13);
    if(!output)return 241;
    return argv[2][0]=='0'?client(number(argv[3]),argv[4][0]=='1'):server(number(argv[3]),argv[4][0]=='1');
}
#endif
