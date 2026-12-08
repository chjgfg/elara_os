#include "../sdk/elara.h"
/* Real Ring3 TCP6. IPC carries readiness only; all payload uses syscall 49. */
static el_u64 output;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static void decimal(char out[24],el_u64 n){char digits[24];unsigned len=0;do{digits[len++]=(char)('0'+n%10);n/=10;}while(n);unsigned i=0;while(len)out[i++]=digits[--len];out[i]=0;}
static el_i64 connected(el_u64 port,unsigned last,el_u64 peer){
    const unsigned char address[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,(unsigned char)last};
    return el_tcp6_connect(port,address,peer,3,0);
}
static int gate(el_u64 ready,int send,unsigned char expected){
    unsigned char byte=expected;
    if(send)return el_write_wait(ready,&byte,1)==1;
    return el_read_wait(ready,&byte,1)==1&&byte==expected;
}
static int send_all(el_u64 fd,const unsigned char *bytes,unsigned size){
    unsigned done=0;while(done<size){el_i64 n=el_tcp_send(fd,bytes+done,size-done,1);if(n<=0||(el_u64)n>size-done)return 0;done+=(unsigned)n;}return 1;
}
static int receive_all(el_u64 fd,unsigned char *bytes,unsigned size,unsigned chunk){
    unsigned done=0;while(done<size){unsigned cap=size-done;if(cap>chunk)cap=chunk;el_i64 n=el_tcp_receive(fd,bytes+done,cap,1);if(n<=0||(el_u64)n>cap)return 0;done+=(unsigned)n;}return 1;
}
static int quiesce(el_u64 fd){
    for(;;){
        el_i64 state=el_tcp_quiescence(fd);
        /* ClosedUnconfirmed is local retirement only. The wire oracle must
         * independently prove both FINs were ACKed in the opposite direction. */
        if(state==EL_TCP_FIN_ACKNOWLEDGED||state==EL_TCP_CLOSED_UNCONFIRMED)return 1;
        if(state!=-EL_AGAIN&&state!=EL_TCP_PENDING)return 0;
        if(el_sleep_until(el_ticks()+1))return 0;
    }
}
#ifdef ELARA_TCP6_FIN_RX_PROBE
/* The first closer must prove peer ACK, never accept local retirement alone. */
static int fin_confirmed(el_u64 fd){
    for(;;){
        el_i64 state=el_tcp_quiescence(fd);
        if(state==EL_TCP_FIN_ACKNOWLEDGED)return 1;
        if(state!=-EL_AGAIN&&state!=EL_TCP_PENDING)return 0;
        if(el_sleep_until(el_ticks()+1))return 0;
    }
}
#endif
#ifdef ELARA_TCP6_RX_PROBE
/* Readiness only: both real payload reads precede the finite barrier. Each
 * round crosses both processes and advances the existing network timer. The
 * wire oracle, not this IPC exchange, proves standalone ACKs before either FIN. */
static int established_barrier(el_u64 ready,unsigned side){
    for(unsigned round=0;round<32;round++){
        if(side){if(!gate(ready,0,'D')||!gate(ready,1,'A'))return 0;}
        else if(!gate(ready,1,'D')||!gate(ready,0,'A'))return 0;
        if(el_sleep_until(el_ticks()+1))return 0;
    }
    if(side)return gate(ready,0,'C')&&gate(ready,1,'F');
    return gate(ready,1,'C')&&gate(ready,0,'F');
}
#endif
int el_main(el_u64 argc,char **argv,char **envp){
    for(el_u64 i=0;envp[i];i++){
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s)output=output*10+(el_u64)(*s++-'0');}
    }
#ifdef ELARA_TCP6_RX_PROBE
    int after=argc==5&&el_equal(argv[1],"after");
    el_u64 ready=after?number(argv[4]):(argc==4?number(argv[3]):0);
#else
    int after=argc==4&&el_equal(argv[1],"after");
#endif
    if(!after&&(argc!=4||!el_equal(argv[1],"tcp")||argv[2][1]||(argv[2][0]!='0'&&argv[2][0]!='1')||!number(argv[3])))return 200;
    unsigned side=after?0:(unsigned)(argv[2][0]-'0');
    el_u64 local=23000+side,peer=23001-side;
    unsigned ip=2-side;
    el_i64 fd,copy;
    if(after){
        copy=(el_i64)number(argv[2]);fd=(el_i64)number(argv[3]);
        if(!copy||!fd||el_tcp_send((el_u64)fd,"x",1,0)!=-9)return 221;
        trace("RING3_TCP6_EXEC_CLOEXEC_OK\n");
    }else{
        const unsigned char address[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,(unsigned char)ip};
        if(el_tcp_connect(local,0x0a000002-side,peer,3,0)!=-13)return 201;
        if(el_udp6_open(local,address,peer,3,0)!=-13)return 202;
        if(connected(local,ip^0x10,peer)!=-13)return 203;
        if(connected(local+2,ip,peer)!=-13)return 204;
        if(connected(local,ip,peer+2)!=-13)return 205;
        trace(side?"RING3_TCP6_POLICY_OK side=1\n":"RING3_TCP6_POLICY_OK side=0\n");
#ifndef ELARA_TCP6_RX_PROBE
        el_u64 ready=number(argv[3]);
#endif
        if(!gate(ready,!side,'L')||(!side&&!gate(ready,0,'R')))return 230;
        do{
            fd=side?el_tcp6_listen(local,3,0):connected(local,ip,peer);
            if(fd==-EL_AGAIN&&el_sleep_until(el_ticks()+1))return 206;
        }while(fd==-EL_AGAIN);
        if(fd<0)return 207;
        if(side){trace("RING3_TCP6_LISTEN_READY\n");if(!gate(ready,1,'R')||!gate(ready,0,'C'))return 231;}
        else if(!gate(ready,1,'C'))return 233;
#ifndef ELARA_TCP6_RX_PROBE
        if(el_close(ready))return 232;
#endif
        copy=el_dup((el_u64)fd,0);if(copy<0||el_close((el_u64)fd))return 208;
        if(el_tcp_send((el_u64)fd,"x",1,0)!=-9)return 209;
        if(el_write((el_u64)copy,"x",1)!=-EL_INVALID)return 210;
    }
    if(!side&&!after){
        el_i64 closed=el_dup((el_u64)copy,1);if(closed<0)return 222;
        el_i64 child=el_fork();if(child<0)return 223;
        if(!child){
            char keep[24],drop[24];decimal(keep,(el_u64)copy);decimal(drop,(el_u64)closed);
#ifdef ELARA_TCP6_RX_PROBE
            char sync[24];decimal(sync,ready);
            el_string args[5]={{"network",7},{"after",5},{keep,el_strlen(keep)},{drop,el_strlen(drop)},{sync,el_strlen(sync)}};
            const el_u64 nargs=5;
#else
            el_string args[4]={{"network",7},{"after",5},{keep,el_strlen(keep)},{drop,el_strlen(drop)}};
            const el_u64 nargs=4;
#endif
            el_string env[1]={{envp[0],el_strlen(envp[0])}};
            el_launch req={{"/bin/network",12},args,nargs,env,1,0,0};
            el_i64 result;do{result=el_exec(&req);if(result==-EL_AGAIN&&el_sleep_until(el_ticks()+1))return 224;}while(result==-EL_AGAIN);
            return 225;
        }
#ifdef ELARA_TCP6_RX_PROBE
        if(el_close(ready))return 232;
#endif
        if(el_close((el_u64)copy)||el_close((el_u64)closed)||el_wait((el_u64)child)!=81)return 226;
        trace("RING3_TCP6_FORK_EXEC_OK\n");return 80;
    }
    unsigned char request[256],out[256];for(unsigned i=0;i<256;i++)request[i]=(unsigned char)(i^0x5a);
    const unsigned char reply[]="reply after EOF";
#ifdef ELARA_TCP6_RX_PROBE
    /* Zero payload still passes the original blocking tcp_ready write gate.
     * The server publishes readiness only after its third ACK was polled. */
    if(el_tcp_send((el_u64)copy,"",0,1)!=0)return 235;
    if(!gate(ready,side,'E'))return 236;
#ifdef ELARA_TCP6_FINWAIT_RX_PROBE
#ifdef ELARA_TCP6_FINWAIT_CREATOR
    const unsigned first_side=1;
#else
    const unsigned first_side=0;
#endif
    /* The first FIN receiver retains its original three-byte cached tail.
     * Q is sent only after the first closer sees the original FIN ACK; R
     * follows the complete post-FIN payload read, before the second FIN. */
    const unsigned initial=side?(first_side?128:253):(first_side?12:0);
    if(!side){
        el_i64 first=el_tcp_send((el_u64)copy,request,sizeof(request),1);
        if(first!=128)return 211;
        trace("RING3_TCP6_PARTIAL_WRITE first=128 total=256\n");
        if(!first_side&&!send_all((el_u64)copy,request+128,128))return 212;
        if(initial&&(!receive_all((el_u64)copy,out,initial,3)||el_memcmp(out,reply,initial)))return 213;
    }else{
        if(!receive_all((el_u64)copy,out,initial,13)||el_memcmp(out,request,initial))return 215;
        if(first_side&&!send_all((el_u64)copy,reply,sizeof(reply)-1))return 217;
    }
    if(!established_barrier(ready,side))return 234;
    trace(side?"RING3_TCP6_ESTABLISHED_BARRIER side=1 rounds=32\n":"RING3_TCP6_ESTABLISHED_BARRIER side=0 rounds=32\n");
    if(side==first_side){
        trace(side?"RING3_TCP6_HALF_DIRECTION first=server closer=creator\n":"RING3_TCP6_HALF_DIRECTION first=client closer=inherited\n");
        if(el_tcp_shutdown_write((el_u64)copy)||!fin_confirmed((el_u64)copy))return 237;
        trace(side?"RING3_TCP6_HALF_FIN_ACK_READY side=1\n":"RING3_TCP6_HALF_FIN_ACK_READY side=0\n");
        if(!gate(ready,1,'Q'))return 238;
        trace(side?"RING3_TCP6_HALF_BARRIER side=1 event=Q_sent\n":"RING3_TCP6_HALF_BARRIER side=0 event=Q_sent\n");
        if(side){
            if(!receive_all((el_u64)copy,out+128,128,13)||el_memcmp(out,request,256))return 241;
            trace("RING3_TCP6_HALF_DATA_READ side=1 bytes=128 request=256 chunks=13\n");
        }else{
            if(!receive_all((el_u64)copy,out,sizeof(reply)-1,3)||el_memcmp(out,reply,sizeof(reply)-1))return 242;
            trace("RING3_TCP6_HALF_DATA_READ side=0 bytes=15 reply=15 chunks=3\n");
        }
        if(!gate(ready,1,'R'))return 243;
        trace(side?"RING3_TCP6_HALF_BARRIER side=1 event=R_sent\n":"RING3_TCP6_HALF_BARRIER side=0 event=R_sent\n");
        if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return side?216:214;
        trace(side?"RING3_TCP6_HALF_LAST_EOF side=1\n":"RING3_TCP6_HALF_LAST_EOF side=0\n");
    }else{
        if(!gate(ready,0,'Q'))return 238;
        trace(side?"RING3_TCP6_HALF_BARRIER side=1 event=Q_received\n":"RING3_TCP6_HALF_BARRIER side=0 event=Q_received\n");
        const unsigned char *expected=side?request:reply;
        if(!receive_all((el_u64)copy,out+initial,3,3)||el_memcmp(out+initial,expected+initial,3))return 239;
        trace(side?"RING3_TCP6_TAIL_READ side=1 bytes=3 hex=a7a4a5\n":"RING3_TCP6_TAIL_READ side=0 bytes=3 hex=454f46\n");
        if(el_memcmp(out,expected,initial+3))return 240;
        if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return side?216:214;
        trace(side?"RING3_TCP6_FIN_EOF side=1\n":"RING3_TCP6_FIN_EOF side=0\n");
        if(side){
            if(!send_all((el_u64)copy,reply,sizeof(reply)-1))return 217;
        }else if(!send_all((el_u64)copy,request+128,128))return 212;
        trace(side?"RING3_TCP6_HALF_DATA_SENT side=1 bytes=15\n":"RING3_TCP6_HALF_DATA_SENT side=0 bytes=128\n");
        if(!gate(ready,0,'R'))return 243;
        trace(side?"RING3_TCP6_HALF_BARRIER side=1 event=R_received\n":"RING3_TCP6_HALF_BARRIER side=0 event=R_received\n");
        if(el_tcp_shutdown_write((el_u64)copy))return 212;
    }
    if(el_close(ready))return 234;
    trace(side?"RING3_TCP6_SERVER_EOF request=256 chunks=13\n":"RING3_TCP6_CLIENT_OK request=256 reply=15 eof=true chunks=3\n");
#elif defined(ELARA_TCP6_FIN_RX_PROBE)
#ifdef ELARA_TCP6_FIN_CREATOR
    const unsigned first_side=0;
#else
    const unsigned first_side=1;
#endif
    const int receiver=side!=first_side;
    const unsigned initial=side?(receiver?253:256):(receiver?12:15);
    if(!side){
        el_i64 first=el_tcp_send((el_u64)copy,request,sizeof(request),1);
        if(first!=128)return 211;
        trace("RING3_TCP6_PARTIAL_WRITE first=128 total=256\n");
        if(!send_all((el_u64)copy,request+(unsigned)first,256-(unsigned)first))return 212;
        if(!receive_all((el_u64)copy,out,initial,3)||el_memcmp(out,reply,initial))return 213;
    }else{
        if(!receive_all((el_u64)copy,out,initial,13)||el_memcmp(out,request,initial))return 215;
        if(!send_all((el_u64)copy,reply,sizeof(reply)-1))return 217;
        trace("RING3_TCP6_SERVER_OK reply=15 before_eof=true\n");
    }
    if(!established_barrier(ready,side))return 234;
    trace(side?"RING3_TCP6_ESTABLISHED_BARRIER side=1 rounds=32\n":"RING3_TCP6_ESTABLISHED_BARRIER side=0 rounds=32\n");
    if(!receiver){
        trace(side?"RING3_TCP6_FIN_DIRECTION first=server receiver=inherited\n":"RING3_TCP6_FIN_DIRECTION first=client receiver=creator\n");
        if(el_tcp_shutdown_write((el_u64)copy)||!fin_confirmed((el_u64)copy))return 237;
        trace(side?"RING3_TCP6_FIN_ACK_READY side=1\n":"RING3_TCP6_FIN_ACK_READY side=0\n");
        if(!gate(ready,1,'Q'))return 238;
        if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return side?216:214;
    }else{
        if(!gate(ready,0,'Q'))return 238;
        const unsigned char *expected=side?request:reply;
        if(!receive_all((el_u64)copy,out+initial,3,3)||el_memcmp(out+initial,expected+initial,3))return 239;
        trace(side?"RING3_TCP6_TAIL_READ side=1 bytes=3 hex=a7a4a5\n":"RING3_TCP6_TAIL_READ side=0 bytes=3 hex=454f46\n");
        if(el_memcmp(out,expected,initial+3))return 240;
        if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return side?216:214;
        trace(side?"RING3_TCP6_FIN_EOF side=1\n":"RING3_TCP6_FIN_EOF side=0\n");
        if(el_tcp_shutdown_write((el_u64)copy))return 212;
    }
    if(el_close(ready))return 234;
    trace(side?"RING3_TCP6_SERVER_EOF request=256 chunks=13\n":"RING3_TCP6_CLIENT_OK request=256 reply=15 eof=true chunks=3\n");
#else
    if(!side){
        el_i64 first=el_tcp_send((el_u64)copy,request,sizeof(request),1);
        if(first!=128)return 211;
        trace("RING3_TCP6_PARTIAL_WRITE first=128 total=256\n");
        if(!send_all((el_u64)copy,request+(unsigned)first,256-(unsigned)first))return 212;
        if(!receive_all((el_u64)copy,out,sizeof(reply)-1,3)||el_memcmp(out,reply,sizeof(reply)-1))return 213;
    }else{
        if(!receive_all((el_u64)copy,out,sizeof(out),13)||el_memcmp(out,request,sizeof(out)))return 215;
        if(!send_all((el_u64)copy,reply,sizeof(reply)-1))return 217;
        trace("RING3_TCP6_SERVER_OK reply=15 before_eof=true\n");
    }
    if(!established_barrier(ready,side)||el_close(ready))return 234;
    trace(side?"RING3_TCP6_ESTABLISHED_BARRIER side=1 rounds=32\n":"RING3_TCP6_ESTABLISHED_BARRIER side=0 rounds=32\n");
    if(el_tcp_shutdown_write((el_u64)copy))return 212;
    if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return side?216:214;
    trace(side?"RING3_TCP6_SERVER_EOF request=256 chunks=13\n":"RING3_TCP6_CLIENT_OK request=256 reply=15 eof=true chunks=3\n");
#endif
#else
    if(!side){
        el_i64 first=el_tcp_send((el_u64)copy,request,sizeof(request),1);
        if(first!=128)return 211;
        trace("RING3_TCP6_PARTIAL_WRITE first=128 total=256\n");
        if(!send_all((el_u64)copy,request+(unsigned)first,256-(unsigned)first)||el_tcp_shutdown_write((el_u64)copy))return 212;
        if(!receive_all((el_u64)copy,out,sizeof(reply)-1,3)||el_memcmp(out,reply,sizeof(reply)-1))return 213;
        if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return 214;
        trace("RING3_TCP6_CLIENT_OK request=256 reply=15 eof=true chunks=3\n");
    }else{
        if(!receive_all((el_u64)copy,out,sizeof(out),13)||el_memcmp(out,request,sizeof(out)))return 215;
        if(el_tcp_receive((el_u64)copy,out,1,1)!=0)return 216;
        trace("RING3_TCP6_SERVER_EOF request=256 chunks=13\n");
        if(!send_all((el_u64)copy,reply,sizeof(reply)-1)||el_tcp_shutdown_write((el_u64)copy))return 217;
        trace("RING3_TCP6_SERVER_OK reply=15 after_eof=true\n");
    }
#endif
    /* Original tcp_ready rejects a locally closed write half with EIO (5),
     * rather than POSIX EPIPE. Preserve that existing explicit ABI result. */
    if(el_tcp_send((el_u64)copy,"x",1,0)!=-5)return 218;
    if(!quiesce((el_u64)copy)||el_close((el_u64)copy))return 219;
    return after?81:80;
}
