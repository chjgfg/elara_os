#include "../sdk/elara.h"
static el_u64 output;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static void decimal(char out[24],el_u64 n){char digits[24];unsigned len=0;do{digits[len++]=(char)('0'+n%10);n/=10;}while(n);unsigned i=0;while(len)out[i++]=digits[--len];out[i]=0;}
static int tcp_send_all(el_u64 fd,const unsigned char *bytes,unsigned size){
    unsigned done=0;while(done<size){el_i64 n=el_tcp_send(fd,bytes+done,size-done,1);if(n<=0)return 0;done+=(unsigned)n;}return 1;
}
static int tcp_receive_all(el_u64 fd,unsigned char *bytes,unsigned size){
    unsigned done=0;while(done<size){el_i64 n=el_tcp_receive(fd,bytes+done,size-done,1);if(n<=0)return 0;done+=(unsigned)n;}return 1;
}
/* The local IPC capability carries startup readiness, never network payload.
 * The client requests a listener, then waits for the server's successful open. */
static int tcp_gate(el_u64 ready,int send,unsigned char expected){
    unsigned char byte=expected;
    if(send)return el_write_wait(ready,&byte,1)==1;
    return el_read_wait(ready,&byte,1)==1&&byte==expected;
}
static int tcp_request(unsigned side,el_u64 ready){
    if(!tcp_gate(ready,!side,'L'))return 0;
    if(!side&&!tcp_gate(ready,0,'R'))return 0;
    return 1;
}
static int tcp_ready(unsigned side,el_u64 ready){
    if(side){
        trace("RING3_TCP_LISTEN_READY\n");
        if(!tcp_gate(ready,1,'R'))return 0;
    }
    return el_close(ready)==0;
}
static int tcp_quiesce_all(const el_u64 *streams,unsigned count){
    for(;;){
        int pending=0;
        for(unsigned i=0;i<count;i++){
            el_i64 state=el_tcp_quiescence(streams[i]);
            if(state==-EL_AGAIN||state==EL_TCP_PENDING)pending=1;
            else if(state!=EL_TCP_FIN_ACKNOWLEDGED&&state!=EL_TCP_CLOSED_UNCONFIRMED)return 0;
        }
        if(!pending)return 1;
        if(el_sleep_until(el_ticks()+1))return 0;
    }
}
#ifdef ELARA_TCP_RX_PROBE
#include "network/tcp_rx.h"
#else
static int tcp_probe(unsigned side,el_u64 ready){
    if(!tcp_request(side,ready))return 230;
    el_u64 local=21000+side,peer=21001-side,ip=0x0a000002-side;
    el_i64 fd=side?el_tcp_listen(local,3,0):el_tcp_connect(local,ip,peer,3,0);
    if(fd<0)return 201;
    if(!tcp_ready(side,ready))return 231;
    unsigned char payload[96],out[96];for(unsigned i=0;i<96;i++)payload[i]=(unsigned char)(0xa5^i);
    if(side==0){
        if(!tcp_send_all((el_u64)fd,payload,96)||el_tcp_shutdown_write((el_u64)fd))return 202;
        if(!tcp_receive_all((el_u64)fd,out,96)||el_memcmp(payload,out,96))return 203;
        if(el_tcp_receive((el_u64)fd,out,1,1)!=0)return 204;
        trace("RING3_TCP_CLIENT_OK\n");
    }else{
        if(!tcp_receive_all((el_u64)fd,out,96)||el_memcmp(payload,out,96))return 205;
        if(!tcp_send_all((el_u64)fd,payload,96)||el_tcp_shutdown_write((el_u64)fd))return 206;
        if(el_tcp_receive((el_u64)fd,out,1,1)!=0)return 207;
        trace("RING3_TCP_SERVER_OK\n");
    }
    el_u64 stream=(el_u64)fd;
    if(!tcp_quiesce_all(&stream,1))return 209;
    if(el_close(stream))return 208;
    return 80;
}
#endif
static int backlog_probe(unsigned side,el_u64 ready){
    if(!tcp_request(side,ready))return 230;
    el_u64 streams[2];
    if(side){
        el_i64 listener=el_tcp_listen_backlog(21001,2,3,0);
        if(listener<0)return 211;
        if(!tcp_ready(side,ready))return 231;
        el_i64 copy=el_dup((el_u64)listener,0);
        if(copy<0||el_close((el_u64)listener))return 212;
        unsigned seen=0;
        for(unsigned i=0;i<2;i++){
            el_socket_address peer;
            el_i64 fd=el_tcp_accept((el_u64)copy,&peer,3,0,1);
            if(fd<0||peer.reserved||peer.ipv4[0]!=10||peer.ipv4[1]||peer.ipv4[2]||peer.ipv4[3]!=1)return 213;
            unsigned flow=peer.port==21000?0:peer.port==20998?1:2;
            if(flow==2||(seen&(1u<<flow)))return 214;
            seen|=1u<<flow;streams[flow]=(el_u64)fd;
        }
        if(seen!=3||el_close((el_u64)copy))return 215;
        trace("RING3_BACKLOG_LISTENER_CLOSED accepted=2\n");
    }else{
        if(!tcp_ready(side,ready))return 231;
        for(unsigned flow=0;flow<2;flow++){
            el_i64 fd=el_tcp_connect(flow?20998:21000,0x0a000002,21001,3,0);
            if(fd<0)return 216;streams[flow]=(el_u64)fd;
        }
    }
    unsigned char payload[96],reply[96],out[96];
    for(unsigned flow=0;flow<2;flow++){
        for(unsigned i=0;i<96;i++){payload[i]=(unsigned char)((0xa5+17*flow)^i);reply[i]=(unsigned char)(payload[i]^0x3c);}
        el_u64 fd=streams[flow];
        if(side){
            if(!tcp_receive_all(fd,out,96)||el_memcmp(out,payload,96))return 217;
            if(el_tcp_receive(fd,out,1,1)!=0)return 218;
            if(!tcp_send_all(fd,reply,96)||el_tcp_shutdown_write(fd))return 219;
        }else{
            if(!tcp_send_all(fd,payload,96)||el_tcp_shutdown_write(fd))return 220;
            if(!tcp_receive_all(fd,out,96)||el_memcmp(out,reply,96))return 221;
            if(el_tcp_receive(fd,out,1,1)!=0)return 222;
        }
    }
    /* Keep capabilities and their original worker budgets alive until local
     * queues are drained. ClosedUnconfirmed is never treated as peer proof;
     * the independent wire oracle must still acknowledge both FINs. */
    if(!tcp_quiesce_all(streams,2))return 225;
    for(unsigned flow=0;flow<2;flow++)if(el_close(streams[flow]))return 223;
    trace(side?"RING3_BACKLOG_SERVER_OK streams=2\n":"RING3_BACKLOG_CLIENT_OK streams=2\n");
    return 80;
}
#include "network/fair.h"
int el_main(el_u64 argc,char **argv,char **envp) {
    for(el_u64 i=0;envp[i];i++){
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s)output=output*10+(el_u64)(*s++-'0');}
    }
    if(argc==3&&el_equal(argv[1],"fair")&&argv[2][1]==0&&(argv[2][0]=='0'||argv[2][0]=='1'))
        return fair_probe((unsigned)(argv[2][0]-'0'));
    if(argc==4&&el_equal(argv[1],"backlog")&&argv[2][1]==0&&(argv[2][0]=='0'||argv[2][0]=='1')&&number(argv[3]))
        return backlog_probe((unsigned)(argv[2][0]-'0'),number(argv[3]));
    if(argc==4&&el_equal(argv[1],"tcp")&&argv[2][1]==0&&(argv[2][0]=='0'||argv[2][0]=='1')&&number(argv[3]))
        return tcp_probe((unsigned)(argv[2][0]-'0'),number(argv[3]));
#ifdef ELARA_TCP_RX_PROBE
    if(argc==4&&el_equal(argv[1],"tcp-rx")&&argv[2][1]==0&&(argv[2][0]=='0'||argv[2][0]=='1')&&number(argv[3]))
        return tcp_probe((unsigned)(argv[2][0]-'0'),number(argv[3]));
#endif
    int after=argc==4&&el_equal(argv[1],"after");
    if(!after&&(argc!=2||argv[1][1]||argv[1][0]<'0'||argv[1][0]>'1'))return 101;
    el_u64 side=after?0:(el_u64)(argv[1][0]-'0'),port=20000+side,peer=20001-side,ip=0x0a000002-side;
    el_i64 fd,copy;
#ifdef ELARA_RX_OWNER_PROBE
    el_i64 foreign=-1;
#endif
    if(after){
        copy=(el_i64)number(argv[2]);fd=(el_i64)number(argv[3]);
        if(!copy||!fd||el_udp_send((el_u64)fd,"x",1,0)!=-9)return 121;
        trace("RING3_UDP_EXEC_CLOEXEC_OK\n");
#ifdef ELARA_RX_OWNER_PROBE
        foreign=el_udp_open(20002,0x0a000002,20001,3,0);
        if(foreign<0||el_udp_send((el_u64)foreign,"F",1,1)!=1)return 127;
        trace("RING3_RX_FOREIGN_SENT\n");
#endif
    }else{
        if(el_udp_open(port,ip^0x100,peer,3,0)!=-13)return 102;
        el_u64 denied_port=port+2;
#ifdef ELARA_RX_OWNER_PROBE
        denied_port=port+3;
#endif
        if(el_udp_open(denied_port,ip,peer,3,0)!=-13){trace("RING3_UDP_DENIED_PORT_UNEXPECTEDLY_GRANTED\n");return 103;}
        fd=el_udp_open(port,ip,peer,3,0);if(fd<0)return 104;
        copy=el_dup((el_u64)fd,0);if(copy<0||el_close((el_u64)fd))return 105;
    }
    unsigned char bytes[96],out[96];for(unsigned i=0;i<96;i++)bytes[i]=(unsigned char)(i^0x5a);
    if(el_udp_send((el_u64)fd,bytes,96,0)!=-9)return 106;
    if(el_write((el_u64)copy,bytes,96)!=-EL_INVALID)return 107;
    if(side==0&&!after){
        el_i64 closed=el_dup((el_u64)copy,1);if(closed<0)return 122;
        el_i64 child=el_fork();if(child<0)return 123;
        if(!child){
            char keep[24],drop[24];decimal(keep,(el_u64)copy);decimal(drop,(el_u64)closed);
            el_string args[4]={{"network",7},{"after",5},{keep,el_strlen(keep)},{drop,el_strlen(drop)}};
            el_string env[1]={{envp[0],el_strlen(envp[0])}};
            el_launch req={{"/bin/network",12},args,4,env,1,0,0};
            el_i64 result;do{result=el_exec(&req);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(result==-EL_AGAIN);
            return 124;
        }
        if(el_close((el_u64)copy)||el_close((el_u64)closed)||el_wait((el_u64)child)!=81)return 125;
        trace("RING3_UDP_FORK_EXEC_OK\n");return 80;
    }
    if(side==0){
        if(el_udp_send((el_u64)copy,bytes,96,1)!=96)return 108;
        if(el_udp_receive((el_u64)copy,out,96,1)!=96||el_memcmp(bytes,out,96))return 109;
#ifdef ELARA_RX_OWNER_PROBE
        if(foreign>=0&&el_close((el_u64)foreign))return 128;
#endif
        if(el_udp_send((el_u64)copy,bytes,0,1))return 110;
        if(el_udp_receive((el_u64)copy,out,0,1))return 111;
        if(el_udp_send((el_u64)copy,"!",1,1)!=1)return 112;
        if(el_sleep_until(el_ticks()+3))return 113;
        trace("RING3_UDP_CLIENT_OK\n");
    }else{
        if(el_udp_receive((el_u64)copy,out,2,1)!=-7)return 114;
        if(el_udp_receive((el_u64)copy,out,96,1)!=96||el_memcmp(bytes,out,96))return 115;
        if(el_udp_send((el_u64)copy,out,96,1)!=96)return 116;
        if(el_udp_receive((el_u64)copy,out,0,1))return 117;
        if(el_udp_send((el_u64)copy,bytes,0,1))return 118;
        if(el_udp_receive((el_u64)copy,out,1,1)!=1||out[0]!='!')return 119;
        trace("RING3_UDP_SERVER_OK\n");
    }
    if(el_close((el_u64)copy))return 120;
    return after?81:80;
}
