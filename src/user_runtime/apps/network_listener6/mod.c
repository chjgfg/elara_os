#include "../../sdk/elara.h"
/* Two real IPv6 connections. IPC carries startup state only. */
static el_u64 output;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static void address(unsigned char out[16],unsigned last){
    const unsigned char prefix[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0};
    el_memcpy(out,prefix,16);out[15]=(unsigned char)last;
}
static int gate(el_u64 fd,int send,unsigned char expected){
    unsigned char byte=expected;
    return send?el_write_wait(fd,&byte,1)==1:el_read_wait(fd,&byte,1)==1&&byte==expected;
}
static int send_all(el_u64 fd,const unsigned char *bytes,unsigned size){
    unsigned done=0;while(done<size){el_i64 n=el_tcp_send(fd,bytes+done,size-done,1);if(n<=0||(el_u64)n>size-done)return 0;done+=(unsigned)n;}return 1;
}
static int receive_all(el_u64 fd,unsigned char *bytes,unsigned size,unsigned chunk){
    unsigned done=0;while(done<size){unsigned cap=size-done;if(cap>chunk)cap=chunk;el_i64 n=el_tcp_receive(fd,bytes+done,cap,1);if(n<=0||(el_u64)n>cap)return 0;done+=(unsigned)n;}return 1;
}
static int quiesce_all(const el_u64 streams[2]){
    for(;;){
        int pending=0;
        for(unsigned i=0;i<2;i++){
            el_i64 state=el_tcp_quiescence(streams[i]);
            if(state==EL_TCP_FIN_ACKNOWLEDGED||state==EL_TCP_CLOSED_UNCONFIRMED)continue;
            if(state!=-EL_AGAIN&&state!=EL_TCP_PENDING)return 0;
            pending=1;
        }
        if(!pending)return 1;
        if(el_sleep_until(el_ticks()+1))return 0;
    }
}
int el_main(el_u64 argc,char **argv,char **envp){
    for(el_u64 i=0;envp[i];i++){
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s)output=output*10+(el_u64)(*s++-'0');}
    }
    if(argc!=4||!el_equal(argv[1],"backlog")||argv[2][1]||(argv[2][0]!='0'&&argv[2][0]!='1')||!number(argv[3]))return 200;
    unsigned side=(unsigned)(argv[2][0]-'0');el_u64 local=23000+side,ready=number(argv[3]);
    unsigned char peer_address[16];address(peer_address,2-side);
    if(el_tcp_listen_backlog(local,2,3,0)!=-13)return 201;
    if(el_udp6_open(local,peer_address,23001-side,3,0)!=-13)return 202;
    if(el_tcp6_listen_backlog(local+2,2,3,0)!=-13)return 203;
    trace(side?"RING3_LISTENER6_POLICY_OK side=1\n":"RING3_LISTENER6_POLICY_OK side=0\n");
    if(!gate(ready,!side,'L')||(!side&&!gate(ready,0,'R')))return 230;
    el_u64 streams[2];
    if(side){
        el_i64 listener;
        do{listener=el_tcp6_listen_backlog(local,2,3,0);if(listener==-EL_AGAIN&&el_sleep_until(el_ticks()+1))return 204;}while(listener==-EL_AGAIN);
        if(listener<0)return 211;
        el_i64 copy=el_dup((el_u64)listener,0);if(copy<0||el_close((el_u64)listener))return 212;
        if(el_tcp_send((el_u64)listener,"x",1,0)!=-9||el_tcp_accept((el_u64)copy,0,3,0,0)!=-EL_INVALID)return 205;
        trace("RING3_LISTENER6_LISTEN_READY\n");
        if(!gate(ready,1,'R')||!gate(ready,0,'C'))return 231;
        unsigned seen=0;
        for(unsigned i=0;i<2;i++){
            el_socket_address6 peer;
            el_i64 fd=el_tcp6_accept((el_u64)copy,&peer,3,0,1);
            if(fd<0||peer.reserved||el_memcmp(peer.ipv6,peer_address,16))return 213;
            unsigned flow=peer.port==23000?0:peer.port==22998?1:2;
            if(flow==2||(seen&(1u<<flow)))return 214;
            seen|=1u<<flow;streams[flow]=(el_u64)fd;
        }
        if(seen!=3||el_close((el_u64)copy))return 215;
        trace("RING3_LISTENER6_LISTENER_CLOSED accepted=2\n");
        if(!gate(ready,1,'S'))return 232;
    }else{
        for(unsigned flow=0;flow<2;flow++){
            el_i64 fd;
            do{fd=el_tcp6_connect(flow?22998:23000,peer_address,23001,3,0);if(fd==-EL_AGAIN&&el_sleep_until(el_ticks()+1))return 206;}while(fd==-EL_AGAIN);
            if(fd<0)return 216;streams[flow]=(el_u64)fd;
        }
        if(!gate(ready,1,'C')||!gate(ready,0,'S'))return 233;
    }
    if(el_close(ready))return 234;
    for(unsigned flow=0;flow<2;flow++){
        unsigned char request[256],reply[192],out[256];
        for(unsigned i=0;i<256;i++)request[i]=(unsigned char)(i^0x5a^(17*flow));
        for(unsigned i=0;i<192;i++)reply[i]=(unsigned char)(i^0xa5^(19*flow));
        el_u64 fd=streams[flow];
        if(side){
            if(!receive_all(fd,out,256,13)||el_memcmp(out,request,256)||el_tcp_receive(fd,out,1,1)!=0)return 217;
            trace(flow?"RING3_LISTENER6_SERVER_EOF flow=1 bytes=256\n":"RING3_LISTENER6_SERVER_EOF flow=0 bytes=256\n");
            el_i64 first=el_tcp_send(fd,reply,192,1);
            if(first!=128||!send_all(fd,reply+128,64)||el_tcp_shutdown_write(fd))return 218;
        }else{
            el_i64 first=el_tcp_send(fd,request,256,1);if(first!=128)return 219;
            trace(flow?"RING3_LISTENER6_PARTIAL_WRITE flow=1 first=128 total=256\n":"RING3_LISTENER6_PARTIAL_WRITE flow=0 first=128 total=256\n");
            if(!send_all(fd,request+128,128)||el_tcp_shutdown_write(fd))return 220;
            if(!receive_all(fd,out,192,3)||el_memcmp(out,reply,192)||el_tcp_receive(fd,out,1,1)!=0)return 221;
        }
        if(el_tcp_send(fd,"x",1,0)!=-5)return 222;
    }
    if(!quiesce_all(streams))return 225;
    for(unsigned i=0;i<2;i++)if(el_close(streams[i]))return 223;
    trace(side?"RING3_LISTENER6_SERVER_OK streams=2 request=512 reply=384\n":"RING3_LISTENER6_CLIENT_OK streams=2 request=512 reply=384\n");
    return 80;
}
