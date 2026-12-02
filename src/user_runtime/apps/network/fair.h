/* Both flows retain two original-queue datagrams throughout the measured
 * window. Only a real UDP ACK received through syscall 49 permits a refill. */
#define FAIR_PACKETS 256u
static unsigned fair_size(unsigned flow){return flow?1200u:20u;}
static void fair_payload(unsigned char *p,unsigned flow,unsigned sequence){
    unsigned size=fair_size(flow);
    for(unsigned i=0;i<size;i++)p[i]=(unsigned char)(0xa5u^(i*17u)^(flow*63u));
    p[0]=(unsigned char)flow;p[1]=(unsigned char)sequence;p[2]=(unsigned char)(sequence>>8);
}
static int fair_send(el_u64 fd,unsigned flow,unsigned sequence){
    unsigned char bytes[1200];fair_payload(bytes,flow,sequence);
    return el_udp_send(fd,bytes,fair_size(flow),1)==(el_i64)fair_size(flow);
}
static int fair_probe(unsigned side){
    el_u64 fds[2];unsigned next[2]={0,0},seen[2]={0,0};
    for(unsigned flow=0;flow<2;flow++){
        el_i64 fd=el_udp_open((side?23000u:22000u)+flow,side?0x0a000001u:0x0a000002u,
                              (side?22000u:23000u)+flow,3,0);
        if(fd<0)return 140;fds[flow]=(el_u64)fd;
    }
    unsigned char bytes[1200],expected[1200],ack[3];
    /* Establish the neighbour and both live peer sockets before filling TX. */
    if(!side&&el_udp_send(fds[0],"S",1,1)!=1)return 141;
    if(el_udp_receive(fds[0],bytes,sizeof(bytes),1)!=1||bytes[0]!='S')return 142;
    if(side&&el_udp_send(fds[0],"S",1,1)!=1)return 143;
    unsigned sent=0,received=0;
    if(!side){
        for(unsigned flow=0;flow<2;flow++)for(unsigned j=0;j<2;j++){
            if(!fair_send(fds[flow],flow,next[flow]++))return 144;sent++;
        }
    }
    while(received<FAIR_PACKETS){
        int progress=0;
        for(unsigned flow=0;flow<2&&received<FAIR_PACKETS;flow++){
            el_i64 size=el_udp_receive(fds[flow],bytes,sizeof(bytes),0);
            if(size==-EL_AGAIN)continue;
            if(size<0)return 145;progress=1;
            if(side){
                fair_payload(expected,flow,seen[flow]);
                if(size!=(el_i64)fair_size(flow)||el_memcmp(bytes,expected,fair_size(flow)))return 146;
                ack[0]=(unsigned char)flow;ack[1]=(unsigned char)seen[flow];ack[2]=(unsigned char)(seen[flow]>>8);
                if(el_udp_send(fds[flow],ack,sizeof(ack),1)!=(el_i64)sizeof(ack))return 147;
            }else{
                if(size!=3||bytes[0]!=flow||bytes[1]!=(unsigned char)seen[flow]||bytes[2]!=(unsigned char)(seen[flow]>>8))return 148;
                if(sent<FAIR_PACKETS){
                    if(!fair_send(fds[flow],flow,next[flow]++))return 149;sent++;
                }
            }
            seen[flow]++;received++;
        }
        if(!progress&&el_sleep_until(el_ticks()+1))return 150;
    }
    if(side){
        if(el_udp_receive(fds[0],bytes,sizeof(bytes),1)!=1||bytes[0]!='F')return 151;
    }else{
        if(el_udp_send(fds[0],"F",1,1)!=1||el_sleep_until(el_ticks()+3))return 152;
    }
    for(unsigned flow=0;flow<2;flow++)if(el_close(fds[flow]))return 153;
    trace(side?"RING3_FAIR_SERVER_OK packets=256 sockets=2\n":"RING3_FAIR_CLIENT_OK packets=256 sockets=2\n");
    return 80;
}
