/* IPC carries only startup/grant/ACK-observed events. Every data byte and
 * every ACK still travels through the real network syscall and NIC. */
static int fair_event(el_u64 channel,int send,unsigned char expected){
    unsigned char byte=expected;
    return send?el_write_wait(channel,&byte,1)==1:
                el_read_wait(channel,&byte,1)==1&&byte==expected;
}
static void fair_identity(int child){
    char line[96],pid[24];decimal(pid,el_getpid());
    const char *prefix=child?"RING3_FAIR_PROCESS role=child pid=":"RING3_FAIR_PROCESS role=parent pid=";
    unsigned at=0;while(*prefix)line[at++]=*prefix++;
    for(unsigned i=0;pid[i];i++)line[at++]=pid[i];line[at++]='\n';line[at]=0;trace(line);
}
static int fair_child(el_u64 socket,el_u64 channel){
    fair_identity(1);
    if(!fair_event(channel,1,'R')||!fair_event(channel,0,'G'))return 160;
    unsigned next=0,seen=0;unsigned char bytes[3],event;
    for(unsigned j=0;j<2;j++)if(!fair_send(socket,1,next++))return 161;
    if(!fair_event(channel,1,'I'))return 162;
    for(;;){
        el_i64 command=el_read(channel,&event,1);
        if(command==1){if(event!='Q')return 163;break;}
        if(command!=-EL_AGAIN)return 164;
        el_i64 size=el_udp_receive(socket,bytes,sizeof(bytes),0);
        if(size==-EL_AGAIN){if(el_sleep_until(el_ticks()+1))return 165;continue;}
        if(size!=3||bytes[0]!=1||bytes[1]!=(unsigned char)seen||bytes[2]!=(unsigned char)(seen>>8))return 166;
        seen++;
        if(!fair_event(channel,1,'A')||el_read_wait(channel,&event,1)!=1)return 167;
        if(event=='G'){if(!fair_send(socket,1,next++))return 168;}
        else if(event!='N')return 169;
    }
    if(seen!=next||seen<2||el_close(socket)||!fair_event(channel,1,'D')||el_close(channel))return 170;
    trace("RING3_FAIR_CHILD_OK socket_closed=1 acked_all=1\n");
    return 81;
}
static int fair_process_probe(unsigned side,int retain_creator){
    if(side)return fair_probe(side);
    el_u64 fds[2],pair[2];
    for(unsigned flow=0;flow<2;flow++){
        el_i64 fd=el_udp_open(22000u+flow,0x0a000002u,23000u+flow,3,0);
        if(fd<0)return 171;fds[flow]=(el_u64)fd;
    }
    unsigned char bytes[3],event;
    if(el_udp_send(fds[0],"S",1,1)!=1||
       el_udp_receive(fds[0],bytes,sizeof(bytes),1)!=1||bytes[0]!='S'||el_socketpair(pair))return 172;
    el_i64 child=el_fork();if(child<0)return 173;
    if(!child){
        if(el_close(pair[0])||el_close(fds[0]))return 174;
        return fair_child(fds[1],pair[1]);
    }
    if(el_close(pair[1])||(!retain_creator&&el_close(fds[1])))return 175;
    fair_identity(0);
    if(!fair_event(pair[0],0,'R'))return 176;
    unsigned sent=4,received=0,next=0,seen=0;
    for(unsigned j=0;j<2;j++)if(!fair_send(fds[0],0,next++))return 177;
    if(!fair_event(pair[0],1,'G')||!fair_event(pair[0],0,'I'))return 178;
    while(received<FAIR_PACKETS){
        int progress=0;
        el_i64 size=el_udp_receive(fds[0],bytes,sizeof(bytes),0);
        if(size!=-EL_AGAIN){
            if(size!=3||bytes[0]||bytes[1]!=(unsigned char)seen||bytes[2]!=(unsigned char)(seen>>8))return 179;
            seen++;received++;progress=1;
            if(sent<FAIR_PACKETS){if(!fair_send(fds[0],0,next++))return 180;sent++;}
        }
        el_i64 command=el_read(pair[0],&event,1);
        if(command!=-EL_AGAIN){
            if(command!=1||event!='A')return 181;received++;progress=1;
            if(!fair_event(pair[0],1,sent<FAIR_PACKETS?'G':'N'))return 182;
            if(sent<FAIR_PACKETS)sent++;
        }
        if(!progress&&el_sleep_until(el_ticks()+1))return 183;
    }
    if(received!=FAIR_PACKETS||seen!=next||!fair_event(pair[0],1,'Q')||
       !fair_event(pair[0],0,'D')||el_wait((el_u64)child)!=81||el_close(pair[0]))return 184;
    if(retain_creator&&el_close(fds[1]))return 185;
    if(el_udp_send(fds[0],"F",1,1)!=1||el_sleep_until(el_ticks()+3)||el_close(fds[0]))return 186;
    trace("RING3_FAIR_PROCESS_REAP_OK status=81 references_closed=1\n");
    trace("RING3_FAIR_CLIENT_OK packets=256 sockets=2\n");
    return 80;
}
