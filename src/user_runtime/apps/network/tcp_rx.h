/* Delay data/close independently so established payload and standalone ACKs
 * both cross the real VirtIO RX admission gate. No local IPC carries payload. */
static int tcp_probe(unsigned side,el_u64 ready){
    if(!tcp_request(side,ready))return 230;
    el_u64 local=21000+side,peer=21001-side,ip=0x0a000002-side;
    el_i64 opened=side?el_tcp_listen(local,3,0):el_tcp_connect(local,ip,peer,3,0);
    if(opened<0||!tcp_ready(side,ready))return 231;
    el_u64 fd=(el_u64)opened;
    unsigned char payload[96],reply[96],out[96];
    for(unsigned i=0;i<96;i++){payload[i]=(unsigned char)(0xa5^i);reply[i]=(unsigned char)(0x5a^i);}
    if(side){
        if(!tcp_receive_all(fd,out,96)||el_memcmp(out,payload,96))return 232;
        if(el_sleep_until(el_ticks()+5))return 233;
        if(!tcp_send_all(fd,reply,96))return 234;
    }else{
        if(!tcp_send_all(fd,payload,96))return 235;
        if(!tcp_receive_all(fd,out,96)||el_memcmp(out,reply,96))return 236;
    }
    if(el_sleep_until(el_ticks()+5)||el_tcp_shutdown_write(fd))return 237;
    if(el_tcp_receive(fd,out,1,1)!=0)return 238;
    if(!tcp_quiesce_all(&fd,1)||el_close(fd))return 239;
    trace(side?"RING3_TCP_SERVER_OK\n":"RING3_TCP_CLIENT_OK\n");
    return 80;
}
