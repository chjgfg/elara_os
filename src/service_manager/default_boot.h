/* Default command-line boot policy. All work runs in the existing init and
 * its Runtime. A missing lease or authenticated time never blocks the console. */
typedef enum { BOOT_TIME_IDLE, BOOT_TIME_SEND, BOOT_TIME_RECEIVE } boot_time_phase;
static struct {
    boot_time_phase phase;
    el_u64 socket,deadline,next,retries;
    el_dns_identity identity;
} boot_time;
static void boot_time_close(void){
    if(boot_time.socket&&el_close(boot_time.socket))fail("boot time socket close");
    boot_time.socket=0;boot_time.phase=BOOT_TIME_IDLE;
}
static void boot_time_failure(const char *reason){
    boot_time_close();
    if(boot_time.retries<3)boot_time.retries++;
    const el_u64 delays[]={0,500,2000,6000};
    boot_time.next=el_ticks()+delays[boot_time.retries];
    el_i64 reading=el_call(52,time_source,(el_u64)time_scratch,160);
    print("NETWORK_BOOT_TIME_RETRY reason=");print(reason);
    print(" trust_valid=");number(reading==160);print(" next=");number(boot_time.next);print("\n");
}
static void boot_time_poll(void){
    el_u64 now=el_ticks();el_dns_config snapshot;el_dns_identity identity;
    if(el_dns_config_query(1,0,&snapshot)||!el_dns_config_identity(&snapshot,&identity)){
        if(boot_time.phase!=BOOT_TIME_IDLE)boot_time_failure("configuration-lost");
        return;
    }
    if(el_memcmp(&identity,&boot_time.identity,sizeof(identity))){
        boot_time_close();boot_time.identity=identity;boot_time.next=now;
        print("NETWORK_BOOT_CONFIG_READY generation=");number(identity.words[3]);print("\n");
    }
    if(boot_time.phase==BOOT_TIME_IDLE){
        if(now<boot_time.next)return;
        el_i64 reading=el_call(52,time_source,(el_u64)time_scratch,160);
        if(reading==160){
            el_u64 expires=el_dns_config_word(time_scratch,64);
            if(expires>now&&expires-now>30000){boot_time.next=expires-30000;return;}
        }
        const el_net_nss_selected_transport config={{0,53001,0,now+200,0,EL_NET_DNS_UDP_ONLY},3,10};
        el_u64 address=0;
        el_net_result result=el_net_nss_selected_load_dhcp(&config,&time_sources,time_scratch,sizeof(time_scratch),&time_report);
        if(result==EL_NET_OK)result=el_net_nss_selected_resolve_dhcp_seeded("time.txryan.com",&time_sources,time_scratch,sizeof(time_scratch),&address,&time_report,entropy);
        if(result!=EL_NET_OK){boot_time_failure("dns");return;}
        el_i64 socket=el_udp_open(55000,address,2002,EL_READ|EL_WRITE,1);
        if(socket<0){boot_time_failure("open");return;}
        boot_time.socket=(el_u64)socket;boot_time.deadline=el_ticks()+350;
        if(el_call(53,time_control,(el_u64)time_packet,1024)!=1024){boot_time_failure("begin");return;}
        boot_time.phase=BOOT_TIME_SEND;
    }
    if(el_ticks()>=boot_time.deadline){boot_time_failure("timeout");return;}
    if(boot_time.phase==BOOT_TIME_SEND){
        el_i64 result=el_udp_send(boot_time.socket,time_packet,1024,0);
        if(result==-EL_AGAIN)return;
        if(result!=1024){boot_time_failure("send");return;}
        boot_time.phase=BOOT_TIME_RECEIVE;
    }
    el_i64 received=el_udp_receive(boot_time.socket,time_packet,sizeof(time_packet),0);
    if(received==-EL_AGAIN)return;
    if(received<=0){boot_time_failure("receive");return;}
    if(el_call(54,time_control,(el_u64)time_packet,(el_u64)received)){boot_time_failure("authenticate");return;}
    boot_time_close();boot_time.retries=0;boot_time.next=el_ticks()+30000;
    print("NETWORK_BOOT_TIME_READY next=");number(boot_time.next);print("\n");
}
static void network_console(void){
    el_i64 netd=sm_index("netd");if(netd<0||sm_call(1,(el_u64)netd,0)<0)fail("boot netd start");
    print("NETWORK_BOOT_CONSOLE policy=dhcp time=authenticated offline_console=true exit_zero=shutdown\n");
    for(;;){
        el_i64 pid=network_shell_start(),status;
        for(;;){
            status=sm_call(16,(el_u64)pid,0);
            if(status!=-EL_AGAIN)break;
            boot_time_poll();el_sleep_until(el_ticks()+1);
        }
        if(el_tcsetpgrp(el_getpid())<0)fail("boot init foreground return");
        if(status<0)fail("boot shell wait");
        print("NETWORK_BOOT_SHELL_EXIT status=");number((el_u64)status);print("\n");
        if(!status)break;
        /* Repeated failed sessions have a bounded restart rate. */
        el_sleep_until(el_ticks()+100);
    }
    boot_time_close();
    if(sm_call(5,0,0)<0)fail("boot stop services");
    wait_phase((el_u64)netd,SM_STOPPED);
    print("NETWORK_BOOT_STOPPED services=idle time_socket=closed\n");
}
