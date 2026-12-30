#include "../net_manual_live/support.h"
static el_i64 duplicate_wait(el_u64 handle){
    for(;;){el_i64 value=el_dup(handle,1);if(value!=-EL_AGAIN)return value;if(!pause_tick())return value;}
}
static el_i64 connect_wait(unsigned port){
    for(;;){el_i64 value=el_tcp_connect(port,0x0a000250,80,EL_READ|EL_WRITE,1);
        if(value!=-EL_AGAIN)return value;if(!pause_tick())return value;}
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=2)return 200;
    unsigned same=el_equal(argv[1],"same"),changed=el_equal(argv[1],"address"),clear=el_equal(argv[1],"clear");
    if(!same&&!changed&&!clear)return 201;
    for(unsigned i=0;env[i];i++){
        const char *s=env[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s>='0'&&*s<='9')output=output*10+(el_u64)(*s++-'0');if(*s)return 202;}
    }
    if(!output)return 203;last=el_ticks();if(last>~(el_u64)0-6000)return 204;
    deadline=last+5800;output_state=(renewal_output){last+6000,last,0,0,0};
    if(!store(EL_MANUAL_REQUEST_APPLY,42,321))return fail(205);
    el_dns_identity original,current;
    if(!ready(&original,0,42,EL_DNS_SOURCE_MANUAL))return fail(206);
    el_dns_binding_request request={original,0,53000,EL_READ|EL_WRITE,1};
    el_i64 udp=el_dns_binding_open(&request);if(udp<=0)return fail(207);
    el_dns_binding_snapshot binding;
    if(el_dns_binding_status_query((el_u64)udp,&binding)
       ||el_dns_binding_word(binding.bytes,56)!=EL_DNS_BINDING_READY
       ||el_dns_binding_word(binding.bytes,72)!=EL_DNS_BINDING_ACTIVE)return fail(208);
    if(!dns_transfer((el_u64)udp,1))return fail(227);
    el_i64 listener=el_tcp_listen_backlog(54001,1,EL_READ|EL_WRITE,1);
    if(listener<=0)return fail(209);
    el_socket_address peer;
    if(el_tcp_accept((el_u64)listener,&peer,EL_READ|EL_WRITE,1,0)!=-EL_AGAIN)return fail(210);
    el_i64 tcp=el_tcp_connect(54000,0x0a000250,80,EL_READ|EL_WRITE,1);
    if(tcp<=0||!transfer((el_u64)tcp,"manual-live-before","peer-live-before"))return fail(211);
    el_i64 duplicate=duplicate_wait((el_u64)tcp);if(duplicate<=0)return fail(212);
    if(!dns_transfer((el_u64)udp,3))return fail(232);
    el_i64 accepted;
    for(;;){
        accepted=el_tcp_accept((el_u64)listener,&peer,EL_READ|EL_WRITE,1,0);
        if(accepted>0)break;
        if(accepted!=-EL_AGAIN||!pause_tick())return fail(233);
    }
    const unsigned char expected_peer[4]={10,0,2,80};
    if(el_memcmp(peer.ipv4,expected_peer,4)||peer.port!=80||peer.reserved)return fail(234);
    if(!transfer((el_u64)accepted,"manual-accepted-before","peer-accepted-before"))return fail(235);
    el_i64 accepted_dup=duplicate_wait((el_u64)accepted);
    /* Original per-process table has eight handles. Prove that bound rather
     * than expanding it: retire one outgoing reference, keep its dup live. */
    if(accepted_dup!=-24)return fail(241);
    if(el_close((el_u64)tcp)||!retired_tcp((el_u64)tcp))return fail(242);
    accepted_dup=duplicate_wait((el_u64)accepted);if(accepted_dup<=0)return fail(236);
    if(el_close((el_u64)accepted))return fail(239);
    if(!retired_tcp((el_u64)accepted))return fail(240);
    if(!transfer((el_u64)accepted_dup,"manual-accepted-dup","peer-accepted-dup"))return fail(237);
    if(!emit("MANUAL_ACCEPTED_PEER_AND_DUP_OK\n@@MANUAL_LIVE_HELD@@\n"))return 23;
    if(!store(clear?EL_MANUAL_REQUEST_CLEAR:EL_MANUAL_REQUEST_APPLY,changed?43:42,322))return fail(213);
    if(!ready(&current,&original,clear?15:changed?43:42,clear?EL_DNS_SOURCE_DHCP:EL_DNS_SOURCE_MANUAL))return fail(214);
    el_dns_config stale;
    if(el_dns_config_query(1,&original,&stale)||el_dns_config_word(stale.bytes,56)!=EL_DNS_STALE)return fail(215);
    if(!retired_tcp((el_u64)tcp))return fail(216);
    if(!retired_tcp((el_u64)duplicate)||!retired_tcp((el_u64)accepted_dup))return fail(229);
    if(!retired_udp((el_u64)udp))return fail(230);
    if(el_tcp_accept((el_u64)listener,&peer,EL_READ|EL_WRITE,1,0)!=-9)return fail(217);
    /* A retired listener remains an owned handle until close, not a new grant. */
    if(el_close((el_u64)listener)||!retired_tcp((el_u64)duplicate))return fail(218);
    if(!emit("@@MANUAL_LIVE_REVOKED@@\n"))return 23;
    /* The release image reserves only TWO original TCP buffer pairs. Both
     * old descriptions still own their pair even after protocol retirement. */
    if(connect_wait(54002)!=-24)return fail(243);
    if(el_close((el_u64)duplicate)||!retired_tcp((el_u64)accepted_dup))return fail(244);
    /* Original transport lifetime bitmap does not recycle a closed listener
     * port. Assert that cost, then use 54002 within the existing 54000..54015
     * default-console grant; never clear history or widen a kernel policy. */
    el_i64 used=connect_wait(54001);
    if(used!=-EL_INVALID)return fail(231);
    el_i64 fresh=connect_wait(54002);
    if(fresh<=0||!retired_tcp((el_u64)duplicate)||!transfer((el_u64)fresh,"manual-live-after","peer-live-after"))return fail(219);
    if(el_close((el_u64)udp))return fail(220);
    request.identity=current;udp=el_dns_binding_open(&request);if(udp<=0)return fail(221);
    if(el_dns_binding_status_query((el_u64)udp,&binding)||el_dns_binding_word(binding.bytes,56)!=EL_DNS_BINDING_READY)return fail(222);
    if(!dns_transfer((el_u64)udp,2))return fail(228);
    if(el_tcp_shutdown_write((el_u64)fresh))return fail(223);
    for(;;){unsigned char byte;el_i64 got=el_tcp_receive((el_u64)fresh,&byte,1,0);if(!got)break;if(got!=-EL_AGAIN||!pause_tick())return fail(224);}
    for(;;){el_i64 q=el_tcp_quiescence((el_u64)fresh);if(q==EL_TCP_FIN_ACKNOWLEDGED)break;if(q!=EL_TCP_PENDING||!pause_tick())return fail(225);}
    if(!retired_tcp((el_u64)accepted_dup)||el_close((el_u64)accepted_dup))return fail(238);
    if(!retired_tcp((el_u64)duplicate)||el_close((el_u64)fresh)||el_close((el_u64)udp))return fail(226);
    if(!emit("MANUAL_ACCEPTED_ACCEPTANCE_OK\n"))return 23;
    return 0;
}
