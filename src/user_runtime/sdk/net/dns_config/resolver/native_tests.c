/* Actual SDK/codec/adapter, with only the raw syscall modeled. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,scenarios;
static const char *selected;
static void check(int ok,const char *message){
    checks++;if(!ok){printf("DHCP_DNS_LOOKUP_FAIL %s\n",message);exit(1);}
}
enum mode {NORMAL,AGAIN_SEND,AGAIN_RECEIVE,RETRANSMIT,ALWAYS_AGAIN,OPEN_DENIED,
    SEND_DENIED,SEND_SHORT,RECEIVE_FAULT,RECEIVE_LONG,SLEEP_INTR,CLOSE_BUSY,
    SEND_AND_CLOSE,CONFIG_DENIED,CONFIG_AGAIN,DNS_TC,DNS_NXDOMAIN,BINDING_REVOKED,
    LATE_CONFIG,LATE_OPEN,LATE_SEND,LATE_RECEIVE,LATE_CLOSE,CLOCK_BACK,CLOSE_CHANGE};
static enum mode mode;
static unsigned config_calls,binding_calls,opens,bound_open,sends,receives,closes,sleeps,all_calls;
static unsigned change_at,change_word,state,late_at,dns_mask,binding_state,binding_retirement;
static el_u64 tick,current[4],expected_server;
static unsigned char reply[512];
static el_u64 reply_size;
static el_dns_lookup_request request;
static void put64(unsigned char *b,unsigned at,el_u64 value){
    for(unsigned i=0;i<8;i++)b[at+i]=(unsigned char)(value>>(8*i));
}
static void reset(void){
    mode=NORMAL;config_calls=binding_calls=opens=bound_open=sends=receives=closes=sleeps=all_calls=0;
    change_at=change_word=late_at=0;state=EL_DNS_READY;dns_mask=3;tick=10;
    expected_server=0x0a000035;reply_size=0;binding_state=EL_DNS_BINDING_READY;
    binding_retirement=EL_DNS_BINDING_ACTIVE;
    for(unsigned i=0;i<4;i++)current[i]=11+i;
    request=(el_dns_lookup_request){1,0,0x1234,3,"www.baidu.com",53000,100,10};
}
static int active(const char *name){return !selected||strcmp(selected,name)==0;}
static void snapshot(el_u64 *r){
    unsigned char *b=(unsigned char *)r[6];
    for(unsigned i=0;i<128;i++)b[i]=0;
    put64(b,0,1);put64(b,8,128);put64(b,16,r[1]&0xffffffffULL);put64(b,72,100);
    unsigned answer_state=state;
    if(r[1]>>32){
        if(r[2]!=current[0])answer_state=EL_DNS_FOREIGN_SERVICE;
        else if((r[1]>>32)!=(r[1]&0xffffffffULL))answer_state=EL_DNS_STALE;
        else for(unsigned i=1;i<4;i++)if(r[2+i]!=current[i])answer_state=EL_DNS_STALE;
    }
    put64(b,56,answer_state);
    if(answer_state!=EL_DNS_READY){
        put64(b,64,answer_state==EL_DNS_UNAVAILABLE?2:answer_state==EL_DNS_BLOCKED?3:0);return;
    }
    for(unsigned i=0;i<4;i++)put64(b,24+i*8,current[i]);
    b[88]=10;b[91]=42;b[92]=24;b[93]=(unsigned char)dns_mask;
    for(unsigned i=0;i<2;i++)if(dns_mask&(1U<<i)){b[80+i*4]=10;b[83+i*4]=(unsigned char)(53+i);}
    put64(b,96,1);put64(b,104,2000);put64(b,112,3000);put64(b,120,4000);
}
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    all_calls++;
    if(call==4)return (el_i64)tick;
    if(call==26){sleeps++;if(mode==SLEEP_INTR)return -EL_INTR;tick=a;return 0;}
    if(call==8){
        check(a==7,"only the opened descriptor is closed");closes++;
        if(mode==LATE_CLOSE)tick=100;
        if(mode==CLOSE_CHANGE)current[3]++;
        return mode==CLOSE_BUSY||mode==SEND_AND_CLOSE?-EL_BUSY:0;
    }
    check(call==49&&c==64,"only original syscall49 frame is used");
    el_u64 *r=(el_u64 *)b;
    if(a==10){
        opens++;
        check(r[0]==1&&r[1]==(request.interface_index|((el_u64)request.dns_slot<<8)
              |((el_u64)(EL_READ|EL_WRITE)<<16)|(1ULL<<18)|(request.local_port<<32)),
              "op10 binds selected interface, DNS slot, rights and port");
        check(r[2]==current[0]&&r[3]==current[1]&&r[4]==current[2]&&r[5]==current[3],
              "op10 carries the complete exact applied publication identity");
        check(r[6]==0&&r[7]==0&&state==EL_DNS_READY&&(dns_mask&(1U<<request.dns_slot)),
              "only ready applied DNS enters bound UDP open");
        if(mode==LATE_OPEN)tick=100;if(mode==CLOCK_BACK)tick=5;
        if(mode==OPEN_DENIED)return -13;
        bound_open=1;return 7;
    }
    if(a==11){
        binding_calls++;
        check(closes==0,"closed binding handle is never queried");
        check(r[0]==1&&r[1]==7&&r[3]==EL_DNS_BINDING_STATUS_BYTES&&r[4]==0&&r[5]==0&&r[6]==0&&r[7]==0,
              "op11 queries the original bound handle with the fixed status ABI");
        if(mode==BINDING_REVOKED){binding_state=EL_DNS_BINDING_STALE;binding_retirement=EL_DNS_BINDING_CLOSED;}
        unsigned char *b=(unsigned char *)r[2];memset(b,0,EL_DNS_BINDING_STATUS_BYTES);
        put64(b,0,1);put64(b,8,128);put64(b,16,request.interface_index);
        for(unsigned i=0;i<4;i++)put64(b,24+i*8,current[i]);
        put64(b,56,binding_state);
        put64(b,64,binding_state==EL_DNS_BINDING_UNAVAILABLE?2:binding_state==EL_DNS_BINDING_BLOCKED?2:0);
        put64(b,72,binding_retirement);put64(b,88,request.dns_slot);
        for(unsigned i=0;i<4;i++)b[96+i]=(unsigned char)(expected_server>>(24-8*i));
        return EL_DNS_BINDING_STATUS_BYTES;
    }
    if(a==9){
        config_calls++;
        check(r[0]==1&&(r[1]&0xffffffffULL)==1&&r[7]==128,"original DNS read ABI and selected index");
        if(change_at&&config_calls==change_at)current[change_word]++;
        if(mode==CONFIG_DENIED)return -13;
        if(mode==CONFIG_AGAIN&&config_calls==3)return -EL_AGAIN;
        snapshot(r);if(mode==LATE_CONFIG&&config_calls==late_at)tick=100;return 128;
    }
    check(a==1||a==2,"op10 is required; no plain UDP open, control, grant, TCP or alternate query");
    if(a==0){
        opens++;
        check(state==EL_DNS_READY,"non-Ready reached forbidden UDP open");
        check(dns_mask&(1U<<request.dns_slot),"absent selected DNS must prevent open");
        check(r[0]==1&&r[1]==53000&&r[2]==expected_server&&r[3]==53&&r[4]==(EL_READ|EL_WRITE)&&r[5]==1,
              "only selected DNS UDP53 and original rights are opened");
        if(mode==LATE_OPEN)tick=100;if(mode==CLOCK_BACK)tick=5;
        return mode==OPEN_DENIED?-13:7;
    }
    check(r[0]==7&&r[3]==0&&r[2]<=512,"bounded nonblocking original datagrams");
    unsigned char *bytes=(unsigned char *)r[1];
    if(a==1){
        sends++;
        if(mode==SEND_DENIED||mode==SEND_AND_CLOSE)return -13;
        if(mode==SEND_SHORT)return 0;
        if(mode==LATE_SEND)tick=100;
        if(mode==ALWAYS_AGAIN||mode==SLEEP_INTR||(mode==AGAIN_SEND&&sends==1))return -EL_AGAIN;
        check(r[2]+16<=sizeof(reply),"modeled response fits original buffer");
        memcpy(reply,bytes,(size_t)r[2]);reply[2]=0x81;reply[3]=0x80;reply[7]=1;
        const unsigned char answer[]={0xc0,12,0,1,0,1,0,0,0,60,0,4,203,0,113,7};
        memcpy(reply+r[2],answer,sizeof(answer));reply_size=r[2]+sizeof(answer);return (el_i64)r[2];
    }
    receives++;
    if(mode==RECEIVE_FAULT)return -EL_FAULT;
    if(mode==RECEIVE_LONG)return 513;
    if(mode==RETRANSMIT&&sends==1)return -EL_AGAIN;
    if(mode==LATE_RECEIVE)tick=100;
    memcpy(bytes,reply,(size_t)reply_size);
    if(mode==AGAIN_RECEIVE&&receives==1)bytes[0]^=1;
    if(mode==DNS_TC)bytes[2]|=2;
    if(mode==DNS_NXDOMAIN)bytes[3]=(unsigned char)((bytes[3]&0xf0)|3);
    return (el_i64)reply_size;
}
static el_dns_lookup_result run(void){
    scenarios++;el_dns_lookup_result r=el_dns_lookup_applied(&request);
    check(r.binding==(bound_open?EL_DNS_SOCKET_APPLIED_PUBLICATION:EL_DNS_SOCKET_INTERFACE_UNPROVEN),
          "binding result reflects whether an op10 publication-locked handle was opened");
    check(r.config_calls==config_calls&&r.binding_calls==binding_calls&&r.sends==sends&&r.receives==receives,"report counts actual syscall attempts");
    check(r.kind==EL_DNS_LOOKUP_ADDRESS||r.address==0,"failed operation never delivers an address");
    return r;
}
static void success(void){
    if(!active("success"))return;reset();el_dns_lookup_result r=run();
    check(r.kind==EL_DNS_LOOKUP_ADDRESS&&r.address==0xcb007107&&r.server==expected_server,"applied DNS resolves exact fixture address");
    check(r.retirement==EL_DNS_CLOSED&&closes==1&&opens==1&&sends==1&&receives==1&&config_calls==5
          &&binding_calls==2&&r.binding_state==EL_DNS_BINDING_READY,
          "success checks bound open, active handle before send and result, then closes");
    check(r.identity.interface_index==1,"original interface slot survives");
    for(unsigned i=0;i<4;i++)check(r.identity.words[i]==11+i,"complete configuration ticket survives");
    reset();request.dns_slot=1;expected_server=0x0a000036;r=run();
    check(r.kind==EL_DNS_LOOKUP_ADDRESS&&r.server==expected_server,"explicit second slot uses its network-order IPv4");
    reset();request.dns_slot=1;dns_mask=1;r=run();
    check(r.kind==EL_DNS_LOOKUP_NO_SERVER&&opens==0&&config_calls==1,"absent selected DNS never falls back");
}
static void not_ready(void){
    if(!active("not-ready"))return;
    for(unsigned value=2;value<=5;value++){reset();state=value;el_dns_lookup_result r=run();
        el_dns_lookup_kind kind=value==2?EL_DNS_LOOKUP_UNAVAILABLE:value==3?EL_DNS_LOOKUP_BLOCKED:value==4?EL_DNS_LOOKUP_STALE:EL_DNS_LOOKUP_FOREIGN_SERVICE;
        check(r.kind==kind&&r.config_state==value,"non-ready config maps to its exact lookup status");
        check(opens==0&&sends==0&&closes==0,"non-Ready must prevent UDP open");
    }
}
static void revoked_binding(void){
    if(!active("binding-revoked"))return;
    reset();mode=BINDING_REVOKED;el_dns_lookup_result r=run();
    check(r.kind==EL_DNS_LOOKUP_STALE&&r.binding_state==EL_DNS_BINDING_STALE
          &&r.binding_retirement==EL_DNS_BINDING_CLOSED&&opens==1&&binding_calls==1
          &&sends==0&&closes==1,
          "latched publication revocation is observed before any DNS datagram");
}
static void changed(const char *name,unsigned at,el_dns_lookup_stage stage){
    if(!active(name))return;reset();change_at=at;change_word=3;el_dns_lookup_result r=run();
    check(r.kind==EL_DNS_LOOKUP_STALE&&r.stage==stage,"changed publication must terminate at designated Exact gate");
    check(opens==(at==2?0U:1U)&&sends==(at==4?1U:0U)&&closes==opens,"stale work stops before next transport effect");
}
static void identities(void){
    if(!active("identities"))return;
    for(unsigned i=0;i<4;i++){reset();change_at=4;change_word=i;el_dns_lookup_result r=run();
        check(r.kind==(i==0?EL_DNS_LOOKUP_FOREIGN_SERVICE:EL_DNS_LOOKUP_STALE)&&r.address==0&&closes==1,"every original ticket component gates address delivery");
    }
}
static void retries(void){
    if(active("again-exact")){reset();mode=AGAIN_SEND;change_at=4;change_word=3;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_STALE&&sends==1&&r.datagrams==0&&closes==1,"AGAIN retry must revalidate before second send");}
    if(active("retransmit-exact")){reset();mode=RETRANSMIT;request.retry_ticks=1;change_at=4;change_word=3;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_STALE&&sends==1&&r.datagrams==1&&closes==1,"timed retransmit must revalidate before second datagram");}
    if(!active("retry-success"))return;
    reset();mode=AGAIN_SEND;el_dns_lookup_result r=run();
    check(r.kind==EL_DNS_LOOKUP_ADDRESS&&sends==2&&r.datagrams==1&&config_calls==6,"AGAIN preserves budgeted Exact checks");
    reset();mode=RETRANSMIT;request.retry_ticks=1;r=run();
    check(r.kind==EL_DNS_LOOKUP_ADDRESS&&sends==2&&r.datagrams==2&&config_calls==6,"bounded timed retransmit succeeds");
    reset();mode=AGAIN_RECEIVE;r=run();
    check(r.kind==EL_DNS_LOOKUP_ADDRESS&&receives==2&&sends==1,"unrelated DNS answer is ignored");
    reset();mode=ALWAYS_AGAIN;request.deadline_ticks=15;r=run();
    check(r.kind==EL_DNS_LOOKUP_TIMEOUT&&sends==5&&r.datagrams==0&&closes==1,"AGAIN uses one absolute deadline");
    reset();mode=RETRANSMIT;request.attempts=1;request.retry_ticks=1;r=run();
    check(r.kind==EL_DNS_LOOKUP_TIMEOUT&&sends==1&&r.datagrams==1&&closes==1,"attempt limit bounds accepted datagrams");
}
static void errors(void){
    if(active("config-error")){reset();mode=CONFIG_DENIED;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_CONFIG_ERROR&&r.error==-13&&r.operation_return==-13&&opens==0,"original query errno must survive");}
    if(active("open-denied")){reset();mode=OPEN_DENIED;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_TRANSPORT_ERROR&&r.error==-13&&opens==1&&sends==0&&closes==0,"readable config grants no UDP authority");}
    if(active("close-error")){reset();mode=CLOSE_BUSY;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_CLEANUP_FAILED&&r.cause==EL_DNS_LOOKUP_ADDRESS&&r.close_return==-EL_BUSY&&r.retirement==EL_DNS_CLOSE_FAILED&&r.address==0,"close failure must block address delivery");}
    if(active("double-error")){reset();mode=SEND_AND_CLOSE;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_CLEANUP_FAILED&&r.cause==EL_DNS_LOOKUP_TRANSPORT_ERROR&&r.error==-13&&r.close_return==-EL_BUSY,"primary errno and close failure both survive");}
    if(!active("transport-errors"))return;
    enum mode modes[]={SEND_DENIED,SEND_SHORT,RECEIVE_FAULT,RECEIVE_LONG,SLEEP_INTR,CONFIG_AGAIN};
    for(unsigned i=0;i<sizeof(modes)/sizeof(modes[0]);i++){reset();mode=modes[i];el_dns_lookup_result r=run();
        el_i64 code=mode==SEND_DENIED?-13:mode==SEND_SHORT||mode==RECEIVE_LONG?-EL_INVALID:mode==RECEIVE_FAULT?-EL_FAULT:mode==SLEEP_INTR?-EL_INTR:-EL_AGAIN;
        check(r.kind==(mode==CONFIG_AGAIN?EL_DNS_LOOKUP_CONFIG_ERROR:EL_DNS_LOOKUP_TRANSPORT_ERROR)&&r.error==code&&closes==1,"transport/config error retains original errno and closes");
        if(mode==SEND_SHORT||mode==RECEIVE_LONG)check(r.operation_return==(mode==SEND_SHORT?0:513),"invalid datagram count retains raw return");
    }
}
static void deadlines(void){
    if(active("late-result")){reset();mode=LATE_RECEIVE;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_TIMEOUT&&r.address==0&&closes==1,"late receive must not deliver an address");}
    if(active("late-close")){reset();mode=LATE_CLOSE;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_TIMEOUT&&r.address==0&&closes==1,"late close must not deliver an address");}
    if(active("change-during-close")){reset();mode=CLOSE_CHANGE;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_STALE&&r.retirement==EL_DNS_CLOSED&&closes==1&&r.address==0,"post-close Exact must gate delivery");}
    if(!active("deadlines"))return;
    for(unsigned at=1;at<=5;at++){reset();mode=LATE_CONFIG;late_at=at;el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_TIMEOUT&&opens==(at<=2?0U:1U)&&closes==opens,"configuration syscalls share original deadline");}
    enum mode modes[]={LATE_OPEN,LATE_SEND,CLOCK_BACK};
    for(unsigned i=0;i<3;i++){reset();mode=modes[i];el_dns_lookup_result r=run();
        check(r.kind==(mode==CLOCK_BACK?EL_DNS_LOOKUP_CLOCK_REVERSED:EL_DNS_LOOKUP_TIMEOUT)&&closes==1,"transport checkpoints reject late or reversed ticks");}
    reset();request.deadline_ticks=10;el_dns_lookup_result r=run();
    check(r.kind==EL_DNS_LOOKUP_TIMEOUT&&config_calls==0&&opens==0,"expired deadline permits no config or socket work");
}
static void dns_failures(void){
    if(!active("dns-errors"))return;
    enum mode modes[]={DNS_TC,DNS_NXDOMAIN};
    for(unsigned i=0;i<2;i++){reset();mode=modes[i];el_dns_lookup_result r=run();
        check(r.kind==EL_DNS_LOOKUP_DNS_ERROR&&r.dns_result==(mode==DNS_TC?EL_NET_TRUNCATED:EL_NET_NO_ADDRESS)&&closes==1&&opens==1,"DNS terminal errors never create TCP or fallback");}
}
static void invalid(void){
    if(!active("invalid"))return;
    for(unsigned i=0;i<11;i++){reset();
        switch(i){case 0:request.interface_index=0;break;case 1:request.interface_index=5;break;
        case 2:request.dns_slot=2;break;case 3:request.nonce=65536;break;case 4:request.attempts=0;break;
        case 5:request.attempts=9;break;case 6:request.local_port=0;break;case 7:request.local_port=65536;break;
        case 8:request.retry_ticks=0;break;case 9:request.host="bad..name";break;default:request.host=0;break;}
        el_dns_lookup_result r=run();check(r.kind==EL_DNS_LOOKUP_INVALID&&all_calls==0,"invalid input rejected before every syscall");
    }
    reset();el_dns_lookup_result r=el_dns_lookup_applied(0);scenarios++;
    check(r.kind==EL_DNS_LOOKUP_INVALID&&all_calls==0,"null request rejected without syscalls");
}
int main(int argc,char **argv){
    if(argc==2)selected=argv[1];else check(argc==1,"one optional scenario selector");
    success();not_ready();revoked_binding();changed("open-exact",2,EL_DNS_STAGE_BEFORE_OPEN);
    changed("send-exact",3,EL_DNS_STAGE_BEFORE_SEND);changed("result-exact",4,EL_DNS_STAGE_BEFORE_RESULT);
    identities();retries();errors();deadlines();dns_failures();invalid();
    check(scenarios!=0,"selector must execute a real scenario");
    printf("DHCP_DNS_LOOKUP_NATIVE_OK scenarios=%u checks=%u transport=modeled_only\n",scenarios,checks);return 0;
}
