/* Controlled Ring3 fixture: real UDP/TCP plus separately executed /bin/ss.
 * Numeric private peers below are QEMU fixture identities, never public access.
 * Parent socket policies remain inherited; the ss launch passes stdio handles
 * only. This proves no inherited socket handle, not absence of open authority. */
#include "../../sdk/net/diagnostic/diagnostic.h"
#include "../../sdk/net/config/config.h"
#include "../../sdk/net/net.h"
#ifndef EL_NET_HTTP_TCP_PORT_FIRST
#error trusted_tcp_port_profile_must_define_EL_NET_HTTP_TCP_PORT_FIRST
#endif
#if EL_NET_HTTP_TCP_PORT_FIRST < 1 || EL_NET_HTTP_TCP_PORT_FIRST > 65535
#error trusted_tcp_port_profile_first_is_out_of_range
#endif
static el_u64 fixture_output,fixture_error,fixture_deadline;
static el_i64 fixture_udp=-1,fixture_tcp=-1;
static char fixture_line[256];
static unsigned fixture_used;
static int fixture_failed;
static int append(const char *text){
    if(fixture_failed)return 0;
    while(*text){if(fixture_used==sizeof(fixture_line)){fixture_failed=1;return 0;}fixture_line[fixture_used++]=*text++;}
    return 1;
}
static int number(el_u64 n){
    char reversed[24],text[24];unsigned size=0,at=0;
    do{reversed[size++]=(char)('0'+n%10);n/=10;}while(n);
    while(size)text[at++]=reversed[--size];text[at]=0;return append(text);
}
static int flush(void){
    if(fixture_failed||!fixture_used||fixture_line[fixture_used-1]!='\n'){fixture_failed=1;return 0;}
    if(el_write(fixture_output,fixture_line,fixture_used)!=(el_i64)fixture_used){fixture_failed=1;return 0;}
    fixture_used=0;return 1;
}
static int marker(const char *name){return append("NET_SS_FIXTURE_")&&append(name)&&append("\n")&&flush();}
static int prefix(const char *text,const char *key){while(*key)if(*text++!=*key++)return 0;return 1;}
static el_u64 descriptor(const char *text){
    el_u64 n=0;if(!*text)return 0;
    while(*text){unsigned digit=(unsigned)(*text++-'0');if(digit>9||n>(~(el_u64)0-digit)/10)return 0;n=n*10+digit;}return n;
}
static el_string setting(char *text,const char *key,el_u64 n){
    unsigned at=0,size=0;char reversed[24];while(*key)text[at++]=*key++;
    do{reversed[size++]=(char)('0'+n%10);n/=10;}while(n);
    while(size)text[at++]=reversed[--size];text[at]=0;return (el_string){text,at};
}
static int pause(void){
    if(el_ticks()>=fixture_deadline)return 0;
    el_yield();
    return el_ticks()<fixture_deadline;
}
static void cleanup(void){
    if(fixture_tcp>0){el_close((el_u64)fixture_tcp);fixture_tcp=-1;}
    if(fixture_udp>0){el_close((el_u64)fixture_udp);fixture_udp=-1;}
}
static int fail(unsigned code){
    cleanup();
    if(!fixture_failed){append("NET_SS_FIXTURE_ERROR code=");number(code);append(" tick=");number(el_ticks());append("\n");flush();}
    return fixture_failed?23:(int)code;
}
static int snapshot_count(int mode,unsigned expected){
    el_net_diagnostic view;el_i64 result=el_net_diagnostic_read(&view);
    if(mode==1)return result==-13;
    if(result||el_net_diagnostic_word(view.bytes,16)!=expected)return 0;
    if(!expected)return 1;
    if(expected!=2)return 0;
    unsigned seen=0;
    for(unsigned i=0;i<2;i++){
        const unsigned char *p=view.bytes+64+40*i;
        el_u64 protocol=el_net_diagnostic_word(p,0),state=el_net_diagnostic_word(p,8);
        const unsigned char local[]={10,0,2,15},peer[]={10,0,2,protocol==1?3:100};
        if(el_net_diagnostic_word(p,16)!=1||el_memcmp(p+24,local,4)||el_memcmp(p+28,peer,4))return 0;
        if(protocol==1&&state==1&&el_net_diagnostic_port(p,32)==53000&&el_net_diagnostic_port(p,34)==53){if(seen&1)return 0;seen|=1;}
        else if(protocol==2&&state==5&&el_net_diagnostic_port(p,32)==EL_NET_HTTP_TCP_PORT_FIRST&&el_net_diagnostic_port(p,34)==80){if(seen&2)return 0;seen|=2;}
        else return 0;
    }
    return seen==3;
}
static int roundtrip_udp(void){
    unsigned char packet[512];el_u64 size=0,address=0;
    if(el_net_dns_query("www.baidu.com",0x5353,packet,sizeof(packet),&size)!=EL_NET_OK||size!=31)return 0;
    fixture_udp=el_udp_open(53000,0x0a000203,53,EL_READ|EL_WRITE,1);if(fixture_udp<=0)return 0;
    for(;;){if(el_ticks()>=fixture_deadline)return 0;el_i64 sent=el_udp_send((el_u64)fixture_udp,packet,size,0);if(sent==(el_i64)size)break;if(sent!=-EL_AGAIN||!pause())return 0;}
    for(;;){if(el_ticks()>=fixture_deadline)return 0;el_i64 received=el_udp_receive((el_u64)fixture_udp,packet,sizeof(packet),0);
        if(received>0)return received==47&&el_net_dns_answer("www.baidu.com",0x5353,packet,(el_u64)received,&address)==EL_NET_OK&&address==0x0a000250;
        if(received!=-EL_AGAIN||!pause())return 0;
    }
}
static int roundtrip_tcp(void){
    static const char request[]="GET /ss HTTP/1.0\r\nHost: www.baidu.com\r\n\r\n";
    fixture_tcp=el_tcp_connect(EL_NET_HTTP_TCP_PORT_FIRST,0x0a000264,80,EL_READ|EL_WRITE,1);
    if(fixture_tcp<=0)return 0;
    el_u64 sent=0;
    while(sent<sizeof(request)-1){if(el_ticks()>=fixture_deadline)return 0;el_i64 n=el_tcp_send((el_u64)fixture_tcp,request+sent,sizeof(request)-1-sent,0);
        if(n>0){if((el_u64)n>sizeof(request)-1-sent)return 0;sent+=(el_u64)n;}
        else if(n!=-EL_AGAIN||!pause())return 0;
    }
    for(;;){if(el_ticks()>=fixture_deadline)return 0;unsigned char bytes[2];el_i64 n=el_tcp_receive((el_u64)fixture_tcp,bytes,sizeof(bytes),0);
        if(n>0)return n==1&&bytes[0]=='X';
        if(n!=-EL_AGAIN||!pause())return 0;
    }
}
static int child_call_error(const char *phase,const char *call,el_i64 result){
    append("NET_SS_FIXTURE_CHILD_CALL_ERROR phase=");append(phase);append(" call=");append(call);append(" result=");
    if(result<0){append("-");number(0-(el_u64)result);}else number((el_u64)result);
    append("\n");flush();return 0;
}
static int child_ss(const char *phase,el_i64 expected){
    if(!append("NET_SS_FIXTURE_")||!append(phase)||!append("_BEGIN parent=")||!number(el_getpid())||!append("\n")||!flush())return 0;
    char output_env[48],error_env[48];
    el_string args[]={{"/bin/ss",7},{"-tun",4}};
    el_string env[]={setting(output_env,"ELARA_STDOUT=",fixture_output),setting(error_env,"ELARA_STDERR=",fixture_error)};
    el_u64 handles[]={fixture_output,fixture_error};
    el_launch request={{"/bin/ss",7},args,2,env,2,handles,fixture_output==fixture_error?1:2};
    el_i64 child;
    for(;;){
        if(el_ticks()>=fixture_deadline)return child_call_error(phase,"spawn-deadline",-EL_AGAIN);
        child=el_spawn(&request);if(child!=-EL_AGAIN)break;
        if(!pause())return child_call_error(phase,"spawn-deadline",child);
    }
    if(child<=0)return child_call_error(phase,"spawn",child);
    /* Exit::Code(n) is the unshifted u32 value; faults/signals are high tags. */
    el_i64 status=el_wait((el_u64)child);
    if(status<0)return child_call_error(phase,"wait",status);
    if(!append("NET_SS_FIXTURE_")||!append(phase)||!append("_END child=")||!number((el_u64)child)||!append(" status=")||!number((el_u64)status)||!append("\n")||!flush())return 0;
    return status==expected;
}
int el_main(el_u64 argc,char **argv,char **env){
    fixture_used=0;fixture_failed=0;fixture_output=fixture_error=0;fixture_udp=fixture_tcp=-1;
    if(argc!=2||!argv||!argv[1])return 200;
    int mode=el_equal(argv[1],"allow")?0:el_equal(argv[1],"query-only")?1:el_equal(argv[1],"diag-only")?2:-1;
    if(mode<0)return 201;
    unsigned outputs=0,errors=0;
    for(;env&&*env;env++){
        if(prefix(*env,"ELARA_STDOUT=")){if(outputs++)return 202;fixture_output=descriptor(*env+13);}
        else if(prefix(*env,"ELARA_STDERR=")){if(errors++)return 202;fixture_error=descriptor(*env+13);}
    }
    if(outputs!=1||!fixture_output||(errors&&!fixture_error))return 202;
    if(!fixture_error)fixture_error=fixture_output;
    el_u64 anchor=el_ticks();if(anchor>~(el_u64)0-1200)return 203;fixture_deadline=anchor+1200;
    if(!append("NET_SS_FIXTURE_BEGIN mode=")||!append(argv[1])||!append("\n")||!flush())return fail(204);
    if(!snapshot_count(mode,0))return fail(205);
    if(mode==2){
        el_i64 udp=el_udp_open(53000,0x0a000203,53,EL_READ|EL_WRITE,1);
        if(udp>0)fixture_udp=udp;
        el_i64 tcp=el_tcp_connect(EL_NET_HTTP_TCP_PORT_FIRST,0x0a000264,80,EL_READ|EL_WRITE,1);
        if(tcp>0)fixture_tcp=tcp;
        if(udp!=-13||tcp!=-13)return fail(206);
        if(!marker("OPEN_DENIED udp=13 tcp=13"))return fail(207);
    }
    el_net_config query;el_i64 query_status=el_net_config_read(&query);
    if(query_status!=(mode==1?0:-13))return fail(208);
    if(!marker(mode==1?"QUERY_ALLOW":"QUERY_DENIED"))return fail(209);
    if(mode!=2){
        if(!roundtrip_udp())return fail(210);
        if(!marker("UDP_ROUNDTRIP_OK"))return fail(211);
        if(!roundtrip_tcp())return fail(212);
        if(!marker("TCP_ROUNDTRIP_OK"))return fail(213);
    }
    if(!snapshot_count(mode,mode==2?0:2))return fail(214);
    if(!child_ss("LIVE",mode==1?1:0))return fail(215);
    /* close retires local descriptions; no peer FIN acknowledgement is claimed. */
    if(fixture_tcp>0){if(el_close((el_u64)fixture_tcp))return fail(216);fixture_tcp=-1;}
    if(fixture_udp>0){if(el_close((el_u64)fixture_udp))return fail(217);fixture_udp=-1;}
    if(!marker("SOCKETS_CLOSED")||!snapshot_count(mode,0))return fail(218);
    if(!child_ss("CLOSED",mode==1?1:0))return fail(219);
    if(!append("NET_SS_FIXTURE_DONE mode=")||!append(argv[1])||!append("\n")||!flush())return fail(220);
    return 0;
}
