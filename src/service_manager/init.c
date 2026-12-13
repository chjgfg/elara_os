#include "abi.h"
/* A real Ring3 manager command-file entry, also usable with a different argv path. */
static el_u64 output;
static char config[8192],commands[4096];
static el_u64 decimal(const char *p){el_u64 n=0;for(;*p>='0'&&*p<='9';p++)n=n*10+(el_u64)(*p-'0');return n;}
static void print(const char *p){if(el_write_all(output,p,el_strlen(p))<0)el_exit(120);}
static void number(el_u64 n){char b[21];el_u64 i=20;b[i]=0;do{b[--i]=(char)('0'+n%10);n/=10;}while(n);print(b+i);}
static void fail(const char *p){print("SERVICE_INIT_FAIL ");print(p);print("\n");el_exit(121);}
static void epoch(void){
    const char *path="/data/service.epoch";el_i64 fd;
    do{fd=el_open(path,el_strlen(path),EL_READ|EL_WRITE|EL_CREATE);if(fd==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(fd==-EL_AGAIN);
    if(fd<0)fail("epoch open");el_u64 value=0;el_i64 size=el_length((el_u64)fd);
    if(size==8){if(el_read_wait((el_u64)fd,&value,8)!=8)fail("epoch read");}else if(size!=0)fail("epoch length");
    if(value>=0x7ffffffeUL)fail("epoch exhausted");value++;
    if(el_seek((el_u64)fd,0,0)||el_write_wait((el_u64)fd,&value,8)!=8)fail("epoch write");
    el_i64 result;do{result=el_sync((el_u64)fd);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(result==-EL_AGAIN);
    if(result||el_close((el_u64)fd)||sm_call(14,value,0)<0)fail("epoch commit");
    print("SERVICE_BOOT_EPOCH ");number(value);print("\n");
}
static el_i64 load(const char *path,char *bytes,el_u64 cap){
    el_i64 fd=el_open(path,el_strlen(path),EL_READ);if(fd<0)return fd;
    el_i64 size=el_length((el_u64)fd);if(size<0||(el_u64)size>=cap){el_close((el_u64)fd);return -7;}
    el_u64 at=0;while(at<(el_u64)size){el_u64 n=(el_u64)size-at;if(n>256)n=256;el_i64 r=el_read((el_u64)fd,bytes+at,n);if(r<=0){el_close((el_u64)fd);return -5;}at+=(el_u64)r;}
    if(el_close((el_u64)fd)<0)return -5;bytes[at]=0;return (el_i64)at;
}
static void resource(el_u64 out[16]){if(sm_call(9,(el_u64)out,128)<0)fail("resources");}
static void wait_phase(el_u64 index,el_u64 phase){el_u64 deadline=el_ticks()+1500;for(;;){sm_status s;if(sm_query(index,&s)<0)fail("query");if(s.phase==phase)return;if(el_ticks()>=deadline)fail("wait phase timeout");el_sleep_until(el_ticks()+1);}}
#ifdef EL_NET_HTTPS_LIFECYCLE
#include "../user_runtime/sdk/net/dns_config/dns_config.h"
#include "../user_runtime/sdk/net/dns_config/dns_binding.h"
static el_u64 entropy,time_source;
#ifdef EL_NET_AUTHENTICATED_TIME
#include "../user_runtime/sdk/net/nss/selected/selected.h"
static el_u64 time_control;
static unsigned char time_packet[1472],time_scratch[1024];
static el_net_nss_selected_config time_sources;
static el_net_nss_selected_report time_report;
static void time_resource_probe(const char *stage){
    el_u64 state[16];resource(state);
    print("AUTHENTICATED_TIME_RESOURCE stage=");print(stage);print(" free=");number(state[2]);print("\n");
}
static void time_prepare_state(void){
    volatile unsigned char *regions[]={time_packet,time_scratch,
        (volatile unsigned char *)&time_sources,(volatile unsigned char *)&time_report};
    const el_u64 lengths[]={sizeof(time_packet),sizeof(time_scratch),sizeof(time_sources),sizeof(time_report)};
    for(unsigned i=0;i<4;i++)for(el_u64 j=0;j<lengths[i];j++)regions[i][j]=0;
}
#ifdef EL_NET_AUTHENTICATED_TIME_CONTROLS
static void time_read_uninitialized(void){
    if(el_call(52,time_source,(el_u64)time_scratch,160)!=-EL_AGAIN)fail("uninitialized TLS time");
}
static void time_boundary_controls(void){
    time_read_uninitialized();
    if(el_call(53,time_source,(el_u64)time_packet,1024)!=-13)fail("read-only time control");
    if(el_call(53,time_control,0,1024)!=-14)fail("time output page");
    if(el_call(53,time_control,(el_u64)time_packet,1023)!=-EL_INVALID)fail("time request length");
    if(el_call(54,time_control,(el_u64)time_packet,392)!=-13)fail("time missing request");
    time_read_uninitialized();
    print("AUTHENTICATED_TIME_CONTROLS boundary=passed uninitialized=denied readonly=denied output=denied length=denied no_request=denied\n");
}
static void time_response_controls(el_u64 length){
    /* SIG is the first value of this bounded seven-tag wire response. The
     * kernel still parses every byte and must reject the damaged signature. */
    if(length<132||time_packet[12]!=7)fail("time control response shape");
    time_packet[68]^=1;
    if(el_call(54,time_control,(el_u64)time_packet,length)!=-13)fail("time bad signature");
    time_packet[68]^=1;time_read_uninitialized();
    if(el_call(54,time_control,(el_u64)time_packet,length)!=-13)fail("time consumed request replay");
    if(el_call(53,time_control,(el_u64)time_scratch,1024)!=1024)fail("time replacement request");
    if(el_call(54,time_control,(el_u64)time_packet,length)!=-13)fail("time nonce mismatch");
    time_read_uninitialized();
    print("AUTHENTICATED_TIME_CONTROLS response=passed signature=denied replay=denied nonce=denied tls_uninitialized=true\n");
}
#endif
static void network_time(void){
    time_resource_probe("before-dns");
    if(!time_control)fail("time control capability");
#ifdef EL_NET_AUTHENTICATED_TIME_CONTROLS
    time_boundary_controls();unsigned response_controls=0;
#endif
    const el_net_nss_selected_transport config={{0,53000,0,el_ticks()+1500,0,EL_NET_DNS_UDP_ONLY},3,10};
    el_u64 address=0;
    el_net_result resolved=el_net_nss_selected_load_dhcp(&config,&time_sources,time_scratch,sizeof(time_scratch),&time_report);
    if(resolved==EL_NET_OK)resolved=el_net_nss_selected_resolve_dhcp_seeded("time.txryan.com",&time_sources,time_scratch,sizeof(time_scratch),&address,&time_report,entropy);
    if(resolved!=EL_NET_OK){print("AUTHENTICATED_TIME_DNS_FAILED result=");number(resolved);print("\n");fail("time DNS");}
    time_resource_probe("after-dns");
    for(unsigned attempt=0;attempt<3;attempt++){
        el_u64 port=55000+attempt,deadline=el_ticks()+350;
        el_i64 fd=el_udp_open(port,address,2002,EL_READ|EL_WRITE,1);if(fd<0)fail("time UDP grant");
        el_i64 result=el_call(53,time_control,(el_u64)time_packet,1024);if(result!=1024)fail("time begin");
        time_resource_probe("after-begin");
#ifdef EL_NET_AUTHENTICATED_TIME_TIMEOUT
        result=1024; /* Fixture suppresses TX; run the real bounded receive timeout. */
#else
        do{result=el_udp_send((el_u64)fd,time_packet,1024,0);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(result==-EL_AGAIN&&el_ticks()<deadline);
#endif
        if(result!=1024){el_close((el_u64)fd);fail("time UDP send");}
        do{result=el_udp_receive((el_u64)fd,time_packet,sizeof(time_packet),0);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(result==-EL_AGAIN&&el_ticks()<deadline);
        if(result==-EL_AGAIN){
            if(el_close((el_u64)fd))fail("time UDP close");
            print("AUTHENTICATED_TIME_TIMEOUT attempt=");number(attempt+1);print(" local_port=");number(port);print("\n");continue;
        }
        if(result<=0){el_close((el_u64)fd);fail("time UDP receive");}
#ifdef EL_NET_AUTHENTICATED_TIME_CONTROLS
        if(!response_controls){
            time_response_controls((el_u64)result);response_controls=1;
            if(el_close((el_u64)fd))fail("time control UDP close");
            attempt=0;continue;
        }
#endif
        el_i64 installed=el_call(54,time_control,(el_u64)time_packet,(el_u64)result);
        if(el_close((el_u64)fd)||installed)fail("time authenticate");
#ifdef EL_NET_AUTHENTICATED_TIME_CONTROLS
        if(el_call(54,time_control,(el_u64)time_packet,(el_u64)result)!=-13)fail("installed replay");
        if(el_call(52,time_source,(el_u64)time_scratch,160)!=160)fail("installed replay altered trust");
        print("AUTHENTICATED_TIME_CONTROLS installed_replay=denied trust=retained\n");
#endif
        time_resource_probe("after-install");
        print("AUTHENTICATED_TIME_RING3_OK response_bytes=");number((el_u64)result);print(" rtc_approval=false\n");return;
    }
#ifdef EL_NET_AUTHENTICATED_TIME_TIMEOUT
    if(el_call(52,time_source,(el_u64)time_scratch,160)!=-EL_AGAIN)fail("timeout installed TLS time");
    print("AUTHENTICATED_TIME_TIMEOUT_CONTROL attempts=3 sockets=closed tls=uninitialized\n");return;
#else
    fail("time UDP timeout");
#endif
}
static void network_time_unavailable(void){
    for(unsigned i=0;i<1024;i++)time_packet[i]=0xa5;
    if(el_call(53,time_control,(el_u64)time_packet,1024)!=-13)fail("unapproved entropy time request");
    for(unsigned i=0;i<1024;i++)if(time_packet[i]!=0xa5)fail("partial time request");
    if(el_call(52,time_source,(el_u64)time_scratch,160)!=-EL_AGAIN)fail("entropy failure installed TLS time");
    print("AUTHENTICATED_TIME_ENTROPY_DENIED request=unchanged tls=uninitialized\n");
}
static void network_time_expired(void){
    el_sleep_until(el_ticks()+5);
    if(el_call(52,time_source,(el_u64)time_scratch,160)!=-EL_STALE)fail("expired authenticated TLS time");
    print("AUTHENTICATED_TIME_EXPIRED tls=denied errno=116\n");
}
static void network_time_tls_denied(void){
    if(!entropy||!time_source)fail("TLS denial handles");
    char settings[4][64];
    const char *keys[]={"ELARA_STDOUT=","ELARA_STDERR=","ELARA_ENTROPY=","ELARA_TLS_TIME="};
    el_u64 values[]={output,output,entropy,time_source};
    for(unsigned i=0;i<4;i++){
        el_u64 at=0;while(keys[i][at]){settings[i][at]=keys[i][at];at++;}
        char digits[21];unsigned n=0;el_u64 value=values[i];
        do{digits[n++]=(char)('0'+value%10);value/=10;}while(value);
        while(n)settings[i][at++]=digits[--n];settings[i][at]=0;
    }
    el_string environment[4];for(unsigned i=0;i<4;i++)environment[i]=(el_string){settings[i],el_strlen(settings[i])};
    el_string args[]={{"/lib/net-https",14},{"www.baidu.com",13},{"/robots.txt",11},
        {"167772674",9},{0,0},{"0",1}};
    /* A current bounded deadline reaches the real time authorization gate. */
    char deadline[21];el_u64 value=el_ticks()+3000;unsigned length=0;
    do{deadline[length++]=(char)('0'+value%10);value/=10;}while(value);
    for(unsigned i=0;i<length/2;i++){char c=deadline[i];deadline[i]=deadline[length-1-i];deadline[length-1-i]=c;}
    args[4]=(el_string){deadline,length};
    el_u64 handles[]={output,entropy,time_source};
    el_launch launch={{"/lib/net-https",14},args,6,environment,4,handles,3};
    el_i64 pid=el_spawn(&launch);if(pid<0)fail("time denial helper spawn");
    el_i64 status;do{status=el_wait((el_u64)pid);if(status==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(status==-EL_AGAIN);
    if(status!=1)fail("time denial helper result");
    print("AUTHENTICATED_TIME_TLS_DENIED helper_status=1 before_tcp=true\n");
}
#endif
static el_dns_identity network_original;
static el_u64 network_binding,network_tcp;
/* These retained controller objects have lazy anonymous backing. Establish
 * their own physical ownership before comparing child/service resources. */
static void network_prepare_state(void){
    volatile unsigned char *bytes=(volatile unsigned char *)&network_original;
    for(unsigned i=0;i<sizeof(network_original);i++)bytes[i]=0;
    *(volatile el_u64 *)&network_binding=0;
    *(volatile el_u64 *)&network_tcp=0;
#ifdef EL_NET_AUTHENTICATED_TIME
    time_prepare_state();
#endif
}
static void network_unavailable(int denied){
    el_dns_config snapshot;el_i64 result=el_dns_config_query(1,0,&snapshot);
    if(denied){if(result!=-13)fail("query must be denied");print("HTTPS_LIFECYCLE_QUERY_DENIED errno=13\n");}
    else{if(result||el_dns_config_word(snapshot.bytes,56)==EL_DNS_READY)fail("DHCP must be unavailable");print("HTTPS_LIFECYCLE_DHCP_UNAVAILABLE no_fallback=true\n");}
}
static void network_ready(void){
    el_u64 deadline=el_ticks()+3000;el_dns_config snapshot;
    for(;;){
        el_i64 result=el_dns_config_query(1,0,&snapshot);
        if(result<0)fail("network query authority");
        if(el_dns_config_word(snapshot.bytes,56)==EL_DNS_READY)break;
        if(el_ticks()>=deadline)fail("DHCP applied DNS timeout");
        el_sleep_until(el_ticks()+1);
    }
    print("HTTPS_LIFECYCLE_READY publisher=");number(el_dns_config_word(snapshot.bytes,24));
    print(" instance=");number(el_dns_config_word(snapshot.bytes,32));
    print(" interface_generation=");number(el_dns_config_word(snapshot.bytes,40));
    print(" publication_generation=");number(el_dns_config_word(snapshot.bytes,48));
    print(" address=");for(unsigned i=0;i<4;i++){if(i)print(".");number(snapshot.bytes[88+i]);}
    print(" dns=");for(unsigned i=0;i<4;i++){if(i)print(".");number(snapshot.bytes[80+i]);}print("\n");
}
static void setting(char out[64],const char *name,el_u64 value){
    el_u64 at=0;while(*name)out[at++]=*name++;char digits[21];unsigned n=0;
    do{digits[n++]=(char)('0'+value%10);value/=10;}while(value);
    while(n)out[at++]=digits[--n];out[at]=0;
}
static void network_transfer(const char *text){
    el_u64 deadline=el_ticks()+1000,used=0,size=el_strlen(text);unsigned char received[32];
    while(used<size){el_i64 n=el_tcp_send(network_tcp,text+used,size-used,0);if(n>0&&(el_u64)n<=size-used)used+=(el_u64)n;else if(n!=-EL_AGAIN||el_ticks()>=deadline||el_sleep_until(el_ticks()+1))fail("old TCP send");}
    used=0;while(used<size){el_i64 n=el_tcp_receive(network_tcp,received,sizeof(received),0);if(n>0&&(el_u64)n<=size-used){if(el_memcmp(received,text+used,(el_u64)n))fail("old TCP bytes");used+=(el_u64)n;}else if(n!=-EL_AGAIN||el_ticks()>=deadline||el_sleep_until(el_ticks()+1))fail("old TCP receive");}
}
static void network_watch(void){
    el_dns_config snapshot;
    if(network_binding||el_dns_config_query(1,0,&snapshot)||!el_dns_config_identity(&snapshot,&network_original))fail("network watch snapshot");
    el_dns_binding_request request={network_original,0,53001,EL_READ|EL_WRITE,1};
    el_i64 handle=el_dns_binding_open(&request);if(handle<=0)fail("network watch binding");network_binding=(el_u64)handle;
    handle=el_tcp_connect(54015,0x0a000250,80,EL_READ|EL_WRITE,1);if(handle<=0)fail("network watch TCP");network_tcp=(el_u64)handle;
    network_transfer("tcp-before-lease-change");
    print("HTTPS_DHCP_WATCH generation=");number(network_original.words[3]);
    print(" obtained=");number(el_dns_config_word(snapshot.bytes,96));print(" renew=");number(el_dns_config_word(snapshot.bytes,104));
    print(" rebind=");number(el_dns_config_word(snapshot.bytes,112));print(" expires=");number(el_dns_config_word(snapshot.bytes,120));print("\n");
}
static void network_change(void){
    if(!network_binding)fail("network watch required");
    el_u64 deadline=el_ticks()+9000;unsigned lost=0;
    for(;;){
        el_dns_config snapshot;el_dns_identity current;
        if(el_dns_config_query(1,0,&snapshot))fail("network change query");
        el_u64 state=el_dns_config_word(snapshot.bytes,56);
        if(state!=EL_DNS_READY&&!lost){
            print("HTTPS_DHCP_WITHDRAWN state=");number(state);print(" detail=");number(el_dns_config_word(snapshot.bytes,64));print("\n");lost=1;
        }
        if(state==EL_DNS_READY&&el_dns_config_identity(&snapshot,&current)&&current.words[3]!=network_original.words[3]){
            el_dns_config stale;el_dns_binding_snapshot binding;
            if(el_dns_config_query(1,&network_original,&stale)||el_dns_config_word(stale.bytes,56)!=EL_DNS_STALE)fail("old DNS identity");
            if(el_dns_binding_status_query(network_binding,&binding)||el_dns_binding_word(binding.bytes,56)==EL_DNS_BINDING_READY||el_dns_binding_word(binding.bytes,72)!=EL_DNS_BINDING_CLOSED)fail("old DNS binding retirement");
            if(el_udp_send(network_binding,"stale-must-not-send",19,0)!=-EL_STALE||el_close(network_binding))fail("old DNS send");network_binding=0;
            if(lost){
                unsigned char byte;
                if(el_tcp_send(network_tcp,"stale-must-not-send",19,0)!=-9||el_tcp_receive(network_tcp,&byte,1,0)!=-9||el_tcp_shutdown_write(network_tcp)!=-9||el_tcp_quiescence(network_tcp)!=-9)fail("old TCP retirement");
                print("HTTPS_DHCP_OLD_TCP send=bad-handle receive=bad-handle shutdown=bad-handle quiescence=bad-handle\n");
            }else{
                network_transfer("tcp-after-lease-renewal");
                if(el_tcp_shutdown_write(network_tcp))fail("old TCP shutdown");
                for(;;){unsigned char byte;el_i64 n=el_tcp_receive(network_tcp,&byte,1,0);if(n==0)break;if(n!=-EL_AGAIN||el_ticks()>=deadline||el_sleep_until(el_ticks()+1))fail("old TCP EOF");}
                for(;;){el_i64 n=el_tcp_quiescence(network_tcp);if(n==EL_TCP_FIN_ACKNOWLEDGED)break;if(n!=EL_TCP_PENDING||el_ticks()>=deadline||el_sleep_until(el_ticks()+1))fail("old TCP FIN");}
                print("HTTPS_DHCP_OLD_TCP stable=preserved fin=acknowledged\n");
            }
            if(el_close(network_tcp))fail("old TCP close");network_tcp=0;
            print("HTTPS_DHCP_CHANGED generation=");number(current.words[3]);print(" old_send=stale old_retirement=closed lost=");number(lost);print("\n");network_ready();return;
        }
        if(el_ticks()>=deadline)fail("network change timeout");el_sleep_until(el_ticks()+1);
    }
}
static el_i64 network_shell_start(void){
    if(!entropy||!time_source)fail("TLS handles");
    char settings[4][64];setting(settings[0],"ELARA_STDIN=",output);
    setting(settings[1],"ELARA_STDOUT=",output);
    setting(settings[2],"ELARA_ENTROPY=",entropy);
    setting(settings[3],"ELARA_TLS_TIME=",time_source);
    el_string environment[4];for(unsigned i=0;i<4;i++)environment[i]=(el_string){settings[i],el_strlen(settings[i])};
    el_u64 handles[3]={output,entropy,time_source};el_string args[]={{"shell",5}};
    el_launch launch={{"/bin/shell",10},args,1,environment,4,handles,3};
    el_i64 pid;el_u64 deadline=el_ticks()+3000;
    do{
#ifdef EL_NET_DEFAULT_BOOT
        pid=sm_call(15,(el_u64)&launch,0);
#else
        pid=el_spawn(&launch);
#endif
        if(pid==-EL_AGAIN)el_sleep_until(el_ticks()+1);
    }while(pid==-EL_AGAIN&&el_ticks()<deadline);
    if(pid<0)fail("network shell spawn");
    if(el_setpgid((el_u64)pid,(el_u64)pid)<0||el_tcsetpgrp((el_u64)pid)<0||el_killpg((el_u64)pid,EL_SIGCONT)<0)fail("network shell foreground");
    return pid;
}
static void network_shell(void){
    el_i64 pid=network_shell_start();
    el_i64 result;do{result=el_wait((el_u64)pid);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(result==-EL_AGAIN);
    if(el_tcsetpgrp(el_getpid())<0)fail("init foreground return");
    if(result!=47){print("HTTPS_LIFECYCLE_SHELL_EXIT ");number((el_u64)result);print("\n");fail("network shell exit");}
    print("HTTPS_LIFECYCLE_SHELL_COMPLETE status=47\n");
}
#endif
#ifdef EL_NET_DEFAULT_BOOT
#include "default_boot.h"
#endif
int el_main(el_u64 argc,char **argv,char **env){
    for(;*env;env++){
        if(el_memcmp(*env,"ELARA_STDOUT=",13)==0)output=decimal(*env+13);
#ifdef EL_NET_HTTPS_LIFECYCLE
        if(el_memcmp(*env,"ELARA_ENTROPY=",14)==0)entropy=decimal(*env+14);
        if(el_memcmp(*env,"ELARA_TLS_TIME=",15)==0)time_source=decimal(*env+15);
#ifdef EL_NET_AUTHENTICATED_TIME
        if(el_memcmp(*env,"ELARA_TIME_CONTROL=",19)==0)time_control=decimal(*env+19);
#endif
#endif
    }
    if(!output)return 122;
#ifdef EL_NET_HTTPS_LIFECYCLE
    if(el_setpgid(0,0)<0||el_tcsetpgrp(el_getpid())<0)fail("init foreground group");
#endif
    epoch();
    el_i64 n=load("/etc/services",config,sizeof(config));if(n<=0||sm_call(0,(el_u64)config,(el_u64)n)<0)fail("configure");
    n=load(argc>1?argv[1]:"/etc/init.commands",commands,sizeof(commands));if(n<=0)fail("command file");
#ifdef EL_NET_HTTPS_LIFECYCLE
    network_prepare_state();
#ifdef EL_NET_DEFAULT_BOOT
    el_memset(&boot_time,0,sizeof(boot_time));
#endif
#endif
    el_u64 baseline[16];resource(baseline);
    print("SERVICE_INIT_RING3_RUNNING\n");
    char *cursor=commands;
    while(*cursor){
        char *line=cursor;while(*cursor&&*cursor!='\n')cursor++;if(*cursor)*cursor++=0;
        if(!*line||*line=='#')continue;
        char *args[4]={0};el_u64 count=0;char *p=line;
        while(*p){if(count==4)fail("arguments");args[count++]=p;while(*p&&*p!=' ')p++;if(*p)*p++=0;}
        const char *verb=args[0];el_i64 index=0;
        print("SERVICE_COMMAND ");print(verb);if(count>1){print(" ");print(args[1]);}print("\n");
        if(count>1&&!el_equal(verb,"sleep")&&!el_equal(verb,"mark")&&!el_equal(verb,"reload")){index=sm_index(args[1]);if(index<0)fail("service name");}
        if(el_equal(verb,"start")||el_equal(verb,"stop")||el_equal(verb,"restart")){
            el_u64 op=el_equal(verb,"start")?1:(el_equal(verb,"stop")?2:3);if(count!=2)fail(verb);el_i64 result=sm_call(op,(el_u64)index,0);if(result<0){print("SERVICE_OPERATION_ERRNO ");number((el_u64)-result);print("\n");fail(verb);}
        }else if(el_equal(verb,"start-all")||el_equal(verb,"stop-all")){
            if(sm_call(el_equal(verb,"start-all")?6:5,0,0)<0)fail(verb);
        }else if(el_equal(verb,"wait")){
            if(count!=3)fail("wait arguments");wait_phase((el_u64)index,decimal(args[2]));
        }else if(el_equal(verb,"status")){
            sm_status s;if(count!=2||sm_query((el_u64)index,&s)<0)fail("status");print("SERVICE_STATUS ");print(args[1]);
            print(" phase=");number(s.phase);print(" generation=");number(s.generation);print(" pid=");number(s.pid);print(" task=");number(s.task);
            print(" restarts=");number(s.restarts);print(" deadline=");number(s.deadline);print(" exit=");number(s.exit);print(" failure=");number(s.failure);
            print(" owner=");number(s.owner);print(" cause=");number(s.cause);print("\n");
            print("SERVICE_TASK_ID runtime=");number(s.runtime);print(" slot=");number(s.task);print(" generation=");number(s.task_generation);print("\n");
        }else if(el_equal(verb,"fault")){
            sm_status s;if(count!=2||sm_query((el_u64)index,&s)<0||el_kill(s.pid,EL_SIGKILL)<0)fail("fault");
        }else if(el_equal(verb,"sleep")){if(count!=2)fail("sleep");el_sleep_until(el_ticks()+decimal(args[1]));
        }else if(el_equal(verb,"mark")){if(count!=2)fail("mark");print(args[1]);print("\n");
        }else if(el_equal(verb,"resources")){
            el_u64 current[16];resource(current);
            for(el_u64 i=0;i<10;i++)if(current[i]!=baseline[i]){print("SERVICE_RESOURCE_MISMATCH index=");number(i);print(" before=");number(baseline[i]);print(" after=");number(current[i]);print("\n");fail("resource ownership differs");}
            if(current[12]!=baseline[12])fail("I/O ownership differs");
            print("SERVICE_RESOURCES_BALANCED\n");
        }else if(el_equal(verb,"assert-restarted")){
            sm_status s;if(count!=2||sm_query((el_u64)index,&s)<0||(s.generation&0xffffffffUL)!=3||s.restarts!=2)fail("restart identity");print("SERVICE_RESTART_IDENTITY_OK\n");
        }else if(el_equal(verb,"assert-forced")){
            sm_status s;if(count!=2||sm_query((el_u64)index,&s)<0||!s.forced||s.exit!=0x300000009UL)fail("force proof");print("SERVICE_FORCED_EXIT_OK\n");
        }else if(el_equal(verb,"assert-storm")){
            sm_status s;if(count!=2||sm_query((el_u64)index,&s)<0||s.failure!=3||s.restarts!=3)fail("storm bound");print("SERVICE_STORM_SUPPRESSED\n");
        }else if(el_equal(verb,"assert-failed")){
            sm_status s;if(count!=2||sm_query((el_u64)index,&s)<0||!s.failure)fail("failure reason");print("SERVICE_FAILURE_EXPLAINED\n");

#ifdef EL_NET_HTTPS_LIFECYCLE

#ifdef EL_NET_DEFAULT_BOOT
        }else if(el_equal(verb,"network-console")){if(count!=1)fail(verb);network_console();
#endif
        }else if(el_equal(verb,"network-ready")){if(count!=1)fail(verb);network_ready();
        }else if(el_equal(verb,"network-watch")){if(count!=1)fail(verb);network_watch();
        }else if(el_equal(verb,"network-change")){if(count!=1)fail(verb);network_change();
        }else if(el_equal(verb,"network-shell")){if(count!=1)fail(verb);network_shell();
#ifdef EL_NET_AUTHENTICATED_TIME
        }else if(el_equal(verb,"network-time")){if(count!=1)fail(verb);network_time();
        }else if(el_equal(verb,"network-time-unavailable")){if(count!=1)fail(verb);network_time_unavailable();
        }else if(el_equal(verb,"network-time-expired")){if(count!=1)fail(verb);network_time_expired();
        }else if(el_equal(verb,"network-time-tls-denied")){if(count!=1)fail(verb);network_time_tls_denied();
#endif
        }else if(el_equal(verb,"network-query-denied")){if(count!=1)fail(verb);network_unavailable(1);
        }else if(el_equal(verb,"network-unavailable")){if(count!=1)fail(verb);network_unavailable(0);
#endif
        }else if(el_equal(verb,"quit")){
            el_u64 state[16];resource(state);if(!state[9])fail("quit while owned");print("SERVICE_INIT_COMPLETE\n");return 84;
        }else fail("unknown command");
    }fail("missing quit");return 123;
}
