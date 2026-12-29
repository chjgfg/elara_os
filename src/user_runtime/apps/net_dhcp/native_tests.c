/* Actual SDK and command with modeled syscalls; never wire evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static el_dhcp_status fixture;
static el_manual_status manual_fixture;
static el_manual_config manual_input;
static unsigned manual_calls,manual_action;
static unsigned calls,checks,sleeps,polls,flow,never_bound,short_output,write_calls,fail_after,control_tick_change;
static unsigned actions[128];
static el_u64 ticks,deadline_limit,after_control;
static el_i64 syscall_result=256,sleep_result;
static char captured[8192];static unsigned captured_size;
static void check(int yes,const char *why){checks++;if(!yes){fprintf(stderr,"NET_DHCP_NATIVE_FAIL %s\n",why);exit(1);}}
static void set_word(unsigned char *b,unsigned at,el_u64 v){for(unsigned i=0;i<8;i++)b[at+i]=(unsigned char)(v>>(8*i));}
static void base(void){memset(&fixture,0,sizeof(fixture));set_word(fixture.bytes,0,1);set_word(fixture.bytes,8,256);set_word(fixture.bytes,16,3);set_word(fixture.bytes,24,9876);}
static void active(unsigned phase){base();set_word(fixture.bytes,32,1);set_word(fixture.bytes,40,phase);set_word(fixture.bytes,48,42);set_word(fixture.bytes,56,1);set_word(fixture.bytes,64,10000);}
static void lease_at(unsigned at){unsigned char *p=fixture.bytes+at;set_word(p,0,1);const unsigned char ip[]={10,0,0,42},router[]={10,0,0,1},dns[]={10,0,0,53};memcpy(p+8,ip,4);p[12]=24;p[13]=3;memcpy(p+16,router,4);memcpy(p+20,dns,4);memcpy(p+28,router,4);set_word(p,32,100);set_word(p,40,20100);set_word(p,48,35100);set_word(p,56,40100);}
static void reset(void){base();manual_calls=manual_action=0;memset(&manual_fixture,0,sizeof(manual_fixture));memset(&manual_input,0,sizeof(manual_input));calls=sleeps=polls=flow=never_bound=short_output=write_calls=fail_after=control_tick_change=0;ticks=0;deadline_limit=after_control=0;syscall_result=256;sleep_result=0;captured_size=0;captured[0]=0;}
static el_i64 mock_call(el_u64 n,el_u64 op,el_u64 ptr,el_u64 size){
    if(n==1||n==23){
        check(n==1,"one raw write per complete record");
        check(op==11||op==12,"only original inherited output handles");
        const char *bytes=(const char *)ptr;
        check(size&&size<=256&&bytes[size-1]=='\n'&&!memchr(bytes,'\n',(size_t)size-1),"one bounded complete line per write");
        write_calls++;
        if(short_output&&write_calls>fail_after){if(short_output==1)return (el_i64)size-1;if(short_output==2)return -EL_AGAIN;if(short_output==3)return 0;if(short_output==4)return -EL_INTR;return -5;}
        check(size<sizeof(captured)-captured_size,"bounded output");memcpy(captured+captured_size,bytes,(size_t)size);captured_size+=(unsigned)size;captured[captured_size]=0;return(el_i64)size;
    }
    if(n==4){check(!op&&!ptr&&!size,"only original tick query");return (el_i64)ticks;}
    if(n==26){check(!ptr&&!size&&op>ticks,"sleep uses a future absolute deadline");check(!deadline_limit||op<=deadline_limit,"absolute deadline remains bounded");sleeps++;if(sleep_result<0)return sleep_result;ticks=op;return 0;}
    if(n==49&&op==15){
        check(size==64,"fixed manual request size");const el_u64 *r=(const el_u64 *)ptr;
        check(r[0]==1&&r[1]<=2&&r[3]==256&&!r[6]&&!r[7],"manual dedicated opcode and reserved words");
        check((r[1]==1&&r[4]&&r[5]==160)||(r[1]!=1&&!r[4]&&!r[5]),"manual exact input shape");
        manual_calls++;manual_action=(unsigned)r[1];
        if(r[1]==1)memcpy(&manual_input,(void *)r[4],160);
        if(syscall_result<0)return syscall_result;
        memcpy((void *)r[2],manual_fixture.bytes,256);return syscall_result;
    }
    check(n==49&&op==8&&size==64,"only actual DHCP control syscall is permitted");
    const el_u64 *r=(const el_u64 *)ptr;check(r[0]==1&&r[1]<=3&&r[3]==256,"fixed version action and output size");for(unsigned i=4;i<8;i++)check(!r[i],"reserved request words are zero");
    check(calls<128,"absolute deadline remains bounded");check(!deadline_limit||ticks<deadline_limit,"no configuration attempt after deadline");actions[calls++]=(unsigned)r[1];
    if(control_tick_change){ticks=after_control;control_tick_change=0;}
    if(syscall_result<0)return syscall_result;
    if(flow){
        if(r[1]==EL_DHCP_START)active(1);
        if(r[1]==EL_DHCP_POLL){polls++;if(polls<2){active(1);set_word(fixture.bytes,88,1);}else if(polls==2){active(3);lease_at(176);set_word(fixture.bytes,88,2);}else if(polls==3||never_bound){active(3);lease_at(176);set_word(fixture.bytes,88,3);}else{active(4);lease_at(96);set_word(fixture.bytes,88,5);}}
    }
    memcpy((void *)r[2],fixture.bytes,256);return syscall_result;
}
el_i64 el_write_all(el_u64 fd,const void *p,el_u64 n){return el_write_wait(fd,p,n);}
static int run(unsigned argc,char **argv){char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};captured_size=write_calls=0;captured[0]=0;return el_main(argc,argv,env);}
#include "manual_native_tests.c"
int main(void){
    reset();check(el_dhcp_valid(&fixture),"valid disabled snapshot");
    char *status[]={"netcfg","dhcp","status"},*start[]={"netcfg","dhcp","start"},*stop[]={"netcfg","dhcp","stop"},*poll[]={"netcfg","dhcp","poll"},*acquire[]={"netcfg","dhcp","acquire","100"};
    check(run(3,status)==0&&calls==1&&actions[0]==0&&write_calls==1&&strcmp(captured,"net3 dhcp disabled now_ms=9876\n")==0,"status uses original granted interface and clock");
    reset();active(1);check(run(3,start)==0&&actions[0]==1&&strstr(captured,"selecting")&&!strstr(captured," lease "),"start never claims a lease");
    reset();check(run(3,stop)==0&&actions[0]==2,"stop uses dedicated action");reset();active(3);lease_at(176);check(run(3,poll)==0&&actions[0]==3&&strstr(captured,"candidate 10.0.0.42/24")&&!strstr(captured,"    lease "),"candidate is not installed lease");
    reset();active(4);lease_at(96);check(run(3,status)==0&&strstr(captured,"lease 10.0.0.42/24 server 10.0.0.1 expires_ms=40100")&&strstr(captured,"dns-candidate 10.0.0.53 (NSS unchanged)"),"lease candidate DNS is not an NSS claim");
    reset();flow=1;deadline_limit=100;check(run(4,acquire)==0&&polls==4&&calls==6&&sleeps==5&&actions[0]==0&&actions[1]==1&&strstr(captured,"dhcp bound"),"acquire waits for bound after queued backend and probe states");
    reset();active(4);lease_at(96);check(run(4,acquire)==0&&calls==1&&!sleeps,"existing bound lease needs no restart");
    for(unsigned late=100;late<=101;late++){
        reset();active(4);lease_at(96);deadline_limit=100;control_tick_change=1;after_control=late;
        check(run(4,acquire)==1&&ticks==late&&calls==1&&!sleeps&&strstr(captured,"timed out")&&!strstr(captured,"dhcp bound")&&!strstr(captured,"    lease "),"bound control completion at or beyond deadline is timeout");
    }
    reset();active(4);lease_at(96);deadline_limit=100;control_tick_change=1;after_control=99;
    check(run(4,acquire)==0&&ticks==99&&calls==1&&!sleeps&&strstr(captured,"dhcp bound"),"bound control strictly before deadline still succeeds");
    reset();active(4);lease_at(96);ticks=20;deadline_limit=120;control_tick_change=1;after_control=19;
    check(run(4,acquire)==1&&ticks==19&&calls==1&&!sleeps&&strstr(captured,"clock reversed")&&!strstr(captured,"dhcp bound")&&!strstr(captured,"    lease "),"bound control clock reversal is rejected before success");
    reset();syscall_result=-EL_AGAIN;deadline_limit=100;control_tick_change=1;after_control=100;
    check(run(4,acquire)==1&&calls==1&&!sleeps&&strstr(captured,"timed out"),"budget control crossing deadline never sleeps or retries");
    reset();syscall_result=-EL_INTR;deadline_limit=100;control_tick_change=1;after_control=99;
    check(run(4,acquire)==130&&calls==1&&!sleeps&&!captured_size,"control interrupted before deadline stays interrupted");
    reset();active(10);set_word(fixture.bytes,80,1);check(run(4,acquire)==1&&calls==1&&!sleeps&&strstr(captured,"failed"),"DHCP state failure is terminal");
    reset();flow=never_bound=1;deadline_limit=100;check(run(4,acquire)==1&&ticks==100&&calls==10&&sleeps==10&&strstr(captured,"timed out")&&!strstr(captured,"dhcp bound"),"pending DHCP uses one absolute deadline");
    reset();syscall_result=-EL_AGAIN;deadline_limit=100;check(run(4,acquire)==1&&calls==10&&ticks==100,"budget wait cannot extend deadline");
    reset();flow=1;sleep_result=-EL_INTR;check(run(4,acquire)==130&&calls==1&&sleeps==1,"interrupted sleep does not stop shared DHCP");
    reset();syscall_result=-13;check(run(3,start)==1&&calls==1&&strstr(captured,"DHCP error=13")&&!strstr(captured,"dhcp selecting"),"permission error has no fallback state");
    reset();syscall_result=-EL_INTR;check(run(3,poll)==130,"interrupted control reported");
    reset();syscall_result=255;check(run(3,status)==1,"short snapshot rejected");reset();fixture.bytes[255]=1;check(run(3,status)==1&&!strstr(captured,"net3 dhcp"),"malformed kernel bytes never rendered");
    for(unsigned mode=1;mode<=5;mode++){
        reset();active(4);lease_at(96);short_output=mode;check(run(3,status)==23&&write_calls==1&&!captured_size,"partial AGAIN zero and failed output never retry or continue");
        reset();active(4);lease_at(96);short_output=mode;fail_after=1;check(run(3,status)==23&&write_calls==2&&!strstr(captured,"    lease "),"later record failure stops before another line");
        reset();short_output=mode;syscall_result=-13;check(run(3,start)==23&&write_calls==1,"error record write failure is explicit");
    }
    reset();active(4);lease_at(96);check(run(3,status)==0&&write_calls==3,"next invocation resets terminal output failure");
    set_word(fixture.bytes,24,~(el_u64)0);set_word(fixture.bytes,48,0xffffffffUL);set_word(fixture.bytes,56,8);set_word(fixture.bytes,64,~(el_u64)0);set_word(fixture.bytes,72,4);set_word(fixture.bytes,88,7);check(run(3,status)==0&&write_calls==3&&strstr(captured,"now_ms=18446744073709551615")&&strstr(captured,"next_ms=18446744073709551615"),"maximum validated integers fit complete bounded records");
    reset();short_output=2;char *failed_usage[]={"netcfg","bad"};check(run(2,failed_usage)==23&&write_calls==1&&!calls,"usage record failure is explicit");
    const char *bad[]={"enable","restart","up","set",""};for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){reset();char *argv[]={"netcfg","dhcp",(char *)bad[i]};check(run(3,argv)==2&&!calls,"unknown command never invokes DHCP");}
    const char *bad_timeout[]={"0","30001","-1","1x","18446744073709551616",""};for(unsigned i=0;i<sizeof(bad_timeout)/sizeof(bad_timeout[0]);i++){reset();char *argv[]={"netcfg","dhcp","acquire",(char *)bad_timeout[i]};check(run(4,argv)==2&&!calls&&!sleeps,"invalid deadline has no configuration effect");}
    reset();char *wrong[]={"netcfg","ipv6","start"};check(run(3,wrong)==2&&!calls,"unsupported protocol rejected");char *extra[]={"netcfg","dhcp","start","42"};check(run(4,extra)==2&&!calls,"user cannot override trusted configuration");
    reset();ticks=~(el_u64)0-50;check(run(4,acquire)==1&&!calls&&strstr(captured,"overflow"),"deadline overflow before configuration");
    reset();el_dhcp_status out;check(el_dhcp_control(4,&out)==-EL_INVALID&&!calls,"SDK rejects unknown action");check(el_dhcp_control(0,0)==-EL_INVALID&&!calls,"SDK rejects null output");
    reset();active(1);set_word(fixture.bytes,72,5);set_word(fixture.bytes,88,8);
    check(run(3,status)==0&&calls==1&&strstr(captured,"loss=5")&&strstr(captured,"progress=8"),"physical link-down status is valid and rendered without a lease");
    const unsigned at[]={0,8,16,32,40,48,52,56,72,80,88,96,176,255};const unsigned value[]={2,255,5,2,11,0,1,9,6,4,9,1,1,1};
    for(unsigned i=0;i<sizeof(at)/sizeof(at[0]);i++){reset();active(1);fixture.bytes[at[i]]=(unsigned char)value[i];check(!el_dhcp_valid(&fixture),"malformed state or padding rejected");}
    reset();active(4);check(!el_dhcp_valid(&fixture),"bound requires installed lease");
    const unsigned lease_offsets[]={96,104,108,109,110,128,136,144,152,160,175};const unsigned lease_values[]={2,0,33,8,1,255,0,0,0,1,1};
    for(unsigned i=0;i<sizeof(lease_offsets)/sizeof(lease_offsets[0]);i++){reset();active(4);lease_at(96);fixture.bytes[lease_offsets[i]]=(unsigned char)lease_values[i];if(i==1)memset(fixture.bytes+104,0,4);if(i==5)memset(fixture.bytes+128,255,8);if(i==6)memset(fixture.bytes+136,0,8);if(i==7)memset(fixture.bytes+144,0,8);if(i==8)memset(fixture.bytes+152,0,8);check(!el_dhcp_valid(&fixture),"invalid lease record rejected");}
    manual_tests();
    printf("NET_DHCP_NATIVE_OK checks=%u host_network_operations=0 boundary=modeled_only\n",checks);return 0;
}
