/* Real SDK/parser/command functions with a native syscall boundary only.
 * Fixture values are for rendering tests, never guest or wire evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static el_net_config fixture;
static unsigned status_index;
static unsigned query_calls,checks;
static el_i64 syscall_result=1024;
static unsigned short_output,write_calls,fail_after;
static char captured[8192];static unsigned captured_size;
static void check(int yes,const char *why){checks++;if(!yes){fprintf(stderr,"NET_CONFIG_NATIVE_FAIL %s\n",why);exit(1);}}
static void set_word(unsigned char *p,unsigned at,el_u64 value){for(unsigned i=0;i<8;i++)p[at+i]=(unsigned char)(value>>(8*i));}
static void reset_fixture(void){
    memset(&fixture,0,sizeof(fixture));unsigned char *b=fixture.bytes,*p=b+32,*route=b+416;
    set_word(b,0,1);set_word(b,8,1);set_word(b,16,1);set_word(b,24,1024);
    set_word(p,0,3);set_word(p,8,2);set_word(p,16,1);set_word(p,24,1400);
    const unsigned char mac[]={2,3,4,5,6,7},ip[]={10,7,9,131},six[]={0xfd,1,0,0,0,0,0,0,0,0,0,0,0,0,0x12,0x34},gateway6[]={0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    memcpy(p+32,mac,6);memcpy(p+40,ip,4);p[44]=23;p[45]=1;memcpy(p+48,six,16);p[64]=64;p[65]=2;p[66]=1;memcpy(p+72,gateway6,16);
    set_word(route,0,3);route[13]=1;route[14]=57;const unsigned char gateway4[]={10,7,8,1};memcpy(route+16,gateway4,4);
    syscall_result=1024;short_output=fail_after=0;
}
static el_i64 mock_call(el_u64 n,el_u64 op,el_u64 ptr,el_u64 size){
    if(n==1||n==23){
        check(n==1,"one raw write per complete record");
        check(op==11||op==12,"only inherited original output handles");
        const char *bytes=(const char *)ptr;
        check(size&&size<=256&&bytes[size-1]=='\n'&&!memchr(bytes,'\n',(size_t)size-1),"one bounded complete line per write");
        write_calls++;
        if(short_output&&write_calls>fail_after){if(short_output==1)return (el_i64)size-1;if(short_output==2)return -EL_AGAIN;if(short_output==3)return 0;if(short_output==4)return -EL_INTR;return -5;}
        check(size<sizeof(captured)-captured_size,"bounded rendered output");
        memcpy(captured+captured_size,bytes,(size_t)size);captured_size+=(unsigned)size;captured[captured_size]=0;return (el_i64)size;
    }
    if(status_index){
        check(n==49&&op==16&&size==64,"only IPv6 status syscall is permitted");
        const el_u64 *r=(const el_u64 *)ptr;
        check(r[0]==1&&r[1]&&r[2]==1024&&r[3]==status_index&&!r[4]&&!r[5]&&!r[6]&&!r[7],"exact status request");
        query_calls++;
        if(syscall_result>=0)memcpy((void *)r[1],fixture.bytes,sizeof(fixture));
        return syscall_result;
    }
    check(n==49&&op==7&&size==64,"only actual query syscall is permitted");
    const el_u64 *request=(const el_u64 *)ptr;check(request[0]==1&&request[2]==1024,"version and exact fixed snapshot size");
    for(unsigned i=3;i<8;i++)check(request[i]==0,"reserved request words remain zero");query_calls++;
    if(syscall_result>=0)memcpy((void *)request[1],fixture.bytes,sizeof(fixture));return syscall_result;
}
el_i64 el_write_all(el_u64 fd,const void *bytes,el_u64 size){return el_write_wait(fd,bytes,size);}
static int run(unsigned argc,char **argv){char *env[]={"X","ELARA_STDOUT=11","ELARA_STDERR=12",0};captured_size=query_calls=write_calls=0;captured[0]=0;return el_main(argc,argv,env);}
static void status_tests(void){
    char *args[]={"ip","-6","status","net4","show"};
    status_index=4;checks=0;reset_fixture();
    unsigned char *b=fixture.bytes,*s=b+96,*a=b+160,*n=b+416;
    memset(b,0,1024);set_word(b,0,1);set_word(b,8,1024);set_word(b,16,4);set_word(b,24,100);
    b[32]=b[33]=b[34]=1;b[35]=5;b[37]=6;b[38]=1;b[39]=2;b[40]=b[41]=1;b[42]=64;set_word(b,48,300);
    s[0]=0xfe;s[1]=0x80;s[15]=1;s[48]=5;s[49]=1;s[50]=s[51]=2;
    a[0]=0xfd;a[15]=17;set_word(a,16,13);set_word(a,32,200);a[48]=5;a[49]=a[50]=1;a[51]=2;
    for(unsigned i=0;i<2;i++){
        unsigned char *r=b+224+32*i;r[0]=0xfe;r[1]=0x80;r[15]=(unsigned char)(2+i);r[24]=1;set_word(r,16,500+i);
    }
    b[288]=0xfd;b[312]=2;b[313]=64;
    memcpy(n,b+224,16);n[16]=5;n[17]=1;n[18]=4;n[19]=2;set_word(n,24,400);n[32]=2;
    check(run(4,args)==0&&query_calls==1&&write_calls==7&&!strcmp(captured,
        "net4 up now_ms=100 ra=on nud=on slaac=preferred rs=waiting accepted=1 retry_ms=300\n"
        "static fe80:0:0:0:0:0:0:1/64 dad=passed\n"
        "autonomous fd00:0:0:0:0:0:0:11/128 dad=passed generation=13 activated=1 preferred_until_ms=200 valid_until_ms=forever\n"
        "ra default via fe80:0:0:0:0:0:0:2 valid_until_ms=500\nra default via fe80:0:0:0:0:0:0:3 valid_until_ms=501\n"
        "ra on-link fd00:0:0:0:0:0:0:0/64 valid_until_ms=forever\n"
        "neighbor fe80:0:0:0:0:0:0:2 state=probe router=1 phase=waiting accepted=2 deadline_ms=400\n"),"actual status fields");
    const unsigned bad[][2]={{0,2},{8,1},{16,3},{35,6},{36,1},{37,10},{39,3},{40,5},{41,9},{44,1},{144,6},
        {176,0},{208,8},{209,2},{210,0},{211,1},{224,0},{248,0},{303,1},{313,129},{432,7},{434,0},{464,1},{1023,1}};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){
        unsigned char *p=b+bad[i][0],old=*p;*p=(unsigned char)bad[i][1];
        check(run(4,args)==1&&query_calls==1&&write_calls==1&&!strcmp(captured,"ip: IPv6 query error=22\n"),"invalid status never rendered");*p=old;
    }
    set_word(a,32,100);b[35]=6;
    check(run(4,args)==0&&strstr(captured,"slaac=deprecated"),"preferred boundary");
    b[35]=4;a[48]=4;a[49]=0;set_word(a,24,150);
    check(run(4,args)==0&&strstr(captured,"dad=waiting dad_ms=150 generation=13 activated=0"),"tentative is not active");
    memcpy(b+64,a,16);set_word(b,56,13);memset(a,0,64);b[35]=9;b[36]=1;
    check(run(4,args)==0&&strstr(captured,"retired fd00:0:0:0:0:0:0:11 generation=13 reason=valid-expired\n")&&!strstr(captured,"autonomous "),"retired epoch");
    short_output=1;fail_after=2;check(run(4,args)==23&&write_calls==3,"partial status stops");short_output=0;
    syscall_result=1023;check(run(4,args)==1&&write_calls==1&&!strstr(captured,"net4"),"short status denied");
    syscall_result=-13;check(run(4,args)==1&&query_calls==1&&!strcmp(captured,"ip: IPv6 query error=13\n"),"no fallback on denial");
    check(run(5,args)==2&&!query_calls,"extra status argument");
    char *invalid[]={"net0","net5","net01","net","net1x","eth1"};
    for(unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++){
        args[3]=invalid[i];check(run(4,args)==2&&!query_calls,"invalid status index");
    }
    check(el_net_status6_read(0,1)==-EL_INVALID&&el_net_status6_read(&status6,0)==-EL_INVALID&&
          el_net_status6_read(&status6,5)==-EL_INVALID&&!query_calls,"invalid status arguments");
    printf("NET_CONFIG6_NATIVE_OK checks=%u network_operations=0 boundary=modeled_only\n",checks);
}
int main(void){
    reset_fixture();check(el_net_config_valid(&fixture),"valid ABI fixture");
    char *link_args[]={"/bin/ip","link"},*addr_args[]={"ip","addr"},*route_args[]={"ip","route","show"},*six_args[]={"ip","-6","route"},*four_args[]={"ip","-4","address","show"};
    check(run(2,link_args)==0&&query_calls==1&&write_calls==1&&strcmp(captured,"3: net3: <UP> mtu 1400 link/ether 02:03:04:05:06:07\n")==0,"ip link uses queried index, mtu and MAC");
    check(run(2,addr_args)==0&&query_calls==1&&strstr(captured,"inet 10.7.9.131/23\n")&&strstr(captured,"inet6 fd01:0:0:0:0:0:0:1234/64\n"),"ip addr uses both queried families");
    check(run(3,route_args)==0&&query_calls==1&&strcmp(captured,"10.7.8.0/23 dev net3 scope link src 10.7.9.131\ndefault via 10.7.8.1 dev net3 metric 57\n")==0,"ip route derives actual prefix and prints explicit route");
    check(run(3,six_args)==0&&query_calls==1&&strcmp(captured,"fd01:0:0:0:0:0:0:0/64 dev net3 scope link\ndefault via fe80:0:0:0:0:0:0:1 dev net3\n")==0,"IPv6 route and configured gateway");
    check(run(4,four_args)==0&&strstr(captured,"inet 10.7.9.131/23")&&!strstr(captured,"inet6"),"explicit IPv4 family");
    fixture.bytes[97]=1;check(run(2,addr_args)==0&&strstr(captured,"/64 tentative\n"),"tentative IPv6 is not called preferred");
    check(run(3,six_args)==0&&strstr(captured,"scope link inactive\n")&&strstr(captured,"dev net3 inactive\n"),"tentative IPv6 routes marked inactive");
    fixture.bytes[97]=3;check(run(2,addr_args)==0&&strstr(captured,"/64 duplicate\n"),"duplicate IPv6 state");fixture.bytes[97]=4;check(run(2,addr_args)==0&&strstr(captured,"clock-exhausted"),"clock failure state");
    reset_fixture();set_word(fixture.bytes+32,16,0);check(run(2,link_args)==0&&strstr(captured,"<DOWN>"),"actual link down");check(run(3,route_args)==0&&strstr(captured,"linkdown"),"connected route down state");
    reset_fixture();memset(fixture.bytes+72,0,6);check(run(2,addr_args)==0&&!strstr(captured,"    inet ")&&strstr(captured,"inet6"),"disabled IPv4 preserves IPv6 query");
    reset_fixture();syscall_result=-1;check(run(2,addr_args)==1&&query_calls==1&&strcmp(captured,"ip: query error=1\n")==0,"permission error emits no fallback state");
    syscall_result=-38;check(run(2,link_args)==1&&strstr(captured,"query error=38"),"missing provider remains explicit");
    syscall_result=1023;check(run(2,addr_args)==1&&!strstr(captured,"inet "),"short kernel snapshot rejected");
    for(unsigned mode=1;mode<=5;mode++){
        reset_fixture();short_output=mode;check(run(2,addr_args)==23&&write_calls==1&&!captured_size,"partial AGAIN zero and failed output never retry or continue");
        reset_fixture();short_output=mode;fail_after=1;check(run(2,addr_args)==23&&write_calls==2&&strstr(captured,"link/ether")&&!strstr(captured,"inet "),"later record failure stops before another line");
        reset_fixture();syscall_result=-1;short_output=mode;check(run(2,addr_args)==23&&write_calls==1,"error record write failure is explicit");
    }
    reset_fixture();check(run(2,addr_args)==0&&write_calls==3,"next invocation resets terminal output failure");
    memset(fixture.bytes+80,255,16);fixture.bytes[96]=128;fixture.bytes[97]=4;check(run(2,addr_args)==0&&strstr(captured,"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 clock-exhausted"),"maximum IPv6 text remains one bounded record");
    reset_fixture();short_output=2;char *failed_usage[]={"ip","bad"};check(run(2,failed_usage)==23&&write_calls==1&&!query_calls,"usage record failure is explicit");reset_fixture();
    const char *bad[]={"bad","addrx","set","up","down","dhcp"};for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++){char *args[]={"ip",(char *)bad[i]};check(run(2,args)==2&&!query_calls,"unsupported command never queries or mutates");}
    char *extra[]={"ip","addr","add"};check(run(3,extra)==2&&!query_calls,"write-like argument rejected");char *missing[]={"ip"};check(run(1,missing)==2&&!query_calls,"missing command");char *bad_family[]={"ip","-6","link"};check(run(3,bad_family)==2&&!query_calls,"unsupported family-command tuple");
    char *bad_env[]={"ELARA_STDOUT=18446744073709551616",0};check(el_main(2,link_args,bad_env)==1,"overflowing output handle");char *duplicate_env[]={"ELARA_STDOUT=11","ELARA_STDOUT=12",0};check(el_main(2,link_args,duplicate_env)==1,"ambiguous inherited output handle");
    const unsigned offsets[]={0,8,16,24,32,40,48,63,70,76,77,78,96,97,98,99,120,128,416,428,429,436,464,800,1023};
    const unsigned values[]={2,5,9,1,0,3,2,1,1,33,2,1,129,5,2,1,1,1,4,33,2,1,1,1,1};
    for(unsigned i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++){reset_fixture();fixture.bytes[offsets[i]]=(unsigned char)values[i];check(!el_net_config_valid(&fixture),"malformed or unauthorized ABI record rejected");}
    reset_fixture();fixture.bytes[424]=1;check(!el_net_config_valid(&fixture),"noncanonical static route prefix");
    reset_fixture();set_word(fixture.bytes,16,0);memset(fixture.bytes+416,0,48);unsigned char *local=fixture.bytes+32;set_word(local,8,1);memset(local+32,0,6);memset(local+40,0,4);local[40]=127;local[43]=1;local[44]=8;
    check(run(3,route_args)==0&&strcmp(captured,"127.0.0.1/32 dev net3 scope link src 127.0.0.1\n")==0,"loopback route reflects original exact-address next_hop");
    reset_fixture();set_word(fixture.bytes,8,2);memcpy(fixture.bytes+128,fixture.bytes+32,96);check(!el_net_config_valid(&fixture),"duplicate interface indices");
    reset_fixture();fixture.bytes[800]=1;check(run(2,addr_args)==1&&!strstr(captured,"inet "),"malformed kernel bytes are not rendered");
    query_calls=0;check(el_net_config_read(0)==-EL_INVALID&&!query_calls,"null SDK destination");
    printf("NET_CONFIG_NATIVE_OK checks=%u network_operations=0 boundary=modeled_only\n",checks);
    status_tests();return 0;
}
