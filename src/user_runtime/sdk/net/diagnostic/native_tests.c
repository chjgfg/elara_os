/* Appended after the real ABI header, SDK and ss source by the native runner.
 * The runner replaces only the el_call boundary, as config_acceptance.py does.
 * Modeled values below are not guest or wire acceptance evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static el_net_diagnostic fixture;
static unsigned checks,query_calls,write_calls,write_mode,fail_after;
static el_i64 query_result;
static char captured[8192];
static unsigned captured_size;
static void check(int yes,const char *why){
    checks++;
    if(!yes){fprintf(stderr,"NET_SS_NATIVE_FAIL %s\n",why);exit(1);}
}
static void set_word(unsigned char *p,unsigned at,el_u64 value){
    for(unsigned i=0;i<8;i++)p[at+i]=(unsigned char)(value>>(8*i));
}
static void set_port(unsigned char *p,unsigned at,unsigned value){
    p[at]=(unsigned char)value;p[at+1]=(unsigned char)(value>>8);
}
static void record(unsigned index,el_u64 protocol,el_u64 state){
    unsigned char *p=fixture.bytes+64+40*index;
    memset(p,0,40);set_word(p,0,protocol);set_word(p,8,state);set_word(p,16,1);
    p[24]=10;p[26]=2;p[27]=15;p[28]=10;p[30]=2;p[31]=protocol==1?3:100;
    set_port(p,32,protocol==1?53000:54000);set_port(p,34,protocol==1?53:80);
}
static void reset_fixture(void){
    memset(&fixture,0,sizeof(fixture));
    set_word(fixture.bytes,0,1);set_word(fixture.bytes,8,1024);set_word(fixture.bytes,16,2);
    set_word(fixture.bytes,24,40);set_word(fixture.bytes,32,16);set_word(fixture.bytes,40,4);
    record(0,1,1);record(1,2,5);query_result=1024;write_mode=fail_after=0;
}
static el_i64 mock_call(el_u64 number,el_u64 op,el_u64 pointer,el_u64 size){
    if(number==1){
        const char *bytes=(const char *)pointer;
        check(op==11||op==12,"inherited output handle only");
        check(size&&size<=256&&bytes[size-1]=='\n'&&!memchr(bytes,'\n',(size_t)size-1),"one raw write for one whole line");
        write_calls++;
        if(write_mode&&write_calls>fail_after){
            if(write_mode==1)return (el_i64)size-1;
            if(write_mode==2)return -EL_AGAIN;
            if(write_mode==3)return 0;
            if(write_mode==4)return -EL_INTR;
            return -5;
        }
        check(size<sizeof(captured)-captured_size,"capture bound");
        memcpy(captured+captured_size,bytes,(size_t)size);
        captured_size+=(unsigned)size;captured[captured_size]=0;return (el_i64)size;
    }
    check(number==49&&op==13&&size==64,"independent op13 is the only network query");
    const el_u64 *request=(const el_u64 *)pointer;
    check(request[0]==1&&request[1]&&request[2]==1024,"exact v1 destination request");
    for(unsigned i=3;i<8;i++)check(request[i]==0,"reserved request word zero");
    query_calls++;
    if(query_result>=0)memcpy((void *)request[1],fixture.bytes,sizeof(fixture));
    return query_result;
}
static int run(el_u64 argc,char **argv){
    char *env[]={"X","ELARA_STDOUT=11","ELARA_STDERR=12",0};
    captured_size=query_calls=write_calls=0;captured[0]=0;
    return el_main(argc,argv,env);
}
static void malformed(const char *why){
    char *args[]={"/bin/ss","-tun"};
    check(!el_net_diagnostic_valid(&fixture),why);
    check(run(2,args)==1&&query_calls==1&&write_calls==1&&strcmp(captured,"ss: query error=22\n")==0,"reject full snapshot before emitting header or rows");
}
int main(void){
    static const char header[]="Netid State LocalAddress:Port PeerAddress:Port Interface\n";
    static const char expected[]="Netid State LocalAddress:Port PeerAddress:Port Interface\nudp CONNECTED 10.0.2.15:53000 10.0.2.3:53 net1\ntcp ESTAB 10.0.2.15:54000 10.0.2.100:80 net1\n";
    char *args[]={"/bin/ss","-tun"};
    reset_fixture();check(el_net_diagnostic_valid(&fixture),"valid bounded snapshot");
    check(run(2,args)==0&&query_calls==1&&write_calls==3&&strcmp(captured,expected)==0,"exact fixed numeric CLI");
    reset_fixture();set_word(fixture.bytes,16,0);memset(fixture.bytes+64,0,960);
    check(run(2,args)==0&&write_calls==1&&strcmp(captured,header)==0,"empty diagnostic snapshot prints only header");
    reset_fixture();memset(fixture.bytes+64+24,0,4);
    check(run(2,args)==0&&strstr(captured,"udp CONNECTED 0.0.0.0:53000"),"real unconfigured UDP local address remains renderable");
    reset_fixture();memset(fixture.bytes+64+24,255,8);
    check(run(2,args)==0&&strstr(captured,"255.255.255.255:53000 255.255.255.255:53"),"IPv4 octets carry no invented authority policy");
    static const char *const states[]={"SYN-SENT","SYN-RECV","ESTAB","FIN-WAIT-1","FIN-WAIT-2","CLOSE-WAIT","CLOSING","LAST-ACK","TIME-WAIT"};
    for(unsigned state=3;state<=11;state++){
        reset_fixture();set_word(fixture.bytes+104,8,state);
        check(run(2,args)==0&&strstr(captured,states[state-3]),"all admitted TCP states have stable names");
    }
    reset_fixture();set_word(fixture.bytes,16,16);
    for(unsigned i=0;i<16;i++){record(i,2,3+i%9);set_word(fixture.bytes+64+40*i,16,1+i%4);set_port(fixture.bytes+64+40*i,32,65535);set_port(fixture.bytes+64+40*i,34,65535);}
    check(run(2,args)==0&&write_calls==17&&strstr(captured,":65535 net4"),"all sixteen records and full u16 ports fit whole lines");
    const unsigned header_offsets[]={0,8,16,24,32,40,48,56};
    const el_u64 header_bad[]={2,1023,17,39,15,5,1,1};
    for(unsigned i=0;i<8;i++){reset_fixture();set_word(fixture.bytes,header_offsets[i],header_bad[i]);malformed("header mismatch or reserved word");}
    reset_fixture();set_word(fixture.bytes,16,((el_u64)1<<32)+2);malformed("wide count cannot truncate to two");
    const el_u64 protocols[]={0,3,~(el_u64)0};
    for(unsigned i=0;i<3;i++){reset_fixture();set_word(fixture.bytes+64,0,protocols[i]);malformed("unknown protocol rejected");}
    const el_u64 udp_states[]={0,2,3,11,((el_u64)1<<32)+1};
    for(unsigned i=0;i<5;i++){reset_fixture();set_word(fixture.bytes+64,8,udp_states[i]);malformed("UDP is connected only");}
    const el_u64 tcp_states[]={0,1,2,12,((el_u64)1<<32)+5};
    for(unsigned i=0;i<5;i++){reset_fixture();set_word(fixture.bytes+104,8,tcp_states[i]);malformed("closed listener and unknown TCP state excluded");}
    const el_u64 interfaces[]={0,5,((el_u64)1<<32)+1};
    for(unsigned i=0;i<3;i++){reset_fixture();set_word(fixture.bytes+64,16,interfaces[i]);malformed("interface range cannot truncate");}
    for(unsigned row=0;row<2;row++){
        for(unsigned offset=32;offset<=34;offset+=2){reset_fixture();set_port(fixture.bytes+64+row*40,offset,0);malformed("both endpoint ports must be nonzero");}
        for(unsigned offset=36;offset<40;offset++){reset_fixture();fixture.bytes[64+row*40+offset]=1;malformed("all row reserved bytes checked");}
    }
    for(unsigned at=144;at<1024;at++){reset_fixture();fixture.bytes[at]=1;check(!el_net_diagnostic_valid(&fixture),"every unused record and tail byte checked");}
    reset_fixture();query_result=-13;
    check(run(2,args)==1&&query_calls==1&&write_calls==1&&strcmp(captured,"ss: query error=13\n")==0,"actual Permission errno without fallback data");
    reset_fixture();query_result=-38;check(run(2,args)==1&&strcmp(captured,"ss: query error=38\n")==0,"missing diagnostic provider explicit");
    const el_i64 bad_sizes[]={0,1023,1025};
    for(unsigned i=0;i<3;i++){reset_fixture();query_result=bad_sizes[i];check(run(2,args)==1&&strcmp(captured,"ss: query error=22\n")==0,"only exact kernel output length accepted");}
    for(unsigned mode=1;mode<=5;mode++){
        for(unsigned after=0;after<3;after++){
            reset_fixture();write_mode=mode;fail_after=after;
            check(run(2,args)==23&&query_calls==1&&write_calls==after+1,"short AGAIN zero interrupted and failed writes stop once");
            check((after==0&&!captured_size)||(after==1&&strcmp(captured,header)==0)||(after==2&&strstr(captured,"udp CONNECTED")&&!strstr(captured,"tcp ESTAB")),"no retry or later row follows failed output");
        }
        reset_fixture();query_result=-13;write_mode=mode;
        check(run(2,args)==23&&query_calls==1&&write_calls==1&&!captured_size,"error-line output failure returns 23");
        reset_fixture();write_mode=mode;char *bad[]={"ss","-l"};
        check(run(2,bad)==23&&!query_calls&&write_calls==1,"usage output failure returns 23");
    }
    reset_fixture();check(run(2,args)==0&&strcmp(captured,expected)==0,"next invocation resets output failure");
    const char *bad_flags[]={"-tu","-t","-u","-n","-l","-tuna","--help","-tunx",""};
    for(unsigned i=0;i<sizeof(bad_flags)/sizeof(bad_flags[0]);i++){
        char *bad[]={"ss",(char *)bad_flags[i]};check(run(2,bad)==2&&!query_calls&&strcmp(captured,"usage: ss -tun\n")==0,"unsupported flags never query");
    }
    char *extra[]={"ss","-tun","-l"};check(run(3,extra)==2&&!query_calls,"extra argument rejected");
    check(run(1,args)==2&&!query_calls,"missing flag rejected");check(run(2,0)==2&&!query_calls,"null argv rejected");
    char *null_arg[]={"ss",0};check(run(2,null_arg)==2&&!query_calls,"null flag rejected");
    char *overflow[]={"ELARA_STDOUT=18446744073709551616",0};check(el_main(2,args,overflow)==1,"overflow handle rejected");
    char *duplicate[]={"ELARA_STDOUT=11","ELARA_STDOUT=12",0};check(el_main(2,args,duplicate)==1,"duplicate stdout rejected");
    char *duplicate_err[]={"ELARA_STDOUT=11","ELARA_STDERR=12","ELARA_STDERR=12",0};check(el_main(2,args,duplicate_err)==1,"duplicate stderr rejected");
    char *zero[]={"ELARA_STDOUT=0",0};check(el_main(2,args,zero)==1,"zero stdout rejected");
    char *nondigit[]={"ELARA_STDOUT=11x",0};check(el_main(2,args,nondigit)==1,"nondigit stdout rejected");
    char *bad_err[]={"ELARA_STDOUT=11","ELARA_STDERR=",0};check(el_main(2,args,bad_err)==1,"empty stderr rejected");
    check(el_main(2,args,0)==1,"missing environment rejected");
    query_calls=0;check(el_net_diagnostic_read(0)==-EL_INVALID&&!query_calls,"null SDK destination never calls kernel");
    printf("NET_SS_NATIVE_OK checks=%u network_operations=0 boundary=modeled_only\n",checks);return 0;
}
