#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
/* Raw syscall49 is modeled; the original SDK packet conversion is executed.
 * The checksum oracle below models core filtering, not a real NIC/kernel run. */
enum behavior {
    NORMAL,OPEN_DENIED,OPEN_BUSY,OPEN_AGAIN_ALWAYS,OPEN_IO,OPEN_LATE,
    SEND_ERROR,SEND_BUSY,SEND_SHORT,SEND_AGAIN_ALWAYS,SEND_PERMISSION,SEND_LATE,
    READ_ERROR,READ_BUSY,READ_SHORT,READ_METADATA_SHORT,READ_OVERSIZE,
    READ_ID_ZERO,READ_SEQUENCE_BAD,WRONG_PAYLOAD,READ_AGAIN_ALWAYS,READ_PERMISSION,READ_LATE,
    AGAIN_ONCE_EACH,CLOSE_ERROR,CLOSE_LATE,PRINT_ERROR,PRINT_SHORT,DEADLINE_OVERFLOW,
    CHECKSUM_DROP_THEN_GOOD,CHECKSUM_DROP_ALWAYS,SHARED_DEADLINE
};
static unsigned calls,opens,sends,receives,closes,yields,filtered,printed_bytes;
static enum behavior mode;
static el_u64 now,tick_step;
static unsigned char observed_payload[18];
static char printed[2048];
static const unsigned char remote6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2};
static const unsigned char local6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};

static unsigned checksum_sum(const unsigned char *a,const unsigned char *b,const unsigned char *packet,unsigned n){
    unsigned sum=58+n;
    for(unsigned i=0;i<16;i+=2)sum+=((unsigned)a[i]<<8)|a[i+1];
    for(unsigned i=0;i<16;i+=2)sum+=((unsigned)b[i]<<8)|b[i+1];
    for(unsigned i=0;i<n;i+=2)sum+=((unsigned)packet[i]<<8)|(i+1<n?packet[i+1]:0);
    while(sum>>16)sum=(sum&65535)+(sum>>16);
    return sum;
}
static el_i64 mock_call(el_u64 number,el_u64 a,el_u64 b,el_u64 c){
    ++calls;
    if(number==4){now+=tick_step;return (el_i64)now;}
    if(number==9){++yields;return 0;}
    if(number==8){
        assert(a==11 && !b && !c);++closes;
        if(mode==CLOSE_LATE)now=9001;
        return mode==CLOSE_ERROR?-5:0;
    }
    assert(number==49 && c==64);
    const el_u64 *r=(const el_u64 *)(uintptr_t)b;
    if(a==0){
        ++opens;
        assert(r[0]==10 && !r[1] && r[2]==UINT64_C(0x20010db800000000)
            && r[3]==2 && r[4]==3 && r[5]==1 && !r[6] && !r[7]);
        if(mode==OPEN_DENIED)return -13;
        if(mode==OPEN_BUSY)return -EL_BUSY;
        if(mode==OPEN_IO)return -5;
        if(mode==OPEN_AGAIN_ALWAYS || ((mode==AGAIN_ONCE_EACH || mode==SHARED_DEADLINE) && opens==1))return -EL_AGAIN;
        if(mode==OPEN_LATE)now=9001;
        return 11;
    }
    assert((a==1 || a==2) && r[0]==11 && r[2]==22 && !r[3] && !r[4] && !r[5] && !r[6] && !r[7]);
    unsigned char *bytes=(unsigned char *)(uintptr_t)r[1];
    if(a==1){
        ++sends;
        assert(!memcmp(bytes,"\x00\x00\x01\x00",4));
        assert(!memcmp(bytes+4,"Elara ICMPv6 Echo!",18));
        memcpy(observed_payload,bytes+4,18);
        if(mode==SEND_ERROR)return -5;
        if(mode==SEND_BUSY)return -EL_BUSY;
        if(mode==SEND_PERMISSION)return -13;
        if(mode==SEND_SHORT)return 21;
        if(mode==SEND_AGAIN_ALWAYS || ((mode==AGAIN_ONCE_EACH || mode==SHARED_DEADLINE) && sends==1))return -EL_AGAIN;
        if(mode==SEND_LATE)now=9001;
        return 22;
    }
    ++receives;
    if(mode==READ_ERROR)return -5;
    if(mode==READ_BUSY)return -EL_BUSY;
    if(mode==READ_PERMISSION)return -13;
    if(mode==READ_METADATA_SHORT)return 3;
    if(mode==READ_OVERSIZE)return 23;
    if(mode==READ_AGAIN_ALWAYS || mode==SHARED_DEADLINE || (mode==AGAIN_ONCE_EACH && receives==1))return -EL_AGAIN;
    unsigned char wire[26]={129,0,0,0,0x12,0x34,0,1};
    memcpy(wire+8,observed_payload,18);
    if(mode==WRONG_PAYLOAD)wire[8]^=1;
    unsigned checksum=(~checksum_sum(remote6,local6,wire,sizeof(wire)))&65535;
    wire[2]=(unsigned char)(checksum>>8);wire[3]=(unsigned char)checksum;
    assert(checksum_sum(remote6,local6,wire,sizeof(wire))==65535);
    if(mode==CHECKSUM_DROP_ALWAYS || (mode==CHECKSUM_DROP_THEN_GOOD && receives==1)){
        wire[2]^=1;
        assert(checksum_sum(remote6,local6,wire,sizeof(wire))!=65535);
        ++filtered;return -EL_AGAIN;
    }
    bytes[0]=wire[5];bytes[1]=wire[4];bytes[2]=wire[7];bytes[3]=wire[6];
    memcpy(bytes+4,wire+8,18);
    if(mode==READ_ID_ZERO)bytes[0]=bytes[1]=0;
    if(mode==READ_SEQUENCE_BAD)bytes[2]=2;
    if(mode==READ_LATE)now=9001;
    return mode==READ_SHORT?21:22;
}

el_i64 el_write_all(el_u64 handle,const void *bytes,el_u64 n){
    assert(handle==3 || handle==4);
    assert(n>0 && n<=128);
    assert(((const char *)bytes)[n-1]=='\n');
    assert(!memchr(bytes,'\n',(size_t)n-1));
    if(mode==PRINT_ERROR)return -5;
    if(mode==PRINT_SHORT)return n?(el_i64)n-1:0;
    assert(n<sizeof(printed)-printed_bytes);
    memcpy(printed+printed_bytes,bytes,(size_t)n);printed_bytes+=(unsigned)n;printed[printed_bytes]=0;
    return (el_i64)n;
}
static int run(char **argv,el_u64 argc,enum behavior behavior){
    calls=opens=sends=receives=closes=yields=filtered=printed_bytes=0;
    memset(observed_payload,0,sizeof(observed_payload));printed[0]=0;
    mode=behavior;now=behavior==DEADLINE_OVERFLOW?UINT64_MAX-7999:0;
    tick_step=(behavior==OPEN_AGAIN_ALWAYS || behavior==SEND_AGAIN_ALWAYS
        || behavior==READ_AGAIN_ALWAYS || behavior==CHECKSUM_DROP_ALWAYS || behavior==SHARED_DEADLINE)?1000:1;
    char *env[]={"ELARA_STDOUT=3","ELARA_STDERR=4",0};
    return el_main(argc,argv,env);
}
static unsigned parser_tests(void){
    const struct {const char *input,*hex,*shown;} valid[]={
        {"2001:db8::2","20010db8000000000000000000000002","2001:0db8:0000:0000:0000:0000:0000:0002"},
        {"2001:0DB8:0000:0000:0000:0000:0000:0002","20010db8000000000000000000000002","2001:0db8:0000:0000:0000:0000:0000:0002"},
        {"2001:db8:1234:5678:9abc:def0:1357:2468","20010db8123456789abcdef013572468","2001:0db8:1234:5678:9abc:def0:1357:2468"},
        {"fd00::2","fd000000000000000000000000000002","fd00:0000:0000:0000:0000:0000:0000:0002"},
        {"::1","00000000000000000000000000000001","0000:0000:0000:0000:0000:0000:0000:0001"},
        {"2001:db8::","20010db8000000000000000000000000","2001:0db8:0000:0000:0000:0000:0000:0000"},
        {"1:2:3:4:5:6:7::","00010002000300040005000600070000","0001:0002:0003:0004:0005:0006:0007:0000"},
        {"1:2:3:4:5:6::8","00010002000300040005000600000008","0001:0002:0003:0004:0005:0006:0000:0008"},
        {"1::3:4:5:6:7:8","00010000000300040005000600070008","0001:0000:0003:0004:0005:0006:0007:0008"},
        {"::2:3:4:5:6:7:8","00000002000300040005000600070008","0000:0002:0003:0004:0005:0006:0007:0008"}
    };
    unsigned count=0;
    for(unsigned i=0;i<sizeof(valid)/sizeof(valid[0]);i++){
        unsigned char address[16];char shown[40];assert(el_ping6_address(valid[i].input,address));
        for(unsigned j=0;j<16;j++){
            unsigned expected=0;assert(sscanf(valid[i].hex+2*j,"%2x",&expected)==1 && address[j]==expected);
        }
        el_ping6_format(address,shown);assert(!strcmp(shown,valid[i].shown));++count;
    }
    const char *invalid[]={"","www.baidu.com","127.0.0.1","::","0:0:0:0:0:0:0:0",
        "ff02::1","FF00::2","fe80::1","fe90::1","febf::1","fe80::1%2","2001:db8::2%eth0",
        "[2001:db8::2]","::ffff:192.0.2.1","::ffff:c000:201","0:0:0:0:0:ffff:c000:201",
        "2001:db8::192.0.2.1",":1:2:3:4:5:6:7","1:2:3:4:5:6:7:","1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:9","1:2:3:4:5:6:7::8","1::2::3","2001:db8:::2",":::1",
        "2001:db8:12345::2","2001:db8::g"," 2001:db8::2","2001:db8::2 ","2001:db8::2/64",
        "2001:db8::+2","2001:db8::-2","2001:db8::2;id","2001:0db8:0000:0000:0000:0000:0000:00002",0};
    for(unsigned i=0;invalid[i];i++){
        unsigned char address[16];memset(address,0xa5,sizeof(address));
        assert(!el_ping6_address(invalid[i],address));
        for(unsigned j=0;j<16;j++)assert(address[j]==0xa5);
        ++count;
    }
    unsigned char address[16];assert(!el_ping6_address(0,address) && !el_ping6_address("::1",0));
    return count+2;
}
int main(void){
    unsigned parsers=parser_tests(),cli_cases=0;
    char *valid[]={"/bin/ping6","-c","1","2001:db8::2",0};
    assert(run(valid,4,NORMAL)==0 && opens==1 && sends==1 && receives==1 && closes==1 && !yields);++cli_cases;
    assert(strstr(printed,"18 bytes from 2001:0db8:0000:0000:0000:0000:0000:0002: icmp_seq=1 elapsed_ticks="));
    assert(strstr(printed,"1 packets transmitted, 1 received"));
    assert(!strstr(printed," ms") && !strstr(printed,"ttl=") && !strstr(printed,"hlim="));
    assert(run(valid,4,AGAIN_ONCE_EACH)==0 && opens==2 && sends==2 && receives==2 && closes==1 && yields==3);++cli_cases;
    assert(run(valid,4,CHECKSUM_DROP_THEN_GOOD)==0 && filtered==1 && receives==2 && closes==1);++cli_cases;
    assert(run(valid,4,WRONG_PAYLOAD)==1 && closes==1);++cli_cases;
    assert(strstr(printed,"Echo payload mismatch"));
    assert(run(valid,4,READ_AGAIN_ALWAYS)==28 && closes==1);++cli_cases;
    assert(run(valid,4,SHARED_DEADLINE)==28 && opens==2 && sends==2 && receives==2 && yields==4 && closes==1);++cli_cases;
    const struct {enum behavior behavior;int status;unsigned expected_closes;} failures[]={
        {OPEN_DENIED,1,0},{OPEN_BUSY,1,0},{OPEN_IO,1,0},{OPEN_AGAIN_ALWAYS,28,0},{OPEN_LATE,28,1},
        {SEND_ERROR,1,1},{SEND_BUSY,1,1},{SEND_PERMISSION,1,1},{SEND_SHORT,1,1},{SEND_AGAIN_ALWAYS,28,1},{SEND_LATE,28,1},
        {READ_ERROR,1,1},{READ_BUSY,1,1},{READ_PERMISSION,1,1},{READ_SHORT,1,1},{READ_METADATA_SHORT,1,1},
        {READ_OVERSIZE,1,1},{READ_ID_ZERO,1,1},{READ_SEQUENCE_BAD,1,1},{WRONG_PAYLOAD,1,1},
        {READ_AGAIN_ALWAYS,28,1},{READ_LATE,28,1},{CLOSE_ERROR,1,1},{CLOSE_LATE,28,1},
        {PRINT_ERROR,23,1},{PRINT_SHORT,23,1},{DEADLINE_OVERFLOW,1,0},{CHECKSUM_DROP_ALWAYS,28,1}
    };
    for(unsigned i=0;i<sizeof(failures)/sizeof(failures[0]);i++){
        enum behavior behavior=failures[i].behavior;
        assert(run(valid,4,behavior)==failures[i].status);++cli_cases;
        assert(closes==failures[i].expected_closes);
        assert(!strstr(printed,"1 packets transmitted, 1 received"));
        if(behavior==WRONG_PAYLOAD)assert(strstr(printed,"Echo payload mismatch"));
        if(behavior==OPEN_BUSY || behavior==SEND_BUSY || behavior==READ_BUSY)assert(!yields);
        if(behavior==DEADLINE_OVERFLOW)assert(!opens && !sends && !receives);
        if(behavior==OPEN_AGAIN_ALWAYS)assert(opens>1 && opens<16 && !sends && !receives);
        if(behavior==SEND_AGAIN_ALWAYS)assert(opens==1 && sends>1 && sends<16 && !receives);
        if(behavior==READ_AGAIN_ALWAYS || behavior==CHECKSUM_DROP_ALWAYS)assert(opens==1 && sends==1 && receives>1 && receives<16);
    }
    const char *bad[]={"","www.baidu.com","127.0.0.1","::","fe80::1","ff02::1","::ffff:c000:201","2001::db8::2","2001:db8::2 ",0};
    for(unsigned i=0;bad[i];i++){
        valid[3]=(char *)bad[i];assert(run(valid,4,NORMAL)==2 && !calls && !opens);++cli_cases;
    }
    valid[3]="2001:db8::2";
    assert(run(valid,3,NORMAL)==2 && !calls);++cli_cases;
    assert(run(0,4,NORMAL)==2 && !calls);++cli_cases;
    for(unsigned i=0;i<4;i++){
        char *saved=valid[i];valid[i]=0;assert(run(valid,4,NORMAL)==2 && !calls);valid[i]=saved;++cli_cases;
    }
    valid[2]="2";assert(run(valid,4,NORMAL)==2 && !calls);++cli_cases;
    valid[2]="1";valid[1]="-n";assert(run(valid,4,NORMAL)==2 && !calls);++cli_cases;
    valid[1]="-c";valid[0]="other";assert(run(valid,4,NORMAL)==2 && !calls);++cli_cases;
    valid[0]="ping6";assert(run(valid,4,NORMAL)==0 && closes==1);++cli_cases;
    printf("PING6_CLI_NATIVE_OK parser_cases=%u cli_cases=%u transport=modeled_only checksum=modeled_core_filter_only\n",parsers,cli_cases);
    return 0;
}
