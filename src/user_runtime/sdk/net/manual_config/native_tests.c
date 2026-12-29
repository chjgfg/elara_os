#include <stdio.h>
static unsigned checks,calls,bad_requests;
static int state_override=-1,progress_override=-1,corrupt_at=-1,pending;
static el_i64 returned=256;
static el_manual_config sample;
#define CHECK(x,s) do{checks++;if(!(x)){printf("MANUAL_CONFIG_SDK_NATIVE_FAIL %s\n",s);return 1;}}while(0)
static void reset(void){state_override=progress_override=corrupt_at=-1;pending=0;returned=256;}
static el_i64 mock_call(el_u64 number,el_u64 op,el_u64 pointer,el_u64 count){
    calls++;const el_u64 *q=(const el_u64 *)pointer;
    if(number!=49||op!=15||count!=64||q[0]!=1||q[1]>2||q[3]!=256||q[6]||q[7]
       ||(q[1]==1?(!q[4]||q[5]!=160):q[4]||q[5])){bad_requests++;return -EL_INVALID;}
    if(returned<0)return returned;
    el_manual_status next={{0}};
    unsigned state=q[1]==0?0:q[1]==1?(pending?2:1):(pending?3:0);
    unsigned progress=q[1]==0?0:(pending?2:1);
    if(state_override>=0)state=(unsigned)state_override;
    if(progress_override>=0)progress=(unsigned)progress_override;
    manual_put(next.bytes,0,1);manual_put(next.bytes,8,256);manual_put(next.bytes,16,1);
    manual_put(next.bytes,24,1234);manual_put(next.bytes,32,state);manual_put(next.bytes,40,progress);manual_put(next.bytes,48,9);
    if(state==1||state==2){
        const el_manual_config *input=q[1]==1?(const el_manual_config *)q[4]:&sample;
        for(unsigned i=0;i<160;i++)next.bytes[96+i]=input->bytes[i];
    }
    if(corrupt_at>=0)next.bytes[corrupt_at]^=0xff;
    *(el_manual_status *)q[2]=next;return returned;
}
int main(void){
    const unsigned char ip[4]={10,0,0,42},dns[4]={10,0,0,53},network[4]={0},gateway[4]={10,0,0,1};
    CHECK(el_manual_config_init(&sample,ip,24),"init canonical input");
    CHECK(el_manual_config_dns(&sample,0,dns),"DNS setter");
    CHECK(el_manual_config_route(&sample,5,network,0,gateway,0x1234),"sparse route setter");
    CHECK(el_manual_config_valid(&sample)&&sample.bytes[21]==1&&sample.bytes[117]==3
        &&sample.bytes[118]==0x34&&sample.bytes[119]==0x12,"sparse route literal wire fields");
    el_manual_config original=sample,copy=sample;
    CHECK(!el_manual_config_init(&copy,ip,33)&&manual_equal(copy.bytes,original.bytes,160),"bad init preserves output");
    CHECK(!el_manual_config_dns(&copy,2,dns)&&manual_equal(copy.bytes,original.bytes,160),"bad DNS slot preserves output");
    CHECK(!el_manual_config_route(&copy,8,network,0,gateway,1)&&manual_equal(copy.bytes,original.bytes,160),"bad route slot preserves output");
    CHECK(!el_manual_config_route(&copy,0,network,33,gateway,1)&&!el_manual_config_route(&copy,0,network,0,gateway,65536),"route bounds");
    CHECK(!el_manual_config_route(&copy,0,0,0,gateway,0)&&manual_equal(copy.bytes,original.bytes,160),"clear route cannot hide arguments");
    for(unsigned at=0;at<16;at++){copy=sample;copy.bytes[32+at]=255;CHECK(!el_manual_config_valid(&copy),"absent route must be entirely zero");}
    for(unsigned flags=0;flags<256;flags++){copy=sample;copy.bytes[117]=(unsigned char)flags;CHECK(el_manual_config_valid(&copy)==(flags==3),"all route flags and absent gateway canonicality");}
    for(unsigned mask=0;mask<256;mask++){copy=sample;copy.bytes[21]=(unsigned char)mask;CHECK(el_manual_config_valid(&copy)==(mask==1||mask==3),"all DNS presence masks");}
    for(unsigned prefix=33;prefix<256;prefix++){copy=sample;copy.bytes[20]=(unsigned char)prefix;CHECK(!el_manual_config_valid(&copy),"all invalid prefix values");}
    for(unsigned i=0;i<4;i++){copy=sample;copy.bytes[28+i]=1;CHECK(!el_manual_config_valid(&copy),"absent DNS bytes zero");copy=sample;copy.bytes[124+i]=1;CHECK(!el_manual_config_valid(&copy),"route reserved bytes zero");}
    for(unsigned i=0;i<2;i++){copy=sample;copy.bytes[22+i]=1;CHECK(!el_manual_config_valid(&copy),"header reserved bytes zero");}
    CHECK(el_manual_config_dns(&copy,1,0)==0,"malformed base cannot be edited into validity");
    copy=sample;CHECK(el_manual_config_route(&copy,5,0,0,0,0)&&manual_zero(copy.bytes+112,16),"route slot clear");
    CHECK(el_manual_config_dns(&copy,0,0)&&copy.bytes[21]==0&&manual_zero(copy.bytes+24,8),"DNS clear canonical");
    el_manual_status out;reset();
    CHECK(el_manual_control(EL_MANUAL_APPLY,&sample,&out)==0&&el_manual_word(out.bytes,32)==1,"actual op15 apply request");
    CHECK(manual_equal(out.bytes+96,sample.bytes,160),"applied input preserved exactly");
    for(unsigned state=0;state<4;state++){state_override=(int)state;CHECK(el_manual_control(EL_MANUAL_READ,0,&out)==0,"read distinguishes applied and pending states");}
    reset();pending=1;unsigned before=calls;
    CHECK(el_manual_control(EL_MANUAL_APPLY,&sample,&out)==0&&el_manual_word(out.bytes,32)==2&&el_manual_word(out.bytes,40)==2&&calls==before+1,"pending apply is explicit and never auto retried");
    CHECK(el_manual_control(EL_MANUAL_CLEAR,0,&out)==0&&el_manual_word(out.bytes,32)==3,"pending clear is explicit");
    reset();CHECK(el_manual_control(EL_MANUAL_CLEAR,0,&out)==0&&el_manual_word(out.bytes,32)==0,"clear applied");
    union {el_manual_config input;el_manual_status output;} alias;alias.input=sample;
    CHECK(el_manual_control(EL_MANUAL_APPLY,&alias.input,&alias.output)==0&&manual_equal(alias.output.bytes+96,sample.bytes,160),"input output alias uses private snapshot");
    el_manual_config imported;for(unsigned i=0;i<160;i++)imported.bytes[i]=alias.output.bytes[96+i];
    CHECK(el_manual_control(EL_MANUAL_APPLY,&imported,&out)==0&&manual_equal(out.bytes+96,sample.bytes,160),"exported payload reimport roundtrip");
    before=calls;copy=sample;copy.bytes[20]=33;
    CHECK(el_manual_control(3,&sample,&out)==-EL_INVALID&&el_manual_control(0,&sample,&out)==-EL_INVALID
        &&el_manual_control(1,0,&out)==-EL_INVALID&&el_manual_control(1,&copy,&out)==-EL_INVALID
        &&el_manual_control(1,&sample,0)==-EL_INVALID&&calls==before,"invalid inputs make no syscall");
    reset();returned=255;CHECK(el_manual_control(1,&sample,&out)==-EL_INVALID,"short return rejected");
    returned=-EL_AGAIN;CHECK(el_manual_control(1,&sample,&out)==-EL_AGAIN,"original provider error preserved");
    reset();for(unsigned at=56;at<96;at++){corrupt_at=(int)at;CHECK(el_manual_control(1,&sample,&out)==-EL_INVALID,"every status reserved byte rejected");}
    reset();corrupt_at=112;CHECK(el_manual_control(1,&sample,&out)==-EL_INVALID,"different returned configuration is not adopted");
    reset();progress_override=0;CHECK(el_manual_control(1,&sample,&out)==-EL_INVALID,"read progress cannot impersonate apply");
    reset();state_override=0;CHECK(el_manual_control(1,&sample,&out)==-EL_INVALID,"inactive cannot impersonate applied");
    reset();state_override=1;CHECK(el_manual_control(2,0,&out)==-EL_INVALID,"clear must not return active configuration");
    reset();progress_override=1;CHECK(el_manual_control(0,0,&out)==-EL_INVALID,"read must not claim a mutation");
    reset();CHECK(el_manual_control(1,&sample,&out)==0,"restore valid status");
    for(unsigned state=4;state<256;state++){manual_put(out.bytes,32,state);CHECK(!el_manual_status_valid(&out),"all unknown status states rejected");}
    manual_put(out.bytes,32,1);for(unsigned progress=3;progress<256;progress++){manual_put(out.bytes,40,progress);CHECK(!el_manual_status_valid(&out),"all unknown progress values rejected");}
    CHECK(!bad_requests,"every kernel request has the exact op15 layout");
    printf("MANUAL_CONFIG_SDK_NATIVE_OK checks=%u calls=%u\n",checks,calls);return 0;
}
