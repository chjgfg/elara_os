/* Included by native_tests.c: real formatter/parser/SDK, modeled syscall only. */
static void manual_reply(unsigned action,unsigned state,const el_manual_config *config){
    unsigned char *b=manual_fixture.bytes;memset(b,0,256);
    set_word(b,0,1);set_word(b,8,256);set_word(b,16,3);set_word(b,24,9876);
    set_word(b,32,state);set_word(b,40,action==0?0:state>=2?2:1);set_word(b,48,42);
    if(config)memcpy(b+96,config,160);
}
static void manual_tests(void){
    unsigned begin=checks;el_manual_config expected;
    const unsigned char address[]={10,0,0,42},dns[]={10,0,0,53},network[]={0,0,0,0},gateway[]={10,0,0,1};
    char *status[]={"netcfg","manual","status"},*clear[]={"netcfg","manual","clear"};
    char *apply[]={"netcfg","manual","apply","10.0.0.42/24","dns=10.0.0.53","dns2=-","route=7,0.0.0.0/0,10.0.0.1,65535"};
    check(el_manual_config_init(&expected,address,24)&&el_manual_config_dns(&expected,0,dns)
          &&el_manual_config_route(&expected,7,network,0,gateway,65535),"independent expected manual bytes");
    reset();manual_reply(0,0,0);
    check(run(3,status)==0&&manual_calls==1&&!calls&&!sleeps&&strcmp(captured,"net3 manual inactive now_ms=9876 generation=42\n")==0,"inactive is not a claim about DHCP or interface address");
    reset();manual_reply(1,1,&expected);
    check(run(7,apply)==0&&manual_calls==1&&manual_action==1&&!calls&&!sleeps&&!memcmp(&manual_input,&expected,160)
          &&strstr(captured,"manual applied")&&strstr(captured,"active 10.0.0.42/24")
          &&strstr(captured,"dns0 10.0.0.53")&&strstr(captured,"route7 0.0.0.0/0 via 10.0.0.1 metric=65535"),"manual apply preserves sparse routes and exact independent wire bytes");
    reset();manual_reply(1,2,&expected);
    check(run(7,apply)==75&&manual_calls==1&&!calls&&!sleeps&&strstr(captured,"manual retiring-apply"),"pending manual control is explicit exit75 without automatic retries");
    check(strstr(captured,"requested 10.0.0.42/24")&&strstr(captured,"requested-dns0")&&strstr(captured,"requested-route7")
          &&!strstr(captured,"active ")&&!strstr(captured,"manual applied"),"pending payload is never rendered as active configuration");
    for(unsigned state=0;state<4;state++){
        reset();manual_reply(0,state,state==1||state==2?&expected:0);
        check(run(3,status)==(state>=2?75:0)&&manual_calls==1&&!calls&&!sleeps,"status observes all states without mutating or completing retirement");
    }
    reset();manual_reply(2,0,0);check(run(3,clear)==0&&manual_action==2&&manual_calls==1&&!calls,"clear uses independent op15 and never starts DHCP");
    reset();manual_reply(2,3,0);check(run(3,clear)==75&&manual_calls==1&&!sleeps&&strstr(captured,"retiring-clear")&&!strstr(captured,"active "),"clear retirement is also explicit pending");
    const char *bad_address[]={"","1.2.3/24","1.2.3.4.5/24","256.0.0.1/24","10..0.1/24","10.0.0.1","10.0.0.1/","10.0.0.1/33","10.0.0.1/-1","10.0.0.1/24x"," 10.0.0.1/24","999999999999999999999.0.0.1/24"};
    for(unsigned i=0;i<sizeof(bad_address)/sizeof(bad_address[0]);i++){
        reset();char *args[]={"netcfg","manual","apply",(char *)bad_address[i]};
        check(run(4,args)==2&&!manual_calls&&!calls&&!sleeps,"invalid manual address never reaches configuration syscall");
    }
    const char *bad_option[]={"dns=1.2.3","dns=256.2.3.4","dns=1.2.3.4x","dns2=","dns3=1.2.3.4","route=","route=8,0.0.0.0/0,-,0","route=-1,0.0.0.0/0,-,0","route=0,0.0.0.0/33,-,0","route=0,0.0.0.0/0,-,65536","route=0,0.0.0.0/0,1.2.3.4x,1","route=0,0.0.0.0/0,-,","route=0,0.0.0.0/0,-,1x","route=0,0.0.0.0/0,-,99999999999999999999","route=0,0.0.0.0/0,-,1,","interface=3","now=9876"};
    for(unsigned i=0;i<sizeof(bad_option)/sizeof(bad_option[0]);i++){
        reset();char *args[]={"netcfg","manual","apply","10.0.0.42/24",(char *)bad_option[i]};
        check(run(5,args)==2&&!manual_calls&&!calls&&!sleeps,"invalid manual option never reaches configuration syscall");
    }
    const char *duplicate[]={"dns=1.2.3.4","dns2=-","route=7,0.0.0.0/0,-,0"};
    for(unsigned i=0;i<3;i++){
        reset();char *args[]={"netcfg","manual","apply","10.0.0.42/24",(char *)duplicate[i],(char *)duplicate[i]};
        check(run(6,args)==2&&!manual_calls&&!calls,"duplicate options never silently overwrite requested configuration");
    }
    char *all[]={"netcfg","manual","apply","10.0.0.42/24","dns=-","dns2=-",
        "route=0,10.0.0.0/24,-,0","route=1,10.0.1.0/24,-,1","route=2,10.0.2.0/24,-,2","route=3,10.0.3.0/24,-,3",
        "route=4,10.0.4.0/24,-,4","route=5,10.0.5.0/24,-,5","route=6,10.0.6.0/24,-,6","route=7,10.0.7.0/24,-,7"};
    check(el_manual_config_init(&expected,address,24),"full expected configuration init");
    for(unsigned i=0;i<8;i++){unsigned char net[]={10,0,(unsigned char)i,0};check(el_manual_config_route(&expected,i,net,24,0,i),"full independent route bytes");}
    reset();manual_reply(1,1,&expected);
    check(run(14,all)==0&&manual_calls==1&&!memcmp(&manual_input,&expected,160)&&write_calls==11
          &&strstr(captured,"dns none (no DHCP fallback)")&&strstr(captured,"route7 10.0.7.0/24 via - metric=7"),"all eight routes and no DNS fit bounded complete records");
    for(unsigned mode=1;mode<=5;mode++){
        reset();manual_reply(1,1,&expected);short_output=mode;
        check(run(14,all)==23&&manual_calls==1&&write_calls==1&&!captured_size,"manual short failed or interrupted output never retries a transaction");
        reset();manual_reply(1,1,&expected);short_output=mode;fail_after=2;
        check(run(14,all)==23&&manual_calls==1&&write_calls==3&&!strstr(captured,"route0"),"manual later record failure is terminal");
    }
    for(unsigned action=0;action<3;action++){
        reset();syscall_result=-13;char **args=action==0?status:action==1?all:clear;
        check(run(action==1?14:3,args)==1&&manual_calls==1&&!calls&&!sleeps&&strstr(captured,"manual error=13")&&!strstr(captured,"manual applied"),"manual permission denial has no DHCP fallback");
        reset();syscall_result=-EL_INTR;check(run(action==1?14:3,args)==130&&manual_calls==1&&!captured_size,"manual interruption preserved without fallback");
    }
    reset();manual_reply(1,1,&expected);manual_fixture.bytes[112]^=1;
    check(run(14,all)==1&&manual_calls==1&&!strstr(captured,"manual applied"),"mismatched kernel configuration never rendered");
    reset();manual_reply(0,0,0);manual_fixture.bytes[56]=1;
    check(run(3,status)==1&&manual_calls==1&&!strstr(captured,"net3 manual"),"malformed manual status never rendered");
    reset();manual_reply(0,0,0);syscall_result=255;check(run(3,status)==1&&manual_calls==1,"short manual status rejected");
    char *extra[]={"netcfg","manual","clear","now=1"},*missing[]={"netcfg","manual"};
    reset();check(run(4,extra)==2&&!manual_calls&&!calls,"clear accepts no caller clock or interface");
    reset();check(run(2,missing)==2&&!manual_calls&&!calls,"manual missing action rejected before control");
    printf("MANUAL_CONFIG_CLI_NATIVE_OK checks=%u ring3=false authority_granted=false\n",checks-begin);
}
