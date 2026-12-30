/* Actual CLI + SDK + file codec; only syscall boundary is modeled. */
static unsigned cli_checks,sleeps,network_calls,output_calls,retry_sleeps;
static el_u64 tick,io_delay;
static el_i64 sleep_error;
static unsigned sleep_mode,short_output;
static char captured[8192];static unsigned captured_size;
static void cli_check(int yes,const char *why){
    cli_checks++;if(!yes){fprintf(stderr,"MANUAL_REQUEST_CLI_NATIVE_FAIL %s\n",why);exit(1);}
}
static void cli_reset(void){
    reset();sleeps=network_calls=output_calls=retry_sleeps=0;tick=100;io_delay=0;
    sleep_error=0;sleep_mode=short_output=0;captured_size=0;captured[0]=0;
}
static el_i64 mock_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){
    if(n==4){cli_check(!a&&!b&&!c,"original tick reserved arguments");return (el_i64)tick;}
    if(n==26){
        sleeps++;cli_check(!b&&!c&&a>tick,"absolute future original sleep");
        if(sleep_mode||sleep_error)cli_check(sleeps==1,"interrupted reversed early or overdue sleep is terminal uncertain state");
        if(sleep_error)return sleep_error;
        if(!sleep_mode)tick=a;else if(sleep_mode==1)tick--;else if(sleep_mode==2)tick=a-1;else tick=a+6000;
        if(retry_sleeps&&sleeps>=retry_sleeps)sync_error=0;
        return 0;
    }
    if(n==49){network_calls++;return -13;}
    if(n==1&&(a==201||a==202)){
        output_calls++;if(short_output)return short_output==1?(el_i64)c-1:short_output==2?-EL_INTR:-5;
        cli_check(c&&((const char *)b)[c-1]=='\n'&&c<=256,"bounded complete output record");
        cli_check(captured_size+c<sizeof(captured),"bounded test output");
        memcpy(captured+captured_size,(const void *)b,(size_t)c);captured_size+=(unsigned)c;captured[captured_size]=0;return (el_i64)c;
    }
    el_i64 result=io_mock_call(n,a,b,c);
    if(n==15)tick+=io_delay;
    return result;
}
static int cli_run(el_u64 argc,char **argv){
    char *env[]={"ELARA_STDOUT=201","ELARA_STDERR=202",0};
    int result=el_main(argc,argv,env);
    cli_check(!network_calls,"manual file CLI never calls op15 DHCP query or socket control");return result;
}
int main(void){
    if(io_test_main())return 1;
    char *apply[]={"netcfg","manual","apply","10.0.2.42/24","dns2=10.0.2.3","route=7,0.0.0.0/0,10.0.2.2,321"};
    char *clear[]={"netcfg","manual","clear"},*status[]={"netcfg","manual","status"};
    el_manual_request expected=record(EL_MANUAL_REQUEST_APPLY),clear_record=record(EL_MANUAL_REQUEST_CLEAR);
    cli_reset();
    cli_check(cli_run(6,apply)==0&&opens==1&&writes==1&&syncs==1&&closes==1&&!live
        &&!memcmp(disk,&expected,192)&&strstr(captured,"desired saved (not Applied; netd reconciliation pending)")&&!sleeps,
        "saved desired apply is exact complete parsed record not Applied");
    cli_reset();seed(&expected);
    cli_check(cli_run(3,clear)==0&&!memcmp(disk,&clear_record,192)&&writes==1&&syncs==1&&!live,
        "clear stores tombstone rather than clearing live state or removing file");
    cli_reset();seed(&expected);
    cli_check(cli_run(3,status)==0&&!writes&&!syncs&&!sleeps&&!live&&strstr(captured,"desired apply (not an acknowledgement of Applied)")
        &&strstr(captured,"desired 10.0.2.42/24")&&strstr(captured,"desired-dns1 10.0.2.3")
        &&strstr(captured,"desired-route7 0.0.0.0/0 via 10.0.2.2 metric=321")&&!strstr(captured,"active "),
        "status renders full desired payload without pretending live snapshot");
    cli_reset();seed(&clear_record);
    cli_check(cli_run(3,status)==0&&strstr(captured,"desired clear (not an acknowledgement of DHCP)")&&!writes,"clear status is not DHCP confirmation");
    cli_reset();cli_check(cli_run(3,status)==0&&strstr(captured,"desired missing")&&!closes&&!writes,"missing desired has no implicit clear");
    cli_reset();seed(&expected);disk[191]^=1;
    cli_check(cli_run(3,status)==65&&strstr(captured,"desired corrupt")&&!writes&&!live,"corrupt desired is not rendered or repaired by status");
    cli_reset();open_error=-EL_AGAIN;
    cli_check(cli_run(3,status)==75&&!captured_size&&!writes&&!live,"read budget wait is not missing or success");
    for(unsigned stage=0;stage<5;stage++){
        cli_reset();seed(&clear_record);
        if(stage==0)open_error=-13;if(stage==1)write_error=-5;if(stage==2)sync_error=-5;if(stage==3)close_error=-EL_AGAIN;if(stage==4)sync_error=-EL_INTR;
        cli_check(cli_run(6,apply)==(stage==4?130:78)&&!strstr(captured,"desired saved")&&strstr(captured,"may already be visible")&&!sleeps,
            "write sync close errors cannot confirm saved or retry terminal operation");
    }
    cli_reset();seed(&clear_record);sync_error=-EL_AGAIN;retry_sleeps=3;
    cli_check(cli_run(6,apply)==0&&sleeps==3&&opens==1&&writes==1&&syncs==4&&closes==1&&!live&&!memcmp(disk,&expected,192),
        "CLI sync Again keeps single writer descriptor and original bytes");
    cli_reset();sync_error=-EL_AGAIN;
    cli_check(cli_run(6,apply)==78&&tick==6100&&sleeps==600&&writes==1&&opens==1&&live&&!strstr(captured,"desired saved"),
        "pending sync stops at original absolute deadline without rewriting");
    for(unsigned mode=0;mode<4;mode++){
        cli_reset();sync_error=-EL_AGAIN;
        if(!mode)sleep_error=-EL_INTR;else sleep_mode=mode;
        cli_check(cli_run(6,apply)==(mode?78:130)&&sleeps==1&&writes==1&&syncs==1&&live&&!strstr(captured,"desired saved"),
            "interrupted reversed early or overdue sleep is terminal uncertain state");
    }
    cli_reset();io_delay=6000;
    cli_check(cli_run(6,apply)==78&&writes==1&&syncs==1&&!live&&!strstr(captured,"desired saved"),
        "post-sync deadline checked before Saved output");
    cli_reset();tick=~(el_u64)0-10;
    cli_check(cli_run(6,apply)==78&&!opens&&!writes,"deadline overflow rejected before file mutation");
    const char *bad[]={"10.0.2.42/24x","10.0.2.42/33","10.0.2.42"};
    for(unsigned i=0;i<3;i++){
        cli_reset();char *args[]={"netcfg","manual","apply",(char *)bad[i]};
        cli_check(cli_run(4,args)==2&&!operations(),"complete address parse precedes all file operations");
    }
    cli_reset();char *duplicate[]={"netcfg","manual","apply","10.0.2.42/24","dns2=-","dns2=10.0.2.3"};
    cli_check(cli_run(6,duplicate)==2&&!operations(),"duplicate option rejected before saving desired");
    cli_reset();char *extra[]={"netcfg","manual","clear","now=1"};
    cli_check(cli_run(4,extra)==2&&!operations(),"clear accepts no user clock or extra input");
    cli_reset();char *bad_env[]={"ELARA_STDOUT=201","ELARA_STDOUT=201",0};
    cli_check(el_main(6,apply,bad_env)==1&&!operations(),"invalid environment rejected before storage");
    for(unsigned mode=1;mode<=3;mode++){
        cli_reset();short_output=mode;
        cli_check(cli_run(6,apply)==23&&writes==1&&syncs==1&&output_calls==1&&!live&&!captured_size,
            "failed acknowledgement output cannot retry already-saved request");
        cli_reset();short_output=mode;seed(&expected);
        cli_check(cli_run(3,status)==23&&output_calls==1&&!writes&&!live,"failed status output is terminal complete record");
    }
    printf("MANUAL_REQUEST_CLI_NATIVE_OK checks=%u file_checks=%u ring3=false\n",cli_checks,checks);return 0;
}
