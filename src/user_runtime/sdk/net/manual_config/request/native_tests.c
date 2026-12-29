/* Appended to and re-runs the actual op15 SDK contract. */
static unsigned request_checks;
#define REQUEST_CHECK(x,s) do{request_checks++;if(!(x)){printf("MANUAL_REQUEST_NATIVE_FAIL %s\n",s);return 1;}}while(0)
static int request_same(const unsigned char *a,const unsigned char *b,unsigned count){
    for(unsigned i=0;i<count;i++)if(a[i]!=b[i])return 0;return 1;
}
int main(void){
    if(sdk_contract_main())return 1;
    const unsigned char ip[4]={10,0,2,42},dns[4]={10,0,2,3},gateway[4]={10,0,2,2},network[4]={0};
    el_manual_config config,decoded,unchanged;
    REQUEST_CHECK(el_manual_config_init(&config,ip,24)&&el_manual_config_dns(&config,1,dns)
        &&el_manual_config_route(&config,7,network,0,gateway,321),"construct sparse desired configuration");
    el_manual_request record,apply,clear;
    REQUEST_CHECK(el_manual_request_encode(&apply,EL_MANUAL_REQUEST_APPLY,&config),"encode desired Apply");
    REQUEST_CHECK(el_manual_request_decode(apply.bytes,192,&decoded)==EL_MANUAL_REQUEST_APPLY
        &&request_same(decoded.bytes,config.bytes,160),"export import Apply full payload roundtrip");
    REQUEST_CHECK(el_manual_word(apply.bytes,8)==192&&el_manual_word(apply.bytes,16)==1
        &&apply.bytes[0]=='E'&&apply.bytes[7]=='1',"literal version size and action");
    REQUEST_CHECK(el_manual_request_encode(&clear,EL_MANUAL_REQUEST_CLEAR,0),"encode desired Clear");
    REQUEST_CHECK(el_manual_request_decode(clear.bytes,192,&decoded)==EL_MANUAL_REQUEST_CLEAR,"export import Clear roundtrip");
    el_manual_config zero={{0}};
    REQUEST_CHECK(request_same(decoded.bytes,zero.bytes,160),"Clear carries no cached Apply");
    for(unsigned i=0;i<160;i++)unchanged.bytes[i]=0x71;
    for(unsigned at=0;at<192;at++)for(unsigned bit=0;bit<8;bit++){
        record=apply;record.bytes[at]^=(unsigned char)(1U<<bit);decoded=unchanged;
        REQUEST_CHECK(el_manual_request_decode(record.bytes,192,&decoded)==EL_MANUAL_REQUEST_INVALID
            &&request_same(decoded.bytes,unchanged.bytes,160),"every damaged bit rejected without output mutation");
    }
    /* Checksum is not the semantic gate: all following cases recompute it. */
    for(unsigned at=0;at<8;at++){
        record=apply;record.bytes[at]^=1;request_put(record.bytes,184,request_hash(record.bytes));decoded=unchanged;
        REQUEST_CHECK(el_manual_request_decode(record.bytes,192,&decoded)==0
            &&request_same(decoded.bytes,unchanged.bytes,160),"unknown version rejected with valid checksum");
    }
    for(unsigned at=8;at<16;at++){
        record=apply;record.bytes[at]^=1;request_put(record.bytes,184,request_hash(record.bytes));
        REQUEST_CHECK(el_manual_request_decode(record.bytes,192,&decoded)==0,"wrong declared size rejected with valid checksum");
    }
    for(unsigned kind=0;kind<256;kind++)if(kind!=1&&kind!=2){
        record=apply;request_put(record.bytes,16,kind);request_put(record.bytes,184,request_hash(record.bytes));
        REQUEST_CHECK(el_manual_request_decode(record.bytes,192,&decoded)==0,"unknown action rejected with valid checksum");
    }
    record=clear;record.bytes[24]=1;request_put(record.bytes,184,request_hash(record.bytes));
    REQUEST_CHECK(el_manual_request_decode(record.bytes,192,&decoded)==0,"Clear cannot hide payload with valid checksum");
    record=apply;record.bytes[44]=33;request_put(record.bytes,184,request_hash(record.bytes));
    REQUEST_CHECK(el_manual_request_decode(record.bytes,192,&decoded)==0,"Apply still requires SDK semantic validation");
    for(unsigned size=0;size<257;size++)if(size!=192){
        decoded=unchanged;
        REQUEST_CHECK(el_manual_request_decode(apply.bytes,size,&decoded)==0
            &&request_same(decoded.bytes,unchanged.bytes,160),"all short and trailing lengths rejected before copy");
    }
    record=clear;
    REQUEST_CHECK(!el_manual_request_encode(&record,EL_MANUAL_REQUEST_CLEAR,&config)
        &&request_same(record.bytes,clear.bytes,192),"Clear rejects stray input without mutation");
    REQUEST_CHECK(!el_manual_request_encode(&record,EL_MANUAL_REQUEST_APPLY,0)
        &&request_same(record.bytes,clear.bytes,192),"Apply requires payload without mutation");
    REQUEST_CHECK(!el_manual_request_encode(&record,EL_MANUAL_REQUEST_INVALID,0)
        &&request_same(record.bytes,clear.bytes,192),"invalid encoder action preserves output");
    REQUEST_CHECK(!el_manual_request_encode(0,EL_MANUAL_REQUEST_APPLY,&config)
        &&el_manual_request_decode(0,192,&decoded)==0
        &&el_manual_request_decode(apply.bytes,192,0)==0,"null arguments fail closed");
    union {el_manual_request request;el_manual_config config;} alias;
    alias.config=config;
    REQUEST_CHECK(el_manual_request_encode(&alias.request,EL_MANUAL_REQUEST_APPLY,&alias.config)
        &&request_same(alias.request.bytes,apply.bytes,192),"encode alias uses private complete record");
    REQUEST_CHECK(el_manual_request_decode(alias.request.bytes,192,&alias.config)==EL_MANUAL_REQUEST_APPLY
        &&request_same(alias.config.bytes,config.bytes,160),"decode alias validates before publish");
    printf("MANUAL_REQUEST_NATIVE_OK checks=%u ring3=false\n",request_checks);return 0;
}
