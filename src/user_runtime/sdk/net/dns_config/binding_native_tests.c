#include <stdio.h>
#include <string.h>

static unsigned checks,calls;
static el_dns_binding_snapshot response;
static el_dns_binding_snapshot *expected_out;
static el_u64 expected[8];
static el_u64 expected_handle=77;
static el_i64 mocked=77;
static el_i64 mocked_status=EL_DNS_BINDING_STATUS_BYTES;
static int fail(const char *why){printf("DNS_BINDING_NATIVE_FAIL %s\n",why);return 1;}
#define CHECK(x,why) do{checks++;if(!(x))return fail(why);}while(0)
static void put(unsigned at,el_u64 value){
    for(unsigned i=0;i<8;i++)response.bytes[at+i]=(unsigned char)(value>>(8*i));
}
static void ready(void){
    memset(&response,0,sizeof(response));
    put(0,1);put(8,128);put(16,2);
    for(unsigned i=0;i<4;i++)put(24+i*8,11+i);
    put(56,EL_DNS_BINDING_READY);put(72,EL_DNS_BINDING_ACTIVE);put(88,1);
    response.bytes[96]=10;response.bytes[97]=0;response.bytes[98]=0;response.bytes[99]=54;
}
static el_i64 mock_call(el_u64 number,el_u64 operation,el_u64 pointer,el_u64 length){
    calls++;
    if(number!=49||length!=64)return -EL_INVALID;
    const el_u64 *request=(const el_u64 *)pointer;
    if(operation==10){
        for(unsigned i=0;i<8;i++)if(request[i]!=expected[i]){printf("DNS_BINDING_NATIVE_MISMATCH word=%u got=%llu expected=%llu\n",i,request[i],expected[i]);return -EL_INVALID;}
        return mocked;
    }
    if(operation==11){
        if(request[0]!=1||request[1]!=expected_handle||request[2]!=(el_u64)expected_out
           ||request[3]!=128||request[4]||request[5]||request[6]||request[7])return -EL_INVALID;
        if(mocked<0)return mocked;
        ready();
        memcpy(expected_out,&response,sizeof(response));
        return mocked_status;
    }
    return -EL_INVALID;
}
int main(void){
    el_dns_binding_request request={{2,{11,12,13,14}},1,53000,3,1};
    expected[0]=1;expected[1]=2|((el_u64)1<<8)|((el_u64)3<<16)|((el_u64)1<<18)|((el_u64)53000<<32);
    expected[2]=11;expected[3]=12;expected[4]=13;expected[5]=14;expected[6]=0;expected[7]=0;
    CHECK(el_dns_binding_open(&request)==77,"open preserves positive owned handle");
    CHECK(calls==1,"op10 executes exactly once");
    unsigned before=calls;
    request.identity.interface_index=0;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"invalid interface rejected");
    request.identity.interface_index=2;request.dns_slot=2;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"invalid DNS slot rejected");
    request.dns_slot=1;request.local_port=0;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"zero local port rejected");
    request.local_port=53000;request.rights=0;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"empty rights rejected");
    request.rights=7;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"unknown rights rejected");
    request.rights=3;request.cloexec=2;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"invalid close-on-exec rejected");
    request.cloexec=1;request.identity.words[2]=0;CHECK(el_dns_binding_open(&request)==-EL_INVALID,"partial publication identity rejected");
    CHECK(calls==before,"invalid open arguments do not enter the kernel");

    ready();
    el_dns_binding_snapshot status;
    expected_out=&status;
    CHECK(el_dns_binding_status_query(77,&status)==0,"valid status snapshot accepted");
    CHECK(calls==before+1,"op11 executes exactly once");
    CHECK(el_dns_binding_word(status.bytes,16)==2&&el_dns_binding_word(status.bytes,88)==1,
          "original interface and selected secondary DNS are retained");
    CHECK(status.bytes[96]==10&&status.bytes[99]==54,"selected DNS address is retained");
    CHECK(el_dns_binding_valid(&status),"actual status response validates");
    for(unsigned at=0;at<128;at++){
        unsigned char saved=status.bytes[at];status.bytes[at]^=0xff;
        if(at==0||at==8||at==16||at==56||at==64||at==72||at==80||at==88||at>=100)
            CHECK(!el_dns_binding_valid(&status),"malformed ABI field is rejected");
        status.bytes[at]=saved;
    }
    for(unsigned at=24;at<56;at+=8){
        unsigned char saved[8];memcpy(saved,status.bytes+at,sizeof(saved));
        memset(status.bytes+at,0,8);
        CHECK(!el_dns_binding_valid(&status),"zero identity component is rejected");
        memcpy(status.bytes+at,saved,sizeof(saved));
    }
    put(0,1);put(8,128);put(16,2);for(unsigned i=0;i<4;i++)put(24+i*8,11+i);
    put(56,EL_DNS_BINDING_UNAVAILABLE);put(64,0x204);put(72,EL_DNS_BINDING_CLOSED);put(88,1);
    response.bytes[96]=10;response.bytes[97]=0;response.bytes[98]=0;response.bytes[99]=54;
    CHECK(el_dns_binding_valid(&response),"revoked status retains identity and valid unavailable detail");
    put(56,EL_DNS_BINDING_BLOCKED);put(64,7);
    CHECK(el_dns_binding_valid(&response),"blocked status detail validates");
    put(56,EL_DNS_BINDING_READY);put(64,1);
    CHECK(!el_dns_binding_valid(&response),"ready state forbids detail");
    put(56,EL_DNS_BINDING_STALE);put(64,0);put(72,EL_DNS_BINDING_RETIRE_FAILED);put(80,(el_u64)(el_i64)-5);
    CHECK(el_dns_binding_valid(&response),"failed retirement preserves negative errno");
    put(80,5);CHECK(!el_dns_binding_valid(&response),"retirement error must be negative errno");
    CHECK(el_dns_binding_status_query(0,&status)==-EL_INVALID,"zero handle refused before syscall");
    CHECK(el_dns_binding_status_query(77,0)==-EL_INVALID,"null output refused before syscall");
    CHECK(el_dns_binding_status_query(0x8000000000000000UL,&status)==-EL_INVALID,"unsigned handle overflow refused");
    before=calls;CHECK(calls==before,"invalid status arguments do not enter the kernel");
    request.identity.words[2]=13;
    mocked=-EL_AGAIN;CHECK(el_dns_binding_open(&request)==-EL_AGAIN,"open preserves original errno");
    CHECK(el_dns_binding_status_query(77,&status)==-EL_AGAIN,"status preserves original errno");
    mocked=77;mocked_status=127;CHECK(el_dns_binding_status_query(77,&status)==-EL_INVALID,"short status response rejected");
    printf("DNS_BINDING_NATIVE_OK checks=%u calls=%u\n",checks,calls);
    return 0;
}
