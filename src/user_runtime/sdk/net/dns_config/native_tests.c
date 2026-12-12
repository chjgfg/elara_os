#include <stdio.h>
static unsigned checks,calls;
static el_dns_config response;
static el_u64 expected_words[4];
static el_i64 mocked_result=128;
static int fail(const char *s){printf("DNS_CONFIG_NATIVE_FAIL %s\n",s);return 1;}
#define CHECK(x,s) do{checks++;if(!(x))return fail(s);}while(0)
static void put(unsigned at,el_u64 n){for(unsigned i=0;i<8;i++)response.bytes[at+i]=(unsigned char)(n>>(i*8));}
static void clear(void){for(unsigned i=0;i<128;i++)response.bytes[i]=0;}
static void ready(void){
    clear();put(0,1);put(8,128);put(16,1);for(unsigned i=0;i<4;i++)put(24+i*8,i+11);put(56,1);put(72,1003);
    for(unsigned i=0;i<3;i++){response.bytes[80+i*4]=10;response.bytes[83+i*4]=(unsigned char)(i==2?42:53+i);}
    response.bytes[92]=24;response.bytes[93]=3;put(96,2);put(104,20002);put(112,35002);put(120,40002);
}
static el_i64 mock_call(el_u64 n,el_u64 op,el_u64 pointer,el_u64 bytes){
    calls++;if(n!=49||op!=9||bytes!=64)return -EL_INVALID;
    const el_u64 *request=(const el_u64 *)pointer;
    if(request[0]!=1||request[1]!=(expected_words[0]?((el_u64)1<<32)|1:1)||request[7]!=128)return -EL_INVALID;
    for(unsigned i=0;i<4;i++)if(request[2+i]!=expected_words[i])return -EL_INVALID;
    if(mocked_result<0)return mocked_result;
    el_dns_config *out=(el_dns_config *)request[6];for(unsigned i=0;i<128;i++)out->bytes[i]=response.bytes[i];return mocked_result;
}
int main(void){
    el_dns_config out;el_dns_identity ticket;ready();
    CHECK(el_dns_config_query(1,0,&out)==0,"only actual DNS query syscall is permitted");
    CHECK(el_dns_config_identity(&out,&ticket)&&ticket.interface_index==1,"Ready identity decoded");
    for(unsigned i=0;i<4;i++)expected_words[i]=ticket.words[i];
    CHECK(el_dns_config_query(1,&ticket,&out)==0,"full expected identity sent");
    for(unsigned at=0;at<4;at++){el_u64 saved=el_dns_config_word(response.bytes,24+at*8);put(24+at*8,saved+1);CHECK(el_dns_config_query(1,&ticket,&out)==-EL_INVALID,"Ready must match every expected identity component");put(24+at*8,saved);}
    for(unsigned i=0;i<4;i++)expected_words[i]=0;
    clear();put(0,1);put(8,128);put(16,1);put(56,2);put(64,0x205);
    CHECK(el_dns_config_query(1,0,&out)==0&&el_dns_config_word(out.bytes,64)==0x205&&!el_dns_config_identity(&out,&ticket),"link-down loss detail remains a valid unavailable snapshot");
    ready();
    for(unsigned at=0;at<128;at++){
        unsigned char saved=response.bytes[at];response.bytes[at]^=0xff;
        if(at==0||at==8||at==16||at==56||at==64||at==92||at==93||at==94||at==95)CHECK(el_dns_config_query(1,0,&out)==-EL_INVALID,"malformed kernel bytes rejected");
        response.bytes[at]=saved;
    }
    for(unsigned i=0;i<4;i++){put(24+i*8,0);CHECK(!el_dns_config_valid(&response),"zero identity rejected");put(24+i*8,i+11);}
    put(72,40002);CHECK(!el_dns_config_valid(&response),"expired snapshot rejected");put(72,1);CHECK(!el_dns_config_valid(&response),"future lease rejected");ready();
    for(unsigned state=2;state<=5;state++){
        clear();put(0,1);put(8,128);put(16,1);put(56,state);put(64,state<=3?1:0);
        CHECK(el_dns_config_query(1,0,&out)==0,"explicit non-Ready state preserved");
        CHECK(!el_dns_config_identity(&out,&ticket),"non-Ready has no identity");
        for(unsigned at=24;at<128;at++)if(at<56||at>=80){response.bytes[at]=1;CHECK(!el_dns_config_valid(&response),"non-Ready cannot retain configuration");response.bytes[at]=0;}
    }
    ready();mocked_result=127;CHECK(el_dns_config_query(1,0,&out)==-EL_INVALID,"short result rejected");mocked_result=-EL_AGAIN;CHECK(el_dns_config_query(1,0,&out)==-EL_AGAIN,"original error preserved");mocked_result=128;
    unsigned before=calls;ticket.interface_index=2;CHECK(el_dns_config_query(1,&ticket,&out)==-EL_INVALID,"ticket from other slot refused before syscall");ticket.interface_index=1;ticket.words[0]=0;CHECK(el_dns_config_query(1,&ticket,&out)==-EL_INVALID,"partial expected identity refused before syscall");CHECK(el_dns_config_query(0,0,&out)==-EL_INVALID&&el_dns_config_query(5,0,&out)==-EL_INVALID&&el_dns_config_query(1,0,0)==-EL_INVALID,"invalid parameters refused");CHECK(calls==before,"invalid request no syscall");
    printf("DNS_CONFIG_NATIVE_OK checks=%u calls=%u\n",checks,calls);return 0;
}
