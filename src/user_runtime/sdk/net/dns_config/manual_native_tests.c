/* Appended to the actual DNS query SDK fixture by the manual-config runner. */
int main(void){
    if(dhcp_fixture_main())return 1;
    unsigned before=checks;
    ready();response.bytes[94]=EL_DNS_SOURCE_MANUAL;
    for(unsigned at=96;at<128;at++)response.bytes[at]=0;
    CHECK(el_dns_config_valid(&response),"manual DNS is not a fabricated lease");
    el_dns_config out;el_dns_identity identity;
    CHECK(el_dns_config_query(1,0,&out)==0&&el_dns_config_identity(&out,&identity),
          "manual DNS uses the original query syscall and identity");
    for(unsigned at=96;at<128;at++){
        response.bytes[at]=1;
        CHECK(!el_dns_config_valid(&response),"manual source rejects every lease timestamp byte");
        response.bytes[at]=0;
    }
    for(unsigned source=2;source<256;source++){
        response.bytes[94]=(unsigned char)source;
        CHECK(!el_dns_config_valid(&response),"unknown DNS source is rejected");
    }
    response.bytes[94]=EL_DNS_SOURCE_MANUAL;response.bytes[95]=1;
    CHECK(!el_dns_config_valid(&response),"manual source keeps reserved byte zero");
    response.bytes[95]=0;
    for(unsigned detail=1;detail<4;detail++){
        put(64,detail);CHECK(!el_dns_config_valid(&response),"manual source cannot renew or rebind");
    }
    put(64,0);response.bytes[94]=EL_DNS_SOURCE_DHCP;
    CHECK(!el_dns_config_valid(&response),"DHCP source still requires real ordered deadlines");
    printf("MANUAL_DNS_SDK_OK checks=%u\n",checks-before);return 0;
}
