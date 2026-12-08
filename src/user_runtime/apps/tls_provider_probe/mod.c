#include "../../sdk/tls/platform.h"
#ifdef ELARA_TLS_TIME_PROBE
#include "../../sdk/tls/time.h"
#endif
#include <psa/crypto.h>
#include <psa/crypto_extra.h>
#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#include <mbedtls/x509.h>
/* No endpoint, authenticated time or trust anchor: not an HTTPS client. */
static el_u64 emitted;
static unsigned output_failed;
static void print(el_u64 fd,const void *p,el_u64 n){if(el_write_all(fd,p,n)!=(el_i64)n)output_failed=1;}
static unsigned address_vectors(void){
    static const struct {const char *text;size_t size;unsigned char bytes[16];} cases[]={
        {"127.0.0.1",4,{127,0,0,1}},{"192.0.2.1",4,{192,0,2,1}},
        {"::1",16,{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}},
        {"2001:db8::1",16,{0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1}},
        {"::ffff:192.0.2.1",16,{0,0,0,0,0,0,0,0,0,0,0xff,0xff,192,0,2,1}},
        {"256.1.1.1",0,{0}},{"1.2.3",0,{0}},{"1.2.3.4x",0,{0}},
        {"2001:::1",0,{0}},{"::1::",0,{0}},{"gggg::1",0,{0}},
        {"[::1]",0,{0}},{"www.baidu.com",0,{0}}
    };
    for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++){
        unsigned char bytes[16]={0};
        size_t n=mbedtls_x509_crt_parse_cn_inet_pton(cases[i].text,bytes);
        if(n!=cases[i].size||(n&&el_memcmp(bytes,cases[i].bytes,n)))return 1;
    }
    return 0;
}
static int send_hello(void *unused,const unsigned char *p,size_t n){
    (void)unused;if(!p||!n||n>4096)return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    emitted+=n;return (int)n;
}
static int no_peer(void *unused,unsigned char *p,size_t n){
    (void)unused;(void)p;(void)n;return MBEDTLS_ERR_SSL_WANT_READ;
}
static el_u64 setting(char **env,const char *key){
    for(unsigned i=0;env[i];i++){const char *p=env[i],*k=key;while(*k&&*p==*k){p++;k++;}
        if(!*k){el_u64 n=0;while(*p){if(*p<'0'||*p>'9'||n>(~0UL-9)/10)return 0;n=n*10+(*p++-'0');}return n;}}
    return 0;
}
static void number(el_u64 fd,el_u64 n){char s[24];unsigned i=0;do{s[i++]=(char)('0'+n%10);n/=10;}while(n);for(unsigned j=0;j<i/2;j++){char c=s[j];s[j]=s[i-j-1];s[i-j-1]=c;}print(fd,s,i);}
static void value(el_u64 fd,const char *name,el_u64 n){print(fd,name,el_strlen(name));number(fd,n);}
int bcmp(const void *a,const void *b,size_t n){return el_memcmp(a,b,n);}
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;el_u64 output=setting(env,"ELARA_STDOUT=");
    unsigned denied=(unsigned)setting(env,"ELARA_EXPECT_DENIED=");
#ifdef ELARA_TLS_TIME_PROBE
    el_tls_time time={0};
    el_u64 expected=setting(env,"ELARA_TIME_ERROR=");
    el_u64 maximum=setting(env,"ELARA_TIME_UNCERTAIN=")?1:5000000000UL;
    el_i64 clock=el_tls_time_read(setting(env,"ELARA_TLS_TIME="),maximum,&time);
    if(clock!=(expected?-(el_i64)expected:0))return 135;
    if(!clock&&(!el_tls_time_validity(&time,time.earliest,time.latest)||
        el_tls_time_validity(&time,time.earliest+1,time.latest)||
        el_tls_time_validity(&time,time.earliest,time.latest-1)))return 136;
    value(output,"TLS_TIME_GATE error=",clock<0?(el_u64)-clock:0);
    value(output," expected=",expected);value(output," generation=",time.generation);
    value(output," uncertainty_ns=",time.uncertainty_ns);value(output," source=",time.source);
    print(output,"\n",1);
    if(clock)return output_failed?137:83;
#endif
    if(address_vectors())return 134;
    if(el_tls_platform_begin(setting(env,"ELARA_ENTROPY="),el_ticks()+1000,1))return 130;
    int status=psa_crypto_init();unsigned error=0;
    mbedtls_ssl_context ssl;mbedtls_ssl_config config;
    mbedtls_ssl_init(&ssl);mbedtls_ssl_config_init(&config);
    if(denied){if(status==0)error=1;}
    else{
        if(status)error=2;
        unsigned char random[417]={0};
        if(!error&&psa_generate_random(random,sizeof(random)))error=3;
        el_tls_zeroize(random,sizeof(random));
        if(!error&&mbedtls_ssl_config_defaults(&config,MBEDTLS_SSL_IS_CLIENT,MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT))error=4;
        mbedtls_ssl_conf_authmode(&config,MBEDTLS_SSL_VERIFY_REQUIRED);
        if(!error&&mbedtls_ssl_setup(&ssl,&config))error=5;
        if(!error&&mbedtls_ssl_set_hostname(&ssl,"www.baidu.com"))error=6;
        mbedtls_ssl_set_bio(&ssl,0,send_hello,no_peer,0);
        if(!error&&mbedtls_ssl_handshake(&ssl)!=MBEDTLS_ERR_SSL_WANT_READ)error=7;
        if(!error&&!emitted)error=8;
    }
    mbedtls_ssl_free(&ssl);mbedtls_ssl_config_free(&config);mbedtls_psa_crypto_free();
    el_tls_platform_report report={0};if(el_tls_platform_end(&report))error=9;
    value(output,"TLS_PROVIDER version=",mbedtls_version_get_number());
    value(output," denied=",denied);value(output," error=",error);
    value(output," entropy_calls=",report.calls);value(output," seed_bytes=",report.seed_bytes);
    value(output," allocations=",report.allocations);value(output," live_bytes=",report.live_bytes);
    value(output," peak_bytes=",report.peak_bytes);value(output," clienthello_bytes=",emitted);
    value(output," source_error=",report.source_error<0?(el_u64)-report.source_error:0);
    print(output,"\n",1);
    return error||output_failed?133:83;
}
