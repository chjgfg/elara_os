#include "../../sdk/tls/platform.h"
#ifdef ELARA_TLS_TIME_PROBE
#include "../../sdk/tls/time.h"
#endif
#ifdef ELARA_TLS_ROOT_STORE_PROBE
#include "../../sdk/tls/roots/store.h"
#include "../../sdk/tls/roots/root_store.h"
#include "../../sdk/tls/roots/verify.h"
#include <mbedtls/x509_crt.h>
#endif
#include <psa/crypto.h>
#include <psa/crypto_extra.h>
#include <mbedtls/ssl.h>
#include <mbedtls/platform.h>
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
#ifdef ELARA_TLS_ROOT_STORE_PROBE
static int root_store_probe(el_u64 output,el_u64 deadline,unsigned expected_failure){
    el_tls_root_store store={.handle=-1};el_tls_root_entry entry;
    unsigned char der[EL_TLS_ROOT_DER_MAX];unsigned count=0;
    el_u64 started=el_ticks();
    int failure=1;
    el_i64 opened=el_tls_root_store_open(&store,deadline);
    value(output,"TLS_ROOT_STORE_OPEN error=",opened<0?(el_u64)-opened:0);
    print(output,"\n",1);
    if(opened<0){
        if(expected_failure==1&&opened==-2){static const char marker[]="TLS_ROOT_STORE_MISSING_REJECT_OK published=0\n";
            print(output,marker,sizeof(marker)-1);return output_failed?2:0;}
        return failure;
    }
    for(;;){
        el_i64 size=el_tls_root_store_next(&store,&entry,der,sizeof(der));
        if(!size)break;if(size<0){value(output,"TLS_ROOT_STORE_NEXT index=",count);value(output," error=",(el_u64)-size);value(output," ticks=",el_ticks()-started);print(output,"\n",1);
            if(expected_failure==2&&size==-EL_INVALID&&count+1==EL_TLS_ROOT_COUNT&&store.index==EL_TLS_ROOT_COUNT&&store.length==0){
                static const char marker[]="TLS_ROOT_STORE_TAMPER_REJECT_OK roots=113\n";print(output,marker,sizeof(marker)-1);failure=output_failed?2:0;
            }else failure=2;goto done;}
        mbedtls_x509_crt certificate;mbedtls_x509_crt_init(&certificate);
        int parsed=mbedtls_x509_crt_parse_der(&certificate,der,(size_t)size);
        if(parsed||certificate.next){mbedtls_x509_crt_free(&certificate);value(output,"TLS_ROOT_STORE_PARSE index=",count);value(output," error=",(el_u64)-parsed);print(output,"\n",1);failure=3;goto done;}
        mbedtls_x509_crt_free(&certificate);el_tls_zeroize(der,(size_t)size);count++;
    }
    failure=!expected_failure&&count==EL_TLS_ROOT_COUNT?0:4;
done:
    if(el_tls_root_store_close(&store))failure=5;
    el_tls_zeroize(der,sizeof(der));
    return failure;
}
static int root_store_failure_probe(el_u64 output,el_u64 time_handle,unsigned expected_failure){
    el_tls_root_verify context;el_tls_root_verify_init(&context,time_handle,el_ticks()+60000,5000000000UL);
    int result=el_tls_root_verify_prepare(&context);
    if(result!=MBEDTLS_ERR_X509_FATAL_ERROR||context.prepared_roots_ready||
       context.prepared_roots||context.prepared_root_count||context.candidate_count!=0||
       context.last_error!=(expected_failure==1?-2:-EL_INVALID)||context.failure_stage!=4)goto failed;
    {static const char marker[]="TLS_ROOT_STORE_FAIL_CLOSED_OK published=0 candidates=0\n";
     print(output,marker,sizeof(marker)-1);}
    el_tls_root_verify_free(&context);return output_failed?2:0;
failed:
    el_tls_root_verify_free(&context);return 1;
}
static int root_time_callback_probe(el_u64 output,el_u64 time_handle){
    el_tls_root_store store={.handle=-1};el_tls_root_entry entry;
    unsigned char der[EL_TLS_ROOT_DER_MAX];mbedtls_x509_crt cert;mbedtls_x509_crt_init(&cert);
    el_i64 status=el_tls_root_store_open(&store,el_ticks()+1800);
    if(status<0)goto failed;
    status=el_tls_root_store_next(&store,&entry,der,sizeof(der));
    if(status<=0||mbedtls_x509_crt_parse_der(&cert,der,(size_t)status)!=0)goto failed;
    if(el_tls_root_store_close(&store)<0)goto failed;
    el_tls_root_verify context;el_tls_root_verify_init(&context,time_handle,el_ticks()+1800,5000000000UL);
    uint32_t flags=0;
    cert.valid_from=(mbedtls_x509_time){.year=2020,.mon=1,.day=1};
    cert.valid_to=(mbedtls_x509_time){.year=2030,.mon=1,.day=1};
    status=el_tls_root_time_callback(&context,&cert,0,&flags);value(output,"TLS_ROOT_TIME_VALID status=",status<0?(el_u64)-status:0);value(output," flags=",flags);value(output," internal=",context.last_error<0?(el_u64)-context.last_error:context.last_error);print(output,"\n",1);if(status||flags)goto failed;
    flags=0;cert.valid_from=(mbedtls_x509_time){.year=2030,.mon=1,.day=1};
    cert.valid_to=(mbedtls_x509_time){.year=2035,.mon=1,.day=1};
    status=el_tls_root_time_callback(&context,&cert,0,&flags);value(output,"TLS_ROOT_TIME_FUTURE status=",status<0?(el_u64)-status:0);value(output," flags=",flags);print(output,"\n",1);if(status||!(flags&MBEDTLS_X509_BADCERT_FUTURE))goto failed;
    flags=0;cert.valid_from=(mbedtls_x509_time){.year=2010,.mon=1,.day=1};
    cert.valid_to=(mbedtls_x509_time){.year=2020,.mon=1,.day=1};
    status=el_tls_root_time_callback(&context,&cert,0,&flags);value(output,"TLS_ROOT_TIME_EXPIRED status=",status<0?(el_u64)-status:0);value(output," flags=",flags);print(output,"\n",1);if(status||!(flags&MBEDTLS_X509_BADCERT_EXPIRED))goto failed;
    flags=0;cert.valid_from=(mbedtls_x509_time){.year=2020,.mon=1,.day=1};
    cert.valid_to=(mbedtls_x509_time){.year=2030,.mon=1,.day=1};
    cert.valid_from=(mbedtls_x509_time){.year=2020,.mon=12,.day=31};
    cert.valid_to=(mbedtls_x509_time){.year=2030,.mon=12,.day=31};flags=0;
    if(el_tls_root_time_callback(&context,&cert,0,&flags)||flags)goto failed;
    cert.valid_from=(mbedtls_x509_time){.year=2024,.mon=2,.day=29};flags=0;
    if(el_tls_root_time_callback(&context,&cert,0,&flags)||flags)goto failed;
    cert.valid_from=(mbedtls_x509_time){.year=2023,.mon=2,.day=29};flags=0;
    if(el_tls_root_time_callback(&context,&cert,0,&flags)!=MBEDTLS_ERR_X509_FATAL_ERROR||
       context.last_error!=-EL_INVALID||context.failure_stage!=2)goto failed;
    {static const char marker[]="TLS_ROOT_CALENDAR_OK december=1 leap=1 invalid=1\n";print(output,marker,sizeof(marker)-1);}
    cert.valid_from=(mbedtls_x509_time){.year=2020,.mon=1,.day=1};
    cert.valid_to=(mbedtls_x509_time){.year=2030,.mon=1,.day=1};flags=0;
    context.candidate_count=1;el_memcpy(context.candidates[0].sha256,entry.sha256,32);
    context.candidates[0].distrust_after=1767225600UL;
    status=el_tls_root_time_callback(&context,&cert,0,&flags);value(output,"TLS_ROOT_TIME_DISTRUST status=",status<0?(el_u64)-status:0);value(output," flags=",flags);print(output,"\n",1);if(status||!(flags&MBEDTLS_X509_BADCERT_NOT_TRUSTED))goto failed;
    {static const unsigned char marker[]={84,76,83,95,82,79,79,84,95,84,73,77,69,95,67,65,95,67,65,76,76,66,65,67,75,95,82,73,78,71,51,95,79,75,10};print(output,marker,sizeof(marker));}
    mbedtls_x509_crt_free(&cert);el_tls_zeroize(der,sizeof(der));return output_failed?2:0;
failed:
    (void)el_tls_root_store_close(&store);mbedtls_x509_crt_free(&cert);el_tls_zeroize(der,sizeof(der));return 1;
}
#ifdef ELARA_TLS_CERT_CHAIN_PROBE
static int parse_test_certificate(const char *name,mbedtls_x509_crt *certificate){
    if(!name||!certificate)return -EL_INVALID;char path[96]="/etc/tls/test-chain/";
    size_t prefix=sizeof("/etc/tls/test-chain/")-1,n=el_strlen(name);
    if(!n||prefix+n>=sizeof(path))return -EL_INVALID;el_memcpy(path+prefix,name,n+1);
    el_i64 fd=el_open(path,prefix+n,EL_READ|EL_CLOEXEC);if(fd<0)return (int)fd;
    el_i64 length=el_length((el_u64)fd);unsigned char *der=NULL;el_i64 result=-EL_INVALID;
    if(length<=0||length>16384)goto done;
    der=mbedtls_calloc((size_t)length,1);if(!der){result=-EL_NOMEM;goto done;}
    el_u64 used=0,deadline=el_ticks()+60000;
    while(used<(el_u64)length&&el_ticks()<deadline){
        el_u64 request=(el_u64)length-used;if(request>256)request=256;
        el_i64 count=el_read((el_u64)fd,der+used,request);
        if(count>0&&(el_u64)count<=(el_u64)length-used)used+=(el_u64)count;
        else if(count==-EL_AGAIN)el_yield();else goto done;
    }
    if(used==(el_u64)length)result=mbedtls_x509_crt_parse_der(certificate,der,(size_t)used);
done:
    if(der){el_tls_zeroize(der,(size_t)length);mbedtls_free(der);}
    if(el_close((el_u64)fd)<0&&result==0)result=-EL_INVALID;return (int)result;
}
static el_i64 root_chain_internal_error;
static unsigned root_chain_failure_stage;
static int root_chain_failure_depth;
typedef struct { el_tls_root_verify verify; const char *fixture_root; el_u64 fixture_distrust_after; } root_chain_context;
static int root_chain_ca_callback(void *opaque,const mbedtls_x509_crt *child,mbedtls_x509_crt **candidates){
    *candidates=NULL;root_chain_context *context=opaque;mbedtls_x509_crt *production=NULL;
    int result=el_tls_root_ca_callback(&context->verify,child,&production);if(result)return result;
    if(production){mbedtls_x509_crt_free(production);mbedtls_free(production);}
    mbedtls_x509_crt *fixture=mbedtls_calloc(1,sizeof(*fixture));if(!fixture)return MBEDTLS_ERR_X509_FATAL_ERROR;
    mbedtls_x509_crt_init(fixture);result=parse_test_certificate(context->fixture_root,fixture);
    if(result){mbedtls_x509_crt_free(fixture);mbedtls_free(fixture);return result;}
    *candidates=fixture;context->verify.candidate_count=0;
    for(mbedtls_x509_crt *item=fixture;item;item=item->next){
        if(context->verify.candidate_count==EL_TLS_ROOT_CANDIDATES_MAX)return MBEDTLS_ERR_X509_FATAL_ERROR;
        unsigned index=context->verify.candidate_count++;size_t digest_size=0;
        if(psa_hash_compute(PSA_ALG_SHA_256,item->raw.p,item->raw.len,
           context->verify.candidates[index].sha256,32,&digest_size)!=PSA_SUCCESS||digest_size!=32)
            return MBEDTLS_ERR_X509_FATAL_ERROR;
        context->verify.candidates[index].distrust_after=item==fixture?context->fixture_distrust_after:0;
    }
    return 0;
}
static int verify_test_chain(const char *leaf_name,const char *root_name,const char *hostname,
                             root_chain_context *context,el_u64 distrust_after,uint32_t *flags){
    mbedtls_x509_crt chain;mbedtls_x509_crt_init(&chain);
    int parsed=0;
    if(!parsed)parsed=parse_test_certificate(leaf_name,&chain);
    if(!parsed)parsed=parse_test_certificate("intermediate.der",&chain);
    if(parsed){root_chain_internal_error=parsed;mbedtls_x509_crt_free(&chain);return MBEDTLS_ERR_X509_FATAL_ERROR;}
    context->fixture_root=root_name;context->fixture_distrust_after=distrust_after;*flags=0;
    context->verify.candidate_count=0;context->verify.last_error=0;
    int result=mbedtls_x509_crt_verify_with_ca_cb(&chain,root_chain_ca_callback,context,
        &mbedtls_x509_crt_profile_default,hostname,flags,el_tls_root_time_callback,&context->verify);
    if(context->verify.last_error<0){root_chain_internal_error=context->verify.last_error;root_chain_failure_stage=context->verify.failure_stage;root_chain_failure_depth=context->verify.failure_depth;result=MBEDTLS_ERR_X509_FATAL_ERROR;}
    mbedtls_x509_crt_free(&chain);
    return result;
}
static int verify_production_chain(const char *leaf_name,const char *issuer_name,const char *hostname,
                                   root_chain_context *context,uint32_t *flags){
    mbedtls_x509_crt chain;mbedtls_x509_crt_init(&chain);int parsed=0;
    if(!parsed)parsed=parse_test_certificate(leaf_name,&chain);
    if(!parsed)parsed=parse_test_certificate(issuer_name,&chain);
    if(parsed){root_chain_internal_error=parsed;mbedtls_x509_crt_free(&chain);return MBEDTLS_ERR_X509_FATAL_ERROR;}
    *flags=0;context->verify.candidate_count=0;context->verify.last_error=0;
    int result=mbedtls_x509_crt_verify_with_ca_cb(&chain,el_tls_root_ca_callback,&context->verify,
        &mbedtls_x509_crt_profile_default,hostname,flags,el_tls_root_time_callback,&context->verify);
    if(context->verify.last_error<0){root_chain_internal_error=context->verify.last_error;
        result=MBEDTLS_ERR_X509_FATAL_ERROR;}
    mbedtls_x509_crt_free(&chain);return result;
}
static int production_candidate_probe(el_u64 output,el_u64 time_handle){
    mbedtls_x509_crt chain;mbedtls_x509_crt_init(&chain);
    int parsed=parse_test_certificate("leaf-production-issuer-wrong-signature.der",&chain);
    if(parsed){root_chain_internal_error=parsed;mbedtls_x509_crt_free(&chain);return 1;}
    el_tls_root_verify verify;el_tls_root_verify_init(&verify,time_handle,el_ticks()+60000,5000000000UL);
    if(el_tls_root_verify_prepare(&verify)||!verify.prepared_roots_ready||
       verify.prepared_root_count!=EL_TLS_ROOT_COUNT)goto failed;
    uint32_t flags=0;
    int result=mbedtls_x509_crt_verify_with_ca_cb(&chain,el_tls_root_ca_callback,&verify,
        &mbedtls_x509_crt_profile_default,"www.baidu.com",&flags,el_tls_root_time_callback,&verify);
    value(output,"TLS_ROOT_PRODUCTION_CANDIDATE result=",result<0?(el_u64)-result:0);
    value(output," flags=",flags);value(output," candidates=",verify.candidate_count);print(output,"\n",1);
    int accepted=verify.candidate_count>0&&result==MBEDTLS_ERR_X509_CERT_VERIFY_FAILED&&flags!=0;
    el_tls_root_verify_free(&verify);mbedtls_x509_crt_free(&chain);
    if(!accepted)return 1;
    static const char marker[]="TLS_ROOT_PRODUCTION_CANDIDATE_REJECT_OK direct=1 wrong_signature=1\n";
    print(output,marker,sizeof(marker)-1);return output_failed?2:0;
failed:
    el_tls_root_verify_free(&verify);mbedtls_x509_crt_free(&chain);return 1;
}
static int root_chain_probe(el_u64 output,el_u64 time_handle){
    root_chain_context context;el_memset(&context,0,sizeof(context));
    el_tls_root_verify_init(&context.verify,time_handle,el_ticks()+60000,5000000000UL);
    int failure=1;
    if(el_tls_root_verify_prepare(&context.verify)||!context.verify.prepared_roots_ready||
       context.verify.prepared_root_count!=EL_TLS_ROOT_COUNT)goto done;
    {static const char marker[]="TLS_ROOT_PREPARED_OK roots=113 authenticated_bundle=1 parsed=113\n";
     print(output,marker,sizeof(marker)-1);}
    uint32_t flags=0;int result=0;
    failure=production_candidate_probe(output,time_handle);if(failure)goto done;
    result=verify_production_chain("public-baidu-leaf.der","public-baidu-issuer.der",
        "www.baidu.com",&context,&flags);
    value(output,"TLS_ROOT_PUBLIC_BAIDU result=",result<0?(el_u64)-result:0);
    value(output," flags=",flags);value(output," candidates=",context.verify.candidate_count);
    value(output," internal=",context.verify.last_error<0?(el_u64)-context.verify.last_error:context.verify.last_error);
    value(output," parse=",root_chain_internal_error<0?(el_u64)-root_chain_internal_error:root_chain_internal_error);
    print(output,"\n",1);
    if(result||flags||context.verify.candidate_count==0){failure=1;goto done;}
    value(output,"TLS_ROOT_YOUTUBE_FALLBACK scans=",context.verify.issuer_fallback_scans);
    value(output," roots=",context.verify.issuer_fallback_roots);print(output,"\n",1);
    if(context.verify.issuer_fallback_scans!=1||
       context.verify.issuer_fallback_roots!=EL_TLS_ROOT_COUNT){failure=1;goto done;}
    result=verify_production_chain("public-youtube-leaf.der","public-youtube-issuer.der",
        "www.youtube.com",&context,&flags);
    value(output,"TLS_ROOT_PUBLIC_YOUTUBE result=",result<0?(el_u64)-result:0);
    value(output," flags=",flags);value(output," candidates=",context.verify.candidate_count);
    value(output," internal=",context.verify.last_error<0?(el_u64)-context.verify.last_error:context.verify.last_error);
    value(output," parse=",root_chain_internal_error<0?(el_u64)-root_chain_internal_error:root_chain_internal_error);
    print(output,"\n",1);
    if(result||flags||context.verify.candidate_count==0){failure=1;goto done;}
    result=verify_test_chain("leaf-valid.der","root.der","www.baidu.com",&context,0,&flags);
    value(output,"TLS_ROOT_CHAIN_VALID status=",result<0?(el_u64)-result:0);value(output," flags=",flags);value(output," internal=",root_chain_internal_error<0?(el_u64)-root_chain_internal_error:root_chain_internal_error);value(output," stage=",root_chain_failure_stage);value(output," depth=",(el_u64)root_chain_failure_depth);print(output,"\n",1);
    if(result||flags){failure=1;goto done;}
    mbedtls_x509_crt usage;mbedtls_x509_crt_init(&usage);
    if(parse_test_certificate("leaf-valid.der",&usage)||el_tls_root_server_usage(&usage)){mbedtls_x509_crt_free(&usage);failure=1;goto done;}
    mbedtls_x509_crt_free(&usage);
    result=verify_test_chain("leaf-valid.der","root.der","www.youtube.com",&context,0,&flags);
    value(output,"TLS_ROOT_CHAIN_HOST result=",result<0?(el_u64)-result:0);value(output," flags=",flags);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!(flags&MBEDTLS_X509_BADCERT_CN_MISMATCH)){failure=1;goto done;}
    result=verify_test_chain("leaf-expired.der","root.der","www.baidu.com",&context,0,&flags);
    value(output,"TLS_ROOT_CHAIN_EXPIRED result=",result<0?(el_u64)-result:0);value(output," flags=",flags);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!(flags&MBEDTLS_X509_BADCERT_EXPIRED)){failure=1;goto done;}
    result=verify_test_chain("leaf-future.der","root.der","www.baidu.com",&context,0,&flags);
    value(output,"TLS_ROOT_CHAIN_FUTURE result=",result<0?(el_u64)-result:0);value(output," flags=",flags);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!(flags&MBEDTLS_X509_BADCERT_FUTURE)){failure=1;goto done;}
    result=verify_test_chain("leaf-client-auth.der","root.der","www.baidu.com",&context,0,&flags);
    mbedtls_x509_crt_init(&usage);int usage_parse=parse_test_certificate("leaf-client-auth.der",&usage);
    int usage_result=usage_parse?usage_parse:el_tls_root_server_usage(&usage);mbedtls_x509_crt_free(&usage);
    value(output,"TLS_ROOT_CHAIN_EKU verify=",result<0?(el_u64)-result:0);value(output," usage=",usage_result<0?(el_u64)-usage_result:0);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!(flags&MBEDTLS_X509_BADCERT_EXT_KEY_USAGE)||usage_result==0){failure=1;goto done;}
    result=verify_test_chain("leaf-bad-signature.der","root.der","www.baidu.com",&context,0,&flags);
    value(output,"TLS_ROOT_CHAIN_SIGNATURE result=",result<0?(el_u64)-result:0);value(output," flags=",flags);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!flags){failure=1;goto done;}
    result=verify_test_chain("leaf-valid.der","root-untrusted.der","www.baidu.com",&context,0,&flags);
    value(output,"TLS_ROOT_CHAIN_UNTRUSTED result=",result<0?(el_u64)-result:0);value(output," flags=",flags);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!(flags&MBEDTLS_X509_BADCERT_NOT_TRUSTED)){failure=1;goto done;}
    result=verify_test_chain("leaf-valid.der","root.der","www.baidu.com",&context,1767225600UL,&flags);
    value(output,"TLS_ROOT_CHAIN_DISTRUST result=",result<0?(el_u64)-result:0);value(output," flags=",flags);print(output,"\n",1);
    if(result!=MBEDTLS_ERR_X509_CERT_VERIFY_FAILED||!(flags&MBEDTLS_X509_BADCERT_NOT_TRUSTED)){failure=1;goto done;}
    static const char marker[]="TLS_ROOT_CHAIN_FIXTURES_OK valid=1 host=1 expired=1 future=1 eku=1 signature=1 untrusted=1 distrust=1 prod_candidate=1 baidu=1 youtube=1\n";
    print(output,marker,sizeof(marker)-1);failure=output_failed?2:0;
done:
    el_tls_root_verify_free(&context.verify);return failure;
}
#endif
static int root_ca_callback_probe(el_u64 output,el_u64 time_handle){
    el_tls_root_store store={.handle=-1};el_tls_root_entry entry;
    unsigned char der[EL_TLS_ROOT_DER_MAX];mbedtls_x509_crt root,child;
    mbedtls_x509_crt_init(&root);mbedtls_x509_crt_init(&child);
    el_tls_root_verify context;el_tls_root_verify_init(&context,time_handle,el_ticks()+60000,5000000000UL);
    el_i64 opened=el_tls_root_store_open(&store,context.deadline);
    if(opened<0)goto failed;
    el_i64 size=el_tls_root_store_next(&store,&entry,der,sizeof(der));
    if(size<=0||mbedtls_x509_crt_parse_der(&root,der,(size_t)size)!=0)goto failed;
    if(el_tls_root_store_close(&store)<0)goto failed;
    int prepared=el_tls_root_verify_prepare(&context);
    value(output,"TLS_ROOT_PREPARE_CALLBACK status=",prepared<0?(el_u64)-prepared:0);
    value(output," internal=",context.last_error<0?(el_u64)-context.last_error:context.last_error);
    value(output," stage=",context.failure_stage);value(output," ready=",context.prepared_roots_ready);
    value(output," count=",context.prepared_root_count);print(output,"\n",1);
    if(prepared||!context.prepared_roots_ready||context.prepared_root_count!=EL_TLS_ROOT_COUNT)goto failed;
    {static const char marker[]="TLS_ROOT_PREPARE_CALLBACK_PROBE_OK roots=113\n";
     print(output,marker,sizeof(marker)-1);}
    child.issuer=root.subject;
    mbedtls_x509_crt *candidates=0;
    int result=el_tls_root_ca_callback(&context,&child,&candidates);
    unsigned found=0;
    if(!result)for(mbedtls_x509_crt *p=candidates;p;p=p->next)
        if(p->raw.len==root.raw.len&&el_memcmp(p->raw.p,root.raw.p,root.raw.len)==0)found++;
    value(output,"TLS_ROOT_PREPARED_CA result=",result<0?(el_u64)-result:0);
    value(output," candidates=",context.candidate_count);value(output," found=",found);print(output,"\n",1);
    if(candidates){mbedtls_x509_crt_free(candidates);mbedtls_free(candidates);}
    if(result||context.candidate_count!=1||found!=1)goto failed;
    static unsigned char common_name_oid[]={0x55,0x04,0x03};
    static unsigned char absent_name[]={101,108,97,114,97,45,110,111,45,115,117,99,104,45,114,111,111,116,46,105,110,118,97,108,105,100};
    mbedtls_x509_name unmatched={0};unmatched.oid.tag=MBEDTLS_ASN1_OID;
    unmatched.oid.p=common_name_oid;unmatched.oid.len=sizeof(common_name_oid);
    unmatched.val.tag=MBEDTLS_ASN1_UTF8_STRING;unmatched.val.p=absent_name;unmatched.val.len=sizeof(absent_name);
    child.issuer=unmatched;
    result=el_tls_root_ca_callback(&context,&child,&candidates);
    value(output,"TLS_ROOT_PREPARED_CA_MISS result=",result<0?(el_u64)-result:0);
    value(output," candidates=",context.candidate_count);print(output,"\n",1);
    if(candidates){mbedtls_x509_crt_free(candidates);mbedtls_free(candidates);}
    if(result||context.candidate_count)goto failed;
    static const char marker[]="TLS_ROOT_CA_CALLBACK_RING3_OK positive=1 negative=1\n";
    print(output,marker,sizeof(marker)-1);el_tls_root_verify_free(&context);mbedtls_x509_crt_free(&root);
    el_tls_zeroize(der,sizeof(der));
    return output_failed?2:0;
failed:
    (void)el_tls_root_store_close(&store);el_tls_root_verify_free(&context);mbedtls_x509_crt_free(&root);
    el_tls_zeroize(der,sizeof(der));return 1;
}
#endif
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
    if(!clock){
        const el_i64 margin=86400;
        if(time.earliest<(-62135596800LL)+margin+1||
           time.latest>253402300799LL-margin-1||
           !el_tls_time_validity(&time,time.earliest-margin,time.latest+margin)||
           el_tls_time_validity(&time,time.latest+margin+1,time.latest+margin+1)||
           el_tls_time_validity(&time,time.earliest-margin-1,time.earliest-margin-1))return 136;
    }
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
#ifdef ELARA_TLS_ROOT_STORE_PROBE
        el_u64 root_failure=setting(env,"ELARA_TLS_ROOT_STORE_EXPECT_FAILURE=");
        if(!error&&root_store_probe(output,el_ticks()+1800,(unsigned)root_failure))error=10;
        if(!error&&root_failure&&
           root_store_failure_probe(output,setting(env,"ELARA_TLS_TIME="),(unsigned)root_failure))error=17;
        if(!root_failure){
        if(!error&&root_ca_callback_probe(output,setting(env,"ELARA_TLS_TIME=")))error=14;
        if(!error&&root_time_callback_probe(output,setting(env,"ELARA_TLS_TIME=")))error=15;
#ifdef ELARA_TLS_CERT_CHAIN_PROBE
        if(!error&&root_chain_probe(output,setting(env,"ELARA_TLS_TIME=")))error=16;
#endif
        }
        el_tls_root_verify root_verify;
        el_tls_root_verify_init(&root_verify,setting(env,"ELARA_TLS_TIME="),el_ticks()+1800,5000000000UL);
#endif
#ifdef ELARA_TLS_ROOT_STORE_PROBE
        if(!root_failure){
#endif
        unsigned char random[417]={0};
        if(!error&&psa_generate_random(random,sizeof(random)))error=3;
        el_tls_zeroize(random,sizeof(random));
        if(!error&&mbedtls_ssl_config_defaults(&config,MBEDTLS_SSL_IS_CLIENT,MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT))error=4;
        mbedtls_ssl_conf_authmode(&config,MBEDTLS_SSL_VERIFY_REQUIRED);
#ifdef ELARA_TLS_ROOT_STORE_PROBE
        if(!error&&el_tls_root_ssl_config(&config,&root_verify))error=11;
#endif
        if(!error&&mbedtls_ssl_setup(&ssl,&config))error=5;
        if(!error&&mbedtls_ssl_set_hostname(&ssl,"www.baidu.com"))error=6;
        mbedtls_ssl_set_bio(&ssl,0,send_hello,no_peer,0);
        if(!error&&mbedtls_ssl_handshake(&ssl)!=MBEDTLS_ERR_SSL_WANT_READ)error=7;
        if(!error&&!emitted)error=8;
#ifdef ELARA_TLS_ROOT_STORE_PROBE
        }
        if(root_failure&&emitted)error=18;
        if(!error&&!root_failure){static const char marker[]="TLS_ROOT_STORE_RING3_OK roots=113 authenticated_bundle=1 parsed=113\n";print(output,marker,sizeof(marker)-1);if(output_failed)error=12;}
#endif
    }
    mbedtls_ssl_free(&ssl);mbedtls_ssl_config_free(&config);mbedtls_psa_crypto_free();
    el_tls_platform_report report={0};if(el_tls_platform_end(&report))error=9;
    value(output,"TLS_PROVIDER version=",mbedtls_version_get_number());
    value(output," denied=",denied);value(output," error=",error);
    value(output," entropy_calls=",report.calls);value(output," seed_bytes=",report.seed_bytes);
    value(output," allocations=",report.allocations);value(output," live_bytes=",report.live_bytes);
    value(output," peak_bytes=",report.peak_bytes);value(output," clienthello_bytes=",emitted);
    value(output," peak_allocations=",report.peak_allocations);
    value(output," slot_exhaustions=",report.slot_exhaustions);
    value(output," byte_limit_exhaustions=",report.byte_limit_exhaustions);
    value(output," allocator_failures=",report.allocator_failures);
    value(output," source_error=",report.source_error<0?(el_u64)-report.source_error:0);
    print(output,"\n",1);
    return error||output_failed?133:83;
}
