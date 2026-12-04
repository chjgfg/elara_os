"""Acceptance-only Ring3 coordinator; every lookup execs production getent.

The coordinator never calls a DNS resolver. DHCP runs in unmodified netd.
"""
SOURCE = r'''
#include "elara.h"
#include "net/dns_config/dns_config.h"
static el_u64 output,daemon,deadline;
static char line[384];static unsigned used;
static void trace(const char *s){while(*s){if(used==sizeof(line))el_exit(23);line[used++]=*s;if(*s++=='\n'){if(el_write_all(output,line,used)!=(el_i64)used)el_exit(23);used=0;}}}
static void number(el_u64 v){char b[24];unsigned n=sizeof(b)-1;b[n]=0;do{b[--n]=(char)('0'+v%10);v/=10;}while(v);trace(b+n);}
static void setting(char *p,const char *key,el_u64 v){while(*key)*p++=*key++;char b[24];unsigned n=0;do{b[n++]=(char)('0'+v%10);v/=10;}while(v);while(n)*p++=b[--n];*p=0;}
static int same(const el_dns_identity *a,const el_dns_identity *b){return a->interface_index==b->interface_index&&el_memcmp(a->words,b->words,sizeof(a->words))==0;}
static int pause(void){return el_ticks()<deadline&&!el_sleep_until(el_ticks()+1);}
static el_i64 spawn(const el_launch *request){for(;;){if(el_ticks()>=deadline)return -EL_AGAIN;el_i64 r=el_spawn(request);if(r!=-EL_AGAIN)return r;if(!pause())return -EL_AGAIN;}}
static el_i64 wait(el_u64 child){for(;;){if(el_ticks()>=deadline)return -EL_AGAIN;el_i64 r=el_wait(child);if(r!=-EL_AGAIN)return r;if(!pause())return -EL_AGAIN;}}
static int fail(unsigned code){trace("DHCP_SHELL_NSS_ERROR code=");number(code);trace(" tick=");number(el_ticks());trace("\n");if(daemon)el_wait(daemon);return (int)code;}
static int getent(const char *phase,const char *host,int expected){
    el_dns_config before,after;if(el_dns_config_query(1,0,&before))return 0;
    if(expected&&(el_dns_config_word(before.bytes,56)!=EL_DNS_UNAVAILABLE))return 0;
    trace("DHCP_SHELL_NSS_BEGIN phase=");trace(phase);trace(" host=");trace(host);trace("\n");
    char out[48],err[48];setting(out,"ELARA_STDOUT=",output);setting(err,"ELARA_STDERR=",output);
    el_string args[3]={{"/bin/getent",11},{"hosts",5},{host,el_strlen(host)}};
    el_string env[2]={{out,el_strlen(out)},{err,el_strlen(err)}};el_u64 handles[1]={output};
    el_launch request={{"/bin/getent",11},args,3,env,2,handles,1};
    el_i64 child=spawn(&request);if(child<=0)return 0;el_i64 status=wait((el_u64)child);
    trace("DHCP_SHELL_NSS_END phase=");trace(phase);trace(" status=");number((el_u64)status);trace(" child=");number((el_u64)child);trace("\n");
    if(el_dns_config_query(1,0,&after))return 0;
    if(expected&&(el_dns_config_word(after.bytes,56)!=EL_DNS_UNAVAILABLE||el_dns_config_word(after.bytes,64)!=el_dns_config_word(before.bytes,64)))return 0;
    trace("DHCP_SHELL_NSS_WINDOW phase=");trace(phase);trace(" service_before=");number(el_dns_config_word(before.bytes,72));trace(" service_after=");number(el_dns_config_word(after.bytes,72));trace(" state_before=");number(el_dns_config_word(before.bytes,56));trace(" state_after=");number(el_dns_config_word(after.bytes,56));trace("\n");
    return status==expected;
}
static int curl(void){
    el_dns_config before,after;if(el_dns_config_query(1,0,&before)||el_dns_config_word(before.bytes,56)!=EL_DNS_READY)return 0;
    trace("DHCP_SHELL_NSS_BEGIN phase=http host=www.youtube.com\n");
    char out[48],err[48];setting(out,"ELARA_STDOUT=",output);setting(err,"ELARA_STDERR=",output);
    const char *url="http://www.youtube.com/chunked";
    el_string args[4]={{"/bin/curl",9},{"--http1.1",9},{"-i",2},{url,el_strlen(url)}};
    el_string env[2]={{out,el_strlen(out)},{err,el_strlen(err)}};el_u64 handles[1]={output};
    el_launch request={{"/bin/curl",9},args,4,env,2,handles,1};
    el_i64 child=spawn(&request);if(child<=0)return 0;el_i64 status=wait((el_u64)child);
    trace("DHCP_SHELL_NSS_END phase=http status=");number((el_u64)status);trace(" child=");number((el_u64)child);trace("\n");
    if(el_dns_config_query(1,0,&after)||el_dns_config_word(after.bytes,56)!=EL_DNS_READY)return 0;
    trace("DHCP_SHELL_NSS_WINDOW phase=http service_before=");number(el_dns_config_word(before.bytes,72));trace(" service_after=");number(el_dns_config_word(after.bytes,72));trace(" state_before=");number(el_dns_config_word(before.bytes,56));trace(" state_after=");number(el_dns_config_word(after.bytes,56));trace("\n");
    return status==0;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=2)return 200;int loss=el_equal(argv[1],"nak")?2:el_equal(argv[1],"expiry")?1:0;
    if(!loss&&!el_equal(argv[1],"t1")&&!el_equal(argv[1],"t2"))return 201;
    for(unsigned i=0;env[i];i++)if(el_memcmp(env[i],"ELARA_STDOUT=",13)==0){const char *p=env[i]+13;while(*p>='0'&&*p<='9')output=output*10+(el_u64)(*p++-'0');if(*p)return 202;}
    if(!output)return 203;el_u64 anchor=el_ticks();if(anchor>~(el_u64)0-2800)return 204;deadline=anchor+2100;
    char out[48];setting(out,"ELARA_STDOUT=",output);
    el_string args[3]={{"netd",4},{"--for-ticks",11},{"2300",4}},settings[1]={{out,el_strlen(out)}};el_u64 handles[1]={output};
    el_launch launch={{"/bin/netd",9},args,3,settings,1,handles,1};el_i64 child=el_spawn(&launch);if(child<=0)return fail(205);daemon=(el_u64)child;
    trace("DHCP_SHELL_NSS_START scenario=");trace(argv[1]);trace(" child=");number(daemon);trace("\n");
    el_dns_config config;el_dns_identity original,current;unsigned acquired=0,withdrawn=0,recovered=0;
    for(;;){
        if(el_ticks()>=deadline)return fail(206);if(el_dns_config_query(1,0,&config))return fail(207);
        el_u64 state=el_dns_config_word(config.bytes,56),detail=el_dns_config_word(config.bytes,64);
        if(state==EL_DNS_READY){
            if(!el_dns_config_identity(&config,&current))return fail(208);
            if(!acquired){
                original=current;acquired=1;
                trace("DHCP_SHELL_NSS_INITIAL generation=");number(original.words[3]);trace(" obtained=");number(el_dns_config_word(config.bytes,96));trace(" renew=");number(el_dns_config_word(config.bytes,104));trace(" rebind=");number(el_dns_config_word(config.bytes,112));trace(" expires=");number(el_dns_config_word(config.bytes,120));trace("\n");
                if(!getent("initial","www.baidu.com",0))return fail(209);
            }else if(!same(&original,&current)){
                if(loss&&!withdrawn)return fail(210);el_dns_config old;if(el_dns_config_query(1,&original,&old)||el_dns_config_word(old.bytes,56)!=EL_DNS_STALE)return fail(211);
                trace("DHCP_SHELL_NSS_REPLACED generation=");number(current.words[3]);trace(" obtained=");number(el_dns_config_word(config.bytes,96));trace(" old_identity=stale\n");
                if(!getent("recovered","www.youtube.com",0))return fail(212);
                if(!curl())return fail(217);recovered=1;break;
            }
        }else if(acquired&&!withdrawn){
            if(!loss||state!=EL_DNS_UNAVAILABLE||detail!=(el_u64)(0x200+loss))return fail(213);
            trace("DHCP_SHELL_NSS_WITHDRAWN detail=");number(detail);trace(" tick=");number(el_ticks());trace("\n");
            if(!getent("withdrawn","www.baidu.com",1))return fail(214);withdrawn=1;
        }
        if(el_sleep_until(el_ticks()+1))return fail(215);
    }
    if(!recovered||el_wait(daemon))return fail(216);
    trace("DHCP_SHELL_NSS_ACCEPTANCE_OK scenario=");trace(argv[1]);trace("\n");return 0;
}
'''


def source(profile='default'):
    if profile=='default':return SOURCE
    if profile=='rootdot254':return source254()
    if profile!='rootdot253':raise ValueError('known explicit domain profile')
    long='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*60+'.'
    bad='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*61+'.'
    value=SOURCE
    def change(old,new):
        nonlocal value
        if value.count(old)!=1:raise AssertionError('one original coordinator anchor: '+old)
        value=value.replace(old,new,1)
    change('#include "net/dns_config/dns_config.h"', '#include "net/dns_config/dns_config.h"\n#define ROOTDOT_HOST "'+long+'"\n#define RAW254_HOST "'+bad+'"')
    helper=r'''
static void url_for(char *out,const char *host){const char *prefix="http://",*suffix="/chunked";while(*prefix)*out++=*prefix++;while(*host)*out++=*host++;while(*suffix)*out++=*suffix++;*out=0;}
static int invalid_one(const char *kind,const char *host,int http){
    trace("DHCP_SHELL_NSS_INVALID_BEGIN kind=");trace(kind);trace(" host=");trace(host);trace("\n");
    char out[48],err[48],url[320];setting(out,"ELARA_STDOUT=",output);setting(err,"ELARA_STDERR=",output);url_for(url,host);
    el_string args[4]={{http?"/bin/curl":"/bin/getent",http?9:11},{http?"--http1.1":"hosts",http?9:5},{http?"-i":host,http?2:el_strlen(host)},{url,el_strlen(url)}};
    el_string env[2]={{out,el_strlen(out)},{err,el_strlen(err)}};el_u64 handles[1]={output};
    el_launch request={{http?"/bin/curl":"/bin/getent",http?9:11},args,http?4:3,env,2,handles,1};
    el_i64 child=spawn(&request);if(child<=0)return 0;el_i64 status=wait((el_u64)child);
    trace("DHCP_SHELL_NSS_INVALID_END kind=");trace(kind);trace(" status=");number((el_u64)status);trace(" child=");number((el_u64)child);trace("\n");
    return status==2;
}
static int invalid_commands(void){return invalid_one("GETENT_DOUBLE","WWW.BAIDU.COM..",0)&&invalid_one("CURL_DOUBLE","WWW.BAIDU.COM..",1)&&invalid_one("GETENT_RAW254",RAW254_HOST,0)&&invalid_one("CURL_RAW254",RAW254_HOST,1);}
'''
    change('static int curl(void){',helper+'\nstatic int curl(const char *host){')
    change('trace("DHCP_SHELL_NSS_BEGIN phase=http host=www.youtube.com\\n");','trace("DHCP_SHELL_NSS_BEGIN phase=http host=");trace(host);trace("\\n");')
    change('const char *url="http://www.youtube.com/chunked";','char url[320];url_for(url,host);')
    change('if(!loss&&!el_equal(argv[1],"t1")&&!el_equal(argv[1],"t2"))return 201;','if(!loss&&!el_equal(argv[1],"t1")&&!el_equal(argv[1],"t2"))return 201;int rooted=el_equal(argv[1],"t2");')
    change('if(!getent("initial","www.baidu.com",0))return fail(209);','if(!getent("initial",rooted?"WWW.BAIDU.COM.":"www.baidu.com",0))return fail(209);if(rooted&&!invalid_commands())return fail(218);')
    change('if(!getent("recovered","www.youtube.com",0))return fail(212);','if(!getent("recovered",rooted?ROOTDOT_HOST:"www.youtube.com",0))return fail(212);')
    change('if(!curl())return fail(217);','if(!curl(rooted?ROOTDOT_HOST:"www.youtube.com"))return fail(217);')
    return value


def source254():
    """Extend only the new coordinator; keep both older sources exact."""
    short='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*60+'.'
    long='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*61+'.'
    bad='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*62+'.'
    value=source('rootdot253')
    def change(old,new):
        nonlocal value
        if value.count(old)!=1:raise AssertionError('one rootdot253 coordinator anchor: '+old)
        value=value.replace(old,new,1)
    change('#define ROOTDOT_HOST "'+short+'"\n#define RAW254_HOST "'+long+'"',
           '#define ROOTDOT_HOST "'+long+'"\n#define ROOTDOT_253_HOST "'+short+'"\n#define RAW255_HOST "'+bad+'"\n#define RAW254_PLAIN_HOST "'+bad[:-1]+'"')
    change('static int invalid_commands(void){return invalid_one("GETENT_DOUBLE","WWW.BAIDU.COM..",0)&&invalid_one("CURL_DOUBLE","WWW.BAIDU.COM..",1)&&invalid_one("GETENT_RAW254",RAW254_HOST,0)&&invalid_one("CURL_RAW254",RAW254_HOST,1);}',
           'static int invalid_commands(void){return invalid_one("GETENT_DOUBLE","WWW.BAIDU.COM..",0)&&invalid_one("CURL_DOUBLE","WWW.BAIDU.COM..",1)&&invalid_one("GETENT_RAW255",RAW255_HOST,0)&&invalid_one("CURL_RAW255",RAW255_HOST,1)&&invalid_one("GETENT_RAW254_PLAIN",RAW254_PLAIN_HOST,0)&&invalid_one("CURL_RAW254_PLAIN",RAW254_PLAIN_HOST,1);}')
    change('rooted?"WWW.BAIDU.COM.":"www.baidu.com"','rooted?ROOTDOT_253_HOST:"www.baidu.com"')
    return value
