"""Target-only EDNS adaptation of every original entropy CLI suite and gate."""
from __future__ import annotations
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(parent for parent in HERE.parents if (parent/'tools/network/cli_dns_entropy_mainline.py').is_file())
OUT=ROOT/'target/network-nss-edns-integration-r1/next-cli-edns'
sys.path.insert(0,str(ROOT/'tools/network'))
import cli_dns_entropy_mainline as old
import cli_dns_entropy_native as entropy

RECEIPT=None if HERE==ROOT/'tools/network' else OUT/'preparation-r7.json'
TESTS='src/user_runtime/apps/net_cli/nss_tests.c'
BOUNDARY='src/user_runtime/apps/net_cli/native_tests.c'


def once(source,old_text,new_text):
    return entropy._once(source,old_text,new_text)


def overrides():
    if RECEIPT is None:return {}
    record=json.loads(RECEIPT.read_bytes())
    result={}
    for name,ref in record['candidates'].items():
        data=(ROOT/ref['path']).read_bytes()
        assert len(data)==ref['bytes'] and hashlib.sha256(data).hexdigest()==ref['sha256']
        result[name]=data.decode('utf-8')
    return result


def chain_tests(text):
    # The original direct legacy SDK tests remain plain; only a real syscall50
    # request from the candidate CLI selects the EDNS modeled transport.
    text=once(text,'static unsigned mode,cases,checks,opened,closed_files,reads,deny_file,missing_file;',
        'static unsigned model_dns_edns,model_reply_large,model_reply_no_opt,model_reply_duplicate;\n'
        'static el_u64 model_reply_tick;\nstatic unsigned mode,cases,checks,opened,closed_files,reads,deny_file,missing_file;')
    text=once(text,'    mode=which;tick=100;', '    model_dns_edns=model_reply_large=model_reply_no_opt=model_reply_duplicate=0;model_reply_tick=0;mode=which;tick=100;')
    text=once(text,'dns_reply[512]','dns_reply[1232]')
    text=text.replace('rootdot_query[272]','rootdot_query[288]').replace('question[272]','question[288]')
    text=once(text,'CHECK(be16(p+10)==0&&size==used&&!memcmp(question,p,(size_t)used));',
        'if(model_dns_edns){const unsigned char opt[]={0,0,41,4,208,0,0,0,0,0,0};'
        'question[11]=1;memcpy(question+used,opt,sizeof(opt));used+=sizeof(opt);}\n'
        '            CHECK(be16(p+10)==model_dns_edns&&size==used&&!memcmp(question,p,(size_t)used));')
    text=once(text,'dns_reply[3]=(unsigned char)(mode==NX?0x83:0x80);dns_size=size;',
        'dns_reply[3]=(unsigned char)(mode==NX?0x83:0x80);dns_size=size-(model_dns_edns?11:0);')
    text=once(text,'            if(mode==BAD_DNS)dns_reply[dns_size-5]=3;return (el_i64)size;}',
        '            if(mode==BAD_DNS)dns_reply[dns_size-5]=3;\n'
        '            if(model_dns_edns&&!model_reply_no_opt){const unsigned char opt[]={0,0,41,4,208,0,0,0,0,0,0};'
        'el_u64 start=dns_size;memcpy(dns_reply+dns_size,opt,sizeof(opt));dns_size+=sizeof(opt);'
        'if(model_reply_large){const unsigned char option[]={253,233,2,48};dns_reply[start+9]=2;dns_reply[start+10]=52;'
        'memcpy(dns_reply+dns_size,option,4);memset(dns_reply+dns_size+4,0x5a,560);dns_size+=564;}'
        'if(model_reply_duplicate){dns_reply[11]=2;memcpy(dns_reply+dns_size,opt,sizeof(opt));dns_size+=sizeof(opt);}}'
        'else if(model_dns_edns)dns_reply[11]=0;\n'
        '            return (el_i64)size;}')
    text=once(text,'CHECK(a==2&&size==512);','CHECK(a==2&&size==(model_dns_edns?1232:512));')
    text=once(text,'if(mode==DNS_LATE)tick=8100;return (el_i64)dns_size;',
        'if(mode==DNS_LATE)tick=8100;if(model_reply_tick)tick=model_reply_tick;return (el_i64)dns_size;')
    text=once(text,'unsigned char expected[272];el_u64 size=rootdot_question(canonical,expected);',
        'unsigned char expected[288];el_u64 size=rootdot_question(canonical,expected);\n'
        '    if(model_dns_edns){const unsigned char opt[]={0,0,41,4,208,0,0,0,0,0,0};'
        'expected[11]=1;memcpy(expected+size,opt,sizeof(opt));size+=sizeof(opt);}')
    text=text.replace('edns_default=0','edns_default=1')
    return text


def boundary_tests(text):
    start=text.index('el_net_result el_net_nss_load(')
    end=text.index('\nel_net_result el_net_http_get(',start)
    replacement='''el_net_result el_net_nss_load(const el_net_dns_config *t,el_net_nss_config *c,unsigned char *p,el_u64 cap,el_net_nss_report *r){
    config_calls++;require(p&&cap==4096&&t->server==0&&t->udp_port==53000&&!t->tcp_port
        &&t->deadline==8100&&t->nonce==0&&t->fallback==EL_NET_DNS_UDP_ONLY,"fixed VFS owns peer and original UDP-only deadline");
    memset(c,0,sizeof(*c));memset(r,0,sizeof(*r));c->dns=*t;c->ready=config_error==EL_NET_OK;return config_error;
}
el_net_result el_net_nss_edns_resolve_udp_only_seeded(const char *host,const el_net_nss_config *c,const el_net_dns_edns *edns,unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_edns_report *r,el_u64 entropy_handle){
    (void)entropy_handle;dns_calls++;require(config_calls==1&&c->ready&&p&&cap==8192&&r,"NSS follows successful fixed configuration load");
    require(strcmp(host,rootdot_expected_host)==0&&c->dns.deadline==8100&&edns->udp_payload==1232&&!edns->dnssec_ok,"exact user NSS host and original absolute deadline");
    *ip=0x01020304;return dns_error;
}
'''
    return text[:start]+replacement+text[end:]


@contextmanager
def candidate_reads():
    replacement=overrides()
    replacement[TESTS]=chain_tests((ROOT/TESTS).read_text(encoding='utf-8'))
    replacement[BOUNDARY]=boundary_tests((ROOT/BOUNDARY).read_text(encoding='utf-8'))
    worker=entropy.prior.http11_native.WORKER_TESTS
    text=(ROOT/worker).read_text(encoding='utf-8')
    text=once(text,'el_net_result el_net_nss_resolve_udp_only(const char *a,const el_net_nss_config *b,unsigned char *c,el_u64 d,el_u64 *e,el_net_nss_report *f){',
        'el_net_result el_net_nss_edns_resolve_udp_only_seeded(const char *a,const el_net_nss_config *b,const el_net_dns_edns *edns,unsigned char *c,el_u64 d,el_u64 *e,el_net_nss_edns_report *f,el_u64 handle){(void)edns;(void)handle;')
    replacement[worker]=text
    original=Path.read_text
    def read(path,*args,**kwargs):
        resolved=path.resolve()
        if resolved.is_relative_to(ROOT):
            name=resolved.relative_to(ROOT).as_posix()
            if name in replacement:return replacement[name]
        return original(path,*args,**kwargs)
    Path.read_text=read
    try:yield
    finally:Path.read_text=original


def after_expand(text):
    if 'static unsigned model_dns_edns' in text:
        if 'if(call==50)return entropy_model(a,b,c);' in text:
            text=once(text,'if(call==50)return entropy_model(a,b,c);',
                'if(call==50){model_dns_edns=1;return entropy_model(a,b,c);}')
        else:
            text=once(text,'if(call==50){\n', 'if(call==50){model_dns_edns=1;\n')
    return text


def c_sources():
    with candidate_reads():
        result=old.c_suites()
        added=edns_source()
    result=[(name,after_expand(source),marker.replace('edns_default=0','edns_default=1')) for name,source,marker in result]
    assert len(result)==14 and len({name for name,_,_ in result})==14
    return result+[('fixed-edns-udp-only',after_expand(added),
        re.escape(entropy.prior.fixed_native.CHAIN.replace('edns_default=0','edns_default=1'))+
        r'\r?\nDNS_ENTROPY_FIXED_OK assertions=16092 transport=modeled_only'+
        r'\r?\nCLI_EDNS_UDP_NATIVE_OK cases=([0-9]+) transport=modeled_only edns_default=1'),
        ('dns-complete-structure',dns_structure_source(),
         r'USER_DNS_EDNS_NATIVE_OK cases=103 hostile_cases=8192 transport=parser_only'
         r'\r?\nCLI_EDNS_STRUCTURE_OK guards=80 wire_modes=4 sections=3 transport=parser_only')]


def dns_structure_source():
    import user_dns_edns_acceptance as parser
    with candidate_reads():source=parser.native_source()
    source=once(source,'int main(void){','int original_parser_main(void){')
    extra=r'''
static unsigned structure_checks;
#define STRUCTURE_CHECK(condition) do{structure_checks++;if(!(condition)){fprintf(stderr,"CLI_EDNS_STRUCTURE_ASSERT %s line=%d\n",#condition,__LINE__);exit(1);}}while(0)
static el_net_result structure_parse(unsigned wire){
    if(wire==0)return el_net_dns_answer(host,0x1234,bytes,size,&ip);
    if(wire==1)return el_net_dns_answer_tcp(host,0x1234,bytes,size,&ip);
    if(wire==2)return el_net_dns_answer_edns(host,0x1234,&config,bytes,size,&ip,&metadata);
    return el_net_dns_answer_tcp_edns(host,0x1234,&config,bytes,size,&ip,&metadata);
}
int main(void){
    if(original_parser_main())return 1;
    const unsigned types[]={1,28,2,5,12};
    for(unsigned section=0;section<3;section++)for(unsigned kind=0;kind<5;kind++){
        base();el_u64 at=size;
        bytes[at++]=0xc0;bytes[at++]=12;put16(at,types[kind]);put16(at+2,1);
        unsigned length=kind==0?3:kind==1?15:2;put16(at+8,length);at+=10;
        if(kind>1){bytes[at]=0xc0;bytes[at+1]=0xff;}size=at+length;
        if(section==0)bytes[7]=2;else if(section==1)bytes[9]=1;else bytes[11]=1;
        for(unsigned wire=0;wire<4;wire++){
            ip=0x99999999;STRUCTURE_CHECK(structure_parse(wire)==EL_NET_INVALID&&ip==0x99999999);
        }
    }
    base();bytes[size++]=0;
    for(unsigned wire=0;wire<4;wire++)STRUCTURE_CHECK(structure_parse(wire)==EL_NET_INVALID&&ip==0x99999999);
    const unsigned codes[]={1,2,4,15};
    for(unsigned code=0;code<4;code++){
        base();bytes[3]|=(unsigned char)codes[code];
        for(unsigned wire=0;wire<4;wire++)STRUCTURE_CHECK(structure_parse(wire)==EL_NET_IO&&ip==0x99999999);
    }
    printf("CLI_EDNS_STRUCTURE_OK guards=%u wire_modes=4 sections=3 transport=parser_only\n",structure_checks);return 0;
}
'''
    return source+'\n'+extra


def mechanism_cases():
    with candidate_reads():
        result=old.c_controls()
    result=[({key:(value.replace('edns_default=0','edns_default=1') if isinstance(value,str) else value)
        for key,value in case.items()},after_expand(source)) for case,source in result]
    assert len(result)==34 and len({case['name'] for case,_ in result})==34
    return result+edns_mechanism_cases()


def edns_source(include_prior=True):
    text=entropy.fixed_source()
    text=once(text,'int main(void){','int cli_edns_prior_main(void){')
    body=r'''
static unsigned cli_edns_cases;
#define EDNS_CHECK(label,condition) do{cli_edns_cases++;if(!(condition)){fprintf(stderr,"CLI_EDNS_ASSERT %s\n",label);exit(1);}}while(0)
static void edns_config(el_net_nss_config *c,el_net_dns_fallback policy){
    memset(c,0,sizeof(*c));c->dns=(el_net_dns_config){0x0a090002,53000,54001,8100,111,policy};
    c->ready=1;c->sources=2;c->order[0]=EL_NET_NSS_FILES;c->order[1]=EL_NET_NSS_DNS;c->names=1;
    strcpy(c->hosts[0].name,"local.elara");c->hosts[0].ipv4=0xcb007109;
}
int main(void){
    setvbuf(stdout,0,_IONBF,0);
    /* RUN_PRIOR */
    el_net_nss_config c;el_net_nss_edns_report r;unsigned char scratch[8192];el_u64 ip;
    const el_net_dns_edns edns={.udp_payload=1232,.dnssec_ok=0};
    const char *host[]={"203.0.113.4","local.elara","www.baidu.com"};
    const char *labels[]={"non-UDP policy rejected before literal","non-UDP policy rejected before files","non-UDP policy rejected before seed"};
    for(unsigned policy=0;policy<2;policy++)for(unsigned i=0;i<3;i++){
        reset(NORMAL);edns_config(&c,policy?((el_net_dns_fallback)7):EL_NET_DNS_TCP_ON_TC);ip=0xfeed;memset(&r,0xa5,sizeof(r));
        el_net_result result=el_net_nss_edns_resolve_udp_only_seeded(host[i],&c,&edns,scratch,sizeof(scratch),&ip,&r,77);
        EDNS_CHECK(labels[i],result==EL_NET_INVALID&&ip==0xfeed&&!entropy_calls&&!udp_opens&&!tcp_dns_opens&&!tcp_opens&&!opened&&!execs&&r.transport.source==EL_NET_NSS_NONE&&!r.edns.opt_present);
    }
    reset(NORMAL);edns_config(&c,EL_NET_DNS_UDP_ONLY);ip=0xfeed;
    EDNS_CHECK("null EDNS rejected before local source",el_net_nss_edns_resolve_udp_only_seeded(host[0],&c,0,scratch,sizeof(scratch),&ip,&r,77)==EL_NET_INVALID&&ip==0xfeed&&!entropy_calls&&!udp_opens);
    const el_net_dns_edns invalid[]={{511,0},{1233,0},{1232,2}};
    for(unsigned i=0;i<3;i++)EDNS_CHECK("invalid EDNS rejected before local source",el_net_nss_edns_resolve_udp_only_seeded(host[1],&c,&invalid[i],scratch,sizeof(scratch),&ip,&r,77)==EL_NET_INVALID&&ip==0xfeed&&!entropy_calls&&!udp_opens);
    reset(NORMAL);el_net_dns_edns_config direct={{0x0a090002,53000,54001,8100,111,EL_NET_DNS_TCP_ON_TC},{1232,0}};el_net_dns_edns_report dr;
    EDNS_CHECK("explicit UDP resolver rejects TCP policy",el_net_resolve_edns_udp_only_config("www.baidu.com",&direct,scratch,sizeof(scratch),&ip,&dr)==EL_NET_INVALID&&!udp_opens&&!tcp_dns_opens&&!tcp_opens);
    direct.transport.fallback=EL_NET_DNS_UDP_ONLY;ip=0xfeed;
    el_net_dns_config input={0,53000,0,8100,111,EL_NET_DNS_UDP_ONLY};
    EDNS_CHECK("scratch fixture loads exact fixed configuration",el_net_nss_load(&input,&c,scratch,4096,&r.transport)==EL_NET_OK&&opened==3);
    direct.transport=c.dns;model_dns_edns=1;
    EDNS_CHECK("scratch holds advertised UDP capacity",el_net_resolve_edns_udp_only_config("www.baidu.com",&direct,scratch,1231,&ip,&dr)==EL_NET_TOO_BIG&&ip==0xfeed&&!udp_opens&&!tcp_dns_opens);
    reset(NORMAL);model_reply_duplicate=1;
    EDNS_CHECK("duplicate OPT rejected before answer selection",run(0,0,"www.baidu.com")==1&&dns_sends==1&&dns_closed==1&&!tcp_dns_opens&&!tcp_opens&&!strcmp(captured,"net: dns error=2\n"));
    reset(TRUNCATED);
    EDNS_CHECK("TC closes UDP without TCP or plain retry",run(0,0,"www.baidu.com")==1&&entropy_calls==1&&udp_opens==1&&dns_sends==1&&dns_closed==1&&!tcp_dns_opens&&!tcp_opens&&!execs&&!strcmp(captured,"net: dns error=9\n"));
    reset(NORMAL);model_reply_large=1;
    EDNS_CHECK("EDNS accepts bounded response over 512 bytes",run(0,0,"www.baidu.com")==0&&dns_size>512&&dns_size<=1232&&entropy_calls==1&&dns_sends==1&&dns_closed==1&&!tcp_dns_opens&&!tcp_opens&&!strcmp(captured,"1.2.3.4 www.baidu.com\n"));
    reset(NORMAL);model_reply_no_opt=1;
    EDNS_CHECK("no OPT reply succeeds without plain retry",run(0,0,"www.baidu.com")==0&&entropy_calls==1&&dns_sends==1&&dns_closed==1&&!tcp_dns_opens&&!tcp_opens&&!strcmp(captured,"1.2.3.4 www.baidu.com\n"));
    reset(DNS_LATE);
    EDNS_CHECK("EDNS completion cannot publish after deadline",run(0,0,"www.baidu.com")==28&&tick==8100&&dns_closed==1&&!tcp_dns_opens&&!tcp_opens);
    reset(NORMAL);model_reply_tick=200;
    char *args[]={"/bin/getent","hosts","www.baidu.com"};char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12","ELARA_ENTROPY=77","ELARA_NET_DEADLINE=200",0};
    EDNS_CHECK("inherited first deadline remains authoritative",el_main(3,args,env)==28&&tick==200&&entropy_calls==1&&dns_closed==1&&!tcp_dns_opens&&!tcp_opens&&!strcmp(captured,"net: dns error=7\n"));
    printf("CLI_EDNS_UDP_NATIVE_OK cases=%u transport=modeled_only edns_default=1\n",cli_edns_cases);return 0;
}
'''
    body=body.replace('    /* RUN_PRIOR */','    if(cli_edns_prior_main())return 1;' if include_prior else '')
    return text+'\n'+body


def edns_mechanism_cases():
    with candidate_reads():source=after_expand(edns_source(False))
    nss='src/user_runtime/sdk/net/nss/mod.c';resolver='src/user_runtime/sdk/net/resolver/mod.c';dns='src/user_runtime/sdk/net/dns/mod.c';app='src/user_runtime/apps/net_cli/mod.c'
    policy='if(!c||c->dns.fallback!=EL_NET_DNS_UDP_ONLY||!edns||!nss_edns_valid(edns))return EL_NET_INVALID;'
    wire='const dns_wire wire={DNS_WIRE_EDNS,*edns,query_edns_for,answer_udp_edns_for,0,0};'
    promoted=('(void)answer_udp_edns_for;const dns_wire wire={DNS_WIRE_EDNS,*edns,query_edns_for,answer_edns_for,truncated_edns_for,tcp};'
        'el_net_dns_config promoted=*c;promoted.fallback=EL_NET_DNS_TCP_ON_TC;promoted.tcp_port=54001;c=&promoted;')
    mappings=[
        ('edns-policy-before-local-sources',nss,policy,'if(!c||!edns||!nss_edns_valid(edns))return EL_NET_INVALID;',
         'CLI_EDNS_ASSERT non-UDP policy rejected before literal'),
        ('edns-udp-transport-not-promoted-on-tc',resolver,wire,promoted,
         'CLI_EDNS_ASSERT TC closes UDP without TCP or plain retry'),
        ('edns-scratch-advertised-capacity',resolver,'if(cap<udp_cap)return EL_NET_TOO_BIG;','if(cap<512)return EL_NET_TOO_BIG;',
         'CLI_EDNS_ASSERT scratch holds advertised UDP capacity'),
        ('edns-structural-scan-before-selection',dns,'result=edns_scan(p,n,at,reply);\n    if(result!=EL_NET_OK)return result;',
         'result=edns_scan(p,n,at,reply);\n    (void)result;',
         'CLI_EDNS_ASSERT duplicate OPT rejected before answer selection'),
        ('edns-completion-original-deadline',resolver,'if(count>=0){\n                if(el_ticks()>=c->deadline)return closed(fd,EL_NET_TIMEOUT,r);',
         'if(count>=0){', 'CLI_EDNS_ASSERT EDNS completion cannot publish after deadline'),
        ('edns-inherited-first-deadline',app,'deadline=inherited_deadline?inherited_deadline:now+budget',
         'deadline=now+budget','CLI_EDNS_ASSERT inherited first deadline remains authoritative'),
        ('edns-cli-default-advertisement',app,'const el_net_dns_edns edns={1232,0};','const el_net_dns_edns edns={512,0};',
         'CLI_NSS_ASSERT be16(p+10)==model_dns_edns&&size==used&&!memcmp(question,p,(size_t)used)'),
        ('edns-cli-default-do-zero',app,'const el_net_dns_edns edns={1232,0};','const el_net_dns_edns edns={1232,1};',
         'CLI_NSS_ASSERT be16(p+10)==model_dns_edns&&size==used&&!memcmp(question,p,(size_t)used)'),
    ]
    result=[]
    for name,path,old_text,new_text,assertion in mappings:
        changed=once(source,old_text,new_text)
        suffix=r' line=[0-9]+' if assertion.startswith('CLI_NSS_ASSERT') else ''
        case=dict(name=name,file=path,suite='fixed-edns-udp-only',old=old_text,new=new_text,
            assertion=assertion,expected_output_regex=re.escape(assertion)+suffix+r'\r?\n?')
        result.append((case,changed))
    return result


if __name__=='__main__':
    suites=c_sources();controls=mechanism_cases()
    print('CLI_EDNS_NATIVE_ADAPTER_PREPARED suites='+str(len(suites))+' controls='+str(len(controls))+' executions=0 fresh_boots=0')
