"""Same-source seeded NSS EDNS model and exact mechanism omissions.

No VM, socket, cache creation, or formal acceptance occurs on import.
Only the final syscall boundary is modeled; all DNS/NSS/ERS1 code is real.
"""
import hashlib
import re
import user_nss_edns_acceptance as edns

ROOT = edns.ROOT

ROSTER = ['load-never-consumes-seed', 'literal-without-seed-handle', 'files-without-seed-handle', 'files-512-scratch-with-edns-1232', 'files-only-miss-needs-no-seed', 'dns-nxdomain-then-files', 'dns-permission-never-falls-to-files', 'dns-badvers-never-falls-to-files', 'seeded-edns-udp-wire', 'seeded-edns-tcp-same-seed', 'explicit-udp-only-tc', 'zero-id-valid', 'repeated-id-valid', 'each-dns-lookup-new-seed-call', 'caller-config-unchanged', 'missing-seed-handle', 'denied-seed-read', 'unsupported-seed', 'io-seed-error', 'invalid-seed-error', 'short-raw-success', 'bad-ers1-magic', 'bad-ers1-quality', 'zero-ers1-identity', 'again-then-success', 'again-until-original-deadline', 'partial-word-then-unsupported', 'late-complete-seed', 'sleep-error', 'already-expired-before-seed', 'failure-does-not-publish-nonce', 'invalid-edns-before-seed', 'unready-before-seed', 'invalid-host-before-seed', 'dns-small-scratch-boundary', 'no-opt-answer-no-downgrade-query', 'tcp53-permission-after-real-tc', 'wrong-id-ignored-before-valid', 'wrong-question-ignored-before-valid', 'report-cleared-for-literal-after-dns']

MODULE = 'src/user_runtime/sdk/net/nss/mod.c'
ENTROPY = 'src/user_runtime/sdk/entropy/entropy.h'
FUNCTIONS = '''seeded_load_lazy seeded_literal seeded_files seeded_files_small
seeded_files_miss seeded_nxdomain_files seeded_dns_permission seeded_badvers
seeded_udp seeded_tcp seeded_udp_only_tc seeded_zero seeded_repeat seeded_per_lookup
seeded_config_unchanged seeded_missing seeded_denied seeded_unsupported seeded_io
seeded_invalid seeded_short seeded_magic seeded_quality seeded_identity
seeded_retry_success seeded_retry_deadline seeded_partial seeded_late
seeded_sleep_error seeded_expired seeded_nonce_atomic seeded_bad_edns seeded_unready
seeded_bad_host seeded_small_dns seeded_no_opt seeded_tcp_denied seeded_wrong_id
seeded_wrong_question seeded_report_clear'''.split()


def replace_once(source, before, after):
    assert source.count(before) == 1, ('unique original anchor', before, source.count(before))
    return source.replace(before, after, 1)


def assemble(dev, roster, tests_path):
    tests = (dev / tests_path).read_text(encoding='utf-8')
    extra = (dev / 'src/user_runtime/sdk/net/nss/edns_seeded_tests.c').read_text(encoding='utf-8')
    model, body = extra.split('/* SEEDED_TEST_BODY */')
    tests = replace_once(tests, 'static void reset(unsigned which){', model + '\nstatic void reset(unsigned which){\n    entropy_reset();')
    tests = replace_once(tests, 'question[512],udp_reply[512],frame[512],sent[512]',
                         'question[2048],udp_reply[2048],frame[2048],sent[2048]')
    tests = replace_once(tests, 'el_net_dns_query(expected_host,0x1234,',
                         'el_net_dns_query(expected_host,entropy_calls?entropy_nonce:0x1234,')
    tests = replace_once(tests, '    CHECK(size==used+(plain_query?0:11)', '''    if(entropy_calls){
        SASSERT("seed to wire ID",be16(p)==entropy_nonce);
        SASSERT("complete EDNS OPT",size==used+11&&be16(p+10)==1);
    }
    CHECK(size==used+(plain_query?0:11)''')
    tests = replace_once(tests, '    if(!plain_query&&mode!=NO_OPT){\n        const unsigned char opt[]=', '''    if(large_response&&!truncated&&mode!=NX){
        const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,2,88};
        p[7]=2;memcpy(p+at,txt,sizeof(txt));at+=sizeof(txt);
        const unsigned lengths[]={255,255,87};
        for(unsigned i=0;i<3;i++){p[at++]=(unsigned char)lengths[i];
            memset(p+at,'x',lengths[i]);at+=lengths[i];}
    }
    if(!plain_query&&mode!=NO_OPT){
        const unsigned char opt[]=''')
    tests = replace_once(tests, 'static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){',
                         'static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){\n    if(call==50)return entropy_model(a,b,c);')
    tests = replace_once(tests, 'if(call==26){CHECK(a==tick+1);tick=a;return 0;}', '''if(call==26){CHECK(a==tick+1);
        if(entropy_waiting){entropy_waiting=0;entropy_sleeps++;
            if(entropy_sleep_error)return entropy_sleep_error;}
        tick=a;return 0;}''')
    tests = replace_once(tests, 'MUST(udp_size<=size);memcpy(p,udp_reply,(size_t)udp_size);', '''udp_receives++;MUST(udp_size<=size);memcpy(p,udp_reply,(size_t)udp_size);
        if(bad_identity_pending&&!bad_identity_sent){bad_identity_sent=1;p[2]|=2;
            if(bad_identity_pending==1)p[1]^=1;else p[13]^=1;
            return (el_i64)udp_size;}''')
    tests = replace_once(tests, 'int main(void){', 'int edns_original_main(void){')
    assert len(FUNCTIONS) == len(roster) == len(set(roster)) == 40
    assert re.findall(r'static void (seeded_\w+)\(void\)', body) == FUNCTIONS
    entries = ',\n'.join('        {"' + case + '",' + function + '}' for case, function in zip(roster, FUNCTIONS))
    return tests + body + '''
int main(void){
    const char *only=0;
    if(!only&&edns_original_main())return 1;
    const struct {const char *id;void (*run)(void);} entries[]={
''' + entries + '''
    };
    for(unsigned i=0;i<sizeof(entries)/sizeof(entries[0]);i++){
        if(only&&strcmp(only,entries[i].id))continue;
        seed_case_id=entries[i].id;entries[i].run();seed_cases++;
        printf("NSS_EDNS_SEEDED_CASE id=%s\\n",seed_case_id);
    }
    printf("NSS_EDNS_SEEDED_NATIVE_OK cases=%u assertions=%u transport=modeled_only dnssec_validated=0\\n",seed_cases,seed_checks);
    return 0;
}
'''


def control_cases():
    entry = 'return el_net_nss_resolve_custom_seeded(host,&c->sources,p,cap,ip,&r->transport,nss_edns_resolve_for,&context,handle);'
    return [
        ('seeded-entry-dispatch', MODULE, entry,
         '(void)handle;return el_net_nss_resolve_custom(host,&c->sources,p,cap,ip,&r->transport,nss_edns_resolve_for,&context);',
         'seeded-edns-udp-wire', 'one seed transaction'),
        ('seeded-source-order', MODULE, entry,
         'unsigned eager_nonce;el_net_result eager=el_net_nss_seed_nonce(handle,c->sources.dns.deadline,&eager_nonce,&r->transport);if(eager!=EL_NET_OK)return eager;' + entry,
         'literal-without-seed-handle', 'literal needs no seed'),
        ('seeded-edns-callback', MODULE, entry,
         entry.replace('nss_edns_resolve_for,&context', '((void)nss_edns_resolve_for,nss_legacy_resolve_for),&context'),
         'seeded-edns-udp-wire', 'complete EDNS OPT'),
        ('seeded-local-nonce-forward', MODULE,
         'el_net_result result=el_net_nss_seed_nonce(context->handle,config->deadline,&transport.nonce,r);',
         'unsigned discarded;el_net_result result=el_net_nss_seed_nonce(context->handle,config->deadline,&discarded,r);',
         'seeded-edns-udp-wire', 'seed to wire ID'),
        ('seeded-fail-closed', MODULE,
         'if(result!=EL_NET_OK)return result;\n    return context->callback',
         'if(result!=EL_NET_OK)return EL_NET_OK;\n    return context->callback',
         'denied-seed-read', 'seed denied'),
        ('seeded-error-provenance', MODULE,
         'if(status!=-EL_AGAIN){\n            r->dns.system_error=status;',
         'if(status!=-EL_AGAIN){\n            (void)r;',
         'denied-seed-read', 'seed raw errno preserved'),
        ('seeded-completion-deadline', MODULE,
         'el_i64 status=el_entropy_seed(handle,seed,sizeof(seed),&info);\n        now=el_ticks();if(now>=deadline)return EL_NET_TIMEOUT;',
         'el_i64 status=el_entropy_seed(handle,seed,sizeof(seed),&info);\n        now=el_ticks();',
         'failure-does-not-publish-nonce', 'completed seed cannot publish after deadline'),
        ('seeded-retry-sleep', MODULE, 'status=el_sleep_until(now+1);', 'status=0;',
         'again-then-success', 'AGAIN must sleep before resample'),
        ('seeded-report-opt', MODULE, '*context->reply=report.edns;', '(void)context->reply;',
         'seeded-edns-udp-wire', 'EDNS report preserved'),
        ('seeded-only-no-address', MODULE,
         'if(result!=EL_NET_NO_ADDRESS)return result;', 'if(result==EL_NET_OK)return result;',
         'dns-permission-never-falls-to-files', 'DNS permission stops files'),
        ('ers1-exact-raw-success', ENTROPY,
         'if((el_u64)result!=count)return -5;', 'if((el_u64)result>count)return -5;',
         'short-raw-success', 'short success rejected'),
        ('ers1-quality', ENTROPY,
         'el_entropy_le(packet+8,4)!=0x00010001UL', '0',
         'bad-ers1-quality', 'bad ERS1 quality rejected'),
    ]



MARKER = 'NSS_EDNS_SEEDED_NATIVE_OK cases=40 assertions=316 transport=modeled_only dnssec_validated=0'

def native_source(overrides=None, only=None, root=None):
    root = ROOT if root is None else root
    tests = assemble(root, ROSTER, edns.TESTS)
    if only is not None:
        if only not in ROSTER:
            raise AssertionError('unknown seeded NSS case')
        tests = replace_once(tests, 'const char *only=0;',
                             'const char *only="' + only + '";')
    selected = dict(overrides or {})
    if edns.TESTS in selected:
        raise AssertionError('seeded tests owned by exact assembler')
    selected[edns.TESTS] = tests
    return edns.native_source(selected)

def mechanism_cases(root=None):
    root = ROOT if root is None else root
    values = []
    for name, path, before, after, case_id, label in control_cases():
        raw = (root / path).read_text(encoding='utf-8')
        changed = replace_once(raw, before, after)
        guard = ('NSS_EDNS_SEEDED_ASSERT case=' + case_id +
                 ' label=' + label + ' expression=')
        case = dict(name='nss-edns-' + name, file=path, suite='nss-edns-seeded',
                    old=before, new=after, assertion=label, case_id=case_id,
                    expected_output_regex=re.escape(guard))
        values.append((case, native_source({path: changed}, only=case_id, root=root)))
    if len(values) != 12 or len({c['name'] for c, _ in values}) != 12:
        raise AssertionError('exact twelve seeded NSS mechanism omissions')
    return values
