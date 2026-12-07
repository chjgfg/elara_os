"""Same-source adapters and seeded NSS tests; never starts a VM or uses Cargo.

The original eleven suites and twenty-five mutations remain authoritative.
Only their modeled boundary signatures and the fixed CLI seed input change.
All source expansion happens in memory. Formal execution belongs to mainline.
"""
from __future__ import annotations

import re
from pathlib import Path

import dhcp_shell_nss_mainline as prior

ROOT = prior.ROOT
SDK = ROOT / 'src/user_runtime/sdk'
APP = ROOT / 'src/user_runtime/apps/net_cli'


def _once(source, old, new):
    if source.count(old) != 1:
        raise AssertionError('single native adapter anchor: ' + old[:100])
    return source.replace(old, new, 1)


def _entropy_header(source):
    header = (SDK / 'entropy/entropy.h').read_text(encoding='utf-8')
    header = header.replace('#include "../elara.h"', '')
    return source.replace('#include "../../entropy/entropy.h"', header)


def _adapt(source, seed_model=None):
    source = _entropy_header(source)
    boundary = ('el_net_result el_net_nss_resolve_udp_only(const char *host,'
                'const el_net_nss_config *c,unsigned char *p,el_u64 cap,'
                'el_u64 *ip,el_net_nss_report *r){')
    if boundary in source:
        source = _once(source, boundary, boundary.replace(
            'el_net_nss_resolve_udp_only(', 'el_net_nss_resolve_udp_only_seeded(').replace(
            'el_net_nss_report *r){', 'el_net_nss_report *r,el_u64 entropy){(void)entropy;'))
        source = _once(source, 't->deadline==8100&&t->nonce==111',
                       't->deadline==8100&&t->nonce==0')
    bridge = ('el_net_result el_net_nss_selected_resolve_dhcp(const char *host,'
              'const el_net_nss_selected_config *config,unsigned char *p,el_u64 cap,'
              'el_u64 *ip,el_net_nss_selected_report *report){')
    if bridge in source:
        source = _once(source, bridge, bridge.replace(
            'el_net_nss_selected_resolve_dhcp(', 'el_net_nss_selected_resolve_dhcp_seeded(').replace(
            'el_net_nss_selected_report *report){',
            'el_net_nss_selected_report *report,el_u64 entropy){(void)entropy;'))
    chain = 'if(call==4)return (el_i64)tick;if(call==10)return 11;'
    if chain in source and 'static unsigned udp_opens,dns_sends,dns_closed' in source:
        seed = '''if(call==50){
        MUST(a==77&&c==64&&opened==closed_files);
        unsigned char *packet=(unsigned char *)b;memset(packet,0,(size_t)c);
        memcpy(packet,"ERS1",4);packet[4]=1;packet[6]=48;packet[8]=packet[10]=1;
        packet[16]=packet[24]=packet[32]=1;packet[40]=16;packet[48]=111;return 64;
    }
    '''
        source = _once(source, chain, (seed_model or seed) + chain)
        source = source.replace('char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12",0};',
                                'char *env[]={"ELARA_STDOUT=11","ELARA_STDERR=12","ELARA_ENTROPY=77",0};')
    return source


def c_sources():
    """The unchanged roster, assertions, counts and output regular expressions."""
    return [(name, _adapt(source), marker) for name, source, marker in prior.c_sources()]


def mechanism_cases():
    """Every original mutation must compile and reach its original business red."""
    return [(case, _adapt(source)) for case, source in prior.mechanism_cases()]


def added_sources():
    return [('entropy-fixed-chain', fixed_source(), re.escape(prior.fixed_native.CHAIN) +
             r'\r?\nDNS_ENTROPY_FIXED_OK assertions=16092 transport=modeled_only'),
            ('entropy-selected-sdk', selected_source(), re.escape(prior.ADAPTER_MARKER) +
             r'\r?\nNSS_SELECTED_NATIVE_OK cases=104 checks=2273 transport=modeled_only' +
             r'\r?\nDNS_ENTROPY_SELECTED_OK assertions=69 transport=modeled_only')]


def added_mechanism_cases():
    """Each production omission must compile and reach one named business red."""
    nss = 'src/user_runtime/sdk/net/nss/mod.c'
    header = 'src/user_runtime/sdk/entropy/entropy.h'
    selected = 'src/user_runtime/sdk/net/nss/selected/mod.c'
    completion = ('el_i64 status=el_entropy_seed(handle,seed,sizeof(seed),&info);\n'
                  '        now=el_ticks();if(now>=deadline)return EL_NET_TIMEOUT;')
    late = completion.replace('if(now>=deadline)return EL_NET_TIMEOUT;', '')
    mappings = [
        ('entropy-fixed-stops-on-seed-error', nss, 'fixed',
         'if(result!=EL_NET_OK)return result;\n    return context->callback',
         'if(result!=EL_NET_OK)return EL_NET_OK;\n    return context->callback',
         'seed errors prevent DNS and HTTP'),
        ('entropy-fixed-exact-raw-success', header, 'fixed',
         'if((el_u64)result!=count)return -5;',
         'if((el_u64)result>count)return -5;',
         'short success never publishes nonce'),
        ('entropy-fixed-quality-validation', header, 'fixed',
         'el_entropy_le(packet+8,4)!=0x00010001UL', '0',
         'untrusted header never publishes nonce'),
        ('entropy-fixed-retry-sleeps', nss, 'fixed',
         'status=el_sleep_until(now+1);', 'status=0;',
         'AGAIN waits one tick before resampling'),
        ('entropy-fixed-completion-deadline', nss, 'fixed', completion, late,
         'expired completion cannot publish nonce'),
        ('entropy-dhcp-completion-deadline', nss, 'selected', completion, late,
         'selected completion deadline blocks ticket'),
        ('entropy-dhcp-error-provenance', nss, 'selected',
         'if(status!=-EL_AGAIN){\n            r->dns.system_error=status;',
         'if(status!=-EL_AGAIN){\n            (void)r;',
         'selected seed errors preserve errno and prevent ticket'),
        ('entropy-dhcp-seed-before-ticket', selected, 'selected',
         'selected_context *context=opaque;unsigned nonce;\n'
         '    el_net_result result=el_net_nss_seed_nonce(context->entropy,dns->deadline,&nonce,r);',
         'selected_context *context=opaque;unsigned nonce=dns->nonce;\n'
         '    el_net_result result=EL_NET_OK;',
         'selected seed errors preserve errno and prevent ticket'),
        ('entropy-dhcp-source-order-before-seed', selected, 'selected',
         'selected_context context={c,r,handle};',
         'unsigned discarded;\n    (void)el_net_nss_seed_nonce(handle,c->sources.dns.deadline,&discarded,&r->sources);\n'
         '    selected_context context={c,r,handle};',
         'selected literal needs no seed'),
    ]
    sources = {'fixed': fixed_source(), 'selected': selected_source()}
    prefixes = {'fixed': re.escape(prior.fixed_native.CHAIN) + r'\r?\nDNS_ENTROPY_ASSERT ',
                'selected': re.escape(prior.ADAPTER_MARKER) +
                r'\r?\nNSS_SELECTED_NATIVE_OK cases=104 checks=2273 transport=modeled_only' +
                r'\r?\nDNS_ENTROPY_SELECTED_ASSERT '}
    result = []
    for name, path, suite, old, new, assertion in mappings:
        original = (ROOT/path).read_text(encoding='utf-8')
        _once(original, old, new)
        case = dict(name=name, file=path, suite='entropy-' + suite, old=old, new=new,
                    assertion=assertion, expected_output_regex=prefixes[suite] +
                    re.escape(assertion) + r'\r?\n?')
        result.append((case, _once(sources[suite], old, new)))
    if len(result) != 9 or len({case['name'] for case, _ in result}) != 9:
        raise AssertionError('exact nine seeded NSS mechanism omissions')
    return result


def fixed_source(overrides=None):
    tests = (APP / 'entropy_tests.c').read_text(encoding='utf-8')
    support, body = tests.split('/* ENTROPY_TEST_BODY */', 1)
    body = _once(body, 'int main(void){', 'int main(void){setvbuf(stdout,0,_IONBF,0);')
    source = prior.fixed_native.native_source(overrides)
    source = _once(source, 'static void reset(unsigned which){',
                   support + '\nstatic void reset(unsigned which){entropy_reset();')
    model = '''if(call==50)return entropy_model(a,b,c);
    if(call==26&&entropy_waiting){entropy_waiting=0;if(entropy_sleep_error)return entropy_sleep_error;}
    '''
    source = _adapt(source, model)
    source = _once(source, 'el_net_dns_query(expected_host,111,question,',
                   'el_net_dns_query(expected_host,entropy_calls?entropy_nonce:111,question,')
    source = _once(source, 'int main(void){', 'int entropy_prior_main(void){')
    return source + '\n' + body


def selected_source():
    tests = (SDK / 'net/nss/selected/entropy_tests.c').read_text(encoding='utf-8')
    support, body = tests.split('/* ENTROPY_TEST_BODY */', 1)
    body = _once(body, 'int main(void){', 'int main(void){setvbuf(stdout,0,_IONBF,0);')
    source = _entropy_header(prior.selected_native.source())
    anchor = 'static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){'
    source = _once(source, anchor, support + '\n' + anchor +
                   '\n    if(call==50)return seeded_model(a,b,c);')
    source = _once(source, 'int main(void){', 'int seeded_prior_main(void){')
    return source + '\n' + body
