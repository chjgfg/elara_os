"""Necessary guards for explicit grants and the actual user NET sources."""
from __future__ import annotations
import hashlib
import dma_acceptance as dma
import nic_acceptance as n


def rust_cases():
    base = 'src/network_runtime/sockets/'
    tests = 'network_runtime::tests::socket_tests::policy_set_tests::'
    duplicate = tests+'duplicate_grants_are_rejected_and_single_or_existing_domains_cannot_expand'
    atomic = tests+'foreign_second_interface_fails_atomically_without_binding_runtime_provider'
    return [
        ('duplicate-transport', base+'policy_set/mod.rs',
         'if first.protocol == second.protocol {', 'if first.protocol == second.protocol && false {', duplicate),
        ('distinct-transport-slots', base+'policy_set/mod.rs',
         'result.policies[Self::index(second.protocol)] = Some(second);',
         'result.policies[Self::index(first.protocol)] = Some(second);',
         tests+'one_process_uses_original_udp_then_tcp_and_listener_for_both_grant_orders'),
        ('atomic-interface-validation', base+'mod.rs',
         'self.network.config(policy.interface).map_err(errno)?;',
         'let _ = self.network.config(policy.interface).map_err(errno);', atomic),
        ('existing-domain-cannot-expand', base+'mod.rs',
         'if self.domains.iter().flatten().any(|d| d.pid == pid) {',
         'if self.domains.iter().flatten().any(|d| d.pid == pid) && false {', duplicate),
        ('exact-runtime-provider', base+'mod.rs',
         'runtime.bind_socket_service(pid, &self.key)?;',
         'if false { runtime.bind_socket_service(pid, &self.key)?; }', atomic),
        ('complete-policy-inheritance', base+'mod.rs',
         'policies: parent.policies,',
         'policies: PolicySet::single(parent.policies.get(Protocol::Udp)?),',
         tests+'full_policy_set_is_inherited_and_forget_preserves_existing_references'),
    ]


def native_cases():
    base = 'src/user_runtime/sdk/net/'
    return [
        ('dns-transaction', base+'dns/mod.c', 'if(word(p)!=id||', 'if((word(p)!=id&&0)||', '==EL_NET_MISMATCH'),
        ('dns-question', base+'dns/mod.c', '!equal(&owner,&wanted)||', '(!equal(&owner,&wanted)&&0)||', '==EL_NET_MISMATCH'),
        ('http-duplicate-length', base+'http/mod.c', 'if(info.has_length||value==last)',
         'if((info.has_length&&0)||value==last)', '==EL_NET_INVALID'),
        ('http-length-overflow', base+'http/mod.c', 'if(info.content_bytes>(32768-digit)/10)',
         'if(info.content_bytes>(32768-digit)/10&&0)', '==EL_NET_TOO_BIG'),
        ('http-request-injection', base+'http/mod.c',
         "if(hn>=253||!((lower(c)>='a'&&lower(c)<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'))",
         "if(hn>=253||(!((lower(c)>='a'&&lower(c)<='z')||(c>='0'&&c<='9')||c=='.'||c=='-')&&0))",
         '==EL_NET_INVALID'),
        ('actual-abi-transfer-limit', base+'client/mod.c',
         'if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;\n            el_i64 count=el_tcp_receive',
         'if(chunk>EL_NET_TRANSFER_BYTES&&0)chunk=EL_NET_TRANSFER_BYTES;\n            el_i64 count=el_tcp_receive', 'size<=1472'),
        ('close-every-open-handle', base+'client/mod.c',
         'return el_close((el_u64)fd)==0?result:EL_NET_IO;',
         'return (fd>=0)?result:EL_NET_IO;', 'closed==1'),
        ('timeout-is-not-success', base+'client/mod.c',
         'if(!pause_until(deadline))return finish(fd,EL_NET_TIMEOUT);\n    }\n    return finish(fd,EL_NET_TIMEOUT);\n}',
         'if(!pause_until(deadline))return finish(fd,EL_NET_OK);\n    }\n    return finish(fd,EL_NET_TIMEOUT);\n}',
         '==EL_NET_TIMEOUT'),
    ]


def run(zig, flags, source_builder, output):
    results = {'rust': [], 'native': []}
    for name, file, old, new, guard in rust_cases():
        directory = output/'controls'/name
        directory.mkdir(parents=True, exist_ok=True)
        source = dma.mutated_source(file, old, new)
        binary = directory/'tests.exe'
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags, '-', '-o', binary],
                      source=source, env=n.environment())
        test = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require(guard in test['output'] and 'assertion' in test['output']
                  and '0 passed; 1 failed' in test['output'], 'designated compiled grant assertion: '+name)
        results['rust'].append({'name':name, 'file':file, 'guard':guard, 'build':build, 'test':test,
                                'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    for name, file, old, new, guard in native_cases():
        original = (n.ROOT/file).read_text(encoding='utf-8')
        # The deadline authority occurs once in each of the two client paths;
        # remove only the HTTP instance and keep the DNS path unchanged.
        count = original.count(old)
        n.require(count == (2 if name == 'timeout-is-not-success' else 1), 'unique scoped NET guard: '+name)
        if name == 'timeout-is-not-success':
            at = original.rindex(old)
            changed = original[:at]+original[at:].replace(old, new, 1)
        else:
            changed = original.replace(old, new, 1)
        directory = output/'controls'/name
        directory.mkdir(parents=True, exist_ok=True)
        binary = directory/'tests.exe'
        source = source_builder({file:changed})
        build = n.run([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                       '-x', 'c', '-', '-o', binary], source=source, env=n.environment())
        test = n.run([binary], expected=1, env=n.environment())
        n.require('NET_ASSERT ' in test['output'] and guard in test['output'],
                  'designated compiled native boundary assertion: '+name)
        results['native'].append({'name':name, 'file':file, 'guard':guard, 'build':build, 'test':test,
                                  'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    return results
