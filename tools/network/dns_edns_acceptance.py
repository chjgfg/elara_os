"""Explicit bounded EDNS on the original UDP and both TCP DNS paths.

No host sockets or Windows network configuration. Historical boots are not rerun.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import dns_pipeline_acceptance as p
import census

n, s, u, ROOT = p.n, p.s, p.u, p.ROOT
OUT = ROOT/'target/network-edns'
TEST = 'network::dns::edns::tests::'


def cases():
    wire, edns = 'dns/wire.rs', 'dns/edns/mod.rs'
    return [
        ('query-advertisement', edns, 'out[11] = 1;', 'out[11] = 0;',
         'query_opt_bytes_are_exact_and_legacy_advertises_nothing'),
        ('query-do-bit', edns, 'if config.dnssec_records {', 'if config.dnssec_records && false {',
         'query_opt_bytes_are_exact_and_legacy_advertises_nothing'),
        ('extended-rcode', wire, 'u16::from(opt.extended_rcode) << 4', 'u16::from(opt.extended_rcode) * 0',
         'extended_rcodes_cannot_be_truncated_into_success_or_nxdomain'),
        ('duplicate-opt', wire, 'opt.is_some()', '(opt.is_some() && false)',
         'duplicate_misplaced_compressed_and_unsolicited_opt_are_rejected'),
        ('additional-only', wire, 'i < answers + authorities {', '(i < answers + authorities && false) {',
         'duplicate_misplaced_compressed_and_unsolicited_opt_are_rejected'),
        ('explicit-opt-admission', wire, 'edns.is_none()', '(edns.is_none() && false)',
         'duplicate_misplaced_compressed_and_unsolicited_opt_are_rejected'),
        ('option-length', edns, 'if next > end {', 'if next > end && false {',
         'option_lengths_boundaries_unknown_options_and_work_limit_are_checked'),
        ('option-work-bound', edns, 'if count == 32 {', 'if count == 32 && false {',
         'option_lengths_boundaries_unknown_options_and_work_limit_are_checked'),
        ('strict-legacy-policy', wire, 'if config.fallback() == EdnsFallback::RequireEdns {',
         'if config.fallback() == EdnsFallback::RequireEdns && false {',
         'legacy_downgrade_is_typed_and_cannot_accept_oversized_udp'),
        ('legacy-udp-bound', wire, 'if !tcp && bytes.len() > MESSAGE_BYTES {',
         'if !tcp && bytes.len() > MESSAGE_BYTES && false {',
         'legacy_downgrade_is_typed_and_cannot_accept_oversized_udp'),
        ('advertised-udp-bound', wire, 'config.udp_payload_size() as usize', '65_535usize',
         'configured_udp_capacity_never_relaxes_legacy_or_tcp_limits'),
        ('normalized-server-payload', edns, '.max(512)', '.max(0)',
         'opt_metadata_is_not_ttl_authentication_or_cached_server_configuration'),
        ('single-tcp-opt', 'dns/stream.rs', 'resolver.encode_query(p.nonce, p.name, p.kind, &mut query)',
         'super::wire::query(p.nonce, p.name, p.kind, &mut query)',
         'tcp_fallback_preserves_opt_for_single_and_persistent_core'),
        ('pipeline-tcp-opt', 'dns/pipeline/mod.rs', 'resolver.encode_query(p.nonce, p.name, p.kind, &mut query)',
         'super::wire::query(p.nonce, p.name, p.kind, &mut query)',
         'tcp_fallback_preserves_opt_for_single_and_persistent_core'),
    ]


def controls(flags):
    originals = {path.relative_to(s.core.SOURCE).as_posix(): path.read_text(encoding='utf-8')
                 for path in s.core.SOURCE.rglob('*.rs')}
    results = []
    for name, file, old, new, suffix in cases():
        n.require(originals[file].count(old) == 1, 'unique EDNS authority: '+name)
        sources = dict(originals)
        sources[file] = sources[file].replace(old, new, 1)
        source = s.core.inline_source(sources)
        binary = OUT/(name+'.exe')
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags, '-', '-o', binary],
                      source=source, env=n.environment(), timeout=300)
        guard = TEST+suffix
        run = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'compiled designated EDNS business assertion: '+name)
        results.append({'name':name, 'file':'src/network/'+file, 'guard':guard, 'build':build, 'test':run,
                        'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    return results


def verify(path):
    value = json.loads(path.read_text(encoding='utf-8'))
    n.require(value['schema'] == 'elara.dns-edns.v1' and value['status'] == 'milestone_passed', 'formal EDNS receipt')
    n.require(value['source'] == u.snapshot(), 'complete current source freeze')
    n.require(len(value['historical_receipts']) == 16 and all(
        hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
        for name,digest in value['historical_receipts'].items()), 'sixteen immutable historical receipts')
    evidence = value['evidence']
    census.validate(evidence['shared']['test_identities'])
    actual = re.findall(r'^test (\S+) \.\.\. ok$', evidence['shared']['tests']['output'], re.M)
    n.require(actual == evidence['shared']['test_identities'], 'every identity actually executed')
    expected = {(name,'src/network/'+file,TEST+suffix) for name,file,_,_,suffix in cases()}
    recorded = [(x['name'],x['file'],x['guard']) for x in evidence['edns_controls']]
    n.require(len(recorded) == len(set(recorded)) and set(recorded) == expected, 'all named EDNS controls')
    for key,count in [('edns_controls',len(cases())),('pipeline_controls',len(p.cases()))]:
        n.require(len(evidence[key]) == count, 'all '+key)
        for item in evidence[key]:
            n.require(item['build']['exit'] == 0 and item['test']['exit'] == 101
                      and 'assertion' in item['test']['output'] and '0 passed; 1 failed' in item['test']['output'], 'compiled designated control')
    n.require(value['fresh_qemu_boots'] == 0, 'no new hardware or external proof claimed')
    print(f'DNS_EDNS_RECEIPT_OK shared={census.TOTAL} edns_controls={len(cases())} pipeline_controls={len(p.cases())} fresh_boots=0', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--receipt', type=Path, default=OUT/'development.json')
    parser.add_argument('--verify-receipt', type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt); return
    OUT.mkdir(parents=True, exist_ok=True)
    before = u.snapshot()
    if args.full:
        n.require(not args.receipt.exists(), 'never overwrite a formal receipt')
    dependency, flags = p.dependency(not args.full)
    paths = ['dns/mod.rs','dns/wire.rs','dns/stream.rs','dns/pipeline/mod.rs','dns/edns/mod.rs','dns/edns/tests.rs']
    formatting = n.run(['rustfmt','--check','--edition=2021','--config','reorder_modules=false,skip_children=true',
                        *[ROOT/'src/network'/name for name in paths]], env=n.environment())
    binary = OUT/'tests.exe'
    compiled = n.run(['rustc','--edition=2021','--test','--crate-name','elara_network','-D','warnings',
                      *flags,ROOT/'src/network/standalone.rs','-o',binary], env=n.environment(), timeout=300)
    tests = n.run([binary,TEST,'--test-threads=1'], env=n.environment())
    names = re.findall(r'^test (\S+) \.\.\. ok$', tests['output'], re.M)
    n.require(set(names) == census.EDNS_TESTS and len(names) == 12, 'exact twelve new EDNS tests')
    stream = n.run([binary,TEST+'tcp_fallback_preserves_opt_for_single_and_persistent_core','--exact','--nocapture'], env=n.environment())
    n.require('DNS_EDNS_CORE_OK transports=udp,tcp_single,tcp_pipeline host_sockets=0' in stream['output'], 'original TCP single and pipeline exchanges')
    evidence = {'dependency':dependency,'formatting':formatting,'compile_tests':compiled,'tests':tests,'stream':stream}
    if args.controls or args.full:
        evidence['edns_controls'] = controls(flags)
        evidence['pipeline_controls'] = p.controls(flags)
    if args.full:
        evidence['shared'] = s.policy(flags)
        root = n.run(['cargo','test','--offline','--locked','--lib','network::dns::','--target-dir','target/network-cargo','--','--test-threads=1'], env=n.environment(), timeout=300)
        expected = {x for x in evidence['shared']['test_identities'] if x.startswith('network::dns::')}
        actual = re.findall(r'^test (\S+) \.\.\. ok$', root['output'], re.M)
        n.require(len(actual) == len(set(actual)) and set(actual) == expected, 'same root DNS identities')
        evidence['root_dns'] = root
    history = {}
    if args.full:
        previous = ROOT/'docs/network-dns-pipeline-acceptance-2026-12-02.json'
        history = dict(json.loads(previous.read_text(encoding='utf-8'))['historical_receipts'])
        history[previous.relative_to(ROOT).as_posix()] = hashlib.sha256(previous.read_bytes()).hexdigest()
        n.require(len(history) == 16 and all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest for name,digest in history.items()), 'all historical JSON original bytes')
    n.require(u.snapshot() == before, 'unchanged complete source during verification')
    value = {'schema':'elara.dns-edns.v1','status':'milestone_passed' if args.full else 'development_passed',
             'source':before,'historical_receipts':history,'evidence':evidence,'fresh_qemu_boots':0,
             'scope':'opt-in EDNS0 on original core, typed legacy policy, UDP and both TCP paths',
             'host_network_configuration_changes':False,'host_socket_operations':0,
             'not_verified':['DNSSEC authentication','Ring3 C DNS integration','external EDNS server',
                             'adaptive EDNS version negotiation','NSS and system entropy/configuration permissions','complete network coverage']}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    with args.receipt.open('x' if args.full else 'w',encoding='utf-8') as output:
        output.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
    n.require(json.loads(args.receipt.read_text(encoding='utf-8')) == value, 'evidence JSON round trip')
    print(f'DNS_EDNS_OK status={value["status"]} shared={census.TOTAL if args.full else 0} new_tests=12 edns_controls={len(evidence.get("edns_controls",[]))} pipeline_controls={len(evidence.get("pipeline_controls",[]))} fresh_boots=0', flush=True)


if __name__ == '__main__':
    main()
