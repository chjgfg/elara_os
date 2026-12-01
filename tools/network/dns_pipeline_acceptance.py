"""Persistent DNS TCP on the original in-process core; no host sockets.

Historical QEMU/external receipts stay immutable, never counted as reruns.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import nic_acceptance as n
import socket_acceptance as s
import unified_irq_acceptance as u
import census

ROOT = n.ROOT
OUT = ROOT/'target/network-dns-pipeline'
SOURCE = 'src/network/dns/pipeline/mod.rs'
TEST = 'network::dns::pipeline::tests::'


def cases():
    return [
        ('whole-frame-write',
         'if self.writing.is_some() || self.issued >= self.config.max_queries {',
         'if (self.writing.is_some() && false) || self.issued >= self.config.max_queries {',
         'four_queries_pipeline_before_any_response_and_match_reverse_split_replies'),
        ('transaction-match', 'p.nonce == nonce', '(p.nonce == nonce || true)',
         'four_queries_pipeline_before_any_response_and_match_reverse_split_replies'),
        ('question-match', 'if result == Err(Failure::Mismatched) {',
         'if result == Err(Failure::Mismatched) && false {',
         'unknown_id_wrong_question_and_duplicate_reply_never_complete_sibling'),
        ('persistent-connection', 'let reason = if self.issued >= self.config.max_queries {',
         'let reason = if self.issued >= 1 {',
         'completed_queries_reuse_connection_without_new_port_or_storage'),
        ('collateral-count', 'other_failed: failed - target_failed,',
         'other_failed: failed.saturating_sub(1 + target_failed * 0),',
         'cancelling_expired_query_reports_every_collateral_failure'),
        ('idle-deadline', 'now - self.last_used >= self.config.idle_timeout_ms',
         '(now - self.last_used >= self.config.idle_timeout_ms && false)',
         'idle_deadline_retires_connection_and_clears_partial_unsolicited_frame'),
        ('owner-epoch', 'self.epoch != resolver.tcp_epoch', '(self.epoch != resolver.tcp_epoch && false)',
         'invalid_configuration_and_exclusive_attachment_do_not_consume_reserved_slot'),
        ('response-capacity', 'return Err(Failure::Capacity);', 'return Err(Failure::Malformed);',
         'bad_frame_lengths_and_early_eof_fail_all_flights_without_cache'),
        ('retirement-clears-read', 'self.clear_write();\n        self.clear_read();\n        self.connected = false;',
         'self.clear_write();\n        self.connected = false;',
         'idle_deadline_retires_connection_and_clears_partial_unsolicited_frame'),
        ('zero-work-admission', 'if limit == 0 {', 'if limit == 0 && false {',
         'zero_work_port_wait_and_clock_reversal_cannot_extend_absolute_deadline'),
    ]


def dependency(cached):
    if not cached:
        return s.core.protocol_dependency()
    receipt = ROOT/'docs/network-external-acceptance-2026-12-02.json'
    prior = json.loads(receipt.read_text(encoding='utf-8'))['evidence']['dependency']
    digest = prior['protocol']['library_sha256']
    libraries = [p for p in (ROOT/'target/network-cargo/debug/deps').glob('libsmoltcp-*.rlib')
                 if hashlib.sha256(p.read_bytes()).hexdigest() == digest]
    n.require(len(libraries) == 1, 'exact cached previously verified pinned protocol library')
    library = libraries[0]
    return {'cached':True, 'library_sha256':digest}, ['--extern', 'smoltcp='+str(library), '-L', 'dependency='+str(library.parent)]


def controls(flags):
    originals = {p.relative_to(s.core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
                 for p in s.core.SOURCE.rglob('*.rs')}
    file = 'dns/pipeline/mod.rs'
    result = []
    for name, old, new, suffix in cases():
        n.require(originals[file].count(old) == 1, 'unique pipeline authority: '+name)
        sources = dict(originals)
        sources[file] = sources[file].replace(old, new, 1)
        source = s.core.inline_source(sources)
        binary = OUT/(name+'.exe')
        build = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags, '-', '-o', binary],
                      source=source, env=n.environment(), timeout=300)
        guard = TEST+suffix
        run = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'compiled designated DNS pipeline assertion: '+name)
        result.append({'name':name, 'file':SOURCE, 'guard':guard, 'build':build, 'test':run,
                       'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    return result


def verify(path):
    value = json.loads(path.read_text(encoding='utf-8'))
    n.require(value['status'] == 'milestone_passed' and value['schema'] == 'elara.dns-pipeline.v1', 'formal DNS pipeline receipt')
    n.require(value['source'] == u.snapshot(), 'complete current source freeze')
    n.require(all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
                  for name,digest in value['historical_receipts'].items()), 'immutable previous receipts')
    evidence = value['evidence']
    census.validate(evidence['shared']['test_identities'])
    names = re.findall(r'^test (\S+) \.\.\. ok$', evidence['shared']['tests']['output'], re.M)
    n.require(names == evidence['shared']['test_identities'], 'exact recorded shared test execution')
    n.require(len(evidence['controls']) == len(cases()), 'all necessary pipeline controls')
    for item in evidence['controls']:
        n.require(item['build']['exit'] == 0 and item['test']['exit'] == 101 and 'assertion' in item['test']['output'], 'compiled failing control')
    n.require(value['fresh_qemu_boots'] == 0, 'no claim of a fresh hardware or external run')
    print(f'DNS_PIPELINE_RECEIPT_OK shared={census.TOTAL} controls={len(cases())} fresh_boots=0', flush=True)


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
    dep, flags = dependency(not args.full)
    formatting = n.run(['rustfmt', '--check', '--edition=2021', '--config', 'reorder_modules=false,skip_children=true',
                        ROOT/SOURCE, ROOT/'src/network/dns/pipeline/tests.rs', ROOT/'src/network/dns/mod.rs',
                        ROOT/'src/network/dns/stream.rs'], env=n.environment())
    binary = OUT/'tests.exe'
    compiled = n.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_network',
                      '-D', 'warnings', *flags, ROOT/'src/network/standalone.rs', '-o', binary], env=n.environment(), timeout=300)
    tests = n.run([binary, TEST, '--test-threads=1', '--nocapture'], env=n.environment())
    n.require('DNS_PIPELINE_REAL_OK requests=4 connections=1 reordered=true transport=in_process_core' in tests['output']
              and '14 passed; 0 failed; 0 ignored' in tests['output'], 'four genuinely outstanding requests on one original TCP connection')
    evidence = {'dependency':dep, 'formatting':formatting, 'compile_tests':compiled, 'pipeline_tests':tests}
    if args.controls or args.full:
        evidence['controls'] = controls(flags)
    if args.full:
        evidence['shared'] = s.policy(flags)
        root = n.run(['cargo', 'test', '--offline', '--locked', '--lib', 'network::dns::',
                      '--target-dir', 'target/network-cargo', '--', '--test-threads=1'], env=n.environment(), timeout=300)
        expected = {name for name in evidence['shared']['test_identities'] if name.startswith('network::dns::')}
        actual = re.findall(r'^test (\S+) \.\.\. ok$', root['output'], re.M)
        n.require(set(actual) == expected and len(actual) == len(expected), 'same DNS identities in the root library')
        evidence['root_dns'] = root
    history = {}
    if args.full:
        prior = ROOT/'docs/network-external-acceptance-2026-12-02.json'
        history = dict(json.loads(prior.read_text(encoding='utf-8'))['historical_receipts'])
        history[prior.relative_to(ROOT).as_posix()] = hashlib.sha256(prior.read_bytes()).hexdigest()
        n.require(len(history) == 15 and all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest for name,digest in history.items()), 'fifteen immutable historical receipts')
    n.require(u.snapshot() == before, 'unchanged complete source during verification')
    value = {'schema':'elara.dns-pipeline.v1', 'status':'milestone_passed' if args.full else 'development_passed',
             'source':before, 'historical_receipts':history, 'evidence':evidence, 'fresh_qemu_boots':0,
             'scope':'opt-in bounded DNS UDP-TC fallback with persistent pipelined TCP on original in-process core',
             'host_network_configuration_changes':False, 'host_socket_operations':0,
             'not_verified':['Ring3 user DNS library integration', 'external persistent DNS server', 'EDNS/DNSSEC/NSS',
                             'TLS', 'full seven-item coverage']}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(args.receipt.read_text(encoding='utf-8')) == value, 'evidence JSON round trip')
    print(f'DNS_PIPELINE_OK status={value["status"]} shared={census.TOTAL if args.full else 0} new_tests=14 controls={len(evidence.get("controls",[]))} fresh_boots=0', flush=True)


if __name__ == '__main__':
    main()
