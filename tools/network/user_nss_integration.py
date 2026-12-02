"""Run bounded NSS integration or independently verify its complete receipt.

Only the new 42 NSS/9 record cases, eight NSS/one record controls and four Ring3
boots run here. The preceding DNS milestone's 782 shared tests remain historical.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import user_nss_acceptance as ns

ROOT, OUT = ns.ROOT, ns.OUT
PRIOR = 'docs/network-user-dns-acceptance-2026-12-02.json'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(value):
    n, u = ns.n, ns.u
    n.require(value['status'] == 'milestone_passed', 'completed NSS integration')
    run = value['executed']
    n.require(run['source'] == value['source'] == u.snapshot(), 'same complete execution and verification source')
    for name, digest in value['historical_receipts'].items():
        n.require(sha(ROOT/name) == digest, 'immutable historical receipt '+name)
    e = run['evidence']; native = e['native']
    n.require(native['cases'] == 42 and native['build']['exit'] == native['tests']['exit'] == 0
              and 'USER_NSS_NATIVE_OK cases=42 ' in native['tests']['output'], '42 actual new native cases')
    controls = e['controls']
    n.require(len(controls) == 8 and len({c['name'] for c in controls}) == 8, 'eight distinct code-guard controls')
    for c in controls:
        n.require(c['build']['exit'] == 0 and c['tests']['exit'] == 1
                  and c['guard'] in c['tests']['output'], 'strictly compiled designated business assertion '+c['name'])
    records = e['records']
    n.require(records['cases'] == 9 and records['controls'] == 1, 'bounded complete diagnostic record cases')
    n.require(records['original_commit'] == '2f6b1ed6316bd7e6e1f9af0ee3e7e48661fb8733', 'unmodified prior diagnostic implementation')
    for index, item in enumerate(records['runs']):
        n.require(item['build']['exit'] == 0 and item['tests']['exit'] == index
                  and item['expected_marker'] in item['tests']['output'], 'compiled actual record necessity guard')
    guests = e['guests']
    n.require([g['denied'] for g in guests] == [False, True], 'actual config allowed and VFS denied images')
    scenarios = u.users(Path('unused-qemu'), Path('unused-zig')).SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1, u.ASYNC)
    extra = [*u.EXTRA, 'ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim']
    boots = 0
    for g in guests:
        build, batch = g['build'], g['boots']
        n.require(g['mode'] == 'intx' and build['features'] == ['network-user-dns-probe'], 'exact compiled NSS transport')
        n.require(build['source'] == value['source']
                  and build['build']['exit_code'] == build['clippy']['exit_code'] == 0, 'same-source strict guest build')
        n.require(batch['scenarios'] == scenarios and batch['extra'] == extra and len(batch['runs']) == 2,
                  'complete original scenario list and persistent reboot')
        for boot in batch['runs']:
            text = boot['stdout']; passes = re.findall(r'^PASS (\S+)', text, re.M)
            n.require(boot['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in text
                      and not re.search(r'^FAIL ', text, re.M), 'full original kernel exit')
            n.require([p for p in passes if p not in extra] == scenarios
                      and all(passes.count(p) == 1 for p in extra), 'all original and added scenario passes')
            expected = dict(raw_irq=u.wire(text, g['mode']), nss=ns.nss_wire(text, g['denied']))
            n.require(boot['independent_wire'] == expected, 'independent exact operation boundary and actual wire')
            cmd = boot['command']
            for i, arg in enumerate(cmd):
                if arg == '-netdev':
                    n.require(cmd[i+1].startswith('hubport,'), 'only private hub backend')
                if arg in ['-nic', '-net']:
                    n.require(cmd[i+1] == 'none', 'no implicit host networking')
            boots += 1
    n.require(boots == value['full_guest_boots'] == 4, 'four complete fresh boots')
    n.require(value['host_network_configuration_changes'] is False, 'reviewed closed command set changes no host configuration')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--full', action='store_true')
    p.add_argument('--receipt', type=Path, default=ROOT/'docs/network-user-nss-acceptance-2026-12-02.json')
    args = p.parse_args()
    if args.full:
        ns.n.require(not args.receipt.exists(), 'never overwrite a formal receipt')
        before = ns.u.snapshot()
        prior = json.loads((ROOT/PRIOR).read_text(encoding='utf-8'))
        history = dict(prior['preserved']['historical_receipts']); history[PRIOR] = sha(ROOT/PRIOR)
        command = ns.n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u',
                                  ROOT/'tools/network/user_nss_acceptance.py', '--mode', 'intx'], silence_timeout=300,
                                 env=ns.n.environment())
        execution = json.loads((OUT/'intx.json').read_text(encoding='utf-8'))
        value = dict(schema='elara.network-user-nss-integration.v1', status='milestone_passed', source=before,
                     command=command, executed=execution, historical_receipts=history, full_guest_boots=4,
                     host_network_configuration_changes=False, shared_tests_rerun=0,
                     historical_shared_tests=782, scope='fixed caller-loaded Elara NSS with original VFS permissions',
                     not_verified=['interactive getent/curl NSS integration', 'automatic config reload',
                                   'DHCP-to-resolv.conf publication', 'user EDNS/DNSSEC', 'complete network subsystem'])
        validate(value)
        with args.receipt.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(value, f, ensure_ascii=False, indent=2); f.write('\n')
        ns.n.require(json.loads(args.receipt.read_text(encoding='utf-8')) == value, 'complete JSON roundtrip')
        print('USER_NSS_INTEGRATION_MILESTONE_OK native=42 records=9 controls=8+1 boots=4 shared_rerun=0', flush=True)
    else:
        validate(json.loads(args.receipt.read_text(encoding='utf-8')))
        print('USER_NSS_INTEGRATION_RECEIPT_OK native=42 records=9 controls=8+1 recorded_boots=4 fresh_boots=0', flush=True)


if __name__ == '__main__':
    main()
