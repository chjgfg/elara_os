"""Collect or independently recheck completed, source-stamped DNS integration runs.

Collection never reruns a compiler or VM. Run user_dns_acceptance.py and the
shared socket policy first; their original outputs and execution snapshots stay
embedded. Only this new verifier and documentation may follow those executions.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import census
import user_dns_acceptance as d

ROOT = d.ROOT
OUT = ROOT/'target/network-user-dns'
SELF = 'tools/network/user_dns_integration.py'
METADATA = {'README.md', 'docs/network.md', SELF}
CONTROLS = [
    ('explicit-tc-opt-in', 'if(result==EL_NET_TRUNCATED&&c->fallback==EL_NET_DNS_TCP_ON_TC){',
     'if(result==EL_NET_TRUNCATED){', 'resolve(GOOD,EL_NET_DNS_UDP_ONLY'),
    ('complete-question-identity', 'if(identity==EL_NET_OK){',
     'if(identity==EL_NET_OK||identity==EL_NET_MISMATCH){', 'resolve(WRONG_QUESTION'),
    ('udp-retired-before-tcp', 'r->fallback_attempted=1;result=closed(fd,EL_NET_OK,r);',
     'r->fallback_attempted=1;result=EL_NET_OK;', 'r[0]==2&&r[1]==54000&&closes==1'),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate(value):
    n, u = d.n, d.u
    n.require(value['status'] == 'milestone_passed', 'completed integration only')
    executed = value['dns']['source']
    n.require(executed == value['shared']['source'], 'same exact executed source for shared and VMs')
    current = u.snapshot()
    changed = {key for key in set(executed['entries']) | set(current['entries'])
               if executed['entries'].get(key) != current['entries'].get(key)}
    n.require(changed <= METADATA, 'all production, tests, and execution tools retain executed bytes')
    n.require(value['verification_source'] == current, 'current verifier and metadata freeze')
    for name, sha in value['preserved']['historical_receipts'].items():
        n.require(digest((ROOT/name).read_bytes()) == sha, 'historical raw receipt: '+name)
    shared = value['shared']['shared']
    n.require(census.validate(shared['test_identities']) == census.GROUPS, 'complete original shared identities')
    names = re.findall(r'^test (\S+) \.\.\. ok$', shared['tests']['output'], re.M)
    n.require(names == shared['test_identities'] and len(names) == 782, '782 actually executed shared tests')
    for name in ['no_std', 'user_no_std', 'compile_tests', 'tests', 'clippy', 'formatting']:
        n.require(shared[name]['exit'] == 0, 'strict shared '+name)
    n.require(len(shared['roots']) == 2 and all(r['exit'] == 0 for r in shared['roots']), 'root-library regressions')
    native = value['dns']['evidence']['native']
    n.require(native['build']['exit'] == native['tests']['exit'] == 0
              and 'USER_DNS_NATIVE_OK cases=20 ' in native['tests']['output'], '20 actual native cases')
    n.require(native['legacy']['build']['exit'] == native['legacy']['tests']['exit'] == 0
              and 'hostile_cases=8192' in native['legacy']['tests']['output'], 'original parser and client cases')
    source = (d.NET/'resolver/mod.c').read_text(encoding='utf-8')
    n.require(value['controls']['current_resolver_sha256'] == digest((d.NET/'resolver/mod.c').read_bytes()),
              'necessity controls used the same production resolver')
    controls = value['controls']['controls']
    n.require(len(controls) == 3, 'three separately compiled necessity controls')
    for control, (name, anchor, replacement, assertion) in zip(controls, CONTROLS):
        n.require(source.count(anchor) == 1 and control['name'] == name, 'exact control anchor '+name)
        n.require(control['source_sha256'] == digest(source.replace(anchor, replacement, 1).encode()),
                  'actual mutated compiler input '+name)
        n.require(control['build']['exit'] == 0 and control['test']['exit'] == 1
                  and 'DNS_RESOLVER_ASSERT '+assertion in control['test']['output'], 'exact business failure '+name)
    guests = value['dns']['evidence']['guests']
    n.require([g['deny'] for g in guests] == [False, True], 'real allow and denied images')
    scenarios = u.users(Path('unused-qemu'), Path('unused-zig')).SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1, u.ASYNC)
    extra = [*u.EXTRA, 'ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim']
    boots = 0
    for g in guests:
        build, batch = g['build'], g['boots']
        feature = 'network-user-dns-deny-control' if g['deny'] else 'network-user-dns-probe'
        n.require(g['mode'] == 'intx' and build['features'] == [feature], 'exact compiled feature')
        n.require(build['source'] == executed and build['build']['exit_code'] == build['clippy']['exit_code'] == 0,
                  'strict source-identical guest build and Clippy')
        n.require(batch['scenarios'] == scenarios and batch['extra'] == extra and len(batch['runs']) == 2,
                  'complete original scenarios, new probe, and reboot')
        for run in batch['runs']:
            out = run['stdout']; passes = re.findall(r'^PASS (\S+)', out, re.M)
            n.require(run['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out and not re.search(r'^FAIL ', out, re.M),
                      'complete original positive guest exit')
            n.require([p for p in passes if p not in extra] == scenarios
                      and all(passes.count(p) == 1 for p in extra), 'no missing original scenario')
            expected = dict(raw_irq=u.wire(out, g['mode']), dns=d.wire.verify(out, g['deny']),
                            wire_controls=d.wire.controls(out, g['deny']))
            n.require(run['independent_wire'] == expected, 'independent raw wire and negative trace checks')
            command = run['command']
            for i, arg in enumerate(command):
                if arg == '-netdev':
                    n.require(command[i+1].startswith('hubport,'), 'only private in-process hub networking')
                if arg in ['-net', '-nic']:
                    n.require(command[i+1] == 'none', 'no implicit network backend')
            boots += 1
    n.require(boots == value['full_guest_boots'] == 4, 'four fresh complete guest runs')
    n.require(value['host_network_configuration_changes'] is False, 'reviewed command set changes no host configuration')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--collect', action='store_true')
    mode.add_argument('--run-shared', action='store_true')
    mode.add_argument('--run-controls', action='store_true')
    p.add_argument('--receipt', type=Path, default=ROOT/'docs/network-user-dns-acceptance-2026-12-02.json')
    args = p.parse_args()
    if args.run_shared or args.run_controls:
        OUT.mkdir(parents=True, exist_ok=True); before = d.u.snapshot()
        if args.run_shared:
            dependency, flags = d.s.core.protocol_dependency()
            value = dict(source=before, dependency=dependency, shared=d.s.policy(flags))
            path = OUT/'integration-shared.json'
        else:
            source = (d.NET/'resolver/mod.c').read_text(encoding='utf-8')
            target = OUT/'controls'; target.mkdir(parents=True, exist_ok=True)
            zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
            d.n.require(zig.is_file(), 'existing Zig compiler')
            cases = []
            for name, anchor, replacement, assertion in CONTROLS:
                d.n.require(source.count(anchor) == 1, 'unique production control anchor')
                changed = source.replace(anchor, replacement, 1); exe = target/(name+'.exe')
                build = d.n.run([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                                 '-x', 'c', '-', '-o', exe], env=d.n.environment(),
                                source=d.native_source({'src/user_runtime/sdk/net/resolver/mod.c': changed}))
                test = d.n.run([exe], expected=1, env=d.n.environment())
                d.n.require('DNS_RESOLVER_ASSERT '+assertion in test['output'], 'exact necessary business assertion')
                cases.append(dict(name=name, source_sha256=digest(changed.encode()), build=build,
                                  test=test, expected_assertion=assertion))
            value = dict(schema='elara.user-dns-controls.v1', controls=cases,
                         current_resolver_sha256=digest((d.NET/'resolver/mod.c').read_bytes()))
            path = target/'receipt.json'
        d.n.require(before == d.u.snapshot(), 'all execution inputs remained frozen')
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        d.n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete execution evidence roundtrip')
        print('USER_DNS_INTEGRATION_COMPONENT_OK '+('shared=782' if args.run_shared else 'controls=3'), flush=True)
        return
    if args.collect:
        d.n.require(not args.receipt.exists(), 'never overwrite a formal receipt')
        def read(name):
            return json.loads((OUT/name).read_text(encoding='utf-8'))
        previous = 'docs/network-shell-acceptance-2026-12-02.json'
        raw = (ROOT/previous).read_bytes()
        d.n.require(digest(raw) == 'd449920813295b38ce29ddcc857e871eab32fc39ba17ec20fa18c598e648a660',
                    'original delivered Shell receipt')
        historical = dict(json.loads(raw)['historical_receipts']); historical[previous] = digest(raw)
        value = dict(schema='elara.network-user-dns-integration.v1', status='milestone_passed',
                     dns=read('intx.json'), shared=read('integration-shared.json'),
                     controls=read('controls/receipt.json'),
                     preserved=dict(base_commit='77e2ff8d37109f65b4a0b652bad9458c02bd6404', historical_receipts=historical),
                     verification_source=d.u.snapshot(), full_guest_boots=4,
                     host_network_configuration_changes=False, replayed_commands=0,
                     scope='explicit user-mode UDP TC to separately granted TCP53 fallback, private Ring3 hub',
                     not_verified=['user-mode persistent/pipelined TCP', 'user EDNS/DNSSEC', 'NSS',
                                   'system entropy', 'public recursive TCP53', 'complete network subsystem'])
        validate(value)
        with args.receipt.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(value, f, ensure_ascii=False, indent=2); f.write('\n')
        d.n.require(json.loads(args.receipt.read_text(encoding='utf-8')) == value, 'complete JSON roundtrip')
    else:
        validate(json.loads(args.receipt.read_text(encoding='utf-8')))
    print('USER_DNS_INTEGRATION_RECEIPT_OK shared=782 native=20 controls=3 boots=4 replayed=0', flush=True)


if __name__ == '__main__':
    main()
