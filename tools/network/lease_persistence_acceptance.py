"""Frozen lease persistence milestone: real reboots, shared regressions and controls."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
import config_acceptance as base
import https_lifecycle as lifecycle
import lease_persistence as guest
import netd_supervision_acceptance as netd
import tls_provider as provider

ROOT=provider.ROOT
require=provider.require
RUST=[
    'src/network/dhcp/mod.rs','src/network/dhcp/tests.rs','src/network/dhcp/wire/mod.rs',
    'src/network/engine/dhcp/mod.rs','src/network_runtime/sockets/dhcp_control/mod.rs',
    'src/network_runtime/sockets/dhcp_control/tests.rs','src/user_runtime/sockets/mod.rs',
    'src/user_runtime/sockets/dhcp_control/mod.rs','src/user_runtime/sockets/dhcp_control/tests.rs',
]


def controls(out, dependency):
    out.mkdir(parents=True)
    base.OUT=out
    common=['rustc','--edition=2021','-D','warnings','--extern','smoltcp='+str(dependency),
            '-L','dependency='+str(dependency.parent),'--test','-']
    user='user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::'
    core='network::dhcp::tests::'
    cases=[
        ('preferred-wire','src/network/dhcp/wire/mod.rs','if let Some(preferred) = client.preferred {',
         'if let Some(preferred) = client.preferred.filter(|_| false) {',
         core+'saved_address_is_only_a_discover_hint_until_new_ack_and_probe'),
        ('preferred-address','src/network/engine/dhcp/mod.rs','if !preferred.unicast() || preferred.0[0] == 127 {',
         'if false && (!preferred.unicast() || preferred.0[0] == 127) {',
         core+'invalid_saved_address_cannot_start_or_mutate_dhcp'),
        ('preferred-budget','src/user_runtime/sockets/dhcp_control/mod.rs',
         '.admit(task, DHCP_CONTROL_BYTES as u64, r.now())','.admit(task, 1, r.now())',
         user+'preferred_start_cannot_bypass_existing_runtime_budget'),
        ('preferred-output','src/user_runtime/sockets/dhcp_control/mod.rs','Access::Write','Access::Read',
         user+'preferred_start_uses_original_output_grant_budget_and_busy_gates'),
        ('preferred-reserved','src/user_runtime/sockets/dhcp_control/mod.rs',
         'header[40..].iter().any(|b| *b != 0)','false && header[40..].iter().any(|b| *b != 0)',
         user+'preferred_start_uses_original_output_grant_budget_and_busy_gates'),
        ('preferred-grant','src/network_runtime/sockets/dhcp_control/mod.rs','.and_then(|d| d.dhcp)',
         '.and_then(|d| d.dhcp.or_else(|| self.dhcp_controls.iter().flatten().next().map(|c| c.interface)))',
         'network_runtime::sockets::dhcp_control::tests::dhcp_control_ungranted_actor_cannot_borrow_another_control_record'),
    ]
    rows=[]
    for name,relative,old,new,test in cases:
        path=ROOT/relative;source=path.read_text(encoding='utf-8')
        require(source.count(old) == (2 if name == 'preferred-output' else 1),'exact owning gate '+name)
        binary=out/(name+'.exe')
        changed=source.replace(old,new)
        if name=='preferred-budget':
            # Remove the actual charge policy consistently at admission and
            # completion. Leaving completion at 256 tests permit accounting's
            # invariant panic instead of the designated caller admission gate.
            complete='if controlled.is_ok() {\n                DHCP_CONTROL_BYTES as u64'
            require(changed.count(complete)==1,'exact owning completion charge')
            changed=changed.replace(complete,'if controlled.is_ok() {\n                1',1)
        build=base.run([*common,'-o',binary],source=base.harness(path,changed))
        failed=base.run([binary,test,'--exact','--nocapture'],expected=101)
        require('0 passed; 1 failed;' in failed['output'] and 'assertion' in failed['output'],
                'compiled designated business assertion fails '+name)
        rows.append(dict(name=name,test=test,path=relative,build=build,failed=failed,
                         original_sha256=provider.digest(path),
                         mutated_utf8_sha256=hashlib.sha256(changed.encode('utf-8')).hexdigest(),
                         binary_sha256=provider.digest(binary)))
    provider.save(out/'controls.json',dict(cases=rows))


def run(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh formal target batch')
    frozen=lifecycle.source()
    formatting=provider.run(['rustfmt','--check','--edition=2021','--config',
        'skip_children=true,reorder_modules=false',*[ROOT/name for name in RUST]])
    guest.run(out,5)
    provider.save(out/'formatting.json',dict(result=formatting,files=RUST))
    provider.run([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/net_service_acceptance.py',
                  '--out-dir',out/'netd'])
    provider.run([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/dhcp_control_acceptance.py',
                  '--out-dir',out/'dhcp-sdk','--native-only'])
    lifecycle.shared.native(out/'native',expected_tests=1392,extra_rust=RUST)
    native=json.loads((out/'native/native.json').read_text(encoding='utf-8'))
    controls(out/'rust-controls',ROOT/native['dependency']['path'])
    netd.regressions(out/'regressions')
    require(lifecycle.source() == frozen,'one immutable source across all formal gates')
    for relative,digest in frozen.items():
        original=ROOT/relative;target=out/'frozen'/relative
        require(provider.digest(original) == digest,'frozen original '+relative)
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(original.read_bytes())
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
           for p in sorted(out.rglob('*')) if p.is_file()}
    provider.save(out/'formal.json',dict(schema='elara.lease-persistence.v1',
        status='formal_results_complete_pending_independent_verification',source=frozen,files=files,
        lease_boots=5,private_https=5,regression_boots=6,total_boots=11,
        rust_tests=1392,no_std=4,rust_controls=6,netd_checks=3841,netd_controls=36,
        lease_persistence_verified=True,production_time=False,public_https=False,
        configurable_policy_persistence=False,complete_p3=False,windows_network_configuration_changes=0))
    print('LEASE_PERSISTENCE_FORMAL_RESULTS_OK boots=11 private_https=5 rust_tests=1392 complete_p3=false',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    run((ROOT/parser.parse_args().out_dir).resolve())
