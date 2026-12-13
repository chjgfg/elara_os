"""Compile exact policy gate removals in memory against the real shared harness."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import config_acceptance as base
import tls_provider as provider

ROOT = provider.ROOT
CASES = [
    ('route-metric', 'src/network/engine/dhcp/mod.rs',
     'metric: client.config.route_metric,', 'metric: 100,',
     'network::dhcp::tests::dhcp_ack_installs_configured_metric_in_the_default_route'),
    ('policy-owner', 'src/network_runtime/sockets/dhcp_control/policy.rs',
     'if control.policy_owner != Some(caller) {', 'if false {',
     'network_runtime::sockets::dhcp_control::tests::policy_owner_is_exact_not_inherited_and_restart_keeps_active_configuration'),
    ('policy-writer', 'src/user_runtime/archive.rs',
     'if path == POLICY_PATH && o.write() && !self.policy_writer(pid) {', 'if false {',
     'user_runtime::tests::journal_tests::network_policy_writer_is_scoped_to_console_descendants_and_reserved_namespace'),
    ('policy-reserved', 'src/user_runtime/sockets/dhcp_control/policy.rs',
     '|| words[3] >> 56 != 0', '',
     'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::configurable_policy_is_separate_pinned_charged_and_drives_original_dhcp'),
]


def run(out, native):
    info = json.loads(native.read_text(encoding='utf-8'))
    dep = ROOT / info['dependency']['path']
    provider.require(provider.digest(dep) == info['dependency']['sha256'], 'same smoltcp dependency')
    out.mkdir(parents=True)
    base.OUT = out
    rows = []
    for name, relative, old, new, test in CASES:
        path = ROOT / relative
        data = path.read_text(encoding='utf-8')
        provider.require(data.count(old) == 1 and test in info['identities'], 'specific gate and test '+name)
        changed = data.replace(old, new)
        binary = out / (name+'.exe')
        build = base.run(['rustc', '--edition=2021', '-D', 'warnings', '--extern', 'smoltcp='+str(dep),
                          '-L', 'dependency='+str(dep.parent), '--test', '-', '-o', binary],
                         source=base.harness(path, changed))
        failed = base.run([binary, test, '--exact', '--nocapture'], expected=101)
        output = failed['output']
        provider.require('0 passed; 1 failed;' in output and 'assertion' in output and test+' ... FAILED' in output,
                         'only designated assertion fails '+name)
        rows.append(dict(name=name, test=test, path=relative, build=build, failed=failed,
                         original=provider.digest(path), binary=provider.digest(binary),
                         changed=hashlib.sha256(changed.encode()).hexdigest()))
    provider.save(out/'controls.json', dict(cases=rows))
    print('DHCP_POLICY_CONTROLS_OK rejected='+str(len(rows)), flush=True)
