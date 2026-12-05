"""Frozen numeric IPv4 ss milestone with six private guest boots and replay."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
import build_cache
import cli_socket_diagnostic_acceptance as guest
import cli_socket_diagnostic_fixture as fixture
import cli_socket_diagnostic_wire as wire
import socket_diagnostic_native as diagnostic
import tcp6_finwait_mainline as previous

ROOT, base, n = previous.ROOT, previous.base, previous.n
require, read, save, sha, ref = previous.require, previous.read, previous.save, previous.sha, previous.ref
c_adapter = previous.c_adapter
sdk_inputs, sdk_command = previous.sdk_inputs, previous.sdk_command
SCHEMA = 'elara.cli-socket-diagnostic-mainline.v1'
BASE = 'def5f5cd3ef633b99314d5b6ba2c4f93d4591707'
PRIOR = 'docs/network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = 'be4722685dcadb752958e63287f8fc11b88b4d0cb7d9658b76530580a9f94c5c'
RECEIPT = ROOT/'docs/network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json'
LIMITS = ['numeric IPv4 ss -tun only; no listeners IPv6 PID queue statistics or flags',
          'ss receives only stdout/stderr handles; parent socket policies still inherit',
          'close proves local description retirement, not peer FIN confirmation',
          'MSI-X is block-device only; NIC remains its original IRQ mode',
          'no public network acceptance, Windows network configuration, TLS or physical NIC',
          'no recursive replay of the previous twenty-four guest boots']
ADDED_RUST = ['network::engine::query::tests::udp_snapshot4_never_consumes_queued_data', 'network::engine::query::tests::udp_snapshot4_reads_original_interface_even_with_equal_unconfigured_tuple', 'network::tcp::diagnostic::tests::diagnostic4_closed_listen_and_identity_errors_are_distinct', 'network::tcp::diagnostic::tests::diagnostic4_pool_requires_original_active_channel_after_release_and_reuse', 'network::tcp::diagnostic::tests::diagnostic4_reads_real_established_finwait_and_closewait_without_driving_io', 'network_runtime::sockets::diagnostic::tests::diagnostic_description_refs_deduplicate_inherit_and_disappear_only_on_last_close', 'network_runtime::sockets::diagnostic::tests::diagnostic_equal_unconfigured_udp_tuples_never_guess_interface_by_ip_or_port', 'network_runtime::sockets::diagnostic::tests::diagnostic_grant_is_independent_of_query_dhcp_and_socket_authority', 'network_runtime::sockets::diagnostic::tests::diagnostic_grant_rejects_empty_duplicate_foreign_stale_and_foreign_runtime_atomically', 'network_runtime::sockets::diagnostic::tests::diagnostic_query_dhcp_and_policies_preserve_every_authorization_order', 'network_runtime::sockets::diagnostic::tests::diagnostic_scope_uses_exact_interfaces_for_tcp_and_udp_with_equal_ports', 'network_runtime::sockets::diagnostic::tests::diagnostic_tcp_state_mapping_is_stable_and_never_cast_from_backend_enum', 'network_runtime::sockets::diagnostic::tests::diagnostic_unauthorized_stale_udp_never_poisons_table_but_authorized_stale_is_atomic_error', 'network_runtime::sockets::diagnostic::tests::diagnostic_whole_stale_grant_never_copies_a_valid_first_interface', 'network_runtime::sockets::dns_query::tests::diagnostic_tests::diagnostic_does_not_reconcile_revoked_tcp_or_consume_original_description', 'network_runtime::sockets::dns_query::tests::diagnostic_tests::diagnostic_does_not_revalidate_dns_or_retire_udp_and_omits_already_latched_revocation', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_abi_invalid_request_or_user_buffer_does_not_charge_or_disclose', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_abi_success_copies_complete_zero_filled_snapshot_across_pages', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_fork_spawn_exec_and_exit_follow_original_domain_and_description_refs', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_inner_service_key_is_revalidated_after_runtime_entry_without_charge', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_readonly_destination_is_rejected_before_provider_or_budget', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_task_and_global_wait_keep_output_then_retry_charges_once', 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_wrong_or_absent_service_never_calls_provider_or_consumes_budget']
RUST_CASES = [{'name': 'ss-independent-diagnostic-grant', 'file': 'src/network_runtime/sockets/diagnostic/mod.rs', 'old': '.and_then(|d| d.diagnostic)', 'new': '.and_then(|d| d.diagnostic.or_else(|| self.domains.iter().flatten().find_map(|other| other.diagnostic)))', 'test': 'network_runtime::sockets::diagnostic::tests::diagnostic_grant_is_independent_of_query_dhcp_and_socket_authority', 'assertion': 'left: Ok(())', 'secondary_assertion': 'right: Err(Permission)'}, {'name': 'ss-inner-service-key', 'file': 'src/user_runtime/sockets/diagnostic/mod.rs', 'old': 'if r.network_service != Some(sockets.key().raw()) {\n            return Err(Errno::Permission);\n        }', 'new': 'let _ = sockets.key();', 'test': 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_inner_service_key_is_revalidated_after_runtime_entry_without_charge', 'assertion': 'left: Return(1024)', 'secondary_assertion': 'right: Error(Permission)'}, {'name': 'ss-write-uaccess-before-provider', 'file': 'src/user_runtime/sockets/diagnostic/mod.rs', 'old': '.check_access(space, address, DIAGNOSTIC_BYTES, Access::Write)', 'new': '.check_access(space, address, DIAGNOSTIC_BYTES, Access::Read)', 'test': 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_readonly_destination_is_rejected_before_provider_or_budget', 'assertion': 'readonly output must not enter the provider', 'secondary_assertion': 'left: 1', 'additional_changes': [{'file': 'src/user_runtime/sockets/diagnostic/mod.rs', 'old': 'r.memory.pin_access(space, page, Access::Write)', 'new': 'r.memory.pin_access(space, page, Access::Read)'}]}, {'name': 'ss-second-pin-rollback', 'file': 'src/user_runtime/sockets/diagnostic/mod.rs', 'old': 'r.memory.unpin(space, old).expect("diagnostic pin");', 'new': 'let _ = old;', 'test': 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge', 'assertion': "only the caller's existing pin survives", 'secondary_assertion': 'left: 2'}, {'name': 'ss-task-admission-before-provider', 'file': 'src/user_runtime/sockets/diagnostic/mod.rs', 'old': '        let permit = match r.io.admit(task, DIAGNOSTIC_BYTES as u64, r.now()) {\n            IoAdmission::Permit(p) => p,\n            IoAdmission::Wait { .. } => return Err(Errno::Again),\n            _ => return Err(Errno::Permission),\n        };\n        let mut bytes = [0; DIAGNOSTIC_BYTES];\n        let observed = sockets.diagnostic_sockets(pid, &mut bytes);\n', 'new': '        let mut bytes = [0; DIAGNOSTIC_BYTES];\n        let observed = sockets.diagnostic_sockets(pid, &mut bytes);\n        let permit = match r.io.admit(task, DIAGNOSTIC_BYTES as u64, r.now()) {\n            IoAdmission::Permit(p) => p,\n            IoAdmission::Wait { .. } => return Err(Errno::Again),\n            _ => return Err(Errno::Permission),\n        };\n', 'test': 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge', 'assertion': 'task/global denial must not enter the provider', 'secondary_assertion': 'left: 1', 'additional_changes': [{'file': 'src/user_runtime/sockets/diagnostic/tests.rs', 'old': 'fn diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge() {\n    on_stack(|| {\n        for global in [false, true] {', 'new': 'fn diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge() {\n    on_stack(|| {\n        for global in [false] {'}], 'fixture_selection': 'Only selects the existing task/global branch; production budget policy and business assertions remain unchanged.'}, {'name': 'ss-global-admission-before-provider', 'file': 'src/user_runtime/sockets/diagnostic/mod.rs', 'old': '        let permit = match r.io.admit(task, DIAGNOSTIC_BYTES as u64, r.now()) {\n            IoAdmission::Permit(p) => p,\n            IoAdmission::Wait { .. } => return Err(Errno::Again),\n            _ => return Err(Errno::Permission),\n        };\n        let mut bytes = [0; DIAGNOSTIC_BYTES];\n        let observed = sockets.diagnostic_sockets(pid, &mut bytes);\n', 'new': '        let mut bytes = [0; DIAGNOSTIC_BYTES];\n        let observed = sockets.diagnostic_sockets(pid, &mut bytes);\n        let permit = match r.io.admit(task, DIAGNOSTIC_BYTES as u64, r.now()) {\n            IoAdmission::Permit(p) => p,\n            IoAdmission::Wait { .. } => return Err(Errno::Again),\n            _ => return Err(Errno::Permission),\n        };\n', 'test': 'user_runtime::tests::service_tests::socket_tests::diagnostic_tests::diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge', 'assertion': 'task/global denial must not enter the provider', 'secondary_assertion': 'left: 1', 'additional_changes': [{'file': 'src/user_runtime/sockets/diagnostic/tests.rs', 'old': 'fn diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge() {\n    on_stack(|| {\n        for global in [false, true] {', 'new': 'fn diagnostic_task_and_global_budget_denials_never_enter_provider_or_charge() {\n    on_stack(|| {\n        for global in [true] {'}], 'fixture_selection': 'Only selects the existing task/global branch; production budget policy and business assertions remain unchanged.'}, {'name': 'ss-complete-grant-identities', 'file': 'src/network_runtime/sockets/diagnostic/mod.rs', 'old': 'for id in grant.interfaces.iter().flatten().copied() {', 'new': 'for id in grant.interfaces.iter().flatten().copied().take(1) {', 'test': 'network_runtime::sockets::diagnostic::tests::diagnostic_whole_stale_grant_never_copies_a_valid_first_interface', 'assertion': 'assertion failed: service.diagnostic_snapshot(p.pid, &mut bytes).is_err()', 'secondary_assertion': ''}, {'name': 'ss-scope-before-udp-backend-read', 'file': 'src/network_runtime/sockets/diagnostic/mod.rs', 'old': '            if !grant.interfaces.contains(&Some(description.interface))\n                || matches!(description.dns_binding, DnsBinding::Revoked { .. })\n            {\n                continue;\n            }\n            let (interface, local) = self\n                .network\n                .udp_snapshot4(description.socket)\n                .map_err(errno)?;\n', 'new': '            let (interface, local) = self\n                .network\n                .udp_snapshot4(description.socket)\n                .map_err(errno)?;\n            if !grant.interfaces.contains(&Some(description.interface))\n                || matches!(description.dns_binding, DnsBinding::Revoked { .. })\n            {\n                continue;\n            }\n', 'test': 'network_runtime::sockets::diagnostic::tests::diagnostic_unauthorized_stale_udp_never_poisons_table_but_authorized_stale_is_atomic_error', 'assertion': 'called `Result::unwrap()` on an `Err` value: BadHandle', 'secondary_assertion': '', 'business_explanation': 'The unwrap is snapshot() success assertion after an unauthorized original UDP SocketId was deliberately closed; BadHandle here proves that unauthorized state poisoned the authorized snapshot, not fixture setup or compilation failure.', 'failure_location': 'panicked at <anon>:83521:50:', 'failure_source': {'file': 'src/network_runtime/sockets/diagnostic/tests.rs', 'line': 76, 'column': 50, 'anchor': '    service.diagnostic_snapshot(pid, &mut bytes).unwrap();'}, 'expanded_source_sha256': 'da076c88e8ed5c00a2fa36bedf955e593e449500c54ebf238aaa66b868e2e084'}, {'name': 'ss-exact-interface-scope', 'file': 'src/network_runtime/sockets/diagnostic/mod.rs', 'old': 'if !grant.interfaces.contains(&Some(description.interface))', 'new': 'if !grant.interfaces.iter().any(Option::is_some)', 'test': 'network_runtime::sockets::diagnostic::tests::diagnostic_scope_uses_exact_interfaces_for_tcp_and_udp_with_equal_ports', 'assertion': 'left: 3', 'secondary_assertion': 'right: 2'}]
RUST_FILES = ['src/network/tcp/diagnostic/mod.rs', 'src/network/tcp/diagnostic/tests.rs', 'src/network_runtime/sockets/diagnostic/dns_tests.rs', 'src/network_runtime/sockets/diagnostic/mod.rs', 'src/network_runtime/sockets/diagnostic/tests.rs', 'src/network_runtime/sockets/dns_query/mod.rs', 'src/network_runtime/sockets/dns_query/tests.rs', 'src/user_runtime/sockets/diagnostic/mod.rs', 'src/user_runtime/sockets/diagnostic/tests.rs', 'src/network/engine/query/mod.rs', 'src/network/engine/query/tests.rs', 'src/network/tcp/channels/mod.rs', 'src/network/tcp/mod.rs', 'src/network_runtime/sockets/mod.rs', 'src/network_runtime/sockets/dhcp_control/mod.rs', 'src/network_runtime/sockets/query/mod.rs', 'src/network_runtime/sockets/tcp_lifecycle/tests.rs', 'src/network_runtime/sockets/dns_binding/mod.rs', 'src/network_runtime/sockets/udp6/mod.rs', 'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/external/mod.rs', 'src/user_runtime/sockets/mod.rs', 'src/user_runtime/sockets/runtime_tests.rs']


def prior():
    subprocess.run(['git','merge-base','--is-ancestor',BASE,'HEAD'],cwd=ROOT,check=True)
    raw=subprocess.check_output(['git','show',BASE+':'+PRIOR],cwd=ROOT)
    value=json.loads(raw)
    require(hashlib.sha256(raw).hexdigest()==PRIOR_SHA and value['status']=='milestone_passed','ss-committed-finwait-prior')
    names=value['native']['identities']
    require(len(names)==len(set(names))==1128,'ss-prior1128-exact-identities')
    return dict(commit=BASE,receipt=PRIOR,sha256=PRIOR_SHA,identities=names)


def snapshot():
    entries=dict(previous.snapshot()['entries'])
    entries.pop('docs/network-resume.md',None)
    for name in ('docs/network.md','src/network_runtime/sockets/diagnostic/README.md'):
        entries[name]=sha(ROOT/name)
    entries=dict(sorted(entries.items()))
    return dict(entries=entries,files=len(entries),sha256=hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest())


def c_suites():
    values=[*previous.c_suites(),('socket-diagnostic',diagnostic.native_source(),diagnostic.MARKER)]
    require(len(values)==15 and len({v[0] for v in values})==15,'ss-fifteen-retained-c-suites')
    return values


def c_controls():
    values=previous.c_controls(); source=diagnostic.native_source()
    for case in diagnostic.controls():
        changed,marker=diagnostic.mutated(source,case)
        values.append((dict(name='socket-diagnostic-'+case[0],expected_output_regex=re.escape('NET_SS_NATIVE_FAIL '+marker)+r'\r?\n'),changed))
    require(len(values)==46 and len({v[0]['name'] for v in values})==46,'ss-forty-six-retained-c-controls')
    return values


def control_marker(case):
    return previous.control_marker(case)


def format_command():
    return ['rustfmt','--check','--edition=2021','--config','reorder_modules=false,skip_children=true',*[ROOT/p for p in RUST_FILES]]


def counts():
    return dict(retained_rust=1128,added_rust=26,shared=1154,no_std=3,c_suites=15,c_controls=46,
                rust_controls=len(RUST_CASES),guest_groups=4,guest_boots=6,successful_boots=6,designated_failure_boots=0)


def check_contract():
    baseline=prior()
    require(len(ADDED_RUST)==len(set(ADDED_RUST))==26 and not set(ADDED_RUST)&set(baseline['identities']),'ss-reviewed26-independent-identities')
    require(len(RUST_CASES)==9 and len({c['name'] for c in RUST_CASES})==9,'ss-nine-new-rust-necessity-gates')
    tree=previous.closure.source_tree()
    for case in RUST_CASES:
        changed=dict(tree)
        for edit in [case,*case.get('additional_changes',[])]:
            require(changed[edit['file']].count(edit['old'])==1,'ss-unique-rust-control:'+case['name'])
            changed[edit['file']]=changed[edit['file']].replace(edit['old'],edit['new'],1)
        require(case['test'] in ADDED_RUST,'ss-control-names-reviewed-business-test')
    for path in RUST_FILES: require((ROOT/path).is_file(),'ss-existing-format-input:'+path)
    c_suites(); c_controls()
    result=dict(status='runner_input_contract_passed',baseline=BASE,counts=counts(),fixture_controls=fixture.controls(),wire=wire.self_test(),guest_boots=0)
    result['failed_capture']=guest.failure_capture_self_test()
    result['kernel_command_controls']=guest.kernel_command_self_test()
    result['provenance_controls']=guest.provenance_self_test()
    result['nss_controls']=guest.nss_archive_self_test()
    print(json.dumps(result,ensure_ascii=False,sort_keys=True),flush=True)
    return result


def freeze(output):
    require(not output.exists(),'ss-fresh-formal-output'); check_contract()
    source=snapshot(); protected=read(previous.previous.PROTECTED); previous.previous.protection(protected)
    output.mkdir(parents=True); archive=output/'frozen-sources.zip'
    index=output/'index-before.md'; index.write_bytes((ROOT/'docs/network-resume.md').read_bytes())
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as bundle:
        for name,digest in source['entries'].items():
            payload=(ROOT/name).read_bytes(); require(hashlib.sha256(payload).hexdigest()==digest,'ss-stable-source-during-freeze')
            bundle.writestr(name,payload)
    save(output/'frozen.json',dict(schema=SCHEMA+'.freeze',source=source,prior=prior(),added_rust=ADDED_RUST,
        rust_cases=RUST_CASES,counts=counts(),protected_shell=protected,archive=ref(archive),index_before=ref(index)))
    frozen(output); print('CLI_SOCKET_DIAGNOSTIC_FREEZE_OK source='+source['sha256']+' files='+str(source['files']),flush=True)


def frozen(output):
    value=read(output/'frozen.json')
    require(value['schema']==SCHEMA+'.freeze' and value['source']==snapshot() and value['prior']==prior()
            and value['added_rust']==ADDED_RUST and value['rust_cases']==RUST_CASES and value['counts']==counts(),'ss-exact-frozen-inputs')
    previous.previous.protection(value['protected_shell'])
    require(value['index_before']==ref(output/'index-before.md'),'ss-preserved-original-delivery-index')
    path=ROOT/value['archive']['path']; require(value['archive']==ref(path),'ss-frozen-zip-artifact')
    with zipfile.ZipFile(path) as bundle:
        require(bundle.namelist()==list(value['source']['entries']),'ss-frozen-zip-member-roster')
        for name,digest in value['source']['entries'].items():
            require(hashlib.sha256(bundle.read(name)).hexdigest()==digest,'ss-frozen-source-byte-roundtrip')
    return value


def native(output):
    before = snapshot()
    env, n = base.environment(), base.n
    n.OUT = output
    dependency_build = n.run(base.native_base.dependency_command(), env=env, timeout=900)
    dependency = base.native_base.dependency_identity(dependency_build)
    flags = base.native_base.dependency_flags(dependency)
    binary = output/'shared.exe'
    built = n.run(base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags), env=env, timeout=900)
    listed = n.run([binary, '--list'], env=env)
    ran = n.run([binary, '--test-threads=1'], env=env, timeout=900)
    names = base.native_base.executed_names(ran['output'])
    require(names == base.native_base.listed_names(listed['output'])
            and set(prior()['identities']).issubset(names)
            and sorted(set(names)-set(prior()['identities'])) == sorted(ADDED_RUST),
            'exact retained 1128 and reviewed new shared identities')
    value = dict(schema=SCHEMA+'.native', status='native_development_passed', source=before,
                 baseline=prior(), dependency_build=dependency_build, dependency=dependency,
                 shared=dict(build=built, listing=listed, run=ran, artifact=base.ref(binary)),
                 identities=names, added=sorted(ADDED_RUST), no_std=[], c_native=[], c_controls=[])
    for index, source in enumerate(base.native_base.NO_STD):
        dest = output/('no-std-'+str(index)+'.rlib')
        result = n.run(base.rust_command(ROOT/source, dest, flags if index < 2 else [], library=True),
                       env=env, timeout=900)
        value['no_std'].append(dict(build=result, artifact=base.ref(dest)))
    for name, source, marker in c_suites():
        dest = output/(name+'.exe')
        if name == 'entropy-sdk':
            for path, text in sdk_inputs(output).items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8', newline='')
                require(path.read_text('utf-8') == text, 'native entropy original header readback')
            built = n.run(sdk_command(output, dest), env=env)
        else:
            built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], env=env)
        require(re.fullmatch(marker+r'\r?\n?', ran['output']), 'C business suite '+name)
        value['c_native'].append(dict(name=name, marker=marker, build=built, run=ran,
            artifact=base.ref(dest), source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    for case, source in c_controls():
        dest = output/('without-'+case['name']+'.exe')
        built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], expected=1, env=env)
        require(re.fullmatch(control_marker(case), ran['output']), 'compiled designated C failure '+case['name'])
        value['c_controls'].append(dict(case=case, build=built, run=ran, artifact=base.ref(dest),
            source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
        '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'], env=env, timeout=1800)
    value['formatting'] = n.run(format_command(), env=env)
    value['diff_check'] = n.run(['git', '-c', 'core.safecrlf=false', '-c', 'core.whitespace=cr-at-eol',
        'diff', '--check'], env=env)
    require(before == snapshot(), 'native source unchanged')
    audit_native(value, before)
    save(output/'native.json', value)
    print('CLI_SOCKET_DIAGNOSTIC_NATIVE_OK shared='+str(len(names))+' retained=1128 added='+str(len(ADDED_RUST))
          +' no_std=3 c_suites='+str(len(value['c_native']))+' c_controls='+str(len(value['c_controls'])), flush=True)


def audit_native(value, source):
    require(value['schema'] == SCHEMA+'.native' and value['status'] == 'native_development_passed'
            and value['source'] == source and value['baseline'] == prior(), 'native current source and prior')
    shared = value['shared']
    names = base.native_base.executed_names(shared['run']['output'])
    require(names == value['identities'] == base.native_base.listed_names(shared['listing']['output'])
            and set(prior()['identities']).issubset(names)
            and value['added'] == sorted(ADDED_RUST) == sorted(set(names)-set(prior()['identities'])),
            'native exact retained and added identities')
    identity = base.native_base.dependency_identity(value['dependency_build'])
    require(identity == value['dependency'], 'actual pinned native dependency')
    flags = base.native_base.dependency_flags(identity)
    binary = ROOT/shared['artifact']['path']
    require(shared['artifact'] == base.ref(binary)
            and shared['build']['command'] == list(map(str, base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags)))
            and shared['run']['command'] == [str(binary), '--test-threads=1']
            and shared['listing']['command'] == [str(binary), '--list']
            and all(shared[k]['exit'] == 0 for k in ['build', 'run', 'listing'])
            and f'{len(names)} passed; 0 failed; 0 ignored;' in shared['run']['output'], 'strict complete shared harness')
    require(len(value['no_std']) == 3, 'three no_std builds')
    for index, record in enumerate(value['no_std']):
        dest = ROOT/record['artifact']['path']
        require(record['artifact'] == base.ref(dest) and record['build']['exit'] == 0
                and record['build']['command'] == list(map(str, base.rust_command(
                    ROOT/base.native_base.NO_STD[index], dest, flags if index < 2 else [], library=True))),
                'strict no_std source command and artifact')
    suites, controls = c_suites(), c_controls()
    require(len(c_adapter().c_sources()) == 11 and len(c_adapter().mechanism_cases()) == 25
            and len(value['c_native']) == len(suites) == 15 and len(value['c_controls']) == len(controls) == 46,
            'retained C suites controls and precise increment')
    for record, (name, text, marker) in zip(value['c_native'], suites):
        dest = ROOT/record['artifact']['path']
        expected_command = sdk_command(dest.parent, dest) if name == 'entropy-sdk' else base.native_base.c_command(base.rx.ZIG, dest)
        if name == 'entropy-sdk':
            require(all(path.read_text('utf-8') == text for path, text in sdk_inputs(dest.parent).items()),
                    'exact original SDK37 headers and tests')
        require(record['name'] == name and record['marker'] == marker
                and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and re.fullmatch(marker+r'\r?\n?', record['run']['output'])
                and record['build']['exit'] == record['run']['exit'] == 0
                and record['build']['command'] == list(map(str, expected_command))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled C business source command and artifact')
    for record, (case, text) in zip(value['c_controls'], controls):
        dest = ROOT/record['artifact']['path']
        require(record['case'] == case and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and record['build']['exit'] == 0 and record['run']['exit'] == 1
                and re.fullmatch(control_marker(case), record['run']['output'])
                and record['build']['command'] == list(map(str, base.native_base.c_command(base.rx.ZIG, dest)))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled designated C mechanism failure')
    require(value['formatting']['exit'] == 0
            and value['formatting']['command'] == list(map(str, format_command())), 'scoped strict Rust formatting')
    require(value['clippy']['exit'] == value['diff_check']['exit'] == 0
            and value['clippy']['command'] == list(map(str, ['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings']))
            and value['diff_check']['command'] == ['git', '-c', 'core.safecrlf=false', '-c',
                'core.whitespace=cr-at-eol', 'diff', '--check'], 'strict Clippy and diff commands')



def expanded_case(tree,case):
    changed=dict(tree)
    for edit in [case,*case.get('additional_changes',[])]:
        require(changed[edit['file']].count(edit['old'])==1,'ss-unique-real-mechanism:'+case['name'])
        changed[edit['file']]=changed[edit['file']].replace(edit['old'],edit['new'],1)
    return previous.closure.inline(changed)


def rust_controls(output,native_path):
    before=snapshot(); native_value=read(native_path); audit_native(native_value,before)
    tree=previous.closure.source_tree(); flags=base.native_base.dependency_flags(native_value['dependency'])
    def execute(case):
        source=expanded_case(tree,case); dest=output/(case['name']+'.exe')
        built=n.run(base.rust_command('-',dest,flags),source=source,env=base.environment(),timeout=900)
        ran=n.run([dest,case['test'],'--exact','--nocapture'],expected=101,env=base.environment())
        record=dict(case=case,build=built,run=ran,artifact=ref(dest),source_sha256=hashlib.sha256(source.encode()).hexdigest())
        audit_rust_control(record,case,tree,flags); return record
    results=[]
    with ThreadPoolExecutor(max_workers=3) as executor:
        for result in executor.map(execute,RUST_CASES):
            results.append(result); save(output/'progress.json',results)
    require(before==snapshot(),'ss-controls-only-in-memory-mutations')
    value=dict(schema=SCHEMA+'.controls',source=before,results=results)
    save(output/'controls.json',value); print('CLI_SOCKET_DIAGNOSTIC_RUST_CONTROLS_OK compiled=9 designated101=9',flush=True)


def audit_rust_control(record,case,tree,flags):
    dest=ROOT/record['artifact']['path']; run=record['run']; test=case['test']
    assertions=case.get('assertions',[case['assertion'],case.get('secondary_assertion','')])
    require(record['case']==case and record['build']['exit']==0 and run['exit']==101
            and record['build']['command']==list(map(str,base.rust_command('-',dest,flags)))
            and run['command']==[str(dest),test,'--exact','--nocapture']
            and 'test '+test+' ... FAILED' in run['output'] and '0 passed; 1 failed' in run['output']
            and all(marker in run['output'] for marker in assertions),'ss-designated-compiled-rust-failure:'+case['name'])
    expanded=expanded_case(tree,case)
    require(record['source_sha256']==hashlib.sha256(expanded.encode()).hexdigest()
            and record['artifact']==ref(dest),'ss-rust-control-exact-source-artifact')
    if 'failure_location' in case:
        origin=case['failure_source']; lines=tree[origin['file']].splitlines()
        require(lines[origin['line']-1]==origin['anchor'] and expanded.count(origin['anchor'])==1
                and origin['column']==origin['anchor'].index('unwrap')+1,'ss-designated-rust-failure-source-anchor')
        line=expanded[:expanded.index(origin['anchor'])].count('\n')+1
        require(case['failure_location']==f'panicked at <anon>:{line}:{origin["column"]}:'
                and case['failure_location'] in run['output']
                and record['source_sha256']==case['expanded_source_sha256'],'ss-designated-rust-failure-exact-location')


def artifacts(output):
    return {p.relative_to(ROOT).as_posix():dict(bytes=p.stat().st_size,sha256=sha(p))
            for p in sorted(output.rglob('*')) if p.is_file() and p not in
            (output/'acceptance.json',output/'verification.json',output/'delivery.json')}


def preflight(value):
    require(value['schema']==SCHEMA and value['status']=='milestone_passed','ss-formal-schema-status')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'ss-formal-host-boundary')
    require(value['counts']==counts() and value['limits']==LIMITS,'ss-formal-exact-counts-limits')
    native_value=value['native']
    require(len(native_value['identities'])==len(set(native_value['identities']))==1154
            and native_value['added']==sorted(ADDED_RUST) and len(native_value['no_std'])==3
            and len(native_value['c_native'])==15 and len(native_value['c_controls'])==46,'ss-formal-native-roster')
    controls=value['controls']['results']
    require([r['case'] for r in controls]==RUST_CASES
            and all(r['build']['exit']==0 and r['run']['exit']==101 for r in controls),'ss-formal-necessity-roster')
    guest.preflight(value['guest'])


def validate(value,output):
    preflight(value)
    current=frozen(output)
    require(value['source']==current['source'] and value['baseline']==prior()
            and value['protected_shell']==current['protected_shell'] and value['index_before']==current['index_before'],'ss-formal-frozen-source-baseline')
    audit_native(value['native'],value['source'])
    controls=value['controls']; require(controls['schema']==SCHEMA+'.controls' and controls['source']==value['source'],'ss-formal-controls-source')
    tree=previous.closure.source_tree(); flags=base.native_base.dependency_flags(value['native']['dependency'])
    for record,case in zip(controls['results'],RUST_CASES): audit_rust_control(record,case,tree,flags)
    require(value['guest']['source']==value['source'],'ss-formal-guest-source')
    guest.validate(value['guest'])
    require(value['artifacts']==artifacts(output),'ss-formal-all-artifact-shas')


def receipt_controls(value,output):
    cases=[]
    for name,gate in [('schema','ss-formal-schema-status'),('status','ss-formal-schema-status'),
        ('host-boundary','ss-formal-host-boundary'),('public-connection','ss-formal-host-boundary'),
        ('counts','ss-formal-exact-counts-limits'),('native-identity','ss-formal-native-roster'),
        ('c-suite','ss-formal-native-roster'),('c-control','ss-formal-native-roster'),
        ('rust-control','ss-formal-necessity-roster'),('guest-roster','ss-six-boot-roster'),
        ('guest-feature','ss-exact-feature-roster'),('guest-build-command','ss-exact-kernel-command:build'),
        ('guest-clippy-command','ss-exact-kernel-command:clippy'),('image-build','ss-exact-image-build-command'),
        ('original-uart','ss-original-uart-authority'),('execution-root','ss-original-execution-root'),
        ('build-cache','ss-original-build-cache'),('cache-environment','ss-original-cache-environment'),
        ('http-profile','ss-original-http-profile:net_http'),
        ('http-build','ss-original-http-profile:net_http'),
        ('dhcp-metadata-script','actual exact linker script only discards non-executable comment metadata'),
        ('dhcp-metadata-objects','same fourteen original compiled objects bound by exact bytes'),
        ('dhcp-metadata-link','actual unchanged strict DHCP link command and original objects: final_link'),
        ('dhcp-metadata-comparison','recomputed identical ALLOC sections, full PHDR, entry and load bytes')]:
        changed=copy.deepcopy(value)
        if name=='schema': changed['schema']='invalid'
        elif name=='status': changed['status']='development_passed'
        elif name=='host-boundary': changed['host_network_configuration_changes']=True
        elif name=='public-connection': changed['public_network_connections']=1
        elif name=='counts': changed['counts']['guest_boots']=5
        elif name=='native-identity': changed['native']['identities'].pop()
        elif name=='c-suite': changed['native']['c_native'].pop()
        elif name=='c-control': changed['native']['c_controls'].pop()
        elif name=='rust-control': changed['controls']['results'].pop()
        elif name=='guest-roster': changed['guest']['groups'].pop()
        elif name=='guest-feature': changed['guest']['groups'][0]['build']['features']=[]
        elif name=='guest-build-command': changed['guest']['groups'][0]['build']['build']['command'].remove('--locked')
        elif name=='guest-clippy-command': changed['guest']['groups'][0]['build']['clippy']['command'].remove('-D')
        elif name=='image-build': changed['guest']['groups'][0]['diagnostic_builds']['ss']['command'].remove('-Werror')
        elif name=='original-uart': changed['guest']['original_uart_commands'].pop()
        elif name=='execution-root': changed['guest']['execution_root']='invalid-root'
        elif name=='build-cache': changed['guest']['build_cache']='invalid-cache'
        elif name=='cache-environment': changed['guest']['cache_environment']={}
        elif name=='http-profile': changed['guest']['groups'][0]['http_profiles']['net_http']['profile']['first']+=1
        elif name=='http-build': changed['guest']['groups'][0]['http_profiles']['net_http']['build']['command'].remove('-Werror')
        elif name=='dhcp-metadata-script': changed['guest']['groups'][0]['dhcp_comment_metadata']['script']['sha256']='0'*64
        elif name=='dhcp-metadata-objects': changed['guest']['groups'][0]['dhcp_link_objects'].pop()
        elif name=='dhcp-metadata-link': changed['guest']['groups'][0]['dhcp_comment_metadata']['final_link']['command'][0]='invalid-zig'
        else: changed['guest']['groups'][0]['dhcp_comment_metadata']['comparison']={}
        cases.append((name,gate,changed))
    rejected=[]
    for name,gate,changed in cases:
        require(changed!=value,'ss-effective-receipt-mutation:'+name)
        try: validate(changed,output)
        except AssertionError as error:
            require(str(error)==gate,'ss-designated-receipt-rejection:'+name+':'+str(error)); rejected.append(dict(name=name,gate=gate))
        else: raise AssertionError('accepted ss formal mutation:'+name)
    return rejected


def formal(stage,output,receipt):
    require(receipt is not None,'ss-explicit-formal-receipt'); receipt=receipt.resolve()
    require(receipt.is_relative_to(ROOT.resolve()),'ss-local-formal-receipt')
    if stage=='aggregate':
        require(not receipt.exists(),'ss-new-formal-receipt-only'); current=frozen(output)
        value=dict(schema=SCHEMA,status='milestone_passed',source=current['source'],baseline=prior(),
            protected_shell=current['protected_shell'],index_before=current['index_before'],native=read(output/'native/native.json'),controls=read(output/'controls/controls.json'),
            guest=read(output/'guest/guest.json'),counts=counts(),limits=LIMITS,
            host_network_configuration_changes=False,public_network_connections=0,artifacts=artifacts(output))
        validate(value,output); negatives=receipt_controls(value,output)
        save(output/'acceptance.json',value); save(receipt,value)
    else:
        value=read(receipt); validate(value,output); negatives=receipt_controls(value,output)
        require(read(output/'acceptance.json')==value,'ss-independent-receipt-roundtrip')
        save(output/'verification.json',dict(schema=SCHEMA+'.verification',status='independent_replay_passed',
            receipt=dict(path=receipt.relative_to(ROOT).as_posix(),bytes=receipt.stat().st_size,sha256=sha(receipt)),
            source=value['source'],counts=counts(),receipt_controls=negatives,host_network_configuration_changes=False,public_network_connections=0))
    print('CLI_SOCKET_DIAGNOSTIC_'+stage.upper()+'_OK shared=1154 boots=6 controls='+str(len(negatives)),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage',choices=('check','freeze','native','controls','guest','aggregate','verify'),required=True)
    parser.add_argument('--output',type=Path); parser.add_argument('--receipt',type=Path)
    args=parser.parse_args()
    if args.stage=='check': check_contract(); return
    require(args.output is not None,'ss-explicit-formal-output'); output=previous.owned(args.output)
    build_cache.checked_cache(build_cache.CACHE_ROOT); n.environment=base.environment
    if args.stage=='freeze': freeze(output); return
    frozen(output)
    if args.stage in ('aggregate','verify'): formal(args.stage,output,args.receipt); return
    destination=output/args.stage; require(not destination.exists(),'ss-fresh-stage-destination')
    if args.stage=='guest': guest.run(destination)
    else:
        destination.mkdir(); n.OUT=destination
        if args.stage=='native': native(destination)
        else: rust_controls(destination,output/'native/native.json')
    frozen(output); print('CLI_SOCKET_DIAGNOSTIC_STAGE_OK stage='+args.stage,flush=True)


if __name__=='__main__': main()
