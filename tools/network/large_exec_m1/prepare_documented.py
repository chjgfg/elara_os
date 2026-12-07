"""Revision13 pins real tool paths and strict captured host-test output; runtime18 unchanged.

Imports and check-plan never generate a future P or production installation.
The only generation entry requires the actual delivered ping6 predecessor.
"""
from __future__ import annotations
import argparse
from common import *

FORMATTED_PATH = PREP / 'prepare_formatted.py'
need(ref(FORMATTED_PATH)['sha256'] == FORMATTED_PREPARATION_SHA, 'immutable-reviewed-revision4-helper')
FORMATTED = module('m1_immutable_formatted_revision4', FORMATTED_PATH)
SCHEMA = 'elara.large-exec-documented-source-proposal.v1'
DOCUMENTATION_MARKER = '<!-- large-exec-M1-revision5-pending-contract -->'
ALLOCATOR = 'src/user_runtime/large_exec_m1_allocator.rs'
BOOTSTRAP_PATH = PREP / 'allocator-bootstrap-r1/large_exec_m1_allocator.rs'
BOOTSTRAP_SHA = 'ba5d0810c11195560f938f7e358b6f7b57436631311c300643a6e9232a59cf72'
PREVIOUS_PATH = PREP / 'candidate-ping6-02e4f8ed-r6/source-manifest.json'
PREVIOUS_SHA = 'e5acff5bdd19734648d5d70fbe3dbc48c517a111bab0d7ba68c991e8352efc67'
FAILED_R6 = PREP / 'formal-revision6/execution-ping6-02e4f8ed-r6'
FAILED_COMMAND_SHA = '37a6ad315cf8aa13a487872e8fdb8dae5beffd8187157fa33d49467531e69c83'
R7_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r7/source-manifest.json'
R7_MANIFEST_SHA = '79e2877eee744a322943537f6e488ac8ecdc8413b6f472bc0fe6c09e8b1de349'
FAILED_R7 = PREP / 'formal-revision7/execution-ping6-02e4f8ed-r7'
R8_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r8/source-manifest.json'
R8_MANIFEST_SHA = 'c0756efa8957237524c1c22cb73ca150556c45a4dcda64eb8fade8c79f0fce99'
FAILED_R8 = PREP / 'formal-revision8/execution-ping6-02e4f8ed-r8'
R9_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r9/source-manifest.json'
R9_MANIFEST_SHA = '027a5d943ceba8cd6f86290d5715a51c690631fdcf3fe817a8a25ddd70e34a71'
FAILED_R9 = PREP / 'formal-revision9/execution-ping6-02e4f8ed-r9'
R10_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r10-r2/source-manifest.json'
R10_MANIFEST_SHA = 'a00187141571d298ec3087e0f851c7a072d3438a0bd051c07dce65c006003367'
FAILED_R10 = PREP / 'formal-revision10-r2/execution-ping6-02e4f8ed-r10-r2'
LAUNCHER_PREFLIGHT = PREP / 'linux-launcher-preflight-r11-r1'
LAUNCHER_PREFLIGHT_SHA = '22511ece285ad333750bb52cec4e445ca108ed3ecd91bc8ab7351f5dd5c57533'
R11_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r11/source-manifest.json'
R11_MANIFEST_SHA = 'd34713ea9c0d9f1672b530ca172eb70c1a27c5889c29466662161624e2a6f48d'
FAILED_R11 = PREP / 'formal-revision11/execution-ping6-02e4f8ed-r11'
PATH_PREFLIGHT = ROOT / 'target/m1/preflight-r12'
PATH_PREFLIGHT_SHA = '40a42e5f16a0e7e2d7e0cc38785036027b9f7acaa355b393cc691aece0367451'
R12_MANIFEST = PREP / 'candidate-ping6-02e4f8ed-r12/source-manifest.json'
R12_MANIFEST_SHA = 'a78bdc231b6481d592fd3d45e0bffa65c3b8575e953f233ce5ffaad8dabc5dff'
AUTHORIZED_PLAN = PREP / 'user-authorized-network-plan-r1/network-completion-plan.md'
AUTHORIZED_PLAN_SHA = 'c969e27044005832bed93f0460d908e0178e2f4d832e59d6f0c0fc81534426cf'
README_NOTICE = ('[网络完整收尾执行计划](docs/network-completion-plan.md)：先完成必需 HTTPS 联网闭环，再逐项推进全部 11 类能力；每块独立合入 main、验收、交付双远端并按归属清理测试产物。当前完成状态以[网络唯一账本](docs/network.md)为准。\r\n\r\n').encode('utf-8')


def __getattr__(name):
    return getattr(FORMATTED, name)


def bootstrap_source():
    """Identify the sole explicit runtime amendment; never use current bytes."""
    row = ref(BOOTSTRAP_PATH)
    need(row['sha256'] == BOOTSTRAP_SHA, 'pinned-native-tls-bootstrap-source')
    return row


def previous_manifest():
    """The immutable failed r6 proposal is the migration starting point."""
    row = ref(PREVIOUS_PATH)
    need(row['sha256'] == PREVIOUS_SHA, 'immutable-installed-revision6-manifest')
    return row


def failed_predecessor():
    """Bind the actual r6 failure as provenance, never current success."""
    frozen_path = FAILED_R6 / 'freeze.json'
    command_path = FAILED_R6 / 'native/host-integration-fd-cli-result.json'
    need(ref(command_path)['sha256'] == FAILED_COMMAND_SHA, 'immutable-real-r6-failed-command')
    frozen, command = read(frozen_path), read(command_path)
    need(frozen['source_manifest'] == previous_manifest()
         and frozen['formal_acceptance'] is False and command['exit_code'] == 101
         and command['timed_out'] is False and command['failure'] is None,
         'failed-r6-freeze-and-fd-cli-exit101')
    request_path = exact(command['request']); stdout_path = exact(command['stdout'])
    request = read(request_path)
    need(request['command'][1:] == ['test','--offline','--locked','--test','fd_cli',
         '--','--test-threads=1','--nocapture'], 'original-r6-fd-cli-command')
    need(b'1 passed; 4 failed' in stdout_path.read_bytes(), 'actual-r6-one-pass-four-fail')
    return dict(freeze=ref(frozen_path),failed_command=ref(command_path),
        request=ref(request_path),stdout=ref(stdout_path))


def control_log_predecessor():
    """Keep the real r7 observation failure; it supplies no acceptance."""
    manifest = ref(R7_MANIFEST)
    need(manifest['sha256'] == R7_MANIFEST_SHA, 'immutable-r7-source-manifest')
    frozen = read(FAILED_R7 / 'freeze.json')
    result_path = FAILED_R7 / 'native/control-no-execute-run-result.json'
    result = read(result_path); failure = read(FAILED_R7 / 'native/failed.json')
    request = exact(result['request']); stdout = exact(result['stdout'])
    need(frozen['source_manifest'] == manifest and frozen['formal_acceptance'] is False
         and result['exit_code'] == 101 and result['timed_out'] is False
         and result['failure'] is None and failure['status'] == 'failed_not_accepted'
         and failure['error']['message'] == 'designated-business-panic-location'
         and ref(stdout)['sha256'] == '854b737e2792dc4bfced1396ba5fecad8ad0dbb3d402dc52fd9faf10cccb686e',
         'actual-r7-control-panic-header-observation-failure')
    return dict(manifest=manifest, freeze=ref(FAILED_R7 / 'freeze.json'),
        result=ref(result_path), request=ref(request), stdout=ref(stdout),
        failure=ref(FAILED_R7 / 'native/failed.json'))



def authorized_plan():
    value = ref(AUTHORIZED_PLAN)
    need(value['bytes'] == 29349 and value['sha256'] == AUTHORIZED_PLAN_SHA,
         'exact-user-authorized-network-plan-unchanged')
    return value


def owner_log_predecessor():
    """Real r8 failure: held probe Vec is one; forgetting snapshot makes two."""
    manifest = ref(R8_MANIFEST)
    need(manifest['sha256'] == R8_MANIFEST_SHA, 'immutable-r8-manifest')
    freeze_path=FAILED_R8/'freeze.json'; failure_path=FAILED_R8/'native/failed.json'
    result_path=FAILED_R8/'native/control-leak-owner-run-result.json'
    frozen, failure, result = read(freeze_path), read(failure_path), read(result_path)
    request=exact(result['request']); stdout=exact(result['stdout'])
    text=stdout.read_text('utf-8').replace('\r\n','\n')
    need(frozen['source_manifest'] == manifest and frozen['formal_acceptance'] is False
         and failure['status'] == 'failed_not_accepted'
         and failure['error']['message'] == 'exact-designated-assertion-value'
         and result['exit_code'] == 101 and result['timed_out'] is False
         and result['failure'] is None
         and ref(stdout)['sha256'] == '7da186d1854a5d8285ce4123e255dd3f6527b11447b5d9c5c6b1458e057c0cb2'
         and re.search(r'^\s*left: 2$',text,re.M) is not None
         and re.search(r'^\s*right: 1$',text,re.M) is not None, 'actual-r8-owner-two-versus-one-failure')
    return dict(manifest=manifest,freeze=ref(freeze_path),failure=ref(failure_path),
        result=ref(result_path),request=ref(request),stdout=ref(stdout))


def observer_preflight():
    """Replay six real positive/mutant logs; never claim formal acceptance."""
    summary_path=PREP/'control-observer-preflight-r8-r1/summary.json'
    summary=ref(summary_path)
    need(summary['sha256'] == '31a5104bb5b574f2d9a3956160aa448ecb89aec46630465eabb326034dcbe1b3', 'pinned-six-real-observer-preflight')
    value=read(summary_path)
    need(value['status'] == 'six_real_observer_preflights_only_not_formal_acceptance'
         and value['formal_acceptance'] is False and value['positive_tests'] == 6
         and value['designated_expected_failures'] == 6
         and value['Windows_network_configuration_changes'] == value['VM_boots'] == 0,
         'six-real-preflights-no-formal-success')
    import contracts, driver
    _,tree=driver.development_tree()
    cases,_=contracts.control_cases(tree)
    need(len(value['cases']) == 6 and [r['case'] for r in value['cases']] == cases,
         'actual-r9-control-cases-byte-and-assertion-identical-to-real-preflight')
    logs=[]
    for row,case in zip(value['cases'],cases):
        refs=[]
        for role in ('positive','negative'):
            result_path=exact(row[role]); result=read(result_path)
            request=exact(result['request']); stdout=exact(result['stdout'])
            need(result['timed_out'] is False and result['failure'] is None,
                 'real-preflight-normal-termination')
            text=stdout.read_text('utf-8')
            if role == 'positive':
                need(result['exit_code'] == 0 and '1 passed; 0 failed' in text,
                     'original-business-test-real-positive')
            else:
                contracts.audit_control(dict(result,stdout=text),case)
            refs.append(dict(role=role,result=ref(result_path),request=ref(request),stdout=ref(stdout)))
        logs.append(dict(name=case['name'],logs=refs))
    return dict(summary=summary,logs=logs,formal_acceptance=False)



def linker_predecessor():
    """Exact real failures and bounded corrected commands, never acceptance."""
    need(ref(R9_MANIFEST)['sha256']==R9_MANIFEST_SHA,'immutable-r9-manifest')
    result=read(FAILED_R9/'guest/allowed-controller-result.json')
    need(result['exit_code']==1 and result['timed_out'] is False
         and b'unsupported linker arg: -T' in exact(result['stdout']).read_bytes(), 'real-r9-Zig-joined-T-failure')
    smoke=PREP/'linker-arguments-r9-r1'
    summaries=[smoke/'summary.json',smoke/'modes-summary.json',smoke/'kernel-preflight/summary.json',
        smoke/'kernel-preflight/vm-summary.json',smoke/'map-diagnostic/summary.json',
        smoke/'controller-window-preflight/summary.json']
    need(read(summaries[-1])['status']=='controller_window_preflight_passed'
         and read(summaries[-1])['maximum_valid_heap_pages']==219
         and read(summaries[2])['status']=='bounded_kernel_preflight_passed'
         and read(summaries[3])['status']=='failed_not_accepted','actual-developer-kernel-and-controller-evidence')
    paths=[R9_MANIFEST,FAILED_R9/'freeze.json',FAILED_R9/'guest/failed.json',
        FAILED_R9/'guest/allowed-controller-result.json',exact(result['request']),exact(result['stdout'])]
    # Explicit command logs in four bounded directories, never recursive staging/cache trees.
    for directory in (smoke,smoke/'kernel-preflight',smoke/'map-diagnostic',smoke/'controller-window-preflight'):
        paths.extend(p for p in directory.iterdir() if p.is_file() and (p.suffix=='.json' or p.name.endswith('.stdout.bin') or p.name=='controller.c'))
    paths.extend(PREP/name for name in ('linker_argument_smoke_r9.py','linker_argument_modes_smoke_r9.py',
        'linker_argument_modes_finish_r9.py','kernel_preflight_r9.py','kernel_vm_preflight_r9.py',
        'kernel_map_diagnostic_r9.py','controller_window_preflight_r9.py','prepare_revision10.py'))
    paths.append(PREP/'finish_revision10_source.py')
    paths.append(PREP/'finish_revision10_provenance.py')
    paths.append(PREP/'formal-revision10/revision10-origin.json')
    # The sealed r10 proposal remains a failed preparation predecessor. Only
    # its exact source files, archive and reviewed finite adapter are followed.
    r10=PREP/'candidate-ping6-02e4f8ed-r10/source-manifest.json'
    need(ref(r10)['sha256']=='e601891763d593d26a38ab1031d1e4cbce860fe51ed7f1d9d1ab99b7f9b168bc',
         'immutable-r10-preparation-manifest')
    history_draft=PREP/'history-reference-r10-r1/evidence_bundle.py'
    history_summary=PREP/'history-reference-r10-r1/preflight-summary.json'
    need(ref(history_draft)['sha256']=='ad16f4123e1d6d0e0dc3fe7a768e24ee7b8826cd2c54e1bede533ea2b616d61b'
         and ref(history_summary)['sha256']=='95e52899f8c1eed55948d4d46f909e755649f74f8373451e7f9ca198c5c373d0',
         'reviewed-finite-history-adapter-and-real-closure-preflight')
    r10_value=read(r10)
    paths.extend([r10,r10.parent/r10_value['archive']['path'],history_draft,history_summary,
                  PREP/'formal-revision10/revision10-origin.json',
                  PREP/'prepare_revision10_r2.py',
                  PREP/'prepare_history_reference_draft_r10.py',
                  PREP/'history_reference_draft_preflight_r10.py'])
    paths.extend(exact(row['source']) for row in r10_value['tooling_sources'])
    # Replay every exact file reference actually contained in these six finite
    # summaries/results. Shared-cache outputs are immutable historical developer
    # dependencies; they are never current formal acceptance.
    def references(value):
        if isinstance(value,dict):
            if set(value)=={'path','bytes','sha256'}:yield value
            for child in value.values():yield from references(child)
        elif isinstance(value,list):
            for child in value:yield from references(child)
    artifacts=[]
    for path in list(paths):
        if path.suffix!='.json' or not path.is_relative_to(smoke) or path.name.endswith('proposal.json'):continue
        for row in references(read(path)):
            target=Path(row['path'])
            if target.is_absolute():continue
            target=owned(ROOT/target)
            need(ref(target)==row,'exact-small-preflight-reference')
            if target.is_relative_to(CACHE):artifacts.append(row)
            else:paths.append(target)
    artifacts=sorted({row['path']:row for row in artifacts}.values(),key=lambda row:row['path'])
    need(all(owned(row['path']).is_relative_to(CACHE/'native/m1-linker-arguments-r9-r1') for row in artifacts),
         'only-finite-own-developer-preflight-cache-artifacts')
    return dict(manifest=ref(R9_MANIFEST),files=[ref(p) for p in sorted(set(paths))],historical_artifacts=artifacts,
        runtime18_unchanged=True,controller_only_explicit_overlay=True,kernel_threads_unchanged=True,formal_acceptance=False)


def launcher_predecessor():
    """Finite failed-r10 history and launcher development proof; no VM closure."""
    need(ref(R10_MANIFEST)['sha256'] == R10_MANIFEST_SHA, 'immutable-installed-r10-r2-manifest')
    previous = read(R10_MANIFEST)
    need(ref(FAILED_R10/'freeze.json')['sha256'] == 'a1e0bcdf92707fb9c5979a9e06e0b64f933d2ba92ea3d6ed31bbec8ca82e464d',
         'immutable-r10-r2-failure-freeze')
    frozen = read(FAILED_R10/'freeze.json')
    native = read(FAILED_R10/'native/native.json')
    guest = read(FAILED_R10/'guest/guest.json')
    failed = read(FAILED_R10/'regression/failed.json')
    result_path = FAILED_R10/'regression/command-00044-result.json'
    result = read(result_path)
    request = exact(result['request']); stdout = exact(result['stdout'])
    need(frozen['source_manifest'] == ref(R10_MANIFEST)
         and frozen['formal_acceptance'] is False
         and native['status'] == 'native_passed_pending_guests_regressions_verify'
         and guest['status'] == 'six_guests_passed_pending_regressions_verify'
         and failed['status'] == 'failed_not_accepted'
         and failed['error']['message'] == 'actual-command-failure:command-00044'
         and result['exit_code'] == 101 and result['timed_out'] is False
         and result['failure'] is None
         and b'The command line is too long.' in stdout.read_bytes(),
         'actual-r10-r2-complete-native-six-guest-and-Windows-command-length-failure')
    need(read(request)['command'][1:] == ['test','--offline','--locked','--target',
         'x86_64-unknown-linux-gnu','--lib','--no-run','--message-format=json-render-diagnostics'],
         'original-r10-r2-exact-failed-Linux-build-command')
    summary_path = LAUNCHER_PREFLIGHT/'summary.json'
    need(ref(summary_path)['sha256'] == LAUNCHER_PREFLIGHT_SHA, 'pinned-r11-real-launcher-preflight')
    summary = read(summary_path)
    need(summary['status'] == 'native_launcher_and_original_Linux_build_development_passed'
         and summary['formal_acceptance'] is False and summary['VM_boots'] == 0
         and summary['production_writes'] == summary['Windows_network_configuration_changes'] == 0
         and summary['old_cmd_failed'] is True
         and summary['exact_argument_and_guest_environment_cases'] == 2
         and summary['readonly_replay_no_writes'] is True
         and 8191 < summary['long_command_utf16_units'] < 32767
         and summary['wrapper_source'] == ref(PREP/'formal-revision11/regression.py')
         and sha((SOURCE_TOOLS/'regression.py').read_bytes()) == '126f2c654e6583da1a1029db80686e933f1dd3b602ac80b5eaba589749e972c1'
         and summary['original_failure_freeze'] == ref(FAILED_R10/'freeze.json'),
         'real-development-long-argv-original-environment-and-readonly-capture')
    # Preserve a finite selection of failed execution records. Do not follow
    # the old freeze into mutable outputs or recursively capture old VM disks.
    paths = [R10_MANIFEST, R10_MANIFEST.parent/previous['archive']['path'],
        FAILED_R10/'freeze.json', FAILED_R10/'native/native.json',
        FAILED_R10/'guest/guest.json', FAILED_R10/'regression/failed.json',
        result_path, request, stdout, summary_path,
        PREP/'prepare_revision11_source.py', PREP/'finish_revision11_source.py',
        PREP/'derive_candidate_revision11.py', PREP/'install_revision11.py',
        PREP/'seal_revision11_source.py', PREP/'prepare_revision11_installer.py',
        PREP/'seal_revision11_source.py', PREP/'prepare_revision11_installer.py',
        PREP/'linux_launcher_preflight_r11.py', PREP/'formal-revision11/revision11-origin.json',
        PREP/'m1-r10-r2-install-intent.json', PREP/'m1-r10-r2-install-result.json',
        PREP/'m1-r10-r2-install-review.json', PREP/'install_revision10_r2.py',
        PREP/'formal-review-ping6-02e4f8ed-r10-r2.json',
        PREP/'formal-revision10-r2/revision10-origin.json']
    paths.extend(exact(row['source']) for row in previous['tooling_sources'])
    # All request/result/stdout records and the small launcher source/PEs are
    # sealed inside PREP. The shared-cache Linux ELF is not a retained input.
    for directory in (LAUNCHER_PREFLIGHT/'commands', LAUNCHER_PREFLIGHT/'artifacts/linux-wrappers'):
        paths.extend(p for p in directory.iterdir() if p.is_file())
    need(all(p.is_relative_to(PREP) for p in paths), 'finite-launcher-history-in-preparation-root')
    return dict(manifest=ref(R10_MANIFEST), files=[ref(p) for p in sorted(set(paths))],
        runtime18_TEST2_authorized_documents_unchanged=True, original_business_wrapper_unchanged=True,
        no_recursive_old_execution_or_VM_artifacts=True, formal_acceptance=False)


def path_predecessor():
    """Finite r11 copy failure and real short-path developer proof, never acceptance."""
    need(ref(R11_MANIFEST)['sha256'] == R11_MANIFEST_SHA,'immutable-installed-r11-manifest')
    previous=read(R11_MANIFEST)
    freeze=FAILED_R11/'freeze.json'
    need(ref(freeze)['sha256']=='2838247d53487ffda4a4fa70c45e896736ba3c3f351580fd683d29991f3bf1ef',
         'immutable-r11-failed-freeze')
    frozen=read(freeze)
    native=FAILED_R11/'native/native.json'; guest=FAILED_R11/'guest/guest.json'
    failure=FAILED_R11/'regression/failed.json'
    linux=FAILED_R11/'artifacts/regression/linux-checkpoint-0004.json'
    need(ref(native)['sha256']=='2b91cdcbc5f72a7d0405229fdefd1becdc089e6383e13003ea9ad824e0e8c0bd'
         and ref(guest)['sha256']=='788232f3c1234460e79ef1f6d22064b81b1fd6bba62d2957a1ca776f2b767e3c'
         and ref(failure)['sha256']=='80087586c5a375d7d193087c14222bf8103dffc81653e27f1f37b5ad56a5be5d'
         and ref(linux)['sha256']=='e36352f09a1baf2e86f146b68208dabdf4dacfc8f6b9a75a580006897574b841',
         'exact-r11-old-native-guest-linux398-and-copy-failure-records')
    failed=read(failure); checkpoint=read(linux)
    need(frozen['source_manifest']==ref(R11_MANIFEST) and frozen['formal_acceptance'] is False
         and read(native)['status']=='native_passed_pending_guests_regressions_verify'
         and read(guest)['status']=='six_guests_passed_pending_regressions_verify'
         and failed['status']=='failed_not_accepted' and failed['error']['type']=='Error'
         and '[WinError 206]' in failed['error']['message']
         and checkpoint['status']=='passed' and checkpoint['passed']==398
         and checkpoint['vm_exit']==0 and checkpoint['base_unchanged'] is True,
         'actual-r11-original-nine-stage-copy-failure-after-real-Linux398')
    summary=PATH_PREFLIGHT/'summary.json'
    need(ref(summary)['sha256']==PATH_PREFLIGHT_SHA,'pinned-r12-real-short-path-preflight')
    proof=read(summary)
    import regression
    cases=[row[0] for row in regression.cases()]+['signal-fpu-restore']
    inventory=proof['path_inventory']
    need(proof['schema']=='elara.large-exec.short-path-preflight.v1'
         and proof['status']=='original_completion_controls_short_layout_development_passed'
         and proof['formal_acceptance'] is False
         and proof['original_failure_freeze']==ref(freeze) and proof['original_failure']==ref(failure)
         and proof['source_manifest']==ref(R11_MANIFEST)
         and proof['regression_source']==ref(PREP/'formal-revision11/regression.py')
         and proof['script']==ref(PREP/'path_preflight_r12.py')
         and proof['proposed_execution']=='target/m1/execution-r12'
         and proof['real_policy_controls']==11 and proof['real_Elara_VM_boots']==2
         and proof['existing_cache_root']==CACHE.as_posix()
         and proof['new_build_caches']==proof['production_writes']==proof['Windows_network_configuration_changes']==0
         and inventory['source_files']==len(regression.contracts.test_source_files(ROOT))
         and inventory['cases']==cases and inventory['limit']==239
         and inventory['old_max_utf16_units']>=260
         and 0<inventory['new_max_utf16_units']<=239
         and 0<inventory['observed_max_utf16_units']<=239
         and EXECUTION_ROOT==ROOT/'target/m1'
         and validate_evidence_paths(EXECUTION_ROOT/'execution-r12')<=239,
         'real-original-twelve-controls-and-short-path-development-proof')
    controls=exact(proof['original_controls'])
    need(controls==PATH_PREFLIGHT/'artifacts/regression/completion-negative.json'
         and len(read(controls)['results'])==len(proof['variants'])==12
         and [row['gate'] for row in read(controls)['results']]==cases,
         'finite-original-twelve-control-records-at-exact-preflight-path')
    paths=[R11_MANIFEST,R11_MANIFEST.parent/previous['archive']['path'],freeze,native,guest,failure,linux,
        summary,controls,PREP/'path_preflight_r12.py',
        PREP/'prepare_revision12_source.py',PREP/'prepare_revision12_budget.py',
        PREP/'check_path_budget_r12.py',PREP/'path-budget-r12-development-r2.json',
        PREP/'seal_revision12_source.py',PREP/'durable-stage-r12.py',PREP/'outer_handoff_r12.py',
        PREP/'derive_candidate_revision12.py',PREP/'prepare_revision12_installer.py',
        PREP/'install_revision12.py',PREP/'formal-revision12/revision12-origin.json',
        PREP/'formal-revision11/revision11-origin.json',PREP/'install_revision11.py',
        PREP/'m1-r11-install-intent.json',PREP/'m1-r11-install-result.json',
        PREP/'m1-r11-install-review.json',PREP/'formal-review-ping6-02e4f8ed-r11.json']
    paths.extend(exact(row['source']) for row in previous['tooling_sources'])
    need(all(p.is_relative_to(PREP) or p in (summary,controls) for p in paths),
         'finite-r12-predecessor-and-two-fixed-preflight-records')
    return dict(manifest=ref(R11_MANIFEST),files=[ref(p) for p in sorted(set(paths))],
        execution_root=EXECUTION_ROOT.relative_to(ROOT).as_posix(),
        build_cache=CACHE.relative_to(ROOT).as_posix(),
        regression_source_unchanged=True,runtime18_TEST2_authorized_documents_unchanged=True,
        no_recursive_old_execution_or_VM_artifacts=True,
        selected_development_fields_only=True,complete_historical_reexecution_claim=False,
        formal_acceptance=False)


def tool_output_predecessor():
    """Only finite r12 stopped history and real developer controls, never success."""
    expected = {'target/m1/execution-r12/abort-request.json': {'path': 'target/m1/execution-r12/abort-request.json', 'bytes': 998, 'sha256': '8b7bdfec760622cadbe737376516847dd52fc3b6a5428f158acb5f3892e707fb'}, 'target/m1/execution-r12/abort-result.json': {'path': 'target/m1/execution-r12/abort-result.json', 'bytes': 484, 'sha256': 'dcea720f215864bb3b59e861bba701f8b3e505468495e09accffe128e9b8f38d'}, 'target/m1/execution-r12/freeze.json': {'path': 'target/m1/execution-r12/freeze.json', 'bytes': 280792, 'sha256': '4b57028527ecbcf442ebfc101471a9c2e9c5c3a2d3abef1855377c31adcdc735'}, 'target/m1/execution-r12/guest/guest.json': {'path': 'target/m1/execution-r12/guest/guest.json', 'bytes': 226444, 'sha256': '43e712509b6b1a490a61af5035521f611256fe4b1b27207801704f410cc5650e'}, 'target/m1/execution-r12/native/native.json': {'path': 'target/m1/execution-r12/native/native.json', 'bytes': 677100, 'sha256': 'e611146700e0ae77766bdd0a23f6ee41b89268c5f07c4103b6c39d3cc02807bd'}, 'target/m1/preflight-r13/interleaved-control-request.json': {'path': 'target/m1/preflight-r13/interleaved-control-request.json', 'bytes': 11189, 'sha256': '9e6f5d4cc95eba5386b924ba926f7b7db6576257460914a5b6321b964e9bcf3c'}, 'target/m1/preflight-r13/interleaved-control-result.json': {'path': 'target/m1/preflight-r13/interleaved-control-result.json', 'bytes': 513, 'sha256': '216fc34b64972ee6146c67d7fec71f2fc7e01640d7121d22eca537d6b08e7f56'}, 'target/m1/preflight-r13/interleaved-control.stdout.bin': {'path': 'target/m1/preflight-r13/interleaved-control.stdout.bin', 'bytes': 291, 'sha256': '2788d169f9fb4b1101524ff58775a6e7a35496c2197082408180f98496c08c3a'}, 'target/m1/preflight-r13/strict-show-output-request.json': {'path': 'target/m1/preflight-r13/strict-show-output-request.json', 'bytes': 11191, 'sha256': '71db943e1945216c2c507f81d3bd5d14a7a08a6074fc9fa14a56c51976cc61cb'}, 'target/m1/preflight-r13/strict-show-output-result.json': {'path': 'target/m1/preflight-r13/strict-show-output-result.json', 'bytes': 511, 'sha256': '6033c6f4ab6f78ccc84d6e4a2f2c4d57158a786d965beb8604a21feab4b31b3c'}, 'target/m1/preflight-r13/strict-show-output.stdout.bin': {'path': 'target/m1/preflight-r13/strict-show-output.stdout.bin', 'bytes': 558, 'sha256': '6ed68750cc55ef0e3398758c67156683a58e678cc102c8b13fcac1e7dce32571'}, 'target/m1/preflight-r13/summary.json': {'path': 'target/m1/preflight-r13/summary.json', 'bytes': 5086, 'sha256': 'a6a50957dd55fc69f9c5334e55a199906d4ae6748ba748af37d266161b318316'}, 'target/m1/preflight-r13/verified-summary.json': {'path': 'target/m1/preflight-r13/verified-summary.json', 'bytes': 3466, 'sha256': '7af2d1664c0e211fa8b576dab886dc45bf81f9f65accb96c88872596e9d62235'}, 'target/next-large-elf-preparation-2026-12-06-r1/candidate-ping6-02e4f8ed-r12/source-candidate.zip': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/candidate-ping6-02e4f8ed-r12/source-candidate.zip', 'bytes': 505317, 'sha256': '8fbd89a1905088f14725411306905c88912eeb17f15bc93725283e4567016af4'}, 'target/next-large-elf-preparation-2026-12-06-r1/candidate-ping6-02e4f8ed-r12/source-manifest.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/candidate-ping6-02e4f8ed-r12/source-manifest.json', 'bytes': 550214, 'sha256': 'a78bdc231b6481d592fd3d45e0bffa65c3b8575e953f233ce5ffaad8dabc5dff'}, 'target/next-large-elf-preparation-2026-12-06-r1/check_revision13_replay_summary.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/check_revision13_replay_summary.py', 'bytes': 2017, 'sha256': '5e6f669dca0a5242b95f4729d455c4447d69952a342f2752b1cbf31b4b464641'}, 'target/next-large-elf-preparation-2026-12-06-r1/check_revision13_tools13.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/check_revision13_tools13.py', 'bytes': 3293, 'sha256': 'ebe913e87fe566efd348a62d406793bc5d5912d058ab1854c4f8b8b4f5fffc47'}, 'target/next-large-elf-preparation-2026-12-06-r1/derive_candidate_revision13.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/derive_candidate_revision13.py', 'bytes': 1322, 'sha256': 'd2e676b3a9927179fa87aee63e0792dd0b92b295e8165a66c7a70d4c11eb564a'}, 'target/next-large-elf-preparation-2026-12-06-r1/durable-job-m1-r12-regression/result.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/durable-job-m1-r12-regression/result.json', 'bytes': 1084, 'sha256': '2ddbb0cecaccde4f06549ee84ba653f38b41bd7904787b41bab237989dca3a31'}, 'target/next-large-elf-preparation-2026-12-06-r1/durable-stage-r12.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/durable-stage-r12.py', 'bytes': 6207, 'sha256': 'a19f30f5f421d4db196c1fb762d261b26ec8715e9041a9f52a2d141df687d4a2'}, 'target/next-large-elf-preparation-2026-12-06-r1/finish_revision13_output.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/finish_revision13_output.py', 'bytes': 3883, 'sha256': '4ec777f1dfda8dec0d889278d943cdafb0fdcdc2dbb1bfd7dd4a47bdab1a1448'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-review-ping6-02e4f8ed-r12.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-review-ping6-02e4f8ed-r12.json', 'bytes': 53773, 'sha256': '7b45848fc2f504e8965208191eaa61762136807ba3dcc93a11a1b1159d3caf9c'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/aggregate.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/aggregate.py', 'bytes': 4513, 'sha256': '36765fd9f9274584de38db3fe6e3e89a60acd7d45f4a3cd7c4d55efe154b6a0d'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/checks.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/checks.py', 'bytes': 13861, 'sha256': '7e05b1de836402ca6b740556e7f64a4a582e97f2f6ae0ac9c843648f5f9805d6'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/cold_checks.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/cold_checks.py', 'bytes': 24376, 'sha256': 'e72336188945f790c0e523bdc4c0dd29c385b919b37aa43b1e981622dfc46b4f'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/common.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/common.py', 'bytes': 10546, 'sha256': '92bd5fc9175405ce9bd57bd6e1549b300b2d4a552cfc06b42c78749a5f2cde7e'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/contracts.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/contracts.py', 'bytes': 26472, 'sha256': '92fc9c855d889a57507eb9d2394850404ff3ef17e8b4a946a6382b78db2eec1e'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/delivery.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/delivery.py', 'bytes': 34450, 'sha256': 'fe0d4cdd4923b7ea3eeedb244f8dc037da4468bdccf0455fcf764902036c5523'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/driver.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/driver.py', 'bytes': 13370, 'sha256': 'b3891967c99054705f27a4b89ceebf6660441941b7a25eedb1e427f85acf29cf'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/evidence.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/evidence.py', 'bytes': 6223, 'sha256': '63f2dbb514bc8aebbb44aed5c7b3cf4d37331bd67855d808312df33f5ded435f'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/evidence_bundle.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/evidence_bundle.py', 'bytes': 38663, 'sha256': 'a7e20811aa1a5a42b58bc5c3ec39aeba4c63567fbfdf2df198e8d0c4f2ac3da7'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/execution.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/execution.py', 'bytes': 7927, 'sha256': '758b0e9c028dace792ca5ba79698a12384073e5708d96c2c7ccc6f2ccc4e1394'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/guest.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/guest.py', 'bytes': 12645, 'sha256': '1ed8e5d271952864e828c8875718bdcc48ed891a69c8707b62cc017788da65f1'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/native.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/native.py', 'bytes': 6712, 'sha256': '0b705fc9dc0244485da12c099071b2aa03706218f897fc8d04b5bbdaefe2f747'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/observer.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/observer.py', 'bytes': 3842, 'sha256': '0bbd2e5784603ce0d2e0e8b71ff39d5cb8bdd5d9b203fbd703b08c0ed13939ad'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/prepare_documented.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/prepare_documented.py', 'bytes': 56763, 'sha256': '31e35d59a496cef9d326c13f8696e69dc7372a4182e8035f69dcbbfe3615768f'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/README.md': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/README.md', 'bytes': 3705, 'sha256': '4fa40a834f981e00530baa9e081f1a4ee556d0253e882606651df6a3fd0608c7'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression.py', 'bytes': 54938, 'sha256': 'f773bf5dec4beefe0b90926c109e635a42bc9099cbd225581d109dcaaab532af'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression_checks.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression_checks.py', 'bytes': 15718, 'sha256': '85625a676f817ddddb094c77b427812f712868a4bcd9f4730a5f7bffae5aef3a'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression_README.md': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression_README.md', 'bytes': 6624, 'sha256': '81b83e5801c1cc6c538428820579c1ad9acfffd7a5bef162a7a09c4300c09119'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/revision12-origin.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/revision12-origin.json', 'bytes': 20091, 'sha256': '6d586ebe6ba02d93a5394b4cd5ce6faec704335bbcb5a54c4095df4c5b389e07'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/toolchain.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/toolchain.py', 'bytes': 2467, 'sha256': 'e71dc87c5c0f47c10602c8513b1be506c8b994a6e43fcad4931ffaaa8f8770b1'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/verify.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/verify.py', 'bytes': 4120, 'sha256': '855e34db1e7aad04b51e3bafcb6d5b5b823ac66ac2a6b07e79b09d931bf47ae2'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/verify_guest.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/verify_guest.py', 'bytes': 6398, 'sha256': 'e001c0d0c1e06d68b48cadbfb21db6172a8a1b4551facc9a22239c5983b23bf8'}, 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/verify_native.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/verify_native.py', 'bytes': 6348, 'sha256': '96745a1140db426fc2b80af2be83967f4dad18469e7e57cf5ac9ca98755d7f4d'}, 'target/next-large-elf-preparation-2026-12-06-r1/install_revision12.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/install_revision12.py', 'bytes': 17711, 'sha256': 'a379f73c230cddec5247fc7be11d1021d7f892243bf5d209ca228b4afa53f1eb'}, 'target/next-large-elf-preparation-2026-12-06-r1/install_revision13.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/install_revision13.py', 'bytes': 17711, 'sha256': '65d55b831940ea64029f9b00f4a6e7c4b67a4074f4f39de831d9d29948c87b0c'}, 'target/next-large-elf-preparation-2026-12-06-r1/m1-r12-install-intent.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/m1-r12-install-intent.json', 'bytes': 27310, 'sha256': '57fe09917c6abdb054f1e2f3c315e4aef7ab2d01420eb0ace7e6b0621251569b'}, 'target/next-large-elf-preparation-2026-12-06-r1/m1-r12-install-result.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/m1-r12-install-result.json', 'bytes': 10342, 'sha256': '36e936dff1885f20be456b00fc3d7e18159dea7a56b116e35bd784fb7eb4ef1a'}, 'target/next-large-elf-preparation-2026-12-06-r1/m1-r12-install-review.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/m1-r12-install-review.json', 'bytes': 27091, 'sha256': 'aa7da28c25b35606c0fad38659bc7977a681ec3ac45ae70ebe0d56640e9456f8'}, 'target/next-large-elf-preparation-2026-12-06-r1/outer_handoff_r13.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/outer_handoff_r13.py', 'bytes': 30501, 'sha256': '510ac5480d1aa6a8e59924bd5b64befb9932d321d079882ada76b4cc1d28a751'}, 'target/next-large-elf-preparation-2026-12-06-r1/preflight_revision13_output.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/preflight_revision13_output.py', 'bytes': 2972, 'sha256': '570a7b9896e2b6c45a5859fdc108baaedcdcbde0a78174f79ac762a12f5e9a01'}, 'target/next-large-elf-preparation-2026-12-06-r1/prepare_revision13_draft.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/prepare_revision13_draft.py', 'bytes': 5537, 'sha256': '407298017fe95833242b900bb6a4b46728e8ca4099506ee4e720cf3057744ef1'}, 'target/next-large-elf-preparation-2026-12-06-r1/replay_revision13_development.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/replay_revision13_development.py', 'bytes': 6881, 'sha256': '6ada1ea0590d7656afd2b9fa71a8c70ac76b55ebbab5a15c71af3ae50b4470b3'}, 'target/next-large-elf-preparation-2026-12-06-r1/revision13-real-native-guest-development-checked.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/revision13-real-native-guest-development-checked.json', 'bytes': 4024, 'sha256': 'f450aa062ccf7b0f7a84db975d2dc8904a64c7d84bd2bdbee3639b40e3c5353e'}, 'target/next-large-elf-preparation-2026-12-06-r1/revision13-real-native-guest-development.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/revision13-real-native-guest-development.json', 'bytes': 3238, 'sha256': '7d138a90fd5072e68b1c374d6e61aad60b77f9ad930681fa46402b3a1ae99363'}, 'target/next-large-elf-preparation-2026-12-06-r1/revision13-tool-development-13.json': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/revision13-tool-development-13.json', 'bytes': 4605, 'sha256': '4a73472defd9deb4e5b421565d3b0c05518b12c29c0ad9355b2449bb308250d0'}, 'target/next-large-elf-preparation-2026-12-06-r1/seal_revision13_source.py': {'path': 'target/next-large-elf-preparation-2026-12-06-r1/seal_revision13_source.py', 'bytes': 6479, 'sha256': '772386c9602e08d6efb852334955f891c392e600a6c355ebd7246836f63b4fc2'}}
    for row in expected.values():
        need(ref(owned(row['path']))==row,'exact-finite-r13-tool-output-source:'+row['path'])
    stopped=ROOT/'target/m1/execution-r12'
    frozen=read(stopped/'freeze.json')
    need(frozen['source_manifest']==ref(R12_MANIFEST) and frozen['formal_acceptance'] is False,
         'original-r12-freeze-not-current-success')
    need(read(stopped/'native/native.json')['status']=='native_passed_pending_guests_regressions_verify'
         and read(stopped/'guest/guest.json')['guest_boots']==6,
         'actual-r12-native-and-six-guest-history')
    proof=read(ROOT/'target/m1/preflight-r13/verified-summary.json')
    tools=read(PREP/'revision13-tool-development-13.json')
    replay=read(PREP/'revision13-real-native-guest-development-checked.json')
    need(proof['strict_interleaved_rejected'] is True and proof['strict_show_output_passed'] is True
         and proof['complete_success_stdout_preserved'] is True and proof['actual_commands']==2
         and proof['formal_acceptance'] is False,
         'real-old-rejected-new-show-output-strict-proof')
    need(len(tools['positives'])==13 and len(tools['necessary_rejections'])==10
         and tools['explicit_environment_PATHEXT_independent'] is True
         and tools['absolute_tools_bound'] is True and tools['unknown_bare_rejected'] is True,
         'real-thirteen-frozen-tools-and-necessary-rejection-proof')
    need(replay['resolver_commands']==68 and replay['native']['commands']==36
         and replay['guest']['commands']==32 and replay['guest']['actual_QEMU_boots']==6
         and replay['historical_integration_flag']=='--nocapture'
         and replay['current_producer_flag']=='--show-output'
         and replay['original_stdout_never_relabelled'] is True
         and replay['explicit_development_adapter'] is True
         and replay['original_diagnostic_summary_is_opaque_history'] is True
         and all('receipt' not in replay[stage] and 'path' not in replay[stage]['modeled_receipt_identity']
                 for stage in ('native','guest')),
         'actual-all-real-native-guest-development-cold-replay-only')
    need(all(value['formal_acceptance'] is False and value['production_writes']==0
         and value['compilers']==0 and value['VM_boots']==0
         and value['Windows_network_configuration_changes']==0 for value in (proof,tools,replay)),
         'finite-development-controls-not-formal-no-system-network-mutation')
    return dict(manifest=ref(R12_MANIFEST),files=list(expected.values()),
        old_r12_stopped_not_accepted=True,selected_development_fields_only=True,
        complete_historical_reexecution_claim=False,no_recursive_old_VM_closure=True,
        runtime18_TEST2_authorized_documents_unchanged=True,
        formal_acceptance=False)


def original_document_preimages(previous):
    delivery=read(exact(previous['provenance']['delivery']))
    frozen=read(exact(delivery['sealed_inputs']['frozen']))
    import zipfile
    with zipfile.ZipFile(exact(frozen['archive'])) as z:
        raw=z.read('README.md')
    need(sha(raw) == previous['supporting_source_origin']['entries']['README.md'], 'original-P-README-archive-byte-identity')
    bind_historical_blob(previous['baseline'],'README.md',raw,reader=FORMATTED.OLD.git)
    return {'README.md':raw,'docs/network-completion-plan.md':None}


def formatter_identity():
    """Keep exact existing formatter configuration, normalize actual tool paths."""
    import toolchain
    value=FORMATTED.formatter_identity()
    for key in ('rustfmt','rustup'):
        old=value[key]
        actual=toolchain.identity(old['path'])
        need(actual['bytes']==old['bytes'] and actual['sha256']==old['sha256'],
             'formatter-path-normalization-same-executable-bytes')
        value[key]=actual
    return value


def plan_with_layer(before):
    """Original canonical18, explicit allocator replacement, then rustfmt18."""
    raw, sources, native = FORMATTED.OLD.plan(before)
    need(len(raw) == 18 and ALLOCATOR in raw, 'bootstrap-original-canonical18')
    amendment = bootstrap_source()
    amended = dict(raw)
    amended[ALLOCATOR] = exact(amendment).read_bytes()
    need(amended[ALLOCATOR] != raw[ALLOCATOR], 'bootstrap-amendment-is-real-change')
    source_rows = {name: list(rows) for name, rows in sources.items()}
    source_rows[ALLOCATOR].append(dict(
        role='explicit-native-tls-bootstrap-overlay', reference=amendment,
        before=FORMATTED.OLD.identity(raw[ALLOCATOR]),
        after=FORMATTED.OLD.identity(amended[ALLOCATOR])))
    tool = formatter_identity()
    final, layer = FORMATTED.apply_formatting(amended, tool)
    FORMATTED.audit_layer(amended, final, layer, tool)
    enriched = {name: [*source_rows[name], dict(
        role='explicit-rustfmt-layer', before=FORMATTED.OLD.identity(amended[name]),
        after=FORMATTED.OLD.identity(final[name]),
        formatter_sha256=tool['rustfmt']['sha256'])] for name in amended}
    need(tool == formatter_identity(), 'bootstrap-formatter-closure-stable')
    need(amendment == bootstrap_source(), 'bootstrap-source-stable-during-format')
    return final, enriched, native, layer


def plan(before):
    final, sources, native, _ = plan_with_layer(before)
    return final, sources, native


def original_test_preimages(previous):
    """Recover TEST2 from the actual P archive, never current amended tests."""
    delivery_path = exact(previous['provenance']['delivery'])
    delivery = read(delivery_path)
    need(delivery['commit'] == previous['baseline'], 'test-original-delivery-P')
    frozen = read(exact(delivery['sealed_inputs']['frozen']))
    archive = exact(frozen['archive'])
    origin = previous['supporting_source_origin']['entries']
    support = {r['path']: r for r in previous['supporting_sources']}
    import zipfile
    need(frozen['source']['entries'] == origin, 'test-original-P-freeze-source-identity')
    with zipfile.ZipFile(archive) as z:
        need(set(z.namelist()) == set(origin)
             and len(z.namelist()) == len(origin), 'test-original-whole-P-archive-roster')
        result = {name:z.read(name) for name in TEST2}
    for name, raw in result.items():
        need(name in support and sha(raw) == origin[name] == support[name]['sha256']
             and len(raw) == support[name]['bytes'], 'exact-original-P-test-preimage:' + name)
        bind_historical_blob(previous['baseline'], name, raw, reader=FORMATTED.OLD.git)
    return result


def prior_proposal(baseline, *, installed):
    """Read original17 preimages, including TEST2 from the actual P archive."""
    manifest_ref = previous_manifest()
    previous = read(exact(manifest_ref))
    need(previous['schema'] == SCHEMA and previous['revision'] == 6
         and previous['status'] == 'source_prepared_not_installed_not_compiled_not_accepted'
         and previous['baseline'] == baseline and previous['formal_acceptance'] is False
         and previous['canonical_sources'] == 18 and previous['documentation_sources'] == 2
         and previous['existing_preimages'] == 13 and previous['new_files'] == 5,
         'immutable-revision6-proposal-shape')
    parent = owned(PREVIOUS_PATH).parent
    runtime, docs, before = {}, {}, {}
    for rows, table, expected in ((previous['files'], runtime, 18),
                                  (previous['documentation_overlay'], docs, 2)):
        need(len(rows) == len({row['path'] for row in rows}) == expected,
             'immutable-revision6-source-domain')
        for row in rows:
            name = row['path']; source_path(name)
            raw = owned(parent / 'candidate' / name).read_bytes()
            need(len(raw) == row['bytes'] and sha(raw) == row['candidate_sha256'],
                 'immutable-revision6-candidate-bytes:' + name)
            table[name] = raw
            preimage = parent / 'preimage' / name
            if row['preimage_sha256'] is None:
                need(not preimage.exists(), 'immutable-revision6-new-file-no-preimage')
                before[name] = None
            else:
                original = owned(preimage).read_bytes()
                need(sha(original) == row['preimage_sha256'], 'immutable-revision6-original-preimage:' + name)
                before[name] = original
    need(set(docs) == set(DOC2) and len(before) == 20
         and sum(raw is not None for raw in before.values()) == 15
         and not set(runtime) & set(docs), 'original13-runtime-plus-DOC2-preimages')
    tools = {}
    need(len(previous['tooling_sources']) == len(TOOL_NAMES) == 22, 'immutable-revision6-tooling22')
    for row in previous['tooling_sources']:
        name = row['path']; source_path(name)
        raw = owned(parent / 'candidate' / name).read_bytes()
        need(len(raw) == row['bytes'] and sha(raw) == row['sha256']
             and exact(row['source']).read_bytes() == raw, 'immutable-revision6-tool-source:' + name)
        need(name not in tools and not (parent / 'preimage' / name).exists(),
             'immutable-revision6-unique-new-tooling')
        tools[name] = raw
    expected_tools = {(INSTALL_TOOLS / name).relative_to(ROOT).as_posix() for name in TOOL_NAMES}
    need(set(tools) == expected_tools and not set(tools) & set(before), 'immutable-revision6-exact-tool-domain')
    complete = {**runtime, **docs, **tools}
    need(len(complete) == 42, 'immutable-revision6-complete42')
    archive = owned(parent / previous['archive']['path'])
    need(archive.parent == parent and archive.name == 'source-candidate.zip'
         and FORMATTED.OLD.identity(archive.read_bytes())
         == {key: previous['archive'][key] for key in ('bytes', 'sha256')}, 'immutable-revision6-archive-identity')
    import zipfile
    with zipfile.ZipFile(archive) as zipped:
        need(len(zipped.namelist()) == len(set(zipped.namelist())) == 42
             and set(zipped.namelist()) == set(complete), 'immutable-revision6-ZIP42-exact-members')
        need(all(zipped.read(name) == raw for name, raw in complete.items()), 'immutable-revision6-ZIP42-byte-roundtrip')
    if installed:
        need(all(source_path(name).read_bytes() == raw for name, raw in complete.items()),
             'current-production-exact-immutable-revision6-all42')
    tests = original_test_preimages(previous)
    for row in previous['supporting_sources']:
        if row['path'] in TEST2:
            if installed:
                need(source_path(row['path']).read_bytes() == tests[row['path']],
                     'test-preimage-current-before-migration')
        elif row['path'] == 'README.md':
            original_document_preimages(previous)
        else:
            exact(row)
    need(not set(before) & set(tests), 'test-preimages-disjoint-from-runtime-DOC2')
    before.update(tests)
    need(len(before) == 22 and sum(v is not None for v in before.values()) == 17,
         'original13-runtime-DOC2-TEST2-seventeen-preimages')
    need(previous_manifest() == manifest_ref, 'immutable-revision6-manifest-stable')
    return previous, before, complete


def bind_reviewed_commit_blobs(baseline, reviewed_rows, expected_paths):
    """Keep the original raw review and bind its actual Git representation."""
    old = FORMATTED.OLD
    need(len(reviewed_rows) == len(expected_paths)
         and {r['path'] for r in reviewed_rows} == set(expected_paths),
         'exact-reviewed-blob-path-roster')
    bound = []
    for row in sorted(reviewed_rows, key=lambda item: item['path']):
        name = row['path']
        expected = {key: row[key] for key in ('path', 'bytes', 'sha256')}
        need(row['reviewed'] is True and ref(name) == expected,
             'actual-current-bytes-equal-individually-reviewed-source:' + name)
        raw = source_path(name).read_bytes()
        need(len(raw) == expected['bytes'] and sha(raw) == expected['sha256'],
             'actual-blob-input-equals-individually-reviewed-source:' + name)
        binding = bind_historical_blob(
            baseline, name, raw, reader=old.git)
        index = old.git('ls-files', '--stage', '-z', '--', name)
        need(index == (binding['mode'] + ' ' + binding['committed_blob']
             + ' 0\t' + name + '\0').encode('utf-8'),
             'reviewed-current-index-exact-stage-zero-P-blob:' + name)
        need(ref(name) == expected, 'source-stable-during-blob-read:' + name)
        bound.append(binding)
    return bound


def delivered(baseline, delivery):
    """Replace only the obsolete clean check; preserve every original gate."""
    old = FORMATTED.OLD
    original = old.bind_current_commit_blobs
    old.bind_current_commit_blobs = bind_reviewed_commit_blobs
    try:
        return old.delivered(baseline, delivery)
    finally:
        old.bind_current_commit_blobs = original


def documentation_inputs(before, delivery_ref):
    need(set(before) == set(DOC4)
         and all(isinstance(before[name],bytes) for name in (*DOC2,'README.md'))
         and before['docs/network-completion-plan.md'] is None, 'DOC4-original-three-existing-and-one-new')
    need(isinstance(delivery_ref, dict) and set(delivery_ref) == {'path', 'bytes', 'sha256'}
         and re.fullmatch('[0-9a-f]{64}', delivery_ref['sha256'])
         and isinstance(delivery_ref['bytes'], int) and delivery_ref['bytes'] > 0, 'real-delivery-documentation-reference-shape')
    source_path(delivery_ref['path'])
    need(all(DOCUMENTATION_MARKER not in raw.decode('utf-8') for raw in before.values() if raw is not None),
         'never-stack-documentation-overlay')


def insert_after_title(raw, notice):
    """Preserve the original first H1 and blank lines byte for byte."""
    need(isinstance(raw, bytes) and isinstance(notice, bytes) and notice, 'documentation-byte-overlay')
    title = re.match(br'(?:\xef\xbb\xbf)?# [^\r\n]+\r?\n(?:[ \t]*\r?\n)+', raw)
    need(title is not None, 'documentation-existing-leading-H1-and-blank-line')
    at = title.end(); result = raw[:at] + notice + raw[at:]
    need(result[:at] == raw[:at] and result[at + len(notice):] == raw[at:],
         'documentation-only-insertion-after-original-title')
    return result


def documentation(before, baseline, delivery_ref):
    """No free-text docs input: true predecessor plus explicitly pending M1."""
    documentation_inputs(before, delivery_ref)
    actual_P(baseline)
    heading = (DOCUMENTATION_MARKER + '\n'
        '## 2026-12-06：ping6 交付与 large-exec M1 冻结前验收契约\n\n'
        f'ping6 的真实前置提交为 `{baseline}`；正式验收、main 合入和 Gitee/GitHub '
        '双远端核对已由该前置交付回执确认。以下旧记录中的 ping6 待验或失败描述属于历史状态，'
        '当前交付身份以本节绑定的原始回执及其完整封印为准。\n\n'
        f'前置交付原件：`{delivery_ref["path"]}`；SHA256 `{delivery_ref["sha256"]}`。\n\n'
        '本节为 large-exec M1 冻结前验收契约，记录冻结时待验边界：runtime canonical18、guest21、双 no_std、'
        '六项原业务机制摘除、large/expanded 各 1997 扇区失败位置、六次 20M/smp2 Ring3 '
        '和全部原九阶段回归均须在同一新冻结下完成，并经独立冷核及证据导出再导入。'
        '本节不宣称 M1 已通过、已提交或已推送。最终状态须以 '
        '`docs/network-large-exec-m1-mainline-acceptance-2026-12-06.json`（若已生成）及对应 '
        'execution 目录的真实 delivery 封印和双远端读回为准；这些文件缺失即不构成交付证据。\n\n'
        'M1 是原用户装载器的有界前置能力；固定 probe 故意 read(handle0,4096) 失败并 exit1，'
        '不证明 TLS/provider/HTTPS 或网络模块全部完成。Windows 网络配置修改数必须为 0。\n\n'
        '### revision6：本地测试 allocator 的 TLS 初始化修订\n\n'
        'revision5 的默认 native 测试已有 1228 项通过；large 测试程序在执行任何业务测试前，'
        '仅运行 --list 即以 3221225725（stack overflow）退出，因而该批 M1 仍未通过正式验收。'
        '根因是 Windows GNU 的 COUNTERS 使用堆分配初始化 Rust TLS，而本地全局测试 allocator '
        '在计费时再次访问同一 COUNTERS，形成初始化递归。\n\n'
        'revision6 仅对本地测试 allocator 增加原生 TLS bootstrap，区分初始化递归与 TLS 销毁，'
        '并在业务计数 closure 执行前释放 bootstrap guard；业务计费、分配失败注入和六项机制摘除门保留。'
        '该修改是显式源码覆盖层，随后对 canonical18 重新计算完整 rustfmt 层。旧 revision5 源码、'
        '回执和失败记录保留，不能抵充 revision6 验收。revision6 必须在新冻结下重新执行同源的全部'
        '本地测试、必要性对照、来宾场景、原九阶段回归及独立复验；当前仍未正式交付。\n\n'
        '### revision7：独立 TEST2 集成测试通道观察修订\n\n'
        'revision6 的正式 native 在 fd_cli 集成验收以 1 项通过、4 项失败停止，旧失败原件完整保留。'
        '原 P 的 fd_cli 与 execution_cli 测试存在 stdout/stderr 观察失配；本修订将两个测试列为独立'
        'integration_test_overlay，绑定实际 P 原像、最小修复候选、开发验证和独立审查原件。'
        '这两项不能混入未改支持源码，也不增加 runtime canonical18 或 guest21 的数量。'
        'TEST2 必须通过同源格式、Clippy 与原集成验收；全部原生、六对照、六来宾、九阶段回归、'
        '独立冷核和证据往返仍须在新的 revision7 冻结下完成，失败的 r5/r6 不构成通过证据。\n\n'
        '### revision8：Rust 摘门对照的线程编号格式修订\n\n'
        'revision7 的 default1228、large1247、expanded1247 以及 fd_cli5、execution_cli26、task_runtime6 正例均通过；'
        '首个 no-execute 对照真实退出101并在原断言得到 Err(Permission)，但日志含新版 Rust 的十进制线程编号，'
        '旧解析器在 designated-business-panic-location 拒绝，因此 r7 仍失败，原件保留。'
        'revision8 仅修正共用 panic 行解析并补齐两种真实格式及错误编号、重复 panic 等拒绝对照；'
        '测试身份、源码断言行范围、预期错误、退出101和无超时门保留。runtime18、guest21和TEST2原字节不变。'
        '新冻结必须重新完成全部正式验收、独立复验和证据往返，旧 r7 正例不抵充本批通过。\n\n'
        '### 2026-12-07 revision9：真实 owner 基线与用户授权计划\n\n'
        'revision8 在 leak-owner 摘门实际退出101，原断言为 left2/right1；旧工具把 right 错写成0而拒绝。'
        '计数器初值为0，但 probe() 的 std::fs::read 持有1022328字节 Vec，故观察点 owners 为1；'
        'prime 仅稳定 managed-parent，缺失路径早返，不遗留 large snapshot。摘掉 mod.rs 中 drop(snapshot)'
        '并替为 forget 后多持有一块，故必须严格 left2/right1，错误左右值均拒绝。此处修正观察契约，'
        '不改源码断言、计费机制或运行时。r8失败原件保留，新冻结重跑全部正式验收。\n\n'
        '用户已授权网络完整收尾计划与根 README 唯一入口一并交付；文档域为DOC4，'
        '候选46件，正式回执后精确47件。runtime18、guest21、TEST2原字节；Windows网络配置修改数为0。'
        'M1完整交付后先停并读取该计划，再选择后续增量；此处不宣称TLS/HTTPS已完成。\n\n'
        '### 2026-12-07 revision10：真实来宾构建与控制器窗口修订\n\n'
        'r9正式native全部通过，首个Zig控制器编译因合并-Tscript参数失败，旧原件保留。'
        '真实小编译证明必须分离-T与脚本参数；执行和冷核共用固定命令，POSIX路径单独转换不足以修复。'
        '原kernel off/on/probe及严格Clippy六命令全过，故不增加LLD线程参数。'
        '单次开发VM另暴露历史controller把info0后的256页误认合法；真实P早已保留DSO窗口，'
        '0x40720000到stack guard仅219页。显式控制器覆盖保留257页拒绝、新增256及220页拒绝，'
        '并精确验证完整219页合法map/unmap；runtime18、TEST2、512/511页授权及六机制门不改。'
        '修订后的开发allowed/max来宾已执行两spawn、失败exec与提交exec，三图像及原池/堆回收均通过，'
        '仅作开发实证，不抵充新冻结正式验收。候选46、交付47；r10仍须全部正式验收与独立复验。\n\n'
        '### 2026-12-07 revision11：Windows长命令原生包装器修订\n\n'
        'r10-r2正式native与六次Ring3均通过，原九阶段回归在Linux测试构建时因cmd.exe的8191字符限制停止，'
        '依赖smoltcp的rustc参数未完整到达编译器。旧freeze和command44失败原件保留，不能抵充本批通过。'
        '本修订将Linux的cc、ar与rustc三条包装命令改为同字节原生PE别名，以OsString逐项传递原始argv；'
        'rustc仍调用未修改的原Python业务wrapper，保留elara-os的guest环境改写。编译命令和PE身份进入正式记录，'
        '冷核仅消费已记录编译并只读核对源码及三份PE，不运行编译器，不创建目录。'
        '真实开发预检已证明旧cmd失败、新PE两种package环境与长argv通过、退出码保持、只读重放及Linux严格Clippy和测试ELF构建通过；实际Linux运行仍须在正式九阶段完成。'
        'runtime18、TEST2、根README与用户计划22件原字节不变；DOC4、候选46、交付47。'
        '九阶段业务、全部原生和六来宾、独立复验及证据往返须在新的r11冻结完整执行，当前仍未正式交付。\n\n'
        '### 2026-12-07 revision12：正式证据目录Windows路径长度修订\n\n'
        'r11正式native、六次Ring3和真实Linux398项已通过，原九阶段在completion-negative的原复制逻辑出现WinError206。'
        '旧正式freeze、原失败及Linux398 checkpoint保留为历史，不抵充r12通过。'
        '本修订将正式证据根缩短至target/m1，新执行为execution-r12，产物仍位于output/artifacts/stage；'
        'target/m1只存本次验收证据，唯一构建缓存仍为既有network-guest-build-cache，未新建构建缓存根。'
        'regression.py保持r11原字节；原12项completion-negative已在短根开发预检通过，11项Rust摘门和2次硬件VM均实跑。原复制、原内核生成、九阶段、冷核和证据往返判据保持，fresh_output另按20位时间戳及完整支持文件与生成尾路径在冻结前执行UTF16不超过239的早检。'
        'runtime18、TEST2、根README与用户计划共22件保护字节不变；DOC4、候选46、交付47。'
        '新r12冻结仍须完整正式验收与独立复验，当前没有正式交付回执。\n\n'
        '### 2026-12-07 revision13：冻结工具身份与宿主原始输出修订\n\n'
        'r12正式native与六次Ring3通过后，独立冷读发现producer按PATHEXT生成大写EXE路径，与freeze真实exe精确字符串不一致；'
        'fd_cli和task_runtime的nocapture日志又将test名称与最终ok分行，原严格逐项ok门拒绝。回归已主动停止，原freeze、日志和停止记录保留，r12未正式通过。'
        '本修订在冻结时规范真实工具路径并将精确工具表封入完整子环境；所有入口共用冻结身份，原SSH三工具及qemu-img一并冻结，拒绝未知裸命令。'
        '三项宿主集成测试改用show-output，保留完整成功日志；原严格逐项ok及零失败零忽略门前移到producer并由reader独立重算，判据不放宽。'
        '实际已有打印测试已证明nocapture必要拒绝与show-output通过；完整既有native和guest冷读只作显式开发回放，不抵充r13正式验收。'
        'runtime18、TEST2、根README和用户计划22件字节保持；短证据根target/m1和唯一既有D盘缓存保持。新r13冻结须重跑完整正式矩阵、独立复验和证据往返。\n\n')
    result, sources = {}, {}
    for name in DOC2:
        raw = before[name]
        need(DOCUMENTATION_MARKER not in raw.decode('utf-8'), 'never-stack-documentation-overlay')
        result[name] = insert_after_title(raw, heading.encode('utf-8'))
        sources[name] = [dict(role='real-delivered-ping6-and-pending-M1-revision13-documentation',
            baseline=baseline, delivery=delivery_ref, before=FORMATTED.OLD.identity(raw),
            after=FORMATTED.OLD.identity(result[name]))]
    plan_ref=authorized_plan()
    result['docs/network-completion-plan.md']=exact(plan_ref).read_bytes()
    sources['docs/network-completion-plan.md']=[dict(role='user-authorized-network-completion-plan',reference=plan_ref,
        before=None,after=FORMATTED.OLD.identity(result['docs/network-completion-plan.md']))]
    result['README.md']=insert_after_title(before['README.md'],README_NOTICE)
    sources['README.md']=[dict(role='user-authorized-single-plan-link-after-P-title',
        reference=plan_ref,before=FORMATTED.OLD.identity(before['README.md']),after=FORMATTED.OLD.identity(result['README.md']))]
    return result, sources


def integration_shape(value, review, baseline, manifest_ref):
    """Finite independently reviewed test-only overlay, never support."""
    need(value['schema'] == 'elara.large-exec.integration-test-overlay.v1'
         and value['status'] == 'test_source_candidate_not_installed_not_accepted'
         and value['baseline'] == baseline and value['formal_acceptance'] is False,
         'integration-test-source-contract')
    entries = value['files']
    need(len(entries) == 2 and {r['path'] for r in entries} == set(TEST2)
         and all(set(r) == {'path','preimage','candidate'} for r in entries),
         'integration-exact-TEST2-source-roster')
    need(review['schema'] == 'elara.large-exec.integration-test-review.v1'
         and review['status'] == 'approved_for_source_preparation'
         and review['reviewed'] is True and review['baseline'] == baseline
         and review['source_manifest'] == manifest_ref
         and review['files'] == [dict(path=r['path'],preimage=r['preimage'],
              candidate=r['candidate'],reviewed=True) for r in entries],
         'actual-independent-TEST2-source-review')
    need(value['production_writes'] == 0 and value['compilers'] == 0
         and value['VM_boots'] == 0 and value['Windows_network_configuration_changes'] == 0,
         'source-only-test-overlay-with-zero-side-effects')
    return entries


def integration_tests(before, baseline, manifest_path, review_path):
    need(set(before) == set(TEST2) and all(isinstance(v,bytes) for v in before.values()),
         'exact-original-TEST2-byte-preimages')
    actual_P(baseline)
    manifest_path, review_path = owned(manifest_path), owned(review_path)
    need(manifest_path.is_relative_to(PREP) and review_path.is_relative_to(PREP),
         'owned-integration-source-and-independent-review')
    manifest_ref, review_ref = ref(manifest_path), ref(review_path)
    value, reviewed = read(manifest_path), read(review_path)
    entries = integration_shape(value, reviewed, baseline, manifest_ref)
    evidence = value['development_verification']
    need(isinstance(evidence,list) and evidence and len(evidence) == len({r['path'] for r in evidence}),
         'actual-nonempty-development-evidence-references')
    for row in evidence:
        exact(row)
    exact(reviewed['independent_review'])
    result, sources = {}, {}
    for row in entries:
        name = row['path']; source_path(name)
        original, candidate = exact(row['preimage']), exact(row['candidate'])
        need(original.is_relative_to(PREP) and candidate.is_relative_to(PREP)
             and original != candidate, 'explicit-owned-test-preimage-and-candidate')
        old, raw = original.read_bytes(), candidate.read_bytes()
        need(old == before[name] and raw != old, 'actual-P-test-preimage-and-real-amendment:' + name)
        bind_historical_blob(baseline,name,old,reader=FORMATTED.OLD.git)
        result[name] = raw
        sources[name] = [dict(role='independently-reviewed-integration-test-only-overlay',
            manifest=manifest_ref, review=review_ref, preimage=row['preimage'],
            candidate=row['candidate'], before=FORMATTED.OLD.identity(old),
            after=FORMATTED.OLD.identity(raw),development_verification=evidence,
            independent_review=reviewed['independent_review'])]
    need(ref(manifest_path) == manifest_ref and ref(review_path) == review_ref,
         'integration-source-review-stable')
    return result, sources


def output_proposal(args):
    """Build r13 from original P while requiring exact installed actual r12 all46."""
    need(TOOLS == SOURCE_TOOLS, 'generate-proposal-from-reviewed-candidate-only')
    migration = migration_source(); old = FORMATTED.OLD
    previous, all_before, previous42 = prior_proposal(args.baseline, installed=False)
    control_log_predecessor()
    owner_log_predecessor()
    replay=observer_preflight()
    linker_predecessor()
    launcher_predecessor()
    path_predecessor()
    tool_output_predecessor()
    prior11 = read(R12_MANIFEST)
    installed_before = {row['path']: owned(R12_MANIFEST.parent / 'candidate' / row['path']).read_bytes()
        for group in ('files', 'documentation_overlay', 'integration_test_overlay', 'tooling_sources')
        for row in prior11[group]}
    for group in ('files', 'documentation_overlay', 'integration_test_overlay', 'tooling_sources'):
        for row in prior11[group]:
            raw = installed_before[row['path']]
            need(len(raw) == row['bytes'] and sha(raw) == row.get('candidate_sha256', row.get('sha256')),
                 'pinned-r12-installed-preimage:' + row['path'])
    need(len(installed_before) == 46 and set(installed_before) == set(previous42) | set(TEST2) | {'README.md','docs/network-completion-plan.md'}
         and all(source_path(name).read_bytes() == raw for name, raw in installed_before.items()),
         'exact-installed-r12-all46-before-new-proposal')
    all_before.update(original_document_preimages(previous))
    docs_before = {name: all_before[name] for name in DOC4}
    authorized_docs,_ = documentation(docs_before,args.baseline,ref(args.delivery))
    need(source_path('README.md').read_bytes() == authorized_docs['README.md']
         and source_path('docs/network-completion-plan.md').read_bytes() == authorized_docs['docs/network-completion-plan.md'],
         'exact-user-authorized-plan-and-single-README-entry-before-proposal')
    from contracts import historical_delivery
    historical_delivery(args.baseline, args.delivery, all_before, previous)
    need(previous['provenance']['delivery'] == ref(args.delivery), 'r7-original-P-delivery-reference')
    before = {name: all_before[name] for name in installed_before if name in {row['path'] for row in previous['files']}}
    canonical, sources, _, layer = plan_with_layer(before)
    docs, doc_sources = documentation(docs_before, args.baseline, ref(args.delivery))
    tests_before = {name:all_before[name] for name in TEST2}
    tests, test_sources = integration_tests(tests_before,args.baseline,
        args.integration_manifest,args.integration_review)
    tools = tooling_sources(); tool_bytes = tooling_contract(tools, installed=False)
    output = owned(args.output, exists=False)
    need(output.parent == PREP and re.fullmatch('candidate-[a-zA-Z0-9_-]+', output.name)
         and not output.exists() and not os.path.lexists(output), 'fresh-owned-revision7-proposal')
    origin = previous['supporting_source_origin']

    def original_P_closure():
        for name, expected in origin['entries'].items():
            raw = all_before.get(name)
            if raw is None:
                raw = source_path(name).read_bytes()
            need(sha(raw) == expected, 'r7-whole-historical-P-byte-closure:' + name)

    original_P_closure()
    all_after = {**canonical, **docs, **tests, **tool_bytes}
    need(len(all_after) == 18 + 4 + 2 + len(TOOL_NAMES) == 46, 'four-disjoint-explicit-output-domains')
    need(set(all_after) == set(installed_before), 'r7-runtime18-DOC2-TEST2-tooling22-roster')
    need(all(source_path(name).read_bytes() == raw for name, raw in installed_before.items()),
         'immutable-installed-r7-stable-before-r8-proposal')
    archive = old.zip_bytes(all_after)

    def rows(table, previous_bytes, provenance_rows):
        return [dict(path=name, bytes=len(raw), candidate_sha256=sha(raw),
            preimage_sha256=None if previous_bytes[name] is None else sha(previous_bytes[name]),
            sources=provenance_rows[name]) for name, raw in sorted(table.items())]

    manifest = dict(schema=SCHEMA, revision=15,
        status='source_prepared_not_installed_not_compiled_not_accepted', baseline=args.baseline,
        baseline_tree=old.git('rev-parse', args.baseline + '^{tree}').decode().strip(),
        files=rows(canonical, before, sources), canonical_sources=18, existing_preimages=13, new_files=5,
        documentation_overlay=rows(docs, docs_before, doc_sources), documentation_sources=4,
        integration_test_overlay=rows(tests,tests_before,test_sources),integration_test_sources=2,
        tooling_sources=tools, formatting_layer=layer, designated_controls=FORMATTED.control_definitions(layer['formatter']),
        supporting_sources=[ref(source_path(name)) for name in sorted(origin['entries']) if name not in all_after],
        supporting_source_origin=origin, provenance={**previous['provenance'], 'preparation_helper':ref(__file__),
            'formatted_preparation_helper':ref(FORMATTED_PATH), 'original_preparation_helper':ref(PREP / 'prepare.py'),
            'migration_source':migration, 'preflight':ref(PREP / 'acceptance-route-preflight.json'),
            'bootstrap_source':bootstrap_source(), 'previous_manifest':previous_manifest(),
            'failed_predecessor':failed_predecessor(),
            'control_log_predecessor':control_log_predecessor(),
            'owner_log_predecessor':owner_log_predecessor(),'authorized_plan':authorized_plan(),
            'observer_preflight':replay,'linker_predecessor':linker_predecessor(),
            'launcher_predecessor':launcher_predecessor(),'path_predecessor':path_predecessor(),
            'tool_output_predecessor':tool_output_predecessor(),
            'integration_manifest':ref(args.integration_manifest),'integration_review':ref(args.integration_review)},
        archive=dict(path='source-candidate.zip', **old.identity(archive)), production_writes=0,
        compilers=0, VM_boots=0, Git_writes=0, new_cache_roots=0, windows_network_configuration_changes=0,
        formal_acceptance=False, not_proven=['native', 'six controls', 'nine-stage regression', 'six Ring3',
            'formal independent verification', 'evidence roundtrip', 'TLS/provider/HTTPS'])
    output.mkdir()
    for group, table in (('candidate', all_after), ('preimage',
                        {k:v for k,v in all_before.items() if v is not None})):
        for name, raw in table.items():
            target = output / group / name; target.parent.mkdir(parents=True, exist_ok=True); write(target, raw)
    write(output / 'source-candidate.zip', archive); save(output / 'source-manifest.json', manifest)
    need(all(source_path(name).read_bytes() == raw for name, raw in installed_before.items()),
         'immutable-installed-r7-production-unchanged-after-r8-proposal')
    original_P_closure()
    need(manifest['provenance']['previous_manifest'] == previous_manifest()
         and manifest['provenance']['bootstrap_source'] == bootstrap_source(), 'r7-proposal-inputs-stable')
    print('M1_REVISION13_PROPOSAL_PREPARED_NOT_INSTALLED_NOT_ACCEPTED', len(all_after), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check-plan', action='store_true'); p.add_argument('--baseline')
    p.add_argument('--delivery', type=Path); p.add_argument('--output', type=Path)
    p.add_argument('--integration-manifest',type=Path);p.add_argument('--integration-review',type=Path)
    args=p.parse_args()
    if args.check_plan:
        need(args.baseline is args.delivery is args.output is args.integration_manifest is args.integration_review is None, 'pure-check-no-future-inputs')
        import driver
        driver.check(); return
    need(all(x is not None for x in (args.baseline,args.delivery,args.output,args.integration_manifest,args.integration_review)),
         'require-real-P-delivery-TEST2-source-and-independent-review')
    output_proposal(args)


if __name__ == '__main__':
    main()
