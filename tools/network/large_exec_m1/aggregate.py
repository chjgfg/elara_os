"""Join only current formal stages; independent deep verification remains mandatory."""
from __future__ import annotations
from common import *
import driver
import evidence
import guest


def collect(output, frozen, *, reader=None, regression_verifier=None):
    io = reader if reader is not None else evidence.DiskReader()
    native = evidence.stage(output, 'native', 'elara.large-exec.formal-native.v1',
                            'native_passed_pending_guests_regressions_verify', frozen, reader=io)
    vm = evidence.stage(output, 'guest', 'elara.large-exec.formal-guest.v1',
                        'six_guests_passed_pending_regressions_verify', frozen, reader=io)
    regression_path = HERE / 'regression.py'
    need(io.exists(regression_path), 'complete-original-nine-stage-regression-adapter-required')
    regression = evidence.stage(output, 'regression', 'elara.large-exec.original-user-regression.v1',
                                'original_nine_stages_passed_pending_independent_verify', frozen, reader=io)
    need(list(regression['stages']) == ['policy', 'windows', 'kernel-build', 'toolchain', 'baremetal',
         'baremetal-sse', 'linux-build', 'linux', 'completion-negative'], 'all-nine-original-regression-stages-in-order')
    regression_artifacts = output / 'artifacts/regression'
    need(io.owned(regression['artifacts_root']) == regression_artifacts, 'same-execution-persistent-regression-evidence-root')
    for name, row in regression['stages'].items():
        need(io.exact(row) == regression_artifacts / (name + '.json'), 'new-regression-stage-evidence-only')
    need([r['name'] for r in native['suites']] == ['default', 'large', 'expanded-baseline']
         and len(native['controls']) == 6 and native['no_std_builds'] == 2
         and len(native['no_std_artifacts']) == 2 and native['exhaustive_sector_suite_executions'] == 2
         and native['all_1997_sector_failure_positions'] is True, 'complete-native-stage-required')
    need([(r['mode'], r['cpu']) for r in vm['scenarios']] == guest.BOOTS
         and vm['guest_boots'] == 6 and vm['canonical_sources'] == 18 and vm['guest_sources'] == 21
         and [r['profile'] for r in vm['profiles']] == ['off', 'on'], 'six-guests-and-both-feature-profiles-required')
    for name, value in (('native', native), ('guest', vm), ('regression', regression)):
        need(value['commands'] and len(value['commands']) == len({r['path'] for r in value['commands']}), 'nonempty-unique-stage-commands')
        for row in value['commands']:
            path = io.exact(row)
            need(path.parent == output / name, 'current-execution-command-only')
            result = io.read(path); request = io.read(io.exact(result['request'])); io.exact(result['stdout'])
            need(result['failure'] is None, 'all-commands-have-no-runner-failure')
            if name != 'regression':
                need(result['timed_out'] is False and result['exit_code'] == request['expected_exit'],
                     'native-guest-exact-requested-exit')
    # Regression VM/SSH roles use the unchanged original business replay; a
    # string-valued VM exit contract must never be compared to integer exits.
    replay = regression_verifier if regression_verifier is not None else module('m1_original_regression_aggregate', regression_path).verify
    replay(output, regression)
    return dict(native=io.ref(output / 'native/native.json'), guest=io.ref(output / 'guest/guest.json'),
                regression=io.ref(output / 'regression/regression.json'))


def run(output):
    frozen, manifest, canonical = driver.gate(output, fresh_remote=True)
    stages = collect(output, frozen)
    value = dict(schema='elara.large-exec.formal-results.v1',
                 status='formal_results_complete_pending_independent_verification',
                 freeze=ref(output / 'freeze.json'), baseline=frozen['baseline'], source=frozen['source'],
                 stages=stages, formal_acceptance=False, canonical_sources=18, guest_sources=21,
                 integration_test_sources=2,integration_test_overlay=manifest['integration_test_overlay'],
                 network_module_complete=False, TLS_handshakes=0, provider_executions=0,
                 Windows_network_configuration_changes=0, public_acceptance_connections=0)
    need(driver.snapshot(manifest) == frozen['source'], 'source-stable-at-aggregate')
    save(output / 'acceptance.json', value)
    print('M1_RESULTS_AGGREGATED_PENDING_INDEPENDENT_VERIFICATION', flush=True)
