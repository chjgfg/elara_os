"""Independent cold raw-evidence verification; it never builds or starts a VM."""
from __future__ import annotations
from common import *
import aggregate
import driver
import verify_guest
import verify_native
import evidence


def acceptance_contract(accepted, output, frozen, stages, *, reader=None):
    io = reader if reader is not None else evidence.DiskReader()
    need(accepted == dict(schema='elara.large-exec.formal-results.v1',
         status='formal_results_complete_pending_independent_verification',
         freeze=io.ref(output / 'freeze.json'), baseline=frozen['baseline'], source=frozen['source'], stages=stages,
         formal_acceptance=False, canonical_sources=18, guest_sources=21, network_module_complete=False,
         integration_test_sources=2,integration_test_overlay=frozen['integration_test_overlay'],
         TLS_handshakes=0, provider_executions=0, Windows_network_configuration_changes=0, public_acceptance_connections=0), 'exact-joined-current-formal-results')


def results(output, frozen, manifest, canonical):
    accepted_path = output / 'acceptance.json'; accepted = read(accepted_path)
    stages = aggregate.collect(output, frozen)
    acceptance_contract(accepted, output, frozen, stages)
    native = verify_native.run(output, frozen, manifest)
    guest = verify_guest.run(output, frozen, canonical)
    regression = module('m1_independent_original_regression', HERE / 'regression.py')
    regression_value = read(exact(stages['regression']))
    regression.verify(output, regression_value)
    need(driver.snapshot(manifest) == frozen['source'], 'all-production-source-stable-through-independent-verification')
    return dict(schema='elara.large-exec.independent-verification.v1', status='all_formal_evidence_independently_verified',
                freeze=ref(output / 'freeze.json'), acceptance=ref(accepted_path), baseline=frozen['baseline'], source=frozen['source'],
                candidate_files=bundle(), native=native, guest=guest, original_nine_stages=stages['regression'],
                integration_test_sources=2,integration_test_overlay=manifest['integration_test_overlay'],
                raw_requests_stdout_stdin_rehashed=True, exact_six_designated_assertions=True,
                new_canonical18_and_guest21=True, all_1997_sector_positions_twice=True, formal_acceptance=False,
                Windows_network_configuration_changes=0, public_acceptance_connections=0, TLS_handshakes=0, provider_executions=0)


def run(output):
    frozen, manifest, canonical = driver.gate(output, fresh_remote=True)
    value = results(output, frozen, manifest, canonical)
    save(output / 'verification.json', value)
    print('M1_ALL_FORMAL_EVIDENCE_COLD_VERIFIED_PENDING_SEAL', flush=True)


def seal(output):
    frozen, manifest, canonical = driver.gate(output, fresh_remote=True)
    expected = results(output, frozen, manifest, canonical)
    need(read(output / 'verification.json') == expected, 'exact-persisted-independent-verification')
    transport = module('m1_formal_evidence_transport', TOOLS / 'evidence_bundle.py')
    transport.roundtrip(output, deep_verify=lambda path: results(path, frozen, manifest, canonical))
    value = dict(schema='elara.large-exec.formal-milestone.v1', status='milestone_passed',
                 scope='large-exec M1 bounded original-user-loader capability; not TLS/HTTPS',
                 baseline=frozen['baseline'], source=frozen['source'], freeze=ref(output / 'freeze.json'),
                 acceptance=ref(output / 'acceptance.json'), verification=ref(output / 'verification.json'),
                 evidence_bundle_roundtrip=ref(output / 'evidence-bundle-roundtrip.json'),
                 formal_acceptance=True, committed=False, merged_main=False, both_remotes_verified=False,
                 network_module_complete=False, HTTPS_available=False, provider_executions=0, TLS_handshakes=0,
                 Windows_network_configuration_changes=0, public_acceptance_connections=0)
    save(output / 'milestone.json', value)
    print('M1_FORMAL_MILESTONE_PASSED_PENDING_SINGLE_COMMIT_AND_DELIVERY', flush=True)
