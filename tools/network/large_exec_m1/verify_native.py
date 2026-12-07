"""Reconstruct each native command and all six mutant compiler inputs."""
from __future__ import annotations
from common import *
import contracts
import evidence
import native


def run(output, frozen, manifest):
    value = evidence.stage(output, 'native', 'elara.large-exec.formal-native.v1',
                           'native_passed_pending_guests_regressions_verify', frozen)
    need(value['no_std_builds'] == 2 and value['all_1997_sector_failure_positions'] is True
         and value['exhaustive_sector_suite_executions'] == 2, 'required-complete-native-coverage')
    ev = evidence.Commands(output, 'native', value, frozen)
    artifacts = artifacts_root(output, 'native')
    target = CACHE / 'native'
    def read(label, argv, **kw):
        return ev.read(label, argv, target=target, **kw)
    for tool in ('rustc', 'cargo', 'rustfmt'):
        read(tool + '-version', [tool, '--version'])
    read('cargo-clippy-version', ['cargo', 'clippy', '--version'])
    for label, flags in (('default', []), ('large', native.ENABLED)):
        read('no-std-' + label, ['rustc', *native.COMMON, *flags, '--crate-name', 'elara_m1_' + label, '--crate-type=lib',
                               ROOT / 'src/user_runtime/harness.rs', '-o', artifacts / (label + '.rlib')])
        need(ref(artifacts / (label + '.rlib')) in value['no_std_artifacts'], 'real-no-std-output-file')
    need(len(value['no_std_artifacts']) == 2, 'exact-two-no-std-artifact-identities')
    read('rustfmt', ['rustfmt', '--edition=2021', '--config', 'skip_children=true,newline_style=Unix', '--check',
        *[ROOT / r['path'] for group in ('files','integration_test_overlay')
          for r in manifest[group] if r['path'].endswith('.rs')]])
    for label, flags in (('default', []), ('large', ['--features', 'large-exec'])):
        read('clippy-' + label, ['cargo', 'clippy', '--offline', '--locked', '--all-targets', *flags, '--', '-D', 'warnings'])
        read('host-build-' + label, ['cargo', 'build', '--offline', '--locked', *flags])
    need([s['name'] for s in value['suites']] == ['default', 'large', 'expanded-baseline'], 'three-full-native-harnesses')
    reconstructed = []
    tree = {r['path']: exact(r).read_text('utf-8').replace('\r\n', '\n') for r in frozen['source'] if r['path'].endswith('.rs')}
    protocol = contracts.protocol_dependencies(read('protocol-dependencies', contracts.PROTOCOL_COMMAND), artifacts)
    need(value['protocol_dependencies'] == protocol, 'exact-native-protocol-and-transitive-rlib-identities')
    roots = [('default', False, []), ('large', True, [*native.ENABLED, '--cfg', 'large_exec_m1_acceptance'])]
    def suite(label, binary, saved):
        listed = read(label + '-list', [binary, '--list', '--format', 'terse'])
        ran = read(label + '-all', [binary, '--test-threads=1', '--nocapture', '--color=never'])
        ids = native.audit_suite(listed, ran)
        need(saved == dict(name=label, binary=ref(binary), listed=listed['reference'], run=ran['reference'], identities=ids), 'exact-cold-suite-summary')
        if label != 'default':
            marker = 'M1_REAL_SECTOR_FAILURES_OK sectors=1997 bytes=1022328'
            need(ran['stdout'].count(marker) == 1
                 and contracts.IDENTITY + 'every_real_payload_sector_failure_settles_cost_and_preserves_parent' in ids, 'actual-all-1997-position-loop-completed')
        return ids
    for index, (label, large, flags) in enumerate(roots):
        binary = artifacts / (label + '-all-tests.exe')
        read(label + '-build', ['rustc', *native.COMMON, *flags, *protocol['extern'], '--test', '--crate-name', 'elara_m1_' + label, '-', '-o', binary],
             stdin=contracts.file_test_root(tree, large=large))
        reconstructed.append(suite(label, binary, value['suites'][index]))
    for name in ('fd_cli', 'execution_cli', 'task_runtime'):
        result = read('host-integration-' + name.replace('_', '-'), ['cargo', 'test', '--offline', '--locked', '--test', name, '--', '--test-threads=1', '--show-output'])
        native.audit_host_integration(result, name)
    tree = {r['path']: exact(r).read_text('utf-8').replace('\r\n', '\n') for r in frozen['source'] if r['path'].endswith('.rs')}
    cases, expanded = contracts.control_cases(tree)
    command = ['rustc', *native.COMMON, *native.ENABLED, *protocol['extern'], '--cfg', 'large_exec_m1_acceptance', '--test', '--crate-name', 'elara_m1_control', '-']
    binary = artifacts / 'expanded-baseline.exe'
    read('expanded-baseline-build', [*command, '-o', binary], stdin=expanded)
    expanded_ids = suite('expanded-baseline', binary, value['suites'][2])
    need(expanded_ids == reconstructed[1], 'real-expanded-and-file-harness-test-parity')
    need(len(value['controls']) == 6, 'exact-six-necessary-controls')
    for case, saved in zip(cases, value['controls'], strict=True):
        variant = dict(tree)
        for change in case['changes']:
            need(variant[change['path']].count(change['old']) == 1, 'verify-one-precise-mutation')
            variant[change['path']] = variant[change['path']].replace(change['old'], change['new'], 1)
        source = contracts.expanded_test_root(variant, large=True)
        need(sha(source.encode()) == case['expanded_source_sha256'], 'reconstructed-control-source-SHA')
        binary = artifacts / ('control-' + case['name'] + '.exe')
        built = read('control-' + case['name'] + '-build', [*command, '-o', binary], stdin=source)
        ran = read('control-' + case['name'] + '-run', [binary, case['identity'], '--exact', '--test-threads=1', '--nocapture', '--color=never'], expected=101)
        contracts.audit_control(ran, case)
        need(saved == dict(case=case, build=built['reference'], run=ran['reference'], binary=ref(binary)), 'exact-current-six-control-evidence')
    ev.finish()
    return dict(receipt=ref(output / 'native/native.json'), full_suite_tests=list(map(len, [*reconstructed, expanded_ids])), controls=6, exhaustive_sector_positions=1997, exhaustive_suite_executions=2, commands=len(ev.used))
