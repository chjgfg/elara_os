"""Complete default/large harnesses and exact six production-gate controls."""
from __future__ import annotations
from common import *
import contracts
import execution as x

COMMON = ['--edition=2021', '-D', 'warnings', '--check-cfg', 'cfg(large_exec_m1_acceptance)',
          '--check-cfg', 'cfg(test)', '--check-cfg', 'cfg(feature, values(any()))']
ENABLED = ['--cfg', 'feature="large-exec"']


def identities(text, *, listing):
    text = text.replace('\r\n', '\n')
    pattern = r'^([A-Za-z0-9_:]+): test$' if listing else r'^test ([A-Za-z0-9_:]+) \.\.\.'
    found = re.findall(pattern, text, re.M)
    need(found and len(found) == len(set(found)), 'nonempty-unique-native-test-identities')
    return sorted(found)


def audit_suite(listed, ran):
    expected = identities(listed['stdout'], listing=True)
    need(identities(ran['stdout'], listing=False) == expected, 'all-and-only-actually-listed-tests-executed')
    summary = re.findall(r'^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured;', ran['stdout'].replace('\r\n', '\n'), re.M)
    need(summary == [(str(len(expected)), '0', '0', '0')], 'full-native-tests-no-failure-or-ignored')
    return expected


def audit_host_integration(result, name):
    text = result['stdout'].replace('\r\n', '\n')
    passed = re.findall(r'^test ([A-Za-z0-9_:]+) \.\.\. ok$', text, re.M)
    need(passed and len(passed) == len(set(passed)) and re.findall(r'^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;', text, re.M) == [(str(len(passed)), '0', '0')], 'full-original-host-integration:' + name)
    return passed


def run(output):
    with x.stage(output, 'native') as (directory, frozen, manifest, canonical, env):
        artifacts = artifacts_root(output, 'native')
        need(not artifacts.exists(), 'fresh-native-artifacts-under-sole-cache'); artifacts.mkdir()
        commands = []; suites = []; controls = []
        def call(name, argv, **kw):
            result = x.capture(directory, name, argv, env, **kw); commands.append(result['reference']); return result
        for tool in ('rustc', 'cargo', 'rustfmt'):
            call(tool + '-version', [tool, '--version'])
        call('cargo-clippy-version', ['cargo', 'clippy', '--version'])
        for label, flags in (('default', []), ('large', ENABLED)):
            call('no-std-' + label, ['rustc', *COMMON, *flags, '--crate-name', 'elara_m1_' + label, '--crate-type=lib',
                                   ROOT / 'src/user_runtime/harness.rs', '-o', artifacts / (label + '.rlib')])
        rust_files = [ROOT / row['path'] for group in ('files','integration_test_overlay')
                      for row in manifest[group] if row['path'].endswith('.rs')]
        call('rustfmt', ['rustfmt', '--edition=2021', '--config', 'skip_children=true,newline_style=Unix', '--check', *rust_files])
        for label, flags in (('default', []), ('large', ['--features', 'large-exec'])):
            call('clippy-' + label, ['cargo', 'clippy', '--offline', '--locked', '--all-targets', *flags, '--', '-D', 'warnings'])
            call('host-build-' + label, ['cargo', 'build', '--offline', '--locked', *flags])
        tree = {r['path']: source_path(r['path']).read_text('utf-8').replace('\r\n', '\n') for r in frozen['source'] if r['path'].endswith('.rs')}
        protocol = contracts.protocol_dependencies(call('protocol-dependencies', contracts.PROTOCOL_COMMAND), artifacts, persist=True)
        roots = [('default', False, []), ('large', True, [*ENABLED, '--cfg', 'large_exec_m1_acceptance'])]
        for label, large, flags in roots:
            binary = artifacts / (label + '-all-tests.exe')
            call(label + '-build', ['rustc', *COMMON, *flags, *protocol['extern'], '--test', '--crate-name', 'elara_m1_' + label, '-', '-o', binary],
                 stdin=contracts.file_test_root(tree, large=large))
            listed = call(label + '-list', [binary, '--list', '--format', 'terse'])
            ran = call(label + '-all', [binary, '--test-threads=1', '--nocapture', '--color=never'], timeout=7200)
            suites.append(dict(name=label, binary=ref(binary), listed=listed['reference'], run=ran['reference'], identities=audit_suite(listed, ran)))
        for name in ('fd_cli', 'execution_cli', 'task_runtime'):
            result = call('host-integration-' + name.replace('_', '-'), ['cargo', 'test', '--offline', '--locked', '--test', name, '--', '--test-threads=1', '--show-output'], timeout=7200)
            audit_host_integration(result, name)
        tree = {r['path']: source_path(r['path']).read_text('utf-8').replace('\r\n', '\n') for r in frozen['source'] if r['path'].endswith('.rs')}
        cases, expanded = contracts.control_cases(tree)
        command = ['rustc', *COMMON, *ENABLED, *protocol['extern'], '--cfg', 'large_exec_m1_acceptance', '--test', '--crate-name', 'elara_m1_control', '-']
        binary = artifacts / 'expanded-baseline.exe'
        call('expanded-baseline-build', [*command, '-o', binary], stdin=expanded)
        listed = call('expanded-baseline-list', [binary, '--list', '--format', 'terse'])
        ran = call('expanded-baseline-all', [binary, '--test-threads=1', '--nocapture', '--color=never'], timeout=7200)
        expanded_ids = audit_suite(listed, ran)
        need(expanded_ids == suites[1]['identities'], 'expanded-baseline-full-large-harness-parity')
        suites.append(dict(name='expanded-baseline', binary=ref(binary), listed=listed['reference'], run=ran['reference'], identities=expanded_ids))
        for case in cases:
            variant = dict(tree)
            for change in case['changes']:
                text = variant[change['path']]
                need(text.count(change['old']) == 1, 'unique-production-gate-removal')
                variant[change['path']] = text.replace(change['old'], change['new'], 1)
            source = contracts.expanded_test_root(variant, large=True)
            need(sha(source.encode()) == case['expanded_source_sha256'], 'exact-mutated-control-source')
            binary = artifacts / ('control-' + case['name'] + '.exe')
            built = call('control-' + case['name'] + '-build', [*command, '-o', binary], stdin=source)
            ran = call('control-' + case['name'] + '-run', [binary, case['identity'], '--exact', '--test-threads=1', '--nocapture', '--color=never'], expected=101)
            contracts.audit_control(ran, case)
            controls.append(dict(case=case, build=built['reference'], run=ran['reference'], binary=ref(binary)))
        save(directory / 'native.json', dict(schema='elara.large-exec.formal-native.v1', status='native_passed_pending_guests_regressions_verify',
             freeze=ref(output / 'freeze.json'), source=frozen['source'], commands=commands, suites=suites, controls=controls, protocol_dependencies=protocol, no_std_builds=2,
             no_std_artifacts=[ref(artifacts / (label + '.rlib')) for label in ('default', 'large')],
             all_1997_sector_failure_positions=True, exhaustive_sector_suite_executions=2, formal_acceptance=False, Windows_network_configuration_changes=0))
        print('M1_NATIVE_CANDIDATE_EXECUTED_NOT_FORMALLY_ACCEPTED', flush=True)
