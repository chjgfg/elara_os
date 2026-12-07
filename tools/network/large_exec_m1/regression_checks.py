"""Pure development controls; no compilers, VM boots, Git or file writes."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import subprocess
from unittest.mock import patch
import regression as r


def require(ok, gate):
    if not ok:
        raise AssertionError(gate)


def fixture():
    a, c, *_ = r.originals(); source = {'model': 'same-source-not-formal-evidence'}
    success = dict(exit_code=0, stdout='')
    test = dict(success, failed=0, ignored=0, test_names=['model::one'])
    tests = [dict(test, test_names=['model::' + name]) for name in ('user', 'memory', 'task')]
    hardware_stdout = '\n'.join(['PASS ' + name for name in a.SCENARIOS] + c.MARKERS +
                               ['DLOPEN_DLSYM_TLS_REOPEN_RING3_OK'])
    run = dict(exit_code=33, stdout=hardware_stdout, uart_controls=[0, 1])
    stages = {
        'policy': dict(source=source, build=success, no_std=success, result=test),
        'windows': dict(source=source, clippy=success, build=success, results=tests, host_regressions=[test]),
        'kernel-build': dict(source=source, build=success, clippy=success, artifact={'sha256': 'kernel'}),
        'toolchain': dict(source=source),
        'baremetal': dict(source=source, context='xsave-avx', image_sha256='kernel', boot_volume_unchanged=True,
                          result=copy.deepcopy(run), reboot=copy.deepcopy(run)),
        'baremetal-sse': dict(source=source, context='fxsave-sse', image_sha256='kernel', boot_volume_unchanged=True,
                              result=copy.deepcopy(run), reboot=copy.deepcopy(run)),
        'linux-build': dict(source=source, clippy=success, artifacts={'elara_os': {'sha256': 'elf'}}),
        'linux': dict(source=source, status='passed', base_unchanged=True, vm_exit=0, boot_ids=['model'],
                      guest_artifact_sha256={'elara_os': 'elf'}, results=copy.deepcopy(tests)),
        'completion-negative': dict(source=source, results=[]),
    }
    for name, path, old, new, identity, marker in r.cases():
        stages['completion-negative']['results'].append(dict(kind='policy', gate=name,
            test='user_runtime::tests::' + identity, mutation=dict(path=path, old=old, new=new),
            build=success, result=dict(exit_code=101, stdout=marker + '\n0 passed; 1 failed; 0 ignored')))
    rejected = dict(exit_code=33, stdout='DLOPEN_DLSYM_TLS_REOPEN_RING3_OK\nstatus=115', uart_controls=[0, 1])
    stages['completion-negative']['results'].append(dict(kind='hardware', gate='signal-fpu-restore',
        mutation=dict(path='user_runtime/baremetal/main.rs', old='*context = original;',
                      new='context.frame = original.frame; context.fs = original.fs;'),
        build=dict(build=success, clippy=success),
        verification=dict(source=source, result=copy.deepcopy(rejected), reboot=copy.deepcopy(rejected))))
    return copy.deepcopy(stages)


def model_layout():
    output = r.EXECUTION_ROOT / 'execution-development-model'
    artifacts = output / 'artifacts/regression'
    commands = [dict(path='model/' + name + '-result.json', bytes=1, sha256='0' * 64)
                for name in r.STAGES if name != 'toolchain']
    phases = {}; cursor = iter(commands)
    for name in r.STAGES:
        phases[name] = [] if name == 'toolchain' else [next(cursor)]
    value = dict(artifacts_root=artifacts.relative_to(r.ROOT).as_posix(),
                 stages={name: dict(path=(artifacts / (name + '.json')).relative_to(r.ROOT).as_posix(),
                                    bytes=1, sha256='0' * 64) for name in r.STAGES},
                 phase_commands=phases, commands=commands)
    return output, value


def replay_fixture(*, ssh=False):
    replay = r.Replay.__new__(r.Replay)
    argv = ['C:/model/' + ('ssh.exe' if ssh else 'runner.exe'), 'true' if ssh else '--real-business']
    env = dict(PATH='C:/model', CARGO_TARGET_DIR='sole-existing-cache')
    reference = dict(path='model/command-result.json', bytes=1, sha256='0' * 64)
    actual = dict(reference=reference, request=dict(command=argv, environment=env, expected_exit=0, stdin=None),
                  result=dict(exit_code=255 if ssh else 0, timed_out=False, seconds=1), stdout='model-stdout')
    replay.env = env; replay.phase = 'policy'; replay.position = 0; replay.consumed = []
    replay.protocol = None; replay.artifacts = Path('D:/model/artifacts')
    replay.phases = dict(policy=[reference]); replay.seen = {'command-result.json': actual}
    return replay, argv, actual


def main():
    controls = []; positives = []
    def positive(name, action):
        action(); positives.append(name)
    def rejected(name, action, marker=None):
        try:
            action()
        except (AssertionError, RuntimeError) as error:
            require(marker is None or marker in str(error), 'wrong-specific-control:' + name + ':' + str(error))
            controls.append(name)
        else:
            raise AssertionError('control-incorrectly-accepted:' + name)
    def business(name, change):
        candidate = fixture(); change(candidate)
        rejected(name, lambda: r.audit_business(candidate))
    def forbidden(*args, **kwargs):
        raise AssertionError('development-check-started-real-process')
    original_open = Path.open
    def read_only(path, mode='r', *args, **kwargs):
        require(not any(c in mode for c in 'wax+'), 'development-check-attempted-write')
        return original_open(path, mode, *args, **kwargs)
    with patch.object(subprocess, 'run', forbidden), patch.object(subprocess, 'Popen', forbidden), \
            patch.object(Path, 'open', read_only):
        def exit_case(role, expected, code, *, timed_out=False, argument='--business'):
            return (dict(command=['C:/model/'+role+'.exe',argument],expected_exit=expected),
                    dict(exit_code=code,timed_out=timed_out,failure=None))
        for code in (0,33):
            positive('original-VM-exit-'+str(code),lambda code=code:r.audit_command_exit(
                *exit_case('qemu-system-x86_64','original-VM-business-gates',code)))
        positive('original-SSH-readiness255-exit-gate',lambda:r.audit_command_exit(
            *exit_case('ssh',0,255,argument='true')))
        for role,expected,code,argument in (('cargo','original-VM-business-gates',33,'--business'),
                ('qemu-system-x86_64','original-VM-business-gates',1,'--business'),
                ('qemu-system-x86_64','original-VM-business-gates',255,'--business'),
                ('ssh',0,255,'uname -a'),('cargo',0,255,'true'),('ssh',101,255,'true')):
            rejected('wrong-exit-role-'+role+'-'+str(expected)+'-'+str(code)+'-'+argument,
                lambda role=role,expected=expected,code=code,argument=argument:r.audit_command_exit(
                    *exit_case(role,expected,code,argument=argument)))
        rejected('VM-timeout-even-with33',lambda:r.audit_command_exit(
            *exit_case('qemu-system-x86_64','original-VM-business-gates',33,timed_out=True)))
        positive('six-original-modules-import-with-zero-side-effects', lambda: require(len(r.originals()) == 6, 'six-modules'))
        positive('eleven-original-literal-policy-cases', lambda: require(len(r.cases()) == 11, 'eleven-cases'))
        positive('original-nine-stage-business-report', lambda: r.audit_business(fixture()))
        business('stale-original-source', lambda s: s['toolchain'].update(source={'wrong': True}))
        business('policy-test-failure', lambda s: s['policy']['result'].update(failed=1))
        business('ignored-original-test', lambda s: s['windows']['host_regressions'][0].update(ignored=1))
        business('cross-platform-test-identity', lambda s: s['linux']['results'][0].update(test_names=['wrong']))
        business('duplicate-cross-platform-test-identity', lambda s: [group.update(test_names=['same'])
            for key in ('windows', 'linux') for group in s[key]['results']])
        business('kernel-Clippy-failure', lambda s: s['kernel-build']['clippy'].update(exit_code=1))
        business('wrong-actual-kernel', lambda s: s['baremetal'].update(image_sha256='other'))
        business('boot-volume-modified', lambda s: s['baremetal-sse'].update(boot_volume_unchanged=False))
        business('missing-hardware-scenario', lambda s: s['baremetal']['result'].update(stdout='incomplete'))
        business('missing-reboot-scenario', lambda s: s['baremetal-sse']['reboot'].update(stdout='incomplete'))
        business('unconsumed-job-control', lambda s: s['baremetal']['reboot'].update(uart_controls=[0]))
        business('wrong-SSE-context', lambda s: s['baremetal-sse'].update(context='xsave-avx'))
        business('Linux-failed', lambda s: s['linux'].update(status='failed'))
        business('Linux-base-mutated', lambda s: s['linux'].update(base_unchanged=False))
        business('Linux-forced-shutdown', lambda s: s['linux'].update(vm_exit=1))
        business('Linux-zero-confirmed-boots', lambda s: s['linux'].update(boot_ids=[]))
        business('Linux-wrong-guest-ELF', lambda s: s['linux'].update(guest_artifact_sha256={'elara_os': 'wrong'}))
        business('omitted-actual-control', lambda s: s['completion-negative']['results'].pop())
        business('duplicate-control-identity', lambda s: s['completion-negative']['results'][1].update(gate='ifunc-result'))
        business('wrong-control-test', lambda s: s['completion-negative']['results'][0].update(test='other'))
        business('wrong-control-mutation', lambda s: s['completion-negative']['results'][0]['mutation'].update(new='other'))
        business('control-unexpected-success', lambda s: s['completion-negative']['results'][0]['result'].update(exit_code=0))
        business('control-wrong-business-assertion', lambda s: s['completion-negative']['results'][0]['result'].update(
            stdout='0 passed; 1 failed; 0 ignored'))
        business('SIMD-control-wrong-failure', lambda s: s['completion-negative']['results'][-1]['verification']['result'].update(
            stdout='DLOPEN_DLSYM_TLS_REOPEN_RING3_OK\nstatus=114'))
        business('SIMD-control-restoration-still-passes', lambda s: s['completion-negative']['results'][-1]['verification']['reboot'].update(
            stdout='DLOPEN_DLSYM_TLS_REOPEN_RING3_OK\nstatus=115\nSIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK'))
        business('SIMD-failure-before-dlopen', lambda s: s['completion-negative']['results'][-1]['verification']['result'].update(stdout='status=115'))
        output, value = model_layout()
        positive('exact-current-artifact-root-and-ordered-nine-stage-roster', lambda: r.layout(output, value))
        def bad_layout(name, change):
            candidate = copy.deepcopy(value); change(candidate)
            rejected(name, lambda: r.layout(output, candidate))
        bad_layout('another-execution-artifacts', lambda v: v.update(artifacts_root='target/network-guest-build-cache/native/m1-other'))
        bad_layout('reordered-original-stages', lambda v: v.update(stages=dict(reversed(list(v['stages'].items())))))
        bad_layout('reordered-phase-roster', lambda v: v.update(phase_commands=dict(reversed(list(v['phase_commands'].items())))))
        bad_layout('cross-execution-stage-summary', lambda v: v['stages']['linux'].update(path='target/other/linux.json'))
        bad_layout('unattached-actual-command', lambda v: v['commands'].append(dict(path='extra', bytes=1, sha256='0' * 64)))
        bad_layout('omitted-phase-command', lambda v: v['phase_commands']['policy'].clear())
        bad_layout('duplicate-actual-command', lambda v: (v['commands'].append(v['commands'][0]),
                                                       v['phase_commands']['completion-negative'].append(v['commands'][0])))
        env = {'PATH': 'model', 'RUSTFLAGS': 'exact', 'RUSTUP_TOOLCHAIN': 'frozen'}
        frozen = dict(base_environment=copy.deepcopy(env))
        positive('base-environment-exactly-bound-to-freeze', lambda: r.base_environment(frozen, env))
        for name, modify in (
                ('frozen-base-environment-value-changed', lambda e: e.update(PATH='wrong')),
                ('frozen-base-environment-key-added', lambda e: e.update(UNRECORDED='wrong')),
                ('frozen-base-environment-key-removed', lambda e: e.pop('RUSTFLAGS'))):
            altered_env = copy.deepcopy(env); modify(altered_env)
            rejected(name, lambda: r.base_environment(frozen, altered_env), 'frozen-base-environment')
        request = dict(environment=env, selected_environment=r.x.selected_environment(env),
                       environment_sha256=r.sha(json.dumps(env, sort_keys=True).encode()))
        positive('full-effective-environment-and-selected-projection', lambda: r.effective_environment(request))
        candidate = copy.deepcopy(request); candidate['environment']['UNRECORDED'] = 'changed'
        rejected('changed-complete-environment', lambda: r.effective_environment(candidate), 'full-effective-environment')
        candidate = copy.deepcopy(request); candidate['selected_environment']['RUSTFLAGS'] = 'wrong'
        rejected('changed-selected-environment', lambda: r.effective_environment(candidate), 'full-effective-environment')
        with patch.object(r, 'exact', lambda row: r.ROOT / row['path']), \
                patch.object(r.toolchain, 'resolved', lambda command, env: list(map(str, command))):
            replay, argv, actual = replay_fixture()
            positive('actual-argv-output-replay', lambda: replay.capture(argv))
            positive('all-phase-commands-consumed', replay.finish)
            rejected('same-command-replayed-twice', lambda: replay.capture(argv), 'no-invented-replayed-command')
            for name, modify in (
                ('actual-argv-changed', lambda a: a['request']['command'].append('--wrong')),
                ('actual-environment-changed', lambda a: a['request']['environment'].update(PATH='wrong')),
                ('expected-exit-weakened', lambda a: a['request'].update(expected_exit=101)),
                ('actual-process-failed', lambda a: a['result'].update(exit_code=1)),
                ('actual-process-timeout', lambda a: a['result'].update(timed_out=True))):
                replay, argv, actual = replay_fixture(); argv = list(argv); replay.env = dict(replay.env)
                modify(actual); rejected(name, lambda: replay.capture(argv))
            replay, argv, actual = replay_fixture()
            rejected('unconsumed-phase-command', replay.finish, 'all-original-phase-commands-consumed')
            replay, argv, actual = replay_fixture(ssh=True)
            positive('original-SSH-readiness-255', lambda: replay.capture(argv, variable=True))
            replay, argv, actual = replay_fixture(ssh=True); actual['request']['command'][-1] = argv[-1] = 'delete-everything'
            rejected('SSH-variable-exit-on-business-command', lambda: replay.capture(argv, variable=True), 'exact-original-variable-SSH-role')
        genuine = r.ref(Path(r.__file__))
        positive('real-on-disk-reference-rehash', lambda: r.exact(genuine))
        altered = dict(genuine, sha256='0' * 64)
        rejected('real-reference-hash-tamper', lambda: r.exact(altered), 'exact-reference-bytes')
    print(json.dumps(dict(schema='elara.large-exec.regression-development-controls.v1',
        status='development_models_passed_not_formal_acceptance', positives=positives,
        necessary_rejections=controls, original_stages=9, original_policy_controls=11,
        original_hardware_controls=1, fresh_compilers=0, fresh_VM_boots=0,
        Windows_network_configuration_changes=0, formal_acceptance=False), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
