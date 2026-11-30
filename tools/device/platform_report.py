"""Reimport platform evidence and reject incomplete or stale source receipts."""
from __future__ import annotations
from datetime import datetime, timezone
import json
import re


def run(a):
    source = a.device.snapshot()
    names = ['quality','policy','user-policy','windows','linux-build','linux',
             'kernel-build','baremetal','platform-build','platform-vm','peripherals','spi','negative','network']
    backends = ['user-async','user-msix','user-vtd','user-ata','user-virtio','user-legacy']
    names += [b+'/'+p for b in backends for p in ['kernel-build','baremetal','baremetal-sse']]
    stages = {n:json.loads((a.OUT/(n+'.json')).read_text(encoding='utf-8')) for n in names}
    for name, stage in stages.items(): a.require(stage['source'] == source, 'stale source '+name)
    tests = [stages['policy']['result'],stages['user-policy']['result'],
             *stages['windows']['results'],*stages['windows']['host_regressions'],*stages['linux']['results']]
    for t in tests:
        a.require(t['exit_code'] == t['failed'] == t['ignored'] == 0 and t['passed'] == len(t['test_names']) > 0, 'bad test receipt')
    windows = [t for group in stages['windows']['results'] for t in group['test_names']]
    linux = [t for group in stages['linux']['results'] for t in group['test_names']]
    a.require(windows == linux and len(set(windows)) == len(windows), 'cross-platform test identities differ')
    a.require(stages['policy']['result']['test_names'] == [t for t in windows if t.startswith('device::')], 'device policies differ')
    user = stages['user-policy']['result']['test_names']
    a.require(set(user) <= set(windows), 'shared user policies differ')
    a.require(stages['linux']['status'] == 'passed' and stages['linux']['base_unchanged']
              and stages['linux']['vm_exit'] == 0 and len(stages['linux']['boot_ids']) == 1, 'unclean Linux VM')
    a.require(stages['linux']['guest_artifact_sha256'] == {n:i['sha256'] for n,i in stages['linux-build']['artifacts'].items()}, 'guest ELF attestation differs')
    builds = [stages['quality']['rustfmt'],stages['quality']['diff'],stages['windows']['build'],
              stages['windows']['clippy'],stages['linux-build']['clippy'],stages['platform-build']['build'],
              stages['platform-build']['lint'],stages['spi']['build'],stages['spi']['lint']]
    for name in ['policy','user-policy']: builds += [stages[name]['build'],stages[name]['no_std']]
    a.require(all(b['exit_code'] == 0 for b in builds), 'build or quality failure')
    platform = stages['platform-vm']['runs']
    expected = set('hxeiszpbdfQANKE') | {m+'-reboot' for m in ['s','z','Q','A','N']}
    a.require({r['mode'] for r in platform} == expected and len(platform) == len(expected), 'platform modes incomplete')
    for run in platform:
        a.require(run['result']['exit_code'] == 33 and 'PASS ' in run['result']['stdout']
                  and 'FAIL ' not in run['result']['stdout'], 'platform boot failed')
    peripheral = stages['peripherals']['results']
    a.require({r['mode'] for r in peripheral} == set('ugjvy') and len(peripheral) == 5, 'peripheral modes incomplete')
    for run in peripheral: a.require(run['exit_code'] == 33 and 'FAIL ' not in run['stdout'], 'peripheral boot failed')
    for mode, command in [('u','send-key'),('j','device_add'),('v','block_resize'),('y','system_wakeup'),('g','screendump')]:
        run = next(r for r in peripheral if r['mode'] == mode)
        a.require(any(c['execute'] == command for c in run['qmp']), 'missing physical QMP action '+mode)
    spi = stages['spi']
    a.require(spi['result']['exit_code'] == 0 and spi['missing_slave']['exit_code'] == 1
              and 'SPI external JEDEC identity' in spi['missing_slave']['stdout'], 'SPI external slave control missing')
    integrated = 0
    features = {'user-async':['device-async'],'user-msix':['device-msix'],'user-vtd':['device-vtd'],
                'user-ata':['device-model'],'user-virtio':['device-virtio'],'user-legacy':[]}
    completion = ['IFUNC_CONSTRUCTOR_RING3_OK','DLOPEN_DLSYM_TLS_REOPEN_RING3_OK',
                  'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK','SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK',
                  'pipeline-ok','redirect-ok','nested-ok','stopped=','running=']
    for backend in backends:
        build = stages[backend+'/kernel-build']
        a.require(build['features'] == features[backend] and build['build']['exit_code'] == build['clippy']['exit_code'] == 0, 'wrong integrated build '+backend)
        asynchronous = backend in ['user-async','user-msix','user-vtd']
        for variant in ['baremetal','baremetal-sse']:
            stage = stages[backend+'/'+variant]
            a.require(stage['image_sha256'] == build['artifact']['sha256'] and stage['boot_volume_unchanged'], 'integrated image differs')
            a.require(len(stage['scenarios']) == (20 if asynchronous else 19), 'integrated scenarios missing')
            for result in [stage['result'],stage['reboot']]:
                out = result['stdout']
                a.require(result['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in out and 'FAIL ' not in out, 'Ring3 failed')
                a.require(re.findall(r'^PASS (\S+)',out,re.M) == stage['scenarios'], 'incomplete Ring3 scenarios')
                a.require(all(m in out for m in completion) and result['uart_controls'] == [0,1], 'Ring3 interaction incomplete')
                a.require('CONTEXT_MODE '+('xsave-avx' if variant == 'baremetal' else 'fxsave-sse') in out, 'CPU context mismatch')
                if asynchronous:
                    a.require('DEVICE_ASYNC_SUBMITTED 2' in out and 'DEVICE_ASYNC_COMPLETED 2 irq=' in out, 'asynchronous hardware evidence missing')
                if backend == 'user-vtd': a.require('DEVICE_DMA_PROTECTION Vtd' in out, 'Ring3 translation missing')
                integrated += 1
            a.require('DATA_CREATED' in stage['result']['stdout'] and 'DATA_RETAINED' in stage['reboot']['stdout'], 'Ring3 durability failed')
    negative = stages['negative']['results']
    a.require(len(negative) == len({r['gate'] for r in negative}) == 19, 'negative matrix missing')
    for r in negative:
        if r['kind'] == 'host-diagnostic':
            positive = r['positive']
            a.require(positive['build']['exit_code'] == positive['result']['exit_code'] == r['build']['exit_code'] == 0
                      and 'SHELL_DIAGNOSTIC_ATOMIC_OK 35' in positive['result']['stdout']
                      and r['result']['exit_code'] == 1 and r['assertion'] in r['result']['stdout'], 'invalid diagnostic boundary control')
            continue
        if r['kind'] == 'user-hardware':
            positive = r['positive']
            a.require(positive['receipt']['source'] == source
                      and positive['build']['kernel_sha256'] == positive['receipt']['image_sha256']
                      and positive['receipt']['boot_volume_unchanged'], 'invalid stopped syscall positive image')
            for build in [r['build'], positive['build']]:
                a.require(build['build']['exit_code'] == build['clippy']['exit_code'] == 0, 'stopped syscall probe failed to compile')
            for result in [positive['receipt']['result'], positive['receipt']['reboot']]:
                a.require(result['exit_code'] == 33 and 'DEFERRED_SYSCALL_REPLAYED' in result['stdout']
                          and 'USER_ACCEPTANCE_OK' in result['stdout'], 'stopped syscall positive failed')
            a.require(r['result']['exit_code'] == 35 and r['assertion'] in r['result']['stdout']
                      and 'DEFERRED_SYSCALL_REPLAYED' not in r['result']['stdout'], 'stopped syscall negative failed')
            continue
        if r['kind'] == 'network-hardware':
            a.require(r['build']['build']['exit'] == r['build']['clippy']['exit'] == 0 and r['result']['exit'] == 35
                      and r['assertion'] in r['result']['output'], 'invalid network IRQ counterexample')
            continue
        a.require(' '.join(r['assertion'].split()) in ' '.join(r['result']['stdout'].split()), 'negative assertion mismatch')
        if r['kind'] == 'policy':
            a.require(r['build']['exit_code'] == 0 and r['result']['exit_code'] == 101
                      and '0 passed; 1 failed; 0 ignored' in r['result']['stdout'], 'invalid policy counterexample')
        else:
            a.require(r['build']['source'] == source and r['build']['build']['exit_code'] == r['build']['clippy']['exit_code'] == 0
                      and r['result']['exit_code'] == 35, 'invalid hardware counterexample')
    native = stages['baremetal']
    a.require(native['image_sha256'] == stages['kernel-build']['artifact']['sha256'], 'native binary differs')
    native_runs = [r for pair in native['runs'] for r in [pair['first'],pair['reboot']]]
    native_runs += [native['readonly'],*[f['result'] for f in native['faults']]]
    a.require(len(native_runs) == 9 and native['readonly_before'] == native['readonly_after'], 'native matrix incomplete')
    for r in native_runs: a.require(r['exit_code'] == 33 and 'FAIL ' not in r['stdout'], 'native regression failed')
    network = stages['network']
    a.require(network['build']['build']['exit'] == network['build']['clippy']['exit'] == 0
              and len(network['runs']) == 10 and all(r['exit'] == 33 for r in network['runs']), 'merged network regression incomplete')
    summary = dict(stages=len(stages), source_files=source['count'], device_policy_tests=stages['policy']['result']['passed'],
                   user_policy_tests=stages['user-policy']['result']['passed'], windows_library_tests=len(windows),
                   linux_library_tests=len(linux), windows_host_integration_tests=sum(t['passed'] for t in stages['windows']['host_regressions']),
                   platform_boots=len(platform), peripheral_boots=len(peripheral), native_regression_boots=len(native_runs),
                   integrated_boots=integrated, network_boots=len(network['runs']), negative_controls=len(negative),
                   forced_syscall_resume_boots=2, spi_missing_slave_controls=1)
    report = dict(schema='elara-device-platform-v1', baseline='2aa6a84d512770eb1c3db6fd3284afcf86d7e8e0', generated_utc=datetime.now(timezone.utc).isoformat(),
                  status='passed', source=source, summary=summary, stages=stages,
                  scope='Bounded x86-64/QEMU implementation of items 1-7, plus MPS3 AN536 PL022 probe; see docs/device-model.md for capacities and exclusions')
    target = a.ROOT/'docs/device-platform-acceptance-2026-11-30.json'
    a.save(target,report)
    a.require(json.loads(target.read_text(encoding='utf-8')) == report and a.device.snapshot() == source, 'report roundtrip or source changed')
    print('DEVICE_PLATFORM_REPORT_OK',json.dumps(summary,ensure_ascii=False),a.device.digest(target),flush=True)
