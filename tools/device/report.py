"""Reimport all device evidence and reject stale or incomplete receipts."""
from __future__ import annotations
from datetime import datetime
import json
import re
import device_acceptance as a

BASELINE='cdd7af02547a3251aba8de1ec91ded99a5364c2a'


def execute():
    source=a.snapshot()
    names=['policy','windows','kernel-build','baremetal','linux-build','linux','negative','quality']
    names += [f'user-{backend}/{stage}' for backend in ['ata','virtio','legacy'] for stage in ['kernel-build','baremetal','baremetal-sse']]
    stages={n:json.loads((a.OUT/(n+'.json')).read_text(encoding='utf-8')) for n in names}
    for name,stage in stages.items():a.require(stage['source']==source,'stale source: '+name)
    tests=[stages['policy']['result'],*stages['windows']['results'],*stages['windows']['host_regressions'],*stages['linux']['results']]
    a.require(all(t['exit_code']==t['failed']==t['ignored']==0 and t['passed']==len(t['test_names'])>0 for t in tests),'test failures')
    windows=[t for r in stages['windows']['results'] for t in r['test_names']]
    linux=[t for r in stages['linux']['results'] for t in r['test_names']]
    a.require(windows==linux and len(set(windows))==len(windows),'platform test identities differ')
    policy=stages['policy']['result']['test_names']
    a.require(policy==[t for t in windows if t.startswith('device::')],'shared device policies differ')
    builds=[stages['policy']['build'],stages['policy']['no_std'],stages['windows']['build'],stages['windows']['clippy'],stages['kernel-build']['build'],stages['kernel-build']['clippy'],stages['linux-build']['clippy'],stages['quality']['rustfmt'],stages['quality']['diff']]
    a.require(all(b['exit_code']==0 for b in builds),'build/lint failure')
    native=stages['baremetal']
    a.require(native['image_sha256']==stages['kernel-build']['artifact']['sha256'],'native kernel mismatch')
    a.require(len(native['runs'])==2 and {r['backend'] for r in native['runs']}=={'a','v'},'native backends incomplete')
    native_count=0
    for pair in native['runs']:
        for run in [pair['first'],pair['reboot']]:
            verify_native(run)
            a.require('PASS existing_swap_protocol' in run['stdout'],'native swap missing')
            if pair['backend']=='v':a.require(re.search(r'DEVICE_INTX [1-9]\d*',run['stdout']),'real IRQ missing')
            native_count+=1
        a.require('DEVICE_DATA_CREATED' in pair['first']['stdout'] and 'DEVICE_DATA_RETAINED' in pair['reboot']['stdout'],'persistence missing')
    verify_native(native['readonly']);native_count+=1
    a.require('PASS readonly_negotiated_no_write' in native['readonly']['stdout'],'read-only missing')
    a.require(native['readonly_before']==native['readonly_after'],'readonly disk changed')
    a.require([f['mode'] for f in native['faults']]==['t','c','m','n'],'fault matrix missing')
    for fault in native['faults']:
        if fault['mode']!='n':verify_native(fault['result'])
        else:a.require(fault['result']['exit_code']==33 and 'PASS missing_device_no_fallback' in fault['result']['stdout'],'absence missing')
        native_count+=1
    user_count=0; scenarios=None
    completion=['IFUNC_CONSTRUCTOR_RING3_OK','DLOPEN_DLSYM_TLS_REOPEN_RING3_OK','DLCLOSE_FINI_RING3_OK',
        'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK','SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK','PROGRAM_FINI_2\nPROGRAM_FINI_1',
        'pipeline-ok','redirect-ok\nappend-ok','/data/work','nested-ok','stopped=','running=']
    for backend in ['ata','virtio','legacy']:
        build=stages[f'user-{backend}/kernel-build']
        a.require(build['build']['exit_code']==build['clippy']['exit_code']==0,'integrated build failed')
        a.require(build['features']==([] if backend=='legacy' else ['device-virtio' if backend=='virtio' else 'device-model']),'wrong features')
        for name in ['baremetal','baremetal-sse']:
            stage=stages[f'user-{backend}/'+name]
            a.require(stage['image_sha256']==build['artifact']['sha256'] and stage['boot_volume_unchanged'],'integrated artifact mismatch')
            if scenarios is None:scenarios=stage['scenarios']
            a.require(stage['scenarios']==scenarios and len(scenarios)==19,'integrated scenarios differ')
            for run in [stage['result'],stage['reboot']]:
                out=run['stdout']
                a.require(run['exit_code']==33 and 'USER_ACCEPTANCE_OK' in out and not re.search(r'^FAIL ',out,re.M),'integrated boot failed')
                a.require(re.findall(r'^PASS (\S+)',out,re.M)==scenarios,'incomplete integrated matrix')
                a.require(all(m in out for m in completion) and run['uart_controls']==[0,1],'completion/job control missing')
                a.require('CONTEXT_MODE '+('xsave-avx' if name=='baremetal' else 'fxsave-sse') in out,'wrong CPU context mode')
                marker='DEVICE_FRAMEWORK_BOOT virtio='+str(backend=='virtio').lower()+' completion=polled'
                a.require(('DEVICE_FRAMEWORK_BOOT' not in out) if backend=='legacy' else marker in out,'integrated backend differs')
                user_count+=1
            a.require('DATA_CREATED' in stage['result']['stdout'] and 'DATA_RETAINED' in stage['reboot']['stdout'],'integrated durability missing')
    vm=stages['linux']
    a.require(vm['status']=='passed' and vm['base_unchanged'] and vm['vm_exit']==0 and len(vm['boot_ids'])==1,'unclean Linux VM')
    a.require(vm['guest_artifact_sha256']=={n:i['sha256'] for n,i in stages['linux-build']['artifacts'].items()},'guest ELF differs')
    controls=stages['negative']['results']
    a.require(len(controls)==23 and len({r['gate'] for r in controls})==23,'negative matrix incomplete')
    for r in controls:
        a.require(r['assertion'] in r['result']['stdout'],'wrong negative assertion')
        if r['kind']=='policy':a.require(r['build']['exit_code']==0 and r['result']['exit_code']==101 and '0 passed; 1 failed; 0 ignored' in r['result']['stdout'],'invalid policy control')
        else:a.require(r['build']['source']==source and r['build']['build']['exit_code']==r['build']['clippy']['exit_code']==0 and r['result']['exit_code']==35 and 'DEVICE_ACCEPTANCE_OK' not in r['result']['stdout'],'invalid hardware control')
    summary={'device_policy_tests':len(policy),'windows_library_tests':len(windows),'linux_library_tests':len(linux),
        'windows_host_integration_tests':sum(r['passed'] for r in stages['windows']['host_regressions']),
        'device_boots':native_count,'integrated_boots':user_count,'scenarios_per_integrated_boot':len(scenarios),
        'negative_controls':len(controls),'source_files':source['count'],'stages':len(stages)}
    result={'schema':'elara.device-model.acceptance.v1','date':datetime.now().astimezone().isoformat(),'baseline_commit':BASELINE,
        'source':source,'summary':summary,'stages':stages,
        'scope':['Bounded allocation-free PCI registry, resource claims and generation identity',
            'DMA pinned in existing PhysicalMemory with quota/address masks and acknowledged-reset reclamation',
            'Modern VirtIO PCI block split queue, negotiated flush/read-only, real INTx and explicit polled mode',
            'Existing ATA adapter, swap protocol, and shared user-runtime file/I/O paths'],
        'limits':['x86-64 QEMU conventional PCI configuration only, no ECAM/PCI resource rebalance.',
            'Registry 32 devices/64 claims, standalone discovery 64 functions; hardware Stack activates one block device.',
            'Modern VirtIO 1af4:1042 only, one eight-descriptor queue, one 512-byte request at a time, four-page DMA limit.',
            'Standalone INTx uses an exclusively owned PIC, no shared IRQ/MSI/MSI-X execution. Integrated SMP runtime uses explicit polling.',
            'MMIO supervisor UC/NX bootstrap mappings support only the QEMU 3-4 GiB aperture before AP start.',
            'No IOMMU DMA containment, surprise hot-unplug, USB/NVMe/SATA-AHCI, network/GPU drivers, suspend/resume or broad physical-hardware certification.',
            'No generic asynchronous request scheduling; cancellation/timeout quarantine until reset, never early reuse.',
            'Previous exception/ATA-delay receipts remain historical and are not new-source rerun evidence.']}
    target=a.ROOT/('docs/device-model-acceptance-'+datetime.now().strftime('%Y-%m-%d')+'.json')
    if target.exists():
        previous=json.loads(target.read_text(encoding='utf-8'))
        a.require(previous['source']==source and previous['stages']==stages,'different final receipt already exists')
        result=previous
    else:a.save(target,result)
    a.require(json.loads(json.dumps(json.loads(target.read_text(encoding='utf-8')),ensure_ascii=False))==result,'roundtrip differs')
    a.require(a.snapshot()==source,'source changed during report')
    print('DEVICE_REPORT_OK',target,target.stat().st_size,a.digest(target),json.dumps(summary),flush=True)


def verify_native(run):
    a.require(run['exit_code']==33 and 'DEVICE_ACCEPTANCE_OK' in run['stdout'] and not re.search(r'^FAIL ',run['stdout'],re.M),'native failure')
    for marker in ['reset_ack_before_dma_reclaim','reset_reprobe_old_generation_rejected']:
        a.require('PASS '+marker in run['stdout'],'missing lifecycle marker: '+marker)
