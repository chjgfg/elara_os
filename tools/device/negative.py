"""Compile isolated gate removals, then require the exact failed assertion."""
from __future__ import annotations
import json
import shutil
import time
import device_acceptance as a


def copy_source(root):
    for name in ['device','memory','task_runtime/policy']:
        shutil.copytree(a.ROOT/'src'/name,root/'src'/name)


def change(root,file,old,new):
    path=root/'src'/file
    source=path.read_text(encoding='utf-8')
    a.require(source.count(old)==1,'ambiguous mutation: '+file+' '+old)
    path.write_text(source.replace(old,new),encoding='utf-8')


def execute():
    source=a.snapshot()
    directory=a.OUT/('negative-'+source['sha256'][:12]+'-'+str(time.time_ns()))
    # Read the production gates before selecting these individual removals.
    # Mutated sources never replace the production files.
    cases=[
        ('registry-identity','device/registry.rs','.and_then(Option::as_ref)\n            .filter(|e| e.id == id)',
            '.and_then(Option::as_ref)\n            .filter(|_e| true)','foreign_registry_and_old_generation_rejected'),
        ('resource-exclusive','device/registry.rs','.any(|c| c.resource.overlaps(resource))',
            '.any(|_c| false)','resource_claims_are_atomic_and_exclusive'),
        ('stop-draining','device/registry.rs','e.info.state = State::Draining;',
            'let _ = e;','stop_pending_or_error_preserves_claims'),
        ('dma-stop-ack','device/dma.rs','if a.published && state != State::Stopped {',
            'if a.published && state != State::Stopped && false {','published_dma_cannot_reclaim_until_reset_ack'),
        ('dma-registry','device/dma.rs','let state = registry.info(a.owner)?.state;',
            'let state = State::Stopped;','unpublished_dma_foreign_registry_is_atomic'),
        ('dma-quota','device/dma.rs','if self.stats().pages + count > self.limit {',
            'if self.stats().pages + count > self.limit && false {','dma_quota_and_mask_roll_back'),
        ('dma-mask','device/dma.rs','|end| end > mask','|end| end > mask && false','dma_quota_and_mask_roll_back'),
        ('queue-head','device/virtqueue.rs','|| head != t.head as u32',
            '|| head != t.head as u32 && false','queue_completion_rejects_wrong_head_without_reuse'),
        ('queue-length','device/virtqueue.rs','|| !valid_length',
            '|| !valid_length && false','queue_length_and_index_are_validated'),
        ('queue-instance','device/virtqueue.rs','if t.namespace != self.namespace {',
            'if t.namespace != self.namespace && false {','queue_foreign_ticket_and_cancelled_completion_keep_ownership'),
        ('queue-deadline','device/virtqueue.rs','if now >= p.deadline {',
            'if now >= p.deadline && false {','queue_timeout_uses_monotonic_deadline'),
        ('queue-cancel','device/virtqueue.rs','self.pending(t)?;\n        self.state = QueueState::NeedsReset;',
            'self.pending(t)?;','queue_foreign_ticket_and_cancelled_completion_keep_ownership'),
        ('queue-reset-stop','device/virtqueue.rs','if registry.info(self.owner)?.state != State::Stopped {',
            'if registry.info(self.owner)?.state != State::Stopped && false {','queue_cancel_requires_stop_before_reset'),
        ('pci-cap-bounds','device/pci.rs','.is_none_or(|end| end > b.bytes)',
            '.is_none_or(|end| end > b.bytes && false)','pci_capabilities_are_bar_bounded'),
        ('pci-notify-multiplier','device/pci.rs','if multiplier != 0 && (!multiplier.is_power_of_two() || multiplier < 2) {',
            'if multiplier != 0 && (!multiplier.is_power_of_two() || multiplier < 2) && false {','pci_notification_multiplier_is_zero_or_even_power_of_two'),
        ('pci-msi-handoff','device/pci.rs','5 => word & !(1 << 16),',
            '5 => word,','pci_firmware_msi_and_msix_are_masked_preserving_other_bits'),
        ('block-stop','device/block.rs','r.running(self.id)?;',
            'let _ = r;','block_stop_denies_new_io'),
        ('block-copyout','device/block.rs','let result = self.backend.transfer(op, sector, &mut staged);',
            'let result = self.backend.transfer(op, sector, &mut staged);\n        if op == Operation::Read { *data = staged; }','block_failure_charged_no_retry_no_partial_copyout'),
        ('block-readonly','device/block.rs','if op != Operation::Read && self.backend.read_only() {',
            'if op != Operation::Read && self.backend.read_only() && false {','block_range_and_readonly_reject_before_charge'),
        ('global-io-budget','task_runtime/policy/bandwidth.rs','global.tokens -= bytes;',
            'global.tokens -= 0;','block_global_budget_is_shared_across_tasks'),
        ('task-io-budget','task_runtime/policy/bandwidth.rs','client.bucket.tokens -= bytes;',
            'client.bucket.tokens -= 0;','block_task_budget_is_shared_across_devices'),
    ]
    results=[]
    for name,file,old,new,test in cases:
        root=directory/name;copy_source(root);change(root,file,old,new)
        binary=root/'tests.exe'
        build=a.capture(['rustc','--edition','2021','-D','warnings','--test',root/'src/device/harness.rs','-o',binary])
        identity='device::tests::'+test
        result=a.capture([binary,identity,'--exact','--nocapture'],expected=101,timeout=60)
        markers={'dma-registry':'foreign registry consumed DMA state',
            'dma-stop-ack':'called '+chr(96)+'Result::unwrap_err()'+chr(96)+' on an '+chr(96)+'Ok'+chr(96)+' value: ()'}
        marker=markers.get(name,'assertion')
        a.require(marker in result['stdout'] and '0 passed; 1 failed; 0 ignored' in result['stdout'],'not the selected assertion: '+name)
        results.append({'kind':'policy','gate':name,'test':identity,'assertion':marker,'mutation':{'path':file,'old':old,'new':new},'build':build,'result':result,'binary_sha256':a.digest(binary)})
        a.require(a.snapshot()==source,'production source changed')
        a.save(a.OUT/'negative.json',{'source':source,'results':results})
    hardware=[
        ('intx-route','device/baremetal/irq.rs','io::out8(0xa1, !(1u8 << (line - 8)));',
            'io::out8(0xa1, 255);','v','assertion failed: hardware::irq::count() > 0'),
        ('hardware-completion-length','device/virtqueue.rs','length == expected',
            'length >= expected','m','device fault must retain quarantined ownership: Protocol'),
    ]
    for name,file,old,new,mode,marker in hardware:
        root=directory/name;copy_source(root);change(root,file,old,new)
        binary=a.kernel(candidate=root)
        disk=root/'fault.raw'
        with disk.open('wb') as stream:stream.truncate(16*1024*1024)
        result=a.vm(binary,disk,mode,expected=35)
        a.require(marker in result['stdout'] and 'DEVICE_ACCEPTANCE_OK' not in result['stdout'],'wrong hardware failure: '+name)
        results.append({'kind':'hardware','gate':name,'assertion':marker,'mutation':{'path':file,'old':old,'new':new},'build':json.loads((root/'build/kernel-build.json').read_text(encoding='utf-8')),'result':result,'binary_sha256':a.digest(binary)})
        a.require(a.snapshot()==source,'production source changed')
        a.save(a.OUT/'negative.json',{'source':source,'results':results})
    print('DEVICE_NEGATIVE_ACCEPTANCE_OK',len(results),flush=True)
