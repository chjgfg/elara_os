"""Compile target-only gate removals and require exact failed assertions."""
from __future__ import annotations
import json
import shutil
import time


def run(a):
    source = a.device.snapshot()
    directory = a.OUT/('negative-'+source['sha256'][:12]+'-'+str(time.time_ns()))
    results = []
    diagnostics = a.module('device_platform_diagnostics', a.ROOT/'tools/device/platform_diagnostics.py')
    results.append(diagnostics.run(a, directory))
    resume = a.module('device_platform_resume', a.ROOT/'tools/device/platform_resume.py')
    results.append(resume.run(a, directory))
    a.save(a.OUT/'negative.json', dict(source=source, results=results))

    def prepare(name, path, old, new, scope=None):
        root = directory/name
        for folder in ['device', 'memory', 'task_runtime/policy', 'user_runtime', 'network']:
            shutil.copytree(a.ROOT/'src'/folder, root/'src'/folder)
        file = root/'src'/path
        content = file.read_text(encoding='utf-8')
        begin = content.index(scope) if scope else 0
        before, selected = content[:begin], content[begin:]
        a.require(selected.count(old) == 1 if scope is None else selected.count(old) >= 1, 'ambiguous gate '+name)
        file.write_text(before+selected.replace(old, new, 1), encoding='utf-8')
        return root, dict(path=path, old=old, new=new, scope=scope, mutated_sha256=a.device.digest(file))

    owner = 'if driver.owner().is_some_and(|owner| owner != id) {'
    cases = [
        ('acpi-checksum','device/firmware.rs',
         'if table.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {',
         'if table.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 && false {',
         'acpi_checksum_only_corruption_cannot_be_accepted_as_valid_firmware','checksum-only firmware corruption accepted',None),
        ('dmar-explicit','device/firmware.rs','matched.or(fallback)','fallback.or(matched)',
         'dmar_multihop_explicit_scope_overrides_fallback_and_checks_bridges','assertion',None),
        ('requester-alias','device/pci.rs','if !core::matches!(pcie, Some(4..=6)) {',
         'if !core::matches!(pcie, Some(4..=6)) && false {',
         'pci_conventional_or_conversion_bridge_cannot_claim_independent_dma_domain','assertion',None),
        ('stop-owner','device/registry.rs','if control.owner().is_some_and(|owner| owner != id) {',
         'if control.owner().is_some_and(|owner| owner != id) && false {',
         'owner_bound_stop_proof_cannot_stop_a_different_device_or_generation','foreign proof invoked',None),
        ('resume-owner','device/registry.rs',owner,owner[:-1]+' && false {',
         'power_proof_owner_is_checked_before_resume_and_already_suspended_fast_path','foreign resume proof accepted','pub fn resume('),
        ('suspend-owner','device/registry.rs',owner,owner[:-1]+' && false {',
         'power_proof_owner_is_checked_before_resume_and_already_suspended_fast_path','foreign suspended proof accepted','pub fn suspend('),
        ('fdt-span','device/devicetree.rs','address >= child && end <= limit',
         'address >= child && address < limit && end != 0',
         'fdt_ranges_translate_full_spans_and_reject_aliases_overflow_and_gaps','assertion',None),
        ('fdt-alias','device/devicetree.rs','if result.is_some() {','if result.is_some() && false {',
         'fdt_ranges_translate_full_spans_and_reject_aliases_overflow_and_gaps','assertion',None),
        ('spi-clock-limit','device/spi.rs','if input_hz as u64 > maximum_hz as u64 * denominator as u64 {',
         'if input_hz as u64 > maximum_hz as u64 * denominator as u64 && false {',
         'spi_clock_admission_never_exceeds_limit_and_modes_are_exact','on an',None),
        ('msix-overlap','device/interrupt.rs','if table.bar == pending.bar','if false && table.bar == pending.bar',
         'msix_table_and_pending_bits_are_bounded_and_disjoint','assertion',None),
        ('bar-readback','device/power.rs','if c.read32(f.address, 16 + i as u16 * 4)? != bar {',
         'if c.read32(f.address, 16 + i as u16 * 4)? != bar && false {',
         'resume_restores_all_bars_before_decode_and_never_enables_master','assertion',None),
        ('async-capability','user_runtime/async_io.rs','let deliver = waiting && authorized && !d.cancelled;',
         'let deliver = waiting && (authorized || true) && !d.cancelled;',
         'capability_revocation_discards_completion_and_wakes_with_bad_handle','assertion',None),
        ('async-completion-span','user_runtime/async_io.rs','if done > d.count {','if done > d.count && false {',
         'write_is_copied_at_submission_and_oversized_completion_is_rejected','assertion',None),
        ('async-ticket-source','user_runtime/async_io.rs','ticket.source == self.source &&',
         '(ticket.source == self.source || true) &&',
         'device_ticket_namespaces_and_sequences_never_alias','assertion failed: !b.owns(t)',None),
    ]
    for name,path,old,new,test,marker,scope in cases:
        root,mutation = prepare(name,path,old,new,scope)
        module = 'user_runtime' if path.startswith('user_runtime/') else 'device'
        test_module = 'tests::async_io_tests' if module == 'user_runtime' else 'platform_tests'
        binary = root/'tests.exe'
        build = a.capture(['rustc','--edition','2021','-D','warnings','--test',root/'src'/module/'harness.rs','-o',binary])
        identity = module+'::'+test_module+'::'+test
        result = a.capture([binary,identity,'--exact','--nocapture'],expected=101,timeout=60)
        a.require(marker in result['stdout'] and '0 passed; 1 failed; 0 ignored' in result['stdout'],'wrong failed assertion '+name)
        results.append(dict(kind='policy',gate=name,mutation=mutation,test=identity,assertion=marker,
                            build=build,result=result,binary_sha256=a.device.digest(binary)))
        a.require(source == a.device.snapshot(),'production source changed')
        a.save(a.OUT/'negative.json',dict(source=source,results=results))

    hardware = [
        ('vtd-translation-enable',
         'io::write32(self.base + 24, 1 << 31);\n        wait(|| io::read32(self.base + 28) & (1 << 31) != 0)',
         'io::write32(self.base + 24, 0);\n        wait(|| io::read32(self.base + 28) & (1 << 31) == 0)',
         'i','assertion failed: iommu.fault_pending()'),
        ('vtd-revoke-cache-invalidation','fn invalidate(&self) -> Result<(), Error> {',
         'fn invalidate(&self) -> Result<(), Error> {\n        if self.enabled { return Ok(()); }',
         'd','left: 49\n right: 165'),
    ]
    for name,old,new,mode,marker in hardware:
        root,mutation = prepare(name,'device/baremetal/iommu.rs',old,new)
        binary = a.device.kernel(candidate=root)
        args = [a.device.base.QEMU,'-machine','q35','-accel','tcg','-cpu','max','-m','64M',
                '-display','none','-serial','stdio','-monitor','none','-no-reboot','-net','none',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',binary,'-append','device='+mode,
                '-device','intel-iommu,intremap=off,caching-mode=on','-device','edu']
        if mode == 'd': args += ['-device','edu']
        result = a.capture(args,expected=35,timeout=60)
        a.require(' '.join(marker.split()) in ' '.join(result['stdout'].split()),'wrong hardware assertion '+name)
        results.append(dict(kind='hardware',gate=name,mutation=mutation,assertion=marker,result=result,
                            build=json.loads((root/'build/kernel-build.json').read_text(encoding='utf-8')),
                            binary_sha256=a.device.digest(binary)))
        a.require(source == a.device.snapshot(),'production source changed')
        a.save(a.OUT/'negative.json',dict(source=source,results=results))
    root, mutation = prepare('network-source-dispatch','device/baremetal/irq.rs',
                             'if status & 1 != 0 {',
                             'if status & 1 != 0 && !core::ptr::eq(r, &ROUTES[1]) {')
    n = a.module('nic_acceptance', a.ROOT/'tools/network/nic_acceptance.py')
    n.OUT = root/'build-network'
    binary, build = n.kernel(a.device.base.ZIG, root, n.OUT)
    result = n.vm(a.device.base.QEMU,binary,'irq',expected=35)
    a.require('NIC_RX_EVENT_DEADLINE' in result['output'] and 'FAIL ' in result['output'], 'wrong network IRQ counterexample')
    results.append(dict(kind='network-hardware',gate='network-source-dispatch',mutation=mutation,
                        assertion='NIC_RX_EVENT_DEADLINE',build=build,result=result,binary_sha256=a.device.digest(binary)))
    a.require(source == a.device.snapshot(),'production source changed')
    a.save(a.OUT/'negative.json',dict(source=source,results=results))
    print('DEVICE_PLATFORM_NEGATIVE_OK',len(results),flush=True)
