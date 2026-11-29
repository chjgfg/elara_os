"""Necessary-gate controls: compiled mutations in target/, production untouched."""
from __future__ import annotations
import os
from pathlib import Path
import shutil
import subprocess
import time
from acceptance import ROOT,OUTPUT,KERNEL,QEMU,ZIG,snapshot,save,capture,require,digest

def copy_source(candidate):
    shutil.copytree(ROOT/"src/memory",candidate/"src/memory")
    shutil.copytree(ROOT/"src/task_runtime/policy",candidate/"src/task_runtime/policy")

def mutate(candidate,file,old,new):
    path=candidate/"src/memory"/file
    original=path.read_text(encoding="utf-8")
    require(original.count(old)==1,"ambiguous/missing gate: "+file+" "+old)
    path.write_text(original.replace(old,new),encoding="utf-8")

def execute():
    before=snapshot()
    directory=OUTPUT/"negative"/(before["sha256"][:12]+"-"+str(time.time_ns()))
    cases=[
        ("reserved-map","physical.rs","entry.usable = covered && !excluded;","entry.usable = covered;","tests::firmware_holes_partial_pages_and_explicit_reservations_override_usable"),
        ("pool-instance","physical.rs","pool != self.id || !e.usable","!e.usable","tests::foreign_pool_tokens_are_rejected_without_destroying_ownership"),
        ("page-generation","physical.rs","e.generation != generation || e.refs == 0","e.refs == 0","physical::invariant_tests::stale_generation_cannot_release_reallocated_frame"),
        ("logical-quota","virtual_memory.rs",".is_none_or(|n| n > s.limit.pages)",".is_none_or(|_n| false)","virtual_tests::demand_zero_quota_guard_and_permissions_are_effective"),
        ("zero-before-map","virtual_memory.rs","self.backend.write(self.pool.address(&page)?, &data);\n        Ok(page)","Ok(page)","virtual_tests::demand_zero_quota_guard_and_permissions_are_effective"),
        ("cow-copy","virtual_memory.rs","if self.pool.references(old)? > 1 {","if false {","virtual_tests::fork_cow_changes_hardware_permissions_and_copies_actual_bytes"),
        ("shared-cache-key","virtual_memory.rs","if let Some(c) = self.cache_at(object, index) {","if let Some(c) = self.cache_at(object, index).filter(|_|false) {","virtual_tests::shared_aliases_really_share_and_last_object_owner_preserves_bytes"),
        ("pinned-reclaim","virtual_memory.rs","if self.pool.is_pinned(page) == Ok(true) {","if false {","virtual_tests::pinned_and_incompressible_pages_are_explicitly_unreclaimable"),
        ("compressed-release","virtual_memory.rs",'self.pool.release(page).expect("compressed owner");','let _ = page;',"virtual_tests::compression_releases_frame_invalidates_mapping_and_restores_bytes"),
        ("active-cr3-proof","virtual_memory.rs","if self.active == Some(id) || self.backend.is_active(id) {","if self.backend.is_active(id) {","virtual_tests::oom_selects_victim_but_never_frees_running_or_active_address_space"),
        ("pressure-reclaim-first","virtual_memory.rs","let reclaim = match self.reclaim_one() {","let reclaim = match Reclaim::NotAttempted {","virtual_tests::pressure_fault_reclaims_before_oom_and_preserves_degradation_cost"),
        ("dirty-writeback","virtual_memory.rs","self.backend.store(cookie, index, &data)?;","let _ = (cookie,index,data);","virtual_tests::file_cache_dirty_aliases_writeback_and_private_snapshot_are_coherent"),
        ("remote-active-cr3","virtual_memory.rs"," || self.backend.is_active(id)","","virtual_tests::advanced_tests::pinned_migration_and_remote_cpu_active_destroy_are_refused"),
        ("numa-drain-admission","physical.rs","&& e.draining == 0\n                                && e.refs == 0","&& e.refs == 0","virtual_tests::advanced_tests::draining_pages_stop_allocation_and_pins_block_offline_without_losing_progress"),
        ("numa-migration-copy","extensions.rs","self.backend.write(target, &data);","let _ = target;","virtual_tests::advanced_tests::numa_migration_moves_all_shared_aliases_and_drains_the_original_node"),
        ("swap-data-checksum","swap.rs","if checksum(&staged) != page.checksum {","if false {","virtual_tests::advanced_tests::corrupted_swap_cannot_publish_data_or_consume_the_original_slot"),
        ("swap-instance","swap.rs","p.store != self.id","false","virtual_tests::advanced_tests::swap_device_bounds_and_foreign_tokens_fail_before_io"),
        ("swap-generation","swap.rs","!= Some(&Slot::Live {\n                    generation: p.generation,","!= Some(&Slot::Live {\n                    generation: match self.slots[p.slot] {Slot::Live{generation,..}=>generation,_=>0},","swap::invariant_tests::stale_slot_generation_and_sequence_exhaustion_cannot_publish_or_release"),
        ("swap-commit-barrier","swap.rs","self.write(sector, &header)?;\n            self.sync()","self.write(sector, &header)","swap::invariant_tests::every_swap_write_or_flush_failure_quarantines_without_committing"),
        ("swap-failure-cost","virtual_memory.rs","cost.swap_written_bytes += failure.io.written_bytes;","cost.swap_written_bytes += 0;","virtual_tests::advanced_tests::pressure_failure_reports_attempted_swap_io_without_releasing_ram"),
        ("firmware-outside-window","physical.rs","|| self\n                .excluded","|| [None::<Span>; 128]","virtual_tests::advanced_tests::hotplug_metadata_holes_and_reservations_outside_tracking_window_are_preserved"),
        ("offline-topology-authority","physical.rs","e.refs != 0 || e.pins != 0 || e.draining != 0","e.refs != 0 || e.pins != 0","virtual_tests::advanced_tests::topology_reconfiguration_preserves_draining_and_offline_authority"),
        ("unsupported-swap-cost","extensions.rs","if io == super::super::SwapIo::default()","if { let _ = io; true }","virtual_tests::advanced_tests::unsupported_device_flush_preserves_attempted_cost_and_resident_source"),
    ]
    results=[]
    for name,file,old,new,identity in cases:
        candidate=directory/name
        copy_source(candidate)
        mutate(candidate,file,old,new)
        binary=candidate/"tests.exe"
        build=capture(["rustc","--edition","2021","--test",candidate/"src/memory/harness.rs","-o",binary])
        result=capture([binary,"memory::"+identity,"--exact","--nocapture"],expected=101,timeout=60)
        require("0 passed; 1 failed; 0 ignored" in result["stdout"] and "panicked at" in result["stdout"],"negative missed its business assertion: "+name)
        require(before==snapshot(),"negative changed production")
        results.append({"kind":"policy","gate":name,"test":"memory::"+identity,"compiled":True,"build":build,"result":result,"mutation":{"path":file,"old":old,"new":new},"binary_sha256":digest(binary)})
        save(OUTPUT/"negative.json",{"source":before,"results":results})
    hardware=[
        ("cr0-write-protect","boot.S","or eax, 0x80010001","or eax, 0x80000001","COW write did not raise a protection fault"),
        ("pte-nx","paging.rs","physical | 5 | if p.write { 2 } else { 0 } | if p.execute { 0 } else { NX }","physical | 5 | if p.write { 2 } else { 0 }","expected hardware fault did not happen"),
        ("remote-tlb-ack-without-flush","smp.rs","if root() == TARGET_ROOT.load(Ordering::Relaxed) {","if false {","left: 4660"),
    ]
    for name,file,old,new,marker in hardware:
        candidate=directory/name
        copy_source(candidate)
        mutate(candidate,"baremetal/"+file,old,new)
        kernel=candidate/"src/memory/baremetal"
        env=os.environ.copy()
        env["CARGO_INCREMENTAL"]="0"
        env["RUSTFLAGS"]="-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T"+(kernel/"link.ld").as_posix()
        build=capture(["cargo","build","--offline","--locked","--manifest-path",kernel/"Cargo.toml","--target","x86_64-unknown-none","--target-dir",directory/"build","--release"],env=env)
        binary=candidate/"kernel.bin"
        capture([ZIG,"objcopy","-O","binary",directory/"build/x86_64-unknown-none/release/elara-memory-kernel",binary])
        from extended import execute as run_hardware
        result=run_hardware(candidate=binary,failure=marker)
        require(before==snapshot(),"hardware negative changed production")
        results.append({"kind":"hardware","gate":name,"compiled":True,"build":build,"result":result,"mutation":{"path":"baremetal/"+file,"old":old,"new":new},"image_sha256":digest(binary)})
        save(OUTPUT/"negative.json",{"source":before,"results":results})
    print("MEMORY_NEGATIVE_ACCEPTANCE_OK",len(results),flush=True)
