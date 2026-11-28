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
        ("active-cr3-proof","virtual_memory.rs","if self.active == Some(id) {","if false {","virtual_tests::oom_selects_victim_but_never_frees_running_or_active_address_space"),
        ("pressure-reclaim-first","virtual_memory.rs","let reclaim = self.reclaim_one();","let reclaim = Reclaim::NotAttempted;","virtual_tests::pressure_fault_reclaims_before_oom_and_preserves_degradation_cost"),
        ("dirty-writeback","virtual_memory.rs","self.backend.store(cookie, index, &data)?;","let _ = (cookie,index,data);","virtual_tests::file_cache_dirty_aliases_writeback_and_private_snapshot_are_coherent"),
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
        ("pte-nx","paging.rs","if p.execute { 0 } else { NX }","if p.execute { 0 } else { 0 }","expected hardware fault did not happen"),
        ("local-tlb-shootdown","paging.rs",'asm!("invlpg [{}]",in(reg)address,options(nostack));','asm!("nop",in("rax")address,options(nostack));',"expected hardware fault did not happen"),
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
        result=capture([QEMU,"-machine","pc","-accel","tcg","-cpu","max","-smp","1","-m","64","-display","none","-serial","stdio","-monitor","none","-no-reboot","-net","none","-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-kernel",binary],expected=35,timeout=60)
        require(marker in result["stdout"] and "FAIL panicked at" in result["stdout"],"hardware negative missed business assertion: "+name)
        require(before==snapshot(),"hardware negative changed production")
        results.append({"kind":"hardware","gate":name,"compiled":True,"build":build,"result":result,"mutation":{"path":"baremetal/"+file,"old":old,"new":new},"image_sha256":digest(binary)})
        save(OUTPUT/"negative.json",{"source":before,"results":results})
    print("MEMORY_NEGATIVE_ACCEPTANCE_OK",len(results),flush=True)
