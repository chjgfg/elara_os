"""Compile gate removals in target/ and require the named business assertion."""
from __future__ import annotations
import shutil
import time
import json
import acceptance as a

def copy_source(path):
    for name in ["user_runtime","memory","task_runtime/policy"]:
        shutil.copytree(a.ROOT/"src"/name,path/"src"/name)

def change(root,file,old,new):
    path=root/"src"/file
    text=path.read_text(encoding="utf-8")
    a.require(text.count(old)==1,"ambiguous gate: "+file+" "+old)
    path.write_text(text.replace(old,new),encoding="utf-8")

def execute():
    before=a.snapshot()
    directory=a.OUTPUT/"negative"/(before["sha256"][:12]+"-"+str(time.time_ns()))
    cases=[
        ("elf-wx","user_runtime/elf.rs"," || flags & 3 == 3","","elf_wx_and_alignment_are_real_gates"),
        ("elf-image-window","user_runtime/elf.rs","if start < USER_BASE || end_page > IMAGE_END {","if false {","elf_file_memory_range_and_reserved_window_are_checked"),
        ("elf-file-backed-entry","user_runtime/elf.rs","image.entry < s.address + s.bytes as u64","image.entry < s.address + s.memory_bytes","elf_entry_must_be_file_backed_executable"),
        ("elf-overlap","user_runtime/elf.rs",".any(|s| start < s.start + s.pages as u64 * PAGE_SIZE && s.start < end_page)",".any(|_s| false)","elf_page_overlap_cannot_merge_permissions"),
        ("stack-nul","user_runtime/elf.rs","if s.contains(&0) {","if false {","stack_argv_env_auxv_align_and_limits"),
        ("loader-rx-seal","user_runtime/linker.rs","memory.protect(space, s.start, s.permissions)?;","","loader_copies_zeroes_bss_and_seals_rx"),
        ("loader-rollback","user_runtime/process.rs",'self.memory\n                .destroy(self.scheduler.stopped(task).expect("not dispatched"))\n                .expect("loader owns inactive unpinned space");',"","failed_loader_rolls_back_task_space_pages_and_quota"),
        ("process-identity","user_runtime/process.rs",".find(|p| p.pid == pid)",".find(|_p| true)","same_virtual_address_has_independent_bytes_and_task_identity"),
        ("wait-parent","user_runtime/process.rs","if child.parent != Some(parent) {","if false {","wait_parent_only_blocks_wakes_and_reaps_once"),
        ("handle-rights","user_runtime/syscall.rs","if if input { !h.read } else { !h.write } {","if false {","capabilities_reject_foreign_closed_and_wrong_rights"),
        ("global-io-budget","task_runtime/policy/bandwidth.rs","global.tokens -= bytes;","global.tokens -= 0;","global_io_budget_cannot_be_bypassed_by_spawning_another_process"),
        ("client-io-budget","task_runtime/policy/bandwidth.rs","client.bucket.tokens -= bytes;","client.bucket.tokens -= 0;","shared_io_budget_charges_partial_failures_and_blocks_without_side_effects"),
        ("service-identity","user_runtime/program.rs","if self.service.is_some_and(|prior| prior != key) {","if false {","service_tests::foreign_service_cannot_receive_io_or_retired_resource_references"),
        ("exec-remote-active","memory/virtual_memory.rs","|| self.backend.is_active(target)","|| false","service_tests::exec_exchange_rejects_remote_active_space_before_mutating_either_owner"),
        ("stopped-all-cpus","task_runtime/policy/preempt.rs","self.current.contains(&Some(key))","false","service_tests::multicore_stopped_proof_requires_every_cpu_to_detach"),
        ("tls-mapping","user_runtime/process.rs",".check_access(p.space, address, 8, Access::Read)",".check_access(p.space, super::STACK_BASE, 8, Access::Read)","link_tests::set_tls_validates_mapping_and_fork_keeps_an_independent_pointer"),
        ("relocation-write-target","user_runtime/linker.rs","if !image.contains(target, width, true) {","if false {","link_tests::relocation_targets_types_overflow_and_tls_capacity_fail_before_publication"),
        ("strong-symbol-scope","user_runtime/linker.rs","if s.binding == 1 {","if s.binding == 2 {","link_tests::weak_and_protected_symbols_obey_scope_instead_of_accidental_dependency_order"),
        ("protected-symbol-export","user_runtime/linker.rs","(s.visibility == 0 || s.visibility == 3)","s.visibility == 0","link_tests::protected_symbols_export_but_hidden_and_internal_definitions_stay_local"),
        ("tls-module-offset","user_runtime/linker.rs","p.tls_offsets[i] = -(used as i64);","p.tls_offsets[i] = 0;","link_tests::eager_link_resolves_transitive_symbols_seals_relro_and_installs_private_tls"),
        ("archive-checksum","user_runtime/archive.rs","if octal(&header[148..156])? != sum {","if false {","archive_tests::boot_archive_bounds_checksum_paths_types_extent_duplicates_and_numeric_terminators_are_checked"),
        ("oom-victim-stop","user_runtime/process.rs","self.exit(victim.pid, Exit::Stopped(StopReason::OutOfMemory))?;","","service_tests::oom_stops_remote_victim_without_freeing_selected_or_unacknowledged_cr3_and_retries_after_detach"),
        ("interrupt-parent-scope","user_runtime/blocking.rs","(target != caller && process.parent != Some(source.pid))","false","blocking_tests::cancellation_is_parent_scoped_and_restart_revalidates_handle"),
        ("partial-no-replay","user_runtime/blocking.rs","completed: 0,\n                external: 0,","completed: _,\n                external: _,","blocking_tests::partial_write_is_never_restarted_or_replayed"),
        ("restart-revalidate","user_runtime/blocking.rs","Some(pending) => r.restart_pending(pid, pending, io)","Some(_pending) => SysResult::Return(0)","blocking_tests::cancellation_is_parent_scoped_and_restart_revalidates_handle"),
        ("cow-read-pin","memory/virtual_memory.rs","self.pin_inner(id, address, access == Access::Read)","self.pin_inner(id, address, false)","blocking_tests::read_pin_cannot_be_upgraded_through_cow_or_forked_until_unpinned"),
        ("cow-pin-write-lock","memory/virtual_memory.rs",'if self.mappings[at]\n                    .as_ref()\n                    .expect("mapping")\n                    .locked\n                    .is_some()\n                {',"if false {","blocking_tests::cow_read_pin_rejects_write_even_after_other_owner_exits"),
        ("journal-payload-checksum","user_runtime/journal.rs","&& word(&header, 16) == checksum","&& true","journal_tests::corrupted_newest_snapshot_returns_typed_previous_recovery_and_no_valid_bank_fails_closed"),
        ("journal-io-amplification","user_runtime/archive.rs","super::journal::COMMIT_BYTES\n        } else if input", "bytes as u64\n        } else if input","journal_tests::writable_volume_capabilities_and_physical_amplification_use_existing_runtime_budget"),
    ]
    # Reorder one real read across the existing admission gate: valid permits
    # remain valid, so the assertion measures pre-admission side effects.
    text=(a.ROOT/"src/user_runtime/program.rs").read_text(encoding="utf-8")
    loaded="        let loaded = files.executable_set(parent, path, EXEC_SET_BYTES);\n"
    start=text.index("        let permit = match self.io.admit(p.task, EXEC_SET_BYTES as u64, self.now())")
    end=text.index(loaded,start)+len(loaded)
    gate=text[start:end]
    cases.append(("spawn-preload-budget","user_runtime/program.rs",gate,loaded+gate.replace(loaded,""),"service_tests::executable_authorization_and_budget_precede_load_and_preserve_parent"))
    # These are custom assert! messages from the named tests, not arbitrary
    # panics. In particular, a service fixture's unexpected unwrap never counts.
    custom_assertions={"relocation-write-target":"mode 0","archive-checksum":"archive mutation 0"}
    results=[]
    for name,file,old,new,test in cases:
        root=directory/name;copy_source(root);change(root,file,old,new)
        binary=root/"tests.exe"
        build=a.capture(["rustc","--edition","2021","--test",root/"src/user_runtime/harness.rs","-o",binary])
        identity="user_runtime::tests::"+test
        result=a.capture([binary,identity,"--exact","--nocapture"],expected=101,timeout=60)
        marker=custom_assertions.get(name,"assertion")
        a.require(marker in result["stdout"] and "0 passed; 1 failed; 0 ignored" in result["stdout"],"not the business assertion: "+name)
        results.append({"kind":"policy","gate":name,"test":identity,"assertion":marker,"mutation":{"path":file,"old":old,"new":new},"build":build,"result":result,"binary_sha256":a.digest(binary)})
        a.require(a.snapshot()==before,"production source changed")
        a.save(a.OUTPUT/"negative.json",{"source":before,"results":results})
    hardware=[
        ("pte-nx","memory/baremetal/paging.rs","physical | 5 | if p.write { 2 } else { 0 } | if p.execute { 0 } else { NX }","physical | 5 | if p.write { 2 } else { 0 }","hardware permission fault did not happen mode=4"),
        ("irq-rotation","user_runtime/baremetal/main.rs","if k.runtime.current_on(0).is_some() && k.runtime.current_on(1).is_some() {","if vector == 32 || vector == 240 { return resume(context as *mut Context as usize); }\n        if k.runtime.current_on(0).is_some() && k.runtime.current_on(1).is_some() {","peer never ran before CPU-bound exit"),
        ("avx-upper-context","user_runtime/baremetal/context.S","mov eax, 7\nxor edx, edx\nxrstor64 [rbx]","mov eax, 3\nxor edx, edx\nxrstor64 [rbx]","wait child result"),
        ("tls-context","user_runtime/baremetal/context.S","mov rax, [rbx+1008]","xor eax, eax","wait child result"),
        ("ap-ring3-start","user_runtime/baremetal/main.rs","smp::start_remote(5, process_ap as *const () as u64, 0);","let _entry = process_ap as *const () as u64;","no simultaneous Ring3 tasks"),
        ("relro-hardware","user_runtime/linker.rs","memory.protect(space, start, Permissions::READ)?;","","RELRO write must fault"),
        ("user-thread-tls","user_runtime/sdk/threads.c","if(el_set_tls(threads[next].tls))__builtin_trap();","","SDK allocation/thread/cancel/data probe"),
        ("user-thread-fpu","user_runtime/sdk/thread.S","    xrstor64 64(%rsi)","","SDK allocation/thread/cancel/data probe"),
        ("user-thread-fork-state","user_runtime/sdk/threads.c","threads[current].state=EMPTY;current=0;","threads[current].state=EMPTY;","SDK allocation/thread/cancel/data probe"),
        ("user-thread-fork-exit","user_runtime/sdk/threads.c","    if(current==0)el_exit((int)result);","","SDK allocation/thread/cancel/data probe"),
    ]
    for name,file,old,new,marker in hardware:
        root=directory/name;copy_source(root);change(root,file,old,new)
        binary=a.build_kernel(candidate=root)
        result=a.baremetal(candidate=binary,failure=marker)
        results.append({"kind":"hardware","gate":name,"mutation":{"path":file,"old":old,"new":new},"compiled":True,"build":json.loads((root/"kernel-build.json").read_text(encoding="utf-8")),"result":result,"binary_sha256":a.digest(binary)})
        a.require(a.snapshot()==before,"production source changed")
        a.save(a.OUTPUT/"negative.json",{"source":before,"results":results})
    print("USER_NEGATIVE_ACCEPTANCE_OK",len(results),flush=True)
