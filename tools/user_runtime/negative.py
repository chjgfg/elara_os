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
        ("loader-rx-seal","user_runtime/process.rs","self.memory.protect(space, s.start, s.permissions)?;","","loader_copies_zeroes_bss_and_seals_rx"),
        ("loader-rollback","user_runtime/process.rs",'self.memory\n                .destroy(self.scheduler.stopped(task).expect("not dispatched"))\n                .expect("loader owns inactive unpinned space");',"","failed_loader_rolls_back_task_space_pages_and_quota"),
        ("process-identity","user_runtime/process.rs",".find(|p| p.pid == pid)",".find(|_p| true)","same_virtual_address_has_independent_bytes_and_task_identity"),
        ("wait-parent","user_runtime/process.rs","if child.parent != Some(parent) {","if false {","wait_parent_only_blocks_wakes_and_reaps_once"),
        ("handle-rights","user_runtime/syscall.rs","if if input { !h.read } else { !h.write } {","if false {","capabilities_reject_foreign_closed_and_wrong_rights"),
        ("global-io-budget","task_runtime/policy/bandwidth.rs","global.tokens -= bytes;","global.tokens -= 0;","global_io_budget_cannot_be_bypassed_by_spawning_another_process"),
        ("client-io-budget","task_runtime/policy/bandwidth.rs","client.bucket.tokens -= bytes;","client.bucket.tokens -= 0;","shared_io_budget_charges_partial_failures_and_blocks_without_side_effects"),
    ]
    results=[]
    for name,file,old,new,test in cases:
        root=directory/name;copy_source(root);change(root,file,old,new)
        binary=root/"tests.exe"
        build=a.capture(["rustc","--edition","2021","--test",root/"src/user_runtime/harness.rs","-o",binary])
        identity="user_runtime::tests::"+test
        result=a.capture([binary,identity,"--exact","--nocapture"],expected=101,timeout=60)
        a.require("assertion" in result["stdout"] and "0 passed; 1 failed; 0 ignored" in result["stdout"],"not the business assertion: "+name)
        results.append({"kind":"policy","gate":name,"test":identity,"mutation":{"path":file,"old":old,"new":new},"build":build,"result":result,"binary_sha256":a.digest(binary)})
        a.require(a.snapshot()==before,"production source changed")
        a.save(a.OUTPUT/"negative.json",{"source":before,"results":results})
    hardware=[
        ("pte-nx","memory/baremetal/paging.rs","physical | 5 | if p.write { 2 } else { 0 } | if p.execute { 0 } else { NX }","physical | 5 | if p.write { 2 } else { 0 }","hardware permission fault did not happen mode=4"),
        ("irq-rotation","user_runtime/baremetal/main.rs","k.runtime.tick().unwrap();","k.runtime.tick().unwrap(); return resume(context as *mut Context as usize);","peer never ran before CPU-bound exit"),
        ("fx-context","user_runtime/baremetal/context.S","fxrstor64 [rax]","nop","wait child result"),
    ]
    for name,file,old,new,marker in hardware:
        root=directory/name;copy_source(root);change(root,file,old,new)
        binary=a.build_kernel(candidate=root)
        result=a.baremetal(candidate=binary,failure=marker)
        results.append({"kind":"hardware","gate":name,"mutation":{"path":file,"old":old,"new":new},"compiled":True,"build":json.loads((root/"kernel-build.json").read_text(encoding="utf-8")),"result":result,"binary_sha256":a.digest(binary)})
        a.require(a.snapshot()==before,"production source changed")
        a.save(a.OUTPUT/"negative.json",{"source":before,"results":results})
    print("USER_NEGATIVE_ACCEPTANCE_OK",len(results),flush=True)
