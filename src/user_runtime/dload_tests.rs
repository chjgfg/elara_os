use super::*;
use crate::user_runtime::dload::DSO_BASE;
use crate::user_runtime::linker::{TLS_BASE, TLS_POINTER};
#[test]
fn dlclose_resumes_partial_unmap_after_a_pinned_region_is_released() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    r.loader_step(p.pid, 0, 0).unwrap();
    let mut files = Files::new(p.pid);
    files.image = super::super::link_tests::dynamic_elf(&[], true);
    let id = r.dlopen(p.pid, "/bin/prog", &mut files).unwrap();
    r.dlstep(p.pid, id, 0, 0).unwrap();
    assert_eq!(r.dlclose(p.pid, id, false), Ok(1));
    assert_eq!(r.dlstep(p.pid, id, 1, 0), Ok(0));
    r.memory
        .pin_access(p.space, DSO_BASE + 0x3000, Access::Read)
        .unwrap();
    assert_eq!(r.dlclose(p.pid, id, true), Err(Errno::Busy));
    assert_eq!(
        r.memory.check_access(p.space, DSO_BASE, 1, Access::Read),
        Err(VmError::Missing)
    );
    r.memory.unpin(p.space, DSO_BASE + 0x3000).unwrap();
    assert_eq!(
        r.dlclose(p.pid, id, false),
        Ok(1),
        "SDK close retry did not resume final commit"
    );
    assert_eq!(r.dlstep(p.pid, id, 1, 0), Ok(0));
    assert_eq!(
        r.dlclose(p.pid, id, true),
        Ok(0),
        "partial unload did not resume"
    );
    assert!(r.dsos[p.task.slot()].is_none());
}
#[test]
fn dlopen_dlsym_refs_tls_and_close_use_same_process_budget_and_stale_handle_fails() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    r.loader_step(p.pid, 0, 0).unwrap();
    let mut files = Files::new(p.pid);
    files.image = super::super::link_tests::dynamic_elf(&[], true);
    let before = r.stats();
    let id = r.dlopen(p.pid, "/bin/prog", &mut files).unwrap();
    assert!(r.stats().physical.free < before.physical.free);
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    assert_eq!(r.dlsym(p.pid, id, b"value"), Err(Errno::BadHandle));
    assert_eq!(r.dlstep(p.pid, id, 0, 0), Ok(0));
    assert_eq!(r.dlsym(p.pid, id, b"value"), Ok(DSO_BASE + 0x3100));
    let mut pointer = [0; 8];
    r.read_user(p.pid, TLS_POINTER + 48 + 7 * 16, &mut pointer)
        .unwrap();
    assert_eq!(u64::from_le_bytes(pointer), TLS_POINTER - 16);
    r.memory
        .write(p.space, TLS_POINTER - 8, &55u64.to_le_bytes())
        .unwrap();
    assert_eq!(
        r.dlstep(p.pid, id, 2, DSO_BASE + 0x400),
        Err(Errno::Permission),
        "unsolicited IFUNC acknowledgement"
    );
    assert_eq!(r.dlopen(p.pid, "/bin/prog", &mut files), Ok(id));
    assert_eq!(files.loads, 1);
    assert_eq!(r.dlclose(p.pid, id, false), Ok(0));
    assert_eq!(r.dlsym(p.pid, id, b"value"), Ok(DSO_BASE + 0x3100));
    assert_eq!(r.dlclose(p.pid, id, false), Ok(1));
    assert_eq!(r.dlclose(p.pid, id, true), Err(Errno::Busy));
    assert_eq!(r.dlclose(p.pid, id, false), Err(Errno::Busy));
    assert_eq!(r.dlstep(p.pid, id, 1, 0), Ok(0));
    assert_eq!(r.dlclose(p.pid, id, true), Ok(0));
    assert_eq!(r.dlsym(p.pid, id, b"value"), Err(Errno::BadHandle));
    assert!(r
        .memory
        .check_access(p.space, DSO_BASE, 1, Access::Read)
        .is_err());
    assert_eq!(
        invoke(&mut r, &mut files, 6, [TLS_BASE, 0, 0]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(
        invoke(&mut r, &mut files, 5, [DSO_BASE, 1, 0]),
        SysResult::Return(DSO_BASE as i64)
    );
    assert_eq!(r.dlopen(p.pid, "/bin/prog", &mut files), Err(Errno::Busy));
    assert!(r
        .memory
        .check_access(p.space, DSO_BASE, 1, Access::Write)
        .is_ok());
    assert_eq!(
        invoke(&mut r, &mut files, 6, [DSO_BASE, 0, 0]),
        SysResult::Return(0)
    );
    r.tick().unwrap();
    let next = r.dlopen(p.pid, "/bin/prog", &mut files).unwrap();
    assert_ne!(next, id, "DSO identity reused");
    r.read_user(p.pid, TLS_POINTER - 8, &mut pointer).unwrap();
    assert_eq!(
        u64::from_le_bytes(pointer),
        0,
        "reopened TLS BSS retained prior contents"
    );
}
#[test]
fn rejected_dlopen_has_no_mapping_or_handle_publication_and_cannot_cross_instances() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    r.loader_step(p.pid, 0, 0).unwrap();
    let mut files = Files::new(p.pid);
    files.image = vec![0; 128];
    let before = r.stats();
    assert_eq!(
        r.dlopen(p.pid, "/bin/prog", &mut files),
        Err(Errno::Invalid)
    );
    assert_eq!(r.stats(), before);
    assert!(r.dsos[p.task.slot()].is_none());
    files.image = super::super::link_tests::dynamic_elf(&[], true);
    files.denied = true;
    r.tick().unwrap();
    assert_eq!(
        r.dlopen(p.pid, "/bin/prog", &mut files),
        Err(Errno::Permission)
    );
    assert_eq!(r.stats(), before);
    files.denied = false;
    r.tick().unwrap();
    let id = r.dlopen(p.pid, "/bin/prog", &mut files).unwrap();
    r.dlstep(p.pid, id, 0, 0).unwrap();
    let mut other = runtime();
    let q = other.spawn(&elf(), Spawn::default()).unwrap();
    other.dispatch().unwrap();
    other.loader_step(q.pid, 0, 0).unwrap();
    let mut other_files = Files::new(q.pid);
    other_files.image = super::super::link_tests::dynamic_elf(&[], true);
    let other_id = other.dlopen(q.pid, "/bin/prog", &mut other_files).unwrap();
    other.dlstep(q.pid, other_id, 0, 0).unwrap();
    assert_ne!(id, other_id);
    assert_eq!(other.dlsym(q.pid, id, b"value"), Err(Errno::BadHandle));
}
