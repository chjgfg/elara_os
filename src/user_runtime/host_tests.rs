use super::*;
use crate::{
    filesystem::{DataRoot, VirtualMode},
    users,
};
fn namespace(
    r: &mut TestRuntime,
    f: &mut impl DeviceIo,
    operation: u64,
    path: &str,
    second: &str,
    out: u64,
    capacity: u64,
) -> SysResult {
    let pid = r.current().unwrap();
    let p = r.process(pid).unwrap();
    let mut request = [0; 64];
    for (i, n) in [
        operation,
        STACK_BASE + 512,
        path.len() as u64,
        STACK_BASE + 800,
        second.len() as u64,
        out,
        capacity,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        request[i * 8..i * 8 + 8].copy_from_slice(&n.to_le_bytes());
    }
    r.memory.write(p.space, STACK_BASE, &request).unwrap();
    r.memory
        .write(p.space, STACK_BASE + 512, path.as_bytes())
        .unwrap();
    r.memory
        .write(p.space, STACK_BASE + 800, second.as_bytes())
        .unwrap();
    invoke(r, f, 48, [STACK_BASE, 64, 0])
}
#[test]
fn host_namespace_permissions_cwd_rename_fork_and_usercopy_use_existing_authority() {
    let directory = crate::test_support::marked_root("user-namespace");
    let root = DataRoot::open(&directory).unwrap();
    users::ensure_passwd(&root).unwrap();
    let actor = users::lookup(&users::load(&root).unwrap(), "root")
        .unwrap()
        .clone();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = crate::user_runtime::host::HostFiles::new(&root);
    assert_eq!(f.mkdir(p.pid, "/home/work"), Err(Errno::Permission));
    f.bind(p.pid, actor.clone()).unwrap();
    assert_eq!(
        namespace(&mut r, &mut f, 4, "/home/work", "", 0, 0),
        SysResult::Return(0)
    );
    assert_eq!(
        namespace(&mut r, &mut f, 1, "/home/work", "", 0, 0),
        SysResult::Return(0)
    );
    assert_eq!(
        namespace(&mut r, &mut f, 6, ".", "", 0, 0),
        SysResult::Error(Errno::Busy)
    );
    let c = r.fork(p.pid, &mut f).unwrap();
    assert_eq!(r.cwd[c.task.slot()].text(), "/home/work");
    assert_eq!(
        namespace(&mut r, &mut f, 7, "/home/work", "/home/moved", 0, 0),
        SysResult::Return(0)
    );
    assert_eq!(r.cwd[p.task.slot()].text(), "/home/moved");
    assert_eq!(r.cwd[c.task.slot()].text(), "/home/moved");
    root.create_owned_file(
        &actor,
        "/home/moved/value",
        b"bytes",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    assert_eq!(
        namespace(&mut r, &mut f, 2, "value", "", USER_BASE, 24),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(
        namespace(&mut r, &mut f, 2, "value", "", STACK_BASE + 1024, 24),
        SysResult::Return(0)
    );
    let mut info = [0; 24];
    r.read_user(p.pid, STACK_BASE + 1024, &mut info).unwrap();
    assert_eq!(u64::from_le_bytes(info[..8].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(info[8..16].try_into().unwrap()), 5);
    assert_eq!(u64::from_le_bytes(info[16..].try_into().unwrap()), 0o600);
    assert_eq!(
        namespace(&mut r, &mut f, 3, ".", "", STACK_BASE + 1024, 272),
        SysResult::Return(1)
    );
    let mut entry = [0; 272];
    r.read_user(p.pid, STACK_BASE + 1024, &mut entry).unwrap();
    assert_eq!(&entry[16..21], b"value");
    r.exit(c.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.wait(p.pid, c.pid).unwrap();
    assert_eq!(
        namespace(&mut r, &mut f, 1, "/home", "", 0, 0),
        SysResult::Return(0)
    );
    assert_eq!(
        namespace(&mut r, &mut f, 5, "moved/value", "", 0, 0),
        SysResult::Return(0)
    );
    assert_eq!(
        namespace(&mut r, &mut f, 6, "moved", "", 0, 0),
        SysResult::Return(0)
    );
    assert_eq!(f.stat(p.pid, "/home/moved"), Err(Errno::NotFound));
}
#[test]
fn host_interpreter_execute_only_setid_budget_and_exec_use_the_original_actor() {
    use crate::user_runtime::tests::interpreter_tests::{interpreter, main_image};
    let directory = crate::test_support::marked_root("user-interpreter-authority");
    let root = DataRoot::open(&directory).unwrap();
    users::ensure_passwd(&root).unwrap();
    let accounts = users::load(&root).unwrap();
    let actor = users::lookup(&accounts, "root").unwrap().clone();
    let mut main = main_image();
    main[0x380..0x400].fill(0);
    main[0x380..0x38c].copy_from_slice(b"/home/loader");
    put(&mut main, 96, 13, 8);
    root.create_owned_file(
        &actor,
        "/home/interpreted",
        &main,
        VirtualMode::new(0o111).unwrap(),
    )
    .unwrap();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = crate::user_runtime::host::HostFiles::new(&root);
    f.bind(p.pid, actor.clone()).unwrap();
    assert!(matches!(
        f.executable_set(p.pid, "/home/interpreted", EXEC_SET_BYTES),
        Err(Errno::NotFound)
    ));
    // A canonical interpreter path is still resolved within DataRoot.
    root.create_owned_file(
        &actor,
        "/home/loader",
        &interpreter(),
        VirtualMode::new(0o111).unwrap(),
    )
    .unwrap();
    assert!(
        matches!(
            f.executable_set(p.pid, "/home/interpreted", 32767),
            Err(Errno::TooBig)
        ),
        "interpreter bytes bypassed total host budget"
    );
    let set = f
        .executable_set(p.pid, "/home/interpreted", EXEC_SET_BYTES)
        .unwrap();
    assert_eq!(set.bytes(), 32768);
    for mode in [0o444, 0o4111, 0o2111] {
        root.chmod_as(&actor, "/home/loader", VirtualMode::new(mode).unwrap())
            .unwrap();
        assert!(
            matches!(
                f.executable_set(p.pid, "/home/interpreted", EXEC_SET_BYTES),
                Err(Errno::Permission)
            ),
            "host interpreter authorization was bypassed"
        );
    }
    root.chmod_as(&actor, "/home/loader", VirtualMode::new(0o111).unwrap())
        .unwrap();
    let task = r.task(p.pid).unwrap();
    let replaced = r
        .exec_path(p.pid, "/home/interpreted", &[b"new"], &[b"K=V"], &mut f)
        .unwrap();
    let ExecOutcome::Replaced(new) = replaced else {
        panic!("single-thread exec pending");
    };
    assert_eq!(
        (new.pid, new.task, new.entry),
        (p.pid, task, INTERPRETER_BASE + 0x400)
    );
    assert_eq!(f.bound_processes(), 1);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut f).unwrap();
    assert_eq!(r.stats().physical.free, 128);
    assert_eq!(f.bound_processes(), 0);
}
#[test]
fn host_file_syscalls_use_real_account_aware_open_and_preserve_descriptor_position() {
    let directory = crate::test_support::marked_root("user-file-syscalls");
    let root = DataRoot::open(&directory).unwrap();
    users::ensure_passwd(&root).unwrap();
    let accounts = users::load(&root).unwrap();
    let actor = users::lookup(&accounts, "root").unwrap().clone();
    root.create_owned_file(
        &actor,
        "/home/data",
        b"data",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = crate::user_runtime::host::HostFiles::new(&root);
    f.bind(p.pid, actor.clone()).unwrap();
    let fd = open(&mut r, p, &mut f, 3);
    let alias = invoke(&mut r, &mut f, 16, [fd, 0, 0]).abi() as u64;
    assert_eq!(
        invoke(&mut r, &mut f, 0, [fd, STACK_BASE + 256, 2]).abi(),
        2
    );
    assert_eq!(
        invoke(&mut r, &mut f, 0, [alias, STACK_BASE + 258, 2]).abi(),
        2
    );
    let mut b = [0; 4];
    r.read_user(p.pid, STACK_BASE + 256, &mut b).unwrap();
    assert_eq!(&b, b"data");
    assert_eq!(invoke(&mut r, &mut f, 12, [fd, 1, 0]).abi(), 1);
    r.memory.write(p.space, STACK_BASE + 256, b"X").unwrap();
    assert_eq!(
        invoke(&mut r, &mut f, 1, [alias, STACK_BASE + 256, 1]).abi(),
        1
    );
    assert_eq!(invoke(&mut r, &mut f, 15, [fd, 0, 0]).abi(), 0);
    let read = root
        .open_file_as(&actor, "/home/data", crate::filesystem::FileMode::READ)
        .unwrap();
    assert_eq!(read.read(16).unwrap(), b"dXta");
    assert_eq!(f.open_descriptions(), 1);
    invoke(&mut r, &mut f, 2, [0, 0, 0]);
    assert_eq!(f.open_descriptions(), 0);
    assert_eq!(f.bound_processes(), 0);
}
#[test]
fn host_execute_only_image_loads_without_granting_read_or_ignoring_setid() {
    let directory = crate::test_support::marked_root("user-executable-snapshot");
    let root = DataRoot::open(&directory).unwrap();
    users::ensure_passwd(&root).unwrap();
    let accounts = users::load(&root).unwrap();
    let actor = users::lookup(&accounts, "root").unwrap().clone();
    root.create_owned_file(
        &actor,
        "/home/prog",
        &elf(),
        VirtualMode::new(0o111).unwrap(),
    )
    .unwrap();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = crate::user_runtime::host::HostFiles::new(&root);
    f.bind(p.pid, actor.clone()).unwrap();
    let child = r
        .spawn_path(p.pid, "/home/prog", &[b"prog"], &[], &[], &mut f)
        .unwrap();
    assert_eq!(r.process(child.pid).unwrap().parent, Some(p.pid));
    assert_eq!(f.bound_processes(), 2);
    root.chmod_as(&actor, "/home/prog", VirtualMode::new(0o600).unwrap())
        .unwrap();
    r.tick().unwrap();
    let before = r.stats();
    assert_eq!(
        r.spawn_path(p.pid, "/home/prog", &[], &[], &[], &mut f)
            .unwrap_err(),
        Errno::Permission
    );
    assert_eq!(r.stats(), before);
    root.chmod_as(&actor, "/home/prog", VirtualMode::new(0o4111).unwrap())
        .unwrap();
    r.tick().unwrap();
    assert_eq!(
        r.exec_path(p.pid, "/home/prog", &[], &[], &mut f)
            .unwrap_err(),
        Errno::Permission
    );
    assert_eq!(r.stats(), before);
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.flush_io(&mut f).unwrap();
    r.dispatch().unwrap();
    assert_eq!(f.bound_processes(), 0);
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn host_open_requires_bound_actor_and_never_falls_back_to_ambient_paths() {
    let directory = crate::test_support::marked_root("user-file-authorization");
    let root = DataRoot::open(&directory).unwrap();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = crate::user_runtime::host::HostFiles::new(&root);
    let at = path(&mut r, p, b"/home/data");
    assert_eq!(
        invoke(&mut r, &mut f, 11, [at, 10, OPEN_READ]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(f.open_descriptions(), 0);
}
#[test]
fn host_missing_names_keep_not_found_errno_instead_of_losing_vfs_error_identity() {
    let directory = crate::test_support::marked_root("user-missing-path");
    let root = DataRoot::open(&directory).unwrap();
    users::ensure_passwd(&root).unwrap();
    let accounts = users::load(&root).unwrap();
    let actor = users::lookup(&accounts, "root").unwrap().clone();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = crate::user_runtime::host::HostFiles::new(&root);
    f.bind(p.pid, actor).unwrap();
    let at = path(&mut r, p, b"/home/missing");
    assert_eq!(
        invoke(&mut r, &mut f, 11, [at, 13, OPEN_READ]),
        SysResult::Error(Errno::NotFound)
    );
    r.tick().unwrap();
    let before = r.stats();
    assert_eq!(
        r.spawn_path(p.pid, "/home/missing", &[], &[], &[], &mut f),
        Err(Errno::NotFound)
    );
    assert_eq!(r.stats(), before);
    assert_eq!(f.bound_processes(), 1);
}
