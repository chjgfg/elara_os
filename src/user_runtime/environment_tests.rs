use super::*;
use crate::user_runtime::environment::Path;
#[test]
fn normalized_paths_keep_root_utf8_and_component_boundaries_without_escape() {
    let cwd = Path::resolve(Path::ROOT, b"/data/one/two").unwrap();
    assert_eq!(
        Path::resolve(cwd, b"../three//./file").unwrap().text(),
        "/data/one/three/file"
    );
    assert_eq!(
        Path::resolve(cwd, b"../../../../outside").unwrap().text(),
        "/outside"
    );
    for bad in [&b""[..], b"nul\0value", b"a\\b", b"\xff", b"\x1f"] {
        assert!(Path::resolve(cwd, bad).is_err());
    }
    assert!(Path::resolve(Path::ROOT, &[b'x'; 256]).is_err());
}
fn namespace(
    r: &mut TestRuntime,
    operation: u64,
    path: &[u8],
    out: u64,
    capacity: u64,
) -> SysResult {
    let pid = r.current().unwrap();
    let space = r.process(pid).unwrap().space;
    r.memory.write(space, STACK_BASE + 512, path).unwrap();
    let words = [
        operation,
        STACK_BASE + 512,
        path.len() as u64,
        0,
        0,
        out,
        capacity,
        0,
    ];
    let mut request = [0; 64];
    for (i, n) in words.into_iter().enumerate() {
        request[i * 8..i * 8 + 8].copy_from_slice(&n.to_le_bytes());
    }
    r.memory.write(space, STACK_BASE, &request).unwrap();
    call(r, &mut io(), 48, [STACK_BASE, 64, 0])
}
#[test]
fn namespace_copyout_faults_are_closed_and_cwd_is_inherited_on_fork() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    r.cwd[p.task.slot()] = Path::resolve(Path::ROOT, b"/data/work").unwrap();
    assert_eq!(
        namespace(&mut r, 0, b"", USER_BASE, 256),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(
        namespace(&mut r, 0, b"", STACK_BASE + 1024, 2),
        SysResult::Error(Errno::TooBig)
    );
    assert_eq!(
        namespace(&mut r, 8, b"../file", STACK_BASE + 1024, 256),
        SysResult::Return(10)
    );
    let mut bytes = [0; 11];
    r.read_user(p.pid, STACK_BASE + 1024, &mut bytes).unwrap();
    assert_eq!(&bytes, b"/data/file\0");
    let c = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(r.cwd[c.task.slot()].text(), "/data/work");
    r.cwd[p.task.slot()] = Path::ROOT;
    assert_eq!(r.cwd[c.task.slot()].text(), "/data/work");
    assert_eq!(
        namespace(&mut r, 1, b"/data", 0, 0),
        SysResult::Error(Errno::NotImplemented)
    );
    assert_eq!(r.cwd[p.task.slot()].text(), "/");
}
