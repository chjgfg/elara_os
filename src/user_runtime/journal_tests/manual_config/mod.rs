//! Desired configuration is data, not authority to issue op15.
use super::*;
use crate::user_runtime::archive::BootArchive;
use std::vec;

fn volume(d: Disk) -> BootArchive<Disk> {
    BootArchive::mount_writable(d, 1, 2, 4).unwrap()
}
fn writable_disk() -> Disk {
    let d = disk();
    {
        let mut m = d.0.borrow_mut();
        m.durable = vec![[0; 512]; DATA_SECTORS as usize + 9];
        m.pending = m.durable.clone();
    }
    d
}

#[test]
fn manual_config_file_writer_is_independent_and_follows_only_authorized_lineage() {
    let mut files = volume(writable_disk());
    let mut r = runtime();
    let init = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    let shell = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    let cli = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    let path = "/data/netd.manual";
    assert_eq!(files.grant_manual_writer(shell), Err(Errno::Permission));
    files.bind(init).unwrap();
    files.grant_policy_writer(init).unwrap();
    files.inherit(init, shell).unwrap();
    let before = files.disk_cost();
    for pid in [init, shell] {
        assert_eq!(
            files.open(pid, path, OpenOptions(7)),
            Err(Errno::Permission)
        );
    }
    assert_eq!(files.disk_cost(), before);
    files.grant_manual_writer(shell).unwrap();
    files.inherit(shell, cli).unwrap();
    let fd = files.open(cli, path, OpenOptions(7)).unwrap();
    assert_eq!(files.write(fd, &[0xa5; 192]), IoResult::Complete(192));
    files.close(fd);
    files.forget(cli);
    files.inherit(init, cli).unwrap();
    let before = files.disk_cost();
    assert_eq!(
        files.open(cli, path, OpenOptions(18)),
        Err(Errno::Permission)
    );
    let fd = files.open(cli, path, OpenOptions(1)).unwrap();
    assert_eq!(files.truncate(fd, 0), Err(Errno::Permission));
    let mut bytes = [0; 192];
    assert_eq!(files.read(fd, &mut bytes), IoResult::Complete(192));
    assert_eq!(bytes, [0xa5; 192]);
    files.close(fd);
    assert_eq!(files.disk_cost().writes, before.writes);
    files.forget(shell);
    files.inherit(init, shell).unwrap();
    assert_eq!(
        files.open(shell, path, OpenOptions(18)),
        Err(Errno::Permission)
    );
}

#[test]
fn manual_config_file_grant_does_not_grant_policy_or_reserved_namespace_mutation() {
    let mut files = volume(writable_disk());
    let mut r = runtime();
    let pid = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    files.bind(pid).unwrap();
    files.grant_manual_writer(pid).unwrap();
    let before = files.disk_cost();
    assert_eq!(
        files.open(pid, "/data/netd.policy", OpenOptions(7)),
        Err(Errno::Permission)
    );
    for path in ["/data/netd.policy", "/data/netd.manual"] {
        assert_eq!(files.mkdir(pid, path), Err(Errno::Permission));
        assert_eq!(files.remove(pid, path, false), Err(Errno::Permission));
        assert_eq!(files.remove(pid, path, true), Err(Errno::Permission));
        assert_eq!(
            files.rename(pid, "/data/other", path),
            Err(Errno::Permission)
        );
        assert_eq!(
            files.rename(pid, path, "/data/other"),
            Err(Errno::Permission)
        );
    }
    for alias in [
        "/data//netd.manual",
        "/data/./netd.manual",
        "/data/x/../netd.manual",
        "/data/netd.manual/",
    ] {
        assert!(files.open(pid, alias, OpenOptions(7)).is_err());
    }
    assert_eq!(files.disk_cost(), before);
    let fd = files.open(pid, "/data/other", OpenOptions(7)).unwrap();
    assert_eq!(files.write(fd, b"ordinary data"), IoResult::Complete(13));
    files.close(fd);
    let before = files.disk_cost();
    assert_eq!(
        files.rename(pid, "/data/other", "/data/netd.manual"),
        Err(Errno::Permission)
    );
    assert_eq!(files.disk_cost(), before);
}

#[test]
fn manual_config_file_persists_without_persisting_writer_authority() {
    let d = writable_disk();
    let mut r = runtime();
    let pid = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    {
        let mut files = volume(d.clone());
        files.bind(pid).unwrap();
        files.grant_manual_writer(pid).unwrap();
        let fd = files
            .open(pid, "/data/netd.manual", OpenOptions(7))
            .unwrap();
        assert_eq!(files.write(fd, &[0x5a; 192]), IoResult::Complete(192));
        files.sync(fd).unwrap();
        files.close(fd);
    }
    crash(&d);
    let mut files = volume(d);
    files.bind(pid).unwrap();
    let before = files.disk_cost();
    assert_eq!(
        files.open(pid, "/data/netd.manual", OpenOptions(18)),
        Err(Errno::Permission)
    );
    assert_eq!(files.disk_cost(), before);
    let fd = files
        .open(pid, "/data/netd.manual", OpenOptions(1))
        .unwrap();
    assert_eq!(files.length(fd), Ok(192));
    let mut bytes = [0; 192];
    assert_eq!(files.read(fd, &mut bytes), IoResult::Complete(192));
    assert_eq!(bytes, [0x5a; 192]);
    files.close(fd);
    assert_eq!(files.open_descriptions(), 0);
    assert_eq!(
        files.executable(pid, "/data/netd.manual", 16384),
        Err(Errno::NotFound)
    );
}
