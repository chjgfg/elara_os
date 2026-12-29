use super::*;
use crate::user_runtime::journal::{Journal, Recovery, DATA_SECTORS};
use std::{cell::RefCell, rc::Rc};
#[path = "journal_tests/manual_config/mod.rs"]
mod manual_config;
#[derive(Clone)]
struct Disk(Rc<RefCell<Media>>);
#[derive(Clone)]
struct Media {
    durable: Vec<[u8; 512]>,
    pending: Vec<[u8; 512]>,
    fail: Option<(usize, bool)>,
    operations: usize,
}
impl SectorDevice for Disk {
    fn sectors(&self) -> u64 {
        self.0.borrow().pending.len() as u64
    }
    fn read_sector(&mut self, at: u64, out: &mut [u8; 512]) -> Result<(), BackendError> {
        out.copy_from_slice(
            self.0
                .borrow()
                .pending
                .get(at as usize)
                .ok_or(BackendError::Io)?,
        );
        Ok(())
    }
    fn write_sector(&mut self, at: u64, bytes: &[u8; 512]) -> Result<(), BackendError> {
        let mut d = self.0.borrow_mut();
        d.operations += 1;
        let fail = d.fail.filter(|f| f.0 == d.operations);
        if fail == Some((d.operations, false)) {
            return Err(BackendError::Io);
        }
        *d.pending.get_mut(at as usize).ok_or(BackendError::Io)? = *bytes;
        if fail.is_some() {
            Err(BackendError::Io)
        } else {
            Ok(())
        }
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        let mut d = self.0.borrow_mut();
        d.operations += 1;
        let fail = d.fail.filter(|f| f.0 == d.operations);
        if fail == Some((d.operations, false)) {
            return Err(BackendError::Io);
        }
        d.durable = d.pending.clone();
        if fail.is_some() {
            Err(BackendError::Io)
        } else {
            Ok(())
        }
    }
}
fn disk() -> Disk {
    let mut data = vec![[0; 512]; DATA_SECTORS as usize + 2];
    data[0] = [71; 512];
    *data.last_mut().unwrap() = [93; 512];
    Disk(Rc::new(RefCell::new(Media {
        durable: data.clone(),
        pending: data,
        fail: None,
        operations: 0,
    })))
}
fn crash(d: &Disk) {
    let mut m = d.0.borrow_mut();
    m.pending = m.durable.clone();
    m.fail = None;
    m.operations = 0;
}

#[test]
fn legacy_files_upgrade_but_legacy_directory_markers_are_rejected() {
    fn legacy(d: &Disk) {
        let mut media = d.0.borrow_mut();
        for sector in [1, 74] {
            let header = &mut media.durable[sector];
            if &header[..8] != b"ELARAD04" {
                continue;
            }
            header[..8].copy_from_slice(b"ELARAD03");
            let checksum = header[..24].iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
            });
            header[24..32].copy_from_slice(&checksum.to_le_bytes());
        }
    }
    let mut d = disk();
    let mut j = Journal::mount(&mut d, 1).unwrap();
    let f = j.create(&mut d, "/data/old").unwrap();
    j.write_file(&mut d, f, 0, b"old").unwrap();
    legacy(&d);
    crash(&d);
    let mut j = Journal::mount(&mut d, 1).unwrap();
    let mut bytes = [0; 3];
    j.read_file(f, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"old");
    j.create_kind(&mut d, "/data/new", true).unwrap();
    crash(&d);
    let j = Journal::mount(&mut d, 1).unwrap();
    assert_eq!(j.info("/data/new").unwrap().kind, 2);
    legacy(&d);
    crash(&d);
    assert!(
        Journal::mount(&mut d, 1).is_err(),
        "legacy directory marker accepted"
    );
}

#[test]
fn subtree_rename_power_loss_recovers_all_old_or_all_new_names() {
    let mut d = disk();
    let mut j = Journal::mount(&mut d, 1).unwrap();
    j.create_kind(&mut d, "/data/old", true).unwrap();
    let f = j.create(&mut d, "/data/old/value").unwrap();
    j.write_file(&mut d, f, 0, b"kept").unwrap();
    let baseline = d.0.borrow().clone();
    for after in [false, true] {
        for operation in 1..=75 {
            *d.0.borrow_mut() = baseline.clone();
            let mut j = Journal::mount(&mut d, 1).unwrap();
            {
                let mut media = d.0.borrow_mut();
                media.operations = 0;
                media.fail = Some((operation, after));
            }
            assert_eq!(j.rename(&mut d, "/data/old", "/data/new"), Err(Errno::Io));
            assert_eq!(j.find("/data/old"), Err(Errno::Io));
            crash(&d);
            let j = Journal::mount(&mut d, 1).unwrap();
            let (present, absent) = if after && operation == 75 {
                ("/data/new", "/data/old")
            } else {
                ("/data/old", "/data/new")
            };
            assert_eq!(j.info(present).unwrap().kind, 2);
            assert_eq!(j.find(absent), Err(Errno::NotFound));
            let name = std::format!("{present}/value");
            let f = j.find(&name).unwrap();
            let mut bytes = [0; 4];
            j.read_file(f, 0, &mut bytes).unwrap();
            assert_eq!(&bytes, b"kept");
        }
    }
}

#[test]
fn directories_atomic_subtree_rename_remount_and_nonempty_removal_preserve_contents() {
    let mut d = disk();
    let mut j = Journal::mount(&mut d, 1).unwrap();
    assert_eq!(j.create(&mut d, "/data/absent/file"), Err(Errno::NotFound));
    j.create_kind(&mut d, "/data/one", true).unwrap();
    j.create_kind(&mut d, "/data/one/two", true).unwrap();
    let f = j.create(&mut d, "/data/one/two/value").unwrap();
    j.write_file(&mut d, f, 0, b"kept").unwrap();
    assert_eq!(j.remove(&mut d, "/data/one", true), Err(Errno::NotEmpty));
    assert_eq!(
        j.rename(&mut d, "/data/one", "/data/one/two/loop"),
        Err(Errno::Invalid)
    );
    assert_eq!(
        j.remove(&mut d, "/data/one", false),
        Err(Errno::IsDirectory)
    );
    j.rename(&mut d, "/data/one", "/data/moved").unwrap();
    crash(&d);
    let mut j = Journal::mount(&mut d, 1).unwrap();
    assert_eq!(j.find("/data/one/two/value"), Err(Errno::NotFound));
    let f = j.find("/data/moved/two/value").unwrap();
    let mut bytes = [0; 4];
    assert_eq!(j.read_file(f, 0, &mut bytes), Ok(4));
    assert_eq!(&bytes, b"kept");
    j.remove(&mut d, "/data/moved/two/value", false).unwrap();
    j.remove(&mut d, "/data/moved/two", true).unwrap();
    j.remove(&mut d, "/data/moved", true).unwrap();
    crash(&d);
    let j = Journal::mount(&mut d, 1).unwrap();
    assert_eq!(j.find("/data/moved"), Err(Errno::NotFound));
}

#[test]
fn journal_roundtrip_zeroes_holes_and_truncation_and_preserves_window_sentinels() {
    let mut d = disk();
    let mut j = Journal::mount(&mut d, 1).unwrap();
    assert_eq!(j.recovery, Recovery::Empty);
    let i = j.create(&mut d, "/data/value").unwrap();
    j.write_file(&mut d, i, 3, b"abc").unwrap();
    let mut bytes = [9; 8];
    assert_eq!(j.read_file(i, 0, &mut bytes), Ok(6));
    assert_eq!(&bytes[..6], b"\0\0\0abc");
    j.truncate(&mut d, i, 4).unwrap();
    j.truncate(&mut d, i, 8).unwrap();
    j.sync(&mut d).unwrap();
    crash(&d);
    let j = Journal::mount(&mut d, 1).unwrap();
    let i = j.find("/data/value").unwrap();
    assert_eq!(j.read_file(i, 0, &mut bytes), Ok(8));
    assert_eq!(&bytes, b"\0\0\0a\0\0\0\0");
    assert_eq!(j.length(i), Ok(8));
    let m = d.0.borrow();
    assert_eq!(m.durable[0], [71; 512]);
    assert_eq!(*m.durable.last().unwrap(), [93; 512]);
}

#[test]
fn every_commit_write_and_flush_failure_is_quarantined_and_recovers_one_whole_snapshot() {
    let mut d = disk();
    let mut j = Journal::mount(&mut d, 1).unwrap();
    let i = j.create(&mut d, "/data/value").unwrap();
    j.write_file(&mut d, i, 0, b"OLD!").unwrap();
    let baseline = d.0.borrow().clone();
    // 72 payload sectors + payload flush + header + commit flush. Fail both
    // before and after each operation; after-final-flush is an uncertain commit.
    for after in [false, true] {
        for operation in 1..=75 {
            *d.0.borrow_mut() = baseline.clone();
            let mut j = Journal::mount(&mut d, 1).unwrap();
            {
                let mut m = d.0.borrow_mut();
                m.operations = 0;
                m.fail = Some((operation, after));
            }
            assert_eq!(j.write_file(&mut d, i, 0, b"NEW!"), Err(Errno::Io));
            assert_eq!(
                j.write_file(&mut d, i, 0, b"more"),
                Err(Errno::Io),
                "uncertain commit reused"
            );
            assert_eq!(j.length(i), Err(Errno::Io));
            assert!(j.cost.writes > 0);
            crash(&d);
            let j = Journal::mount(&mut d, 1).unwrap();
            let mut b = [0; 4];
            assert_eq!(j.read_file(i, 0, &mut b), Ok(4));
            assert_eq!(
                &b,
                if after && operation == 75 {
                    b"NEW!"
                } else {
                    b"OLD!"
                },
                "operation {operation} after {after}"
            );
        }
    }
}

#[test]
fn corrupted_newest_snapshot_returns_typed_previous_recovery_and_no_valid_bank_fails_closed() {
    let mut d = disk();
    let mut j = Journal::mount(&mut d, 1).unwrap();
    let i = j.create(&mut d, "/data/value").unwrap();
    j.write_file(&mut d, i, 0, b"old").unwrap();
    j.write_file(&mut d, i, 0, b"new").unwrap();
    {
        let mut m = d.0.borrow_mut();
        m.durable[3][0] ^= 1;
    }
    crash(&d);
    let j = Journal::mount(&mut d, 1).unwrap();
    assert_eq!(
        j.recovery,
        Recovery::Previous {
            sequence: 2,
            discarded_bank: 0
        }
    );
    let mut b = [0; 3];
    j.read_file(i, 0, &mut b).unwrap();
    assert_eq!(&b, b"old");
    {
        let mut m = d.0.borrow_mut();
        m.durable[75][16] ^= 1;
    }
    crash(&d);
    assert!(
        Journal::mount(&mut d, 1).is_err(),
        "corrupt volume silently formatted"
    );
}

#[test]
fn journal_capacity_paths_bounds_and_oversized_writes_fail_without_committing() {
    let mut d = disk();
    assert!(Journal::mount(&mut d, u64::MAX).is_err());
    assert!(Journal::mount(&mut d, 3).is_err());
    let mut j = Journal::mount(&mut d, 1).unwrap();
    for path in ["/bin/prog", "/data/a/b", "/data/../bad", "/data/"] {
        assert!(j.create(&mut d, path).is_err());
    }
    for n in 0..8 {
        j.create(&mut d, &std::format!("/data/{n}")).unwrap();
    }
    assert_eq!(j.create(&mut d, "/data/full"), Err(Errno::TooManyFiles));
    let before = j.cost;
    assert_eq!(
        j.write_file(&mut d, 0, u64::MAX, b"bad"),
        Err(Errno::TooBig)
    );
    assert_eq!(j.truncate(&mut d, 0, 4097), Err(Errno::TooBig));
    assert_eq!(j.cost, before);
}

#[test]
fn writable_volume_capabilities_and_physical_amplification_use_existing_runtime_budget() {
    use crate::user_runtime::{archive::BootArchive, journal::COMMIT_BYTES};
    let d = disk();
    {
        let mut m = d.0.borrow_mut();
        m.durable = vec![[0; 512]; DATA_SECTORS as usize + 9];
        m.pending = m.durable.clone();
    }
    assert!(
        BootArchive::mount_writable(d.clone(), 1, 2, 2).is_err(),
        "overlapping volumes accepted"
    );
    let mut files = BootArchive::mount_writable(d.clone(), 1, 2, 4).unwrap();
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    assert_eq!(
        files.open(p.pid, "/data/test", OpenOptions(6)),
        Err(Errno::Permission)
    );
    assert_eq!(
        files.disk_cost().writes,
        0,
        "unauthorized create wrote disk"
    );
    files.bind(p.pid).unwrap();
    r.dispatch().unwrap();
    let address = USER_END - 128;
    r.memory.write(p.space, address, b"/data/test").unwrap();
    let fd = r
        .syscall(
            Call {
                number: 11,
                args: [address, 10, 6],
            },
            &mut files,
        )
        .abi();
    assert!(fd > 0);
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd as u64, address, 3]
            },
            &mut files
        ),
        SysResult::Return(3)
    );
    assert_eq!(
        r.io_totals().0,
        2 * COMMIT_BYTES,
        "journal amplification escaped I/O admission"
    );
    let before = files.disk_cost();
    assert_eq!(
        r.syscall(
            Call {
                number: 1,
                args: [fd as u64, address, 3]
            },
            &mut files
        ),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(files.disk_cost(), before, "write ran before admission");
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [fd as u64, address, 3]
            },
            &mut files
        ),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(
        r.syscall(
            Call {
                number: 23,
                args: [fd as u64, address, 3]
            },
            &mut files
        ),
        SysResult::Switch
    );
    r.dispatch().unwrap();
    r.tick().unwrap();
    r.poll_io(&mut files).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().resume, Some(3));
    assert_eq!(r.io_totals().0, 3 * COMMIT_BYTES);
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    r.flush_io(&mut files).unwrap();
    assert_eq!(files.open_descriptions(), 0);
    assert_eq!(files.bound_processes(), 0);
}

#[test]
fn network_policy_writer_is_scoped_to_console_descendants_and_reserved_namespace() {
    use crate::user_runtime::archive::BootArchive;
    let d = disk();
    {
        let mut m = d.0.borrow_mut();
        m.durable = vec![[0; 512]; DATA_SECTORS as usize + 9];
        m.pending = m.durable.clone();
    }
    let mut files = BootArchive::mount_writable(d, 1, 2, 4).unwrap();
    let mut r = runtime();
    let init = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    let shell = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    let cli = r.spawn(&elf(), Spawn::default()).unwrap().pid;
    let path = "/data/netd.policy";
    assert_eq!(files.grant_policy_writer(shell), Err(Errno::Permission));
    files.bind(init).unwrap();
    files.inherit(init, shell).unwrap();
    files.grant_policy_writer(shell).unwrap();
    files.inherit(shell, cli).unwrap();
    let before = files.disk_cost();
    assert_eq!(
        files.open(init, path, OpenOptions(6)),
        Err(Errno::Permission)
    );
    assert_eq!(files.mkdir(init, path), Err(Errno::Permission));
    assert_eq!(
        files.rename(init, "/data/other", path),
        Err(Errno::Permission)
    );
    assert_eq!(files.disk_cost(), before);
    let fd = files.open(cli, path, OpenOptions(7)).unwrap();
    assert_eq!(files.write(fd, &[0xa5; 160]), IoResult::Complete(160));
    files.close(fd);
    files.forget(cli);
    files.inherit(init, cli).unwrap();
    let before = files.disk_cost();
    assert_eq!(
        files.open(cli, path, OpenOptions(18)),
        Err(Errno::Permission)
    );
    assert_eq!(files.remove(cli, path, false), Err(Errno::Permission));
    assert_eq!(
        files.rename(cli, path, "/data/other"),
        Err(Errno::Permission)
    );
    let fd = files.open(cli, path, OpenOptions(1)).unwrap();
    assert_eq!(files.length(fd), Ok(160));
    assert_eq!(files.truncate(fd, 0), Err(Errno::Permission));
    files.close(fd);
    assert_eq!(files.disk_cost(), before);
}
