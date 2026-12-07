use super::*;
use crate::task_runtime::policy::Bandwidth;
use crate::user_runtime::large_exec::{ExecutableInfo, ExecutableKind, SnapshotBuffer, MAX_BYTES};

#[test]
fn large_size_and_copy_boundaries_are_exact() {
    assert_eq!(ExecutableInfo::new(EXEC_BYTES), Err(Errno::TooBig));
    assert_eq!(ExecutableInfo::new(MAX_BYTES + 1), Err(Errno::TooBig));
    let info = ExecutableInfo::new(1_022_328).unwrap();
    assert_eq!((info.pages(), info.io_bytes()), (250, 1_022_464));
    let mut buffer = SnapshotBuffer::new(ExecutableInfo::new(EXEC_BYTES + 1).unwrap()).unwrap();
    assert_eq!(buffer.copy_at(1, &[1]), Err(Errno::Invalid));
    assert!(buffer.seal().is_err());
}
#[test]
fn original_small_loader_gate_still_rejects_large_image() {
    let mut bytes = elf();
    bytes.resize(EXEC_BYTES + 1, 0);
    let set = ExecutableSet::single(&bytes);
    assert!(super::super::linker::LinkPlan::new(&set).is_err());
    let pages = bytes.len().div_ceil(PAGE_SIZE as usize);
    assert!(super::super::linker::LinkPlan::large_single(&set, pages, 128).is_ok());
    assert!(super::super::linker::LinkPlan::large_single(&set, pages - 1, 128).is_err());
    assert!(
        super::super::linker::LinkPlan::large_single(&set, pages, pages + STACK_PAGES).is_err()
    );
}
#[test]
fn kernel_snapshot_charge_shares_the_original_page_quota() {
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                pages: 12,
                ..Spawn::default()
            },
        )
        .unwrap();
    let before = r.memory.usage(p.space).unwrap();
    let charge = r.memory.reserve_kernel_backed(p.space, 6).unwrap();
    let during = r.memory.usage(p.space).unwrap();
    assert_eq!(during.committed, before.committed + 6);
    assert_eq!(during.kernel_backed, 6);
    assert_eq!(during.resident, before.resident);
    assert!(r.memory.reserve_kernel_backed(p.space, 1).is_err());
    assert!(r
        .memory
        .map(p.space, IMAGE_END, 7, Permissions::WRITE, Source::Anonymous)
        .is_err());
    r.memory.release_kernel_backed(charge).unwrap();
    assert_eq!(r.memory.usage(p.space).unwrap(), before);
}
#[test]
fn foreign_manager_cannot_release_snapshot_charge() {
    let mut a = runtime();
    let mut b = runtime();
    let p = a.spawn(&elf(), Spawn::default()).unwrap();
    let charge = a.memory.reserve_kernel_backed(p.space, 1).unwrap();
    let (error, charge) = b.memory.release_kernel_backed(charge).unwrap_err();
    assert_eq!(error, VmError::Stale);
    a.memory.release_kernel_backed(charge).unwrap();
}

struct LargeFiles {
    key: ServiceKey,
    caller: Pid,
    bytes: Vec<u8>,
    deny: bool,
    failed: bool,
    inherited: bool,
}
impl FileServices for LargeFiles {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn large_executable_info(&mut self, caller: Pid, _: &str) -> Result<ExecutableKind, Errno> {
        if caller != self.caller || self.deny {
            return Err(Errno::Permission);
        }
        ExecutableInfo::new(self.bytes.len()).map(ExecutableKind::Large)
    }
    fn large_executable(
        &mut self,
        caller: Pid,
        path: &str,
        info: ExecutableInfo,
    ) -> crate::user_runtime::large_exec::SnapshotRead {
        let outcome = (|| {
            self.large_executable_info(caller, path)?;
            if self.failed {
                return Err(Errno::Io);
            }
            let mut buffer = SnapshotBuffer::new(info)?;
            buffer.copy_at(0, &self.bytes)?;
            buffer.seal()
        })();
        crate::user_runtime::large_exec::SnapshotRead {
            outcome,
            charged_bytes: info.io_bytes(),
        }
    }
    fn inherit(&mut self, parent: Pid, _: Pid) -> Result<(), Errno> {
        if parent != self.caller {
            return Err(Errno::Permission);
        }
        self.inherited = true;
        Ok(())
    }
}
impl DeviceIo for LargeFiles {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::Permission,
        }
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::Permission,
        }
    }
}
#[test]
fn real_spawn_path_uses_the_owned_snapshot_and_settles_all_exits() {
    for case in 0..4 {
        let mut r = runtime();
        let p = r
            .spawn(
                &elf(),
                Spawn {
                    bandwidth: Bandwidth {
                        bytes: MAX_BYTES as u64,
                        period: 1,
                        burst: MAX_BYTES as u64,
                    },
                    ..Spawn::default()
                },
            )
            .unwrap();
        let before = r.memory.usage(p.space).unwrap();
        let mut bytes = elf();
        bytes.resize(EXEC_BYTES + 1, 0);
        if case == 3 {
            bytes[0] = 0;
        }
        let mut io = LargeFiles {
            key: ServiceKey::new().unwrap(),
            caller: p.pid,
            bytes,
            deny: case == 1,
            failed: case == 2,
            inherited: false,
        };
        let result = r.spawn_path(p.pid, "/bin/ordinary-name", &[], &[], &[], &mut io);
        assert_eq!(r.memory.usage(p.space).unwrap(), before);
        assert_eq!(result.is_ok(), case == 0);
        assert_eq!(io.inherited, case == 0);
        if case == 0 {
            let child = result.unwrap();
            r.exit(child.pid, Exit::Code(0)).unwrap();
        }
    }
}

fn relative_elf(count: usize) -> Vec<u8> {
    let mut bytes = vec![0; 0x12000];
    bytes[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (at, value, n) in [
        (16, 3, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, 0x1000, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 3, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 0, 8),
        (80, 0, 8),
        (96, 0x2000, 8),
        (104, 0x2000, 8),
        (112, 4096, 8),
        (120, 1, 4),
        (124, 6, 4),
        (128, 0x2000, 8),
        (136, 0x2000, 8),
        (152, 0x10000, 8),
        (160, 0x10000, 8),
        (168, 4096, 8),
        (176, 2, 4),
        (180, 6, 4),
        (184, 0x2000, 8),
        (192, 0x2000, 8),
        (208, 64, 8),
        (216, 64, 8),
        (224, 8, 8),
        (0x2000, 7, 8),
        (0x2008, 0x3000, 8),
        (0x2010, 8, 8),
        (0x2018, count as u64 * 24, 8),
        (0x2020, 9, 8),
        (0x2028, 24, 8),
    ] {
        put(&mut bytes, at, value, n);
    }
    for i in 0..count {
        let at = 0x3000 + i * 24;
        put(&mut bytes, at, 0x10000 + (i as u64 % 512) * 8, 8);
        put(&mut bytes, at + 8, 8, 8);
        put(&mut bytes, at + 16, 0x1000, 8);
    }
    bytes
}
#[test]
fn large_relative_budget_is_separate_from_normal_dynamic_linking() {
    let bytes = relative_elf(1472);
    assert!(Image::parse(&bytes).is_err());
    let set = ExecutableSet::single(&bytes);
    let pages = bytes.len().div_ceil(PAGE_SIZE as usize);
    assert!(super::super::linker::LinkPlan::large_single(&set, pages, 128).is_ok());
    let mut symbol = bytes.clone();
    put(&mut symbol, 0x3008, (1u64 << 32) | 8, 8);
    assert!(Image::parse_large(&symbol).is_err());
    let mut kind = bytes.clone();
    put(&mut kind, 0x3008, 1, 8);
    assert!(Image::parse_large(&kind).is_err());
    let mut target = bytes.clone();
    put(&mut target, 0x3000, 0x1000, 8);
    let bad_set = ExecutableSet::single(&target);
    assert!(super::super::linker::LinkPlan::large_single(&bad_set, pages, 128).is_err());
    let over = relative_elf(2049);
    assert!(Image::parse_large(&over).is_err());
}
