use super::{
    elf, runtime, Boot, Call, DeviceIo, Errno, Exit, IoResult, Spawn, SysResult, TestRuntime,
};
use crate::user_runtime::entropy::seed::{
    Approval, Descriptor, Error, Provider, Quality, Service, Source, WordResult,
};
use std::{assert, assert_eq, cell::Cell, panic, rc::Rc};
struct Seeds {
    calls: Rc<Cell<usize>>,
    limit: usize,
}
impl Provider for Seeds {
    fn descriptor(&self) -> Descriptor {
        Descriptor {
            source: Source::CpuRdseed,
            quality: Quality::HardwareSeed,
            supported: true,
            virtualized: true,
        }
    }
    fn try_word(&mut self) -> Result<WordResult, Error> {
        let calls = self.calls.get();
        self.calls.set(calls + 1);
        Ok(if calls < self.limit {
            WordResult::Ready([0x5a; 8])
        } else {
            WordResult::Retry
        })
    }
}
struct Io {
    key: crate::user_runtime::ServiceKey,
    source: Service<Seeds>,
    calls: Rc<Cell<usize>>,
    broken: u8,
    image: std::vec::Vec<u8>,
}
impl Io {
    fn new(approved: bool, limit: usize) -> Self {
        let calls = Rc::new(Cell::new(0));
        let mut source = Service::new(Seeds {
            calls: calls.clone(),
            limit,
        })
        .unwrap();
        if approved {
            source.approve(Approval::TrustCpuRdseed).unwrap();
        }
        Self {
            key: crate::user_runtime::ServiceKey::new().unwrap(),
            source,
            calls,
            broken: 0,
            image: elf(),
        }
    }
}
impl DeviceIo for Io {
    fn files(&mut self) -> Option<&mut dyn crate::user_runtime::FileServices> {
        Some(self)
    }
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::NotImplemented,
        }
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        IoResult::Failed {
            completed: 0,
            error: Errno::Permission,
        }
    }
    fn read_entropy(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        if self.broken != 0 {
            out[..8].fill(0x19);
            return if self.broken == 1 {
                IoResult::Complete(8)
            } else {
                IoResult::Failed {
                    completed: 8,
                    error: Errno::Io,
                }
            };
        }
        crate::user_runtime::entropy::read(&mut self.source, object, out)
    }
}
impl crate::user_runtime::FileServices for Io {
    fn key(&self) -> &crate::user_runtime::ServiceKey {
        &self.key
    }
    fn executable(
        &mut self,
        _: crate::user_runtime::Pid,
        path: &str,
        limit: usize,
    ) -> Result<&[u8], Errno> {
        if path != "/bin/entropy_client" {
            return Err(Errno::NotFound);
        }
        if self.image.len() > limit {
            return Err(Errno::TooBig);
        }
        Ok(&self.image)
    }
    fn inherit(
        &mut self,
        _: crate::user_runtime::Pid,
        _: crate::user_runtime::Pid,
    ) -> Result<(), Errno> {
        Ok(())
    }
}
fn invoke(r: &mut TestRuntime, io: &mut Io, number: u64, args: [u64; 3]) -> SysResult {
    r.syscall(Call { number, args }, io)
}
fn prepare(approved: bool, limit: usize) -> (TestRuntime, Boot, Io, u64, u64) {
    let mut r = runtime();
    let boot = r.spawn(&elf(), Spawn::default()).unwrap();
    let io = Io::new(approved, limit);
    let fd = r
        .grant(boot.pid, io.source.identity().object, true, false)
        .unwrap();
    let pointer = boot.stack - 128;
    r.memory.write(boot.space, pointer, &[0xa5; 80]).unwrap();
    r.dispatch().unwrap();
    (r, boot, io, fd, pointer)
}
fn unchanged(r: &mut TestRuntime, boot: Boot, pointer: u64) {
    let mut out = [0; 80];
    r.memory.read(boot.space, pointer, &mut out).unwrap();
    assert_eq!(out, [0xa5; 80]);
}
#[test]
fn syscall50_reads_only_explicit_source_and_preserves_existing_read() {
    let (mut r, boot, mut io, fd, pointer) = prepare(true, usize::MAX);
    assert_eq!(
        invoke(&mut r, &mut io, 0, [fd, pointer, 80]).abi(),
        -(Errno::NotImplemented as i64)
    );
    unchanged(&mut r, boot, pointer);
    assert_eq!(io.calls.get(), 0);
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 80]),
        SysResult::Return(80)
    );
    let mut out = [0; 80];
    r.memory.read(boot.space, pointer, &mut out).unwrap();
    assert_eq!(&out[..4], b"ERS1");
    assert_eq!(&out[48..], &[0x5a; 32]);
    assert_eq!(io.calls.get(), 4);
    assert_eq!(r.io_totals(), (640, 80));
}
#[test]
fn syscall50_checks_handle_rights_user_pages_and_length_before_source() {
    let (mut r, boot, mut io, fd, pointer) = prepare(true, usize::MAX);
    let write_only = r
        .grant(boot.pid, io.source.identity().object, false, true)
        .unwrap();
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd + 999, pointer, 80]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 50, [write_only, pointer, 80]),
        SysResult::Error(Errno::Permission)
    );
    for ptr in [0, u64::MAX, crate::user_runtime::USER_END - 40] {
        assert_eq!(
            invoke(&mut r, &mut io, 50, [fd, ptr, 80]),
            SysResult::Error(Errno::Fault)
        );
    }
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, boot.entry, 80]),
        SysResult::Error(Errno::Permission)
    );
    for len in [0, 48, 257] {
        assert_eq!(
            invoke(&mut r, &mut io, 50, [fd, pointer, len]),
            SysResult::Error(Errno::Invalid)
        );
    }
    let pipe = r.pipe(boot.pid, false).unwrap()[0];
    assert_eq!(
        invoke(&mut r, &mut io, 50, [pipe, pointer, 80]),
        SysResult::Error(Errno::Invalid)
    );
    assert_eq!(io.calls.get(), 0);
    assert_eq!(r.io_totals(), (0, 0));
    unchanged(&mut r, boot, pointer);
}
#[test]
fn syscall50_unapproved_partial_and_retired_never_publish() {
    for mode in 0..3 {
        let (mut r, boot, mut io, fd, pointer) =
            prepare(mode != 0, if mode == 1 { 1 } else { usize::MAX });
        if mode == 2 {
            io.source.revoke();
        }
        let expected = [Errno::Permission, Errno::Again, Errno::Stale][mode];
        assert_eq!(
            invoke(&mut r, &mut io, 50, [fd, pointer, 80]).abi(),
            -(expected as i64)
        );
        unchanged(&mut r, boot, pointer);
        assert_eq!(r.io_totals(), (560, 0));
        assert_eq!(io.calls.get(), if mode == 1 { 17 } else { 0 });
        r.exit(boot.pid, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        assert_eq!(r.stats().physical.free, 128);
    }
}
#[test]
fn syscall50_defends_against_short_and_failed_backend_progress() {
    for broken in [1, 2] {
        let (mut r, boot, mut io, fd, pointer) = prepare(true, usize::MAX);
        io.broken = broken;
        assert_eq!(
            invoke(&mut r, &mut io, 50, [fd, pointer, 80]),
            SysResult::Partial {
                completed: 0,
                external: 8,
                error: Errno::Io
            }
        );
        unchanged(&mut r, boot, pointer);
        assert_eq!(r.io_totals(), (560, 8));
    }
}
#[test]
fn syscall50_stale_replacement_and_foreign_runtime_tokens_are_denied() {
    let (mut r, boot, mut io, fd, pointer) = prepare(true, usize::MAX);
    let mut foreign = runtime();
    let other = foreign.spawn(&elf(), Spawn::default()).unwrap();
    foreign.dispatch().unwrap();
    assert_eq!(
        invoke(&mut foreign, &mut io, 50, [fd, other.stack - 128, 80]),
        SysResult::Error(Errno::BadHandle)
    );
    io.source
        .replace(Seeds {
            calls: io.calls.clone(),
            limit: usize::MAX,
        })
        .unwrap();
    io.source.approve(Approval::TrustCpuRdseed).unwrap();
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 80]).abi(),
        -(Errno::Stale as i64)
    );
    assert_eq!(io.calls.get(), 0);
    unchanged(&mut r, boot, pointer);
}
#[test]
fn syscall50_uses_original_global_budget_before_touching_provider() {
    use crate::task_runtime::policy::{Bandwidth, IoShaper};
    let mut r = runtime();
    r.io = IoShaper::new(Bandwidth {
        bytes: 561,
        period: 100,
        burst: 561,
    })
    .unwrap();
    let boot = r.spawn(&elf(), Spawn::default()).unwrap();
    let mut io = Io::new(true, usize::MAX);
    let fd = r
        .grant(boot.pid, io.source.identity().object, true, false)
        .unwrap();
    let pointer = boot.stack - 128;
    r.memory.write(boot.space, pointer, &[0xa5; 80]).unwrap();
    r.dispatch().unwrap();
    let duplicate = invoke(&mut r, &mut io, 16, [fd, 0, 0]).abi();
    assert!(duplicate > 0);
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 80]),
        SysResult::Return(80)
    );
    assert_eq!(
        invoke(&mut r, &mut io, 50, [duplicate as u64, pointer, 80]),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(io.calls.get(), 4);
    assert_eq!(r.io_totals(), (561, 80));
}
#[test]
fn syscall50_fork_inherits_only_granted_handle_and_releases_all_pages() {
    let (mut r, boot, mut io, fd, pointer) = prepare(true, usize::MAX);
    let child = r.fork(boot.pid, &mut io).unwrap();
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 80]),
        SysResult::Return(80)
    );
    r.exit(boot.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, child.pid);
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 80]),
        SysResult::Return(80)
    );
    assert_eq!(io.calls.get(), 8);
    io.source.revoke();
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 80]).abi(),
        -(Errno::Stale as i64)
    );
    r.exit(child.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}

#[test]
fn syscall50_spawn_path_inherits_only_explicit_read_capability() {
    let mut r = runtime();
    let parent = r.spawn(&elf(), Spawn::default()).unwrap();
    let mut io = Io::new(true, usize::MAX);
    let fd = r
        .grant(parent.pid, io.source.identity().object, true, false)
        .unwrap();
    let unshared = r
        .grant(parent.pid, io.source.identity().object, false, true)
        .unwrap();
    assert_eq!(
        r.spawn_path(
            parent.pid,
            "/bin/entropy_client",
            &[],
            &[],
            &[fd + 999],
            &mut io
        ),
        Err(Errno::BadHandle),
        "spawn cannot manufacture an entropy grant"
    );
    let missing = r
        .spawn_path(parent.pid, "/bin/entropy_client", &[], &[], &[], &mut io)
        .unwrap();
    assert_eq!(
        r.spawn_path(parent.pid, "/bin/entropy_client", &[], &[], &[fd], &mut io),
        Err(Errno::Again),
        "the existing image-load reservation must not be replenished by spawn"
    );
    assert_eq!(io.calls.get(), 0);
    r.tick().unwrap();
    let inherited = r
        .spawn_path(parent.pid, "/bin/entropy_client", &[], &[], &[fd], &mut io)
        .unwrap();
    r.exit(parent.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, missing.pid);
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, missing.stack - 128, 64]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(io.calls.get(), 0, "missing grant touched the provider");
    r.exit(missing.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, inherited.pid);
    let pointer = inherited.stack - 128;
    assert_eq!(
        invoke(&mut r, &mut io, 1, [fd, pointer, 1]),
        SysResult::Error(Errno::Permission),
        "spawn broadened the inherited read-only grant"
    );
    assert_eq!(
        invoke(&mut r, &mut io, 50, [unshared, pointer, 64]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(io.calls.get(), 0);
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 64]),
        SysResult::Return(64)
    );
    assert_eq!(io.calls.get(), 2);
    r.exit(inherited.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}

#[test]
fn syscall50_exec_preserves_read_only_grant_without_requiring_token_environment() {
    let (mut r, boot, mut io, fd, _) = prepare(true, usize::MAX);
    let before = r.io_totals();
    let crate::user_runtime::ExecOutcome::Replaced(replaced) = r
        .exec_path(boot.pid, "/bin/entropy_client", &[], &[], &mut io)
        .unwrap()
    else {
        panic!("single-thread entropy client exec was deferred");
    };
    assert_eq!((replaced.pid, replaced.task), (boot.pid, boot.task));
    assert!(replaced.space != boot.space);
    assert!(
        r.io_totals().0 > before.0,
        "exec reset the shared I/O account"
    );
    let pointer = replaced.stack - 128;
    assert_eq!(
        invoke(&mut r, &mut io, 1, [fd, pointer, 1]),
        SysResult::Error(Errno::Permission),
        "exec broadened the retained read-only grant"
    );
    assert_eq!(io.calls.get(), 0);
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 64]),
        SysResult::Error(Errno::Again),
        "exec must retain the exhausted original I/O budget"
    );
    assert_eq!(io.calls.get(), 0);
    r.tick().unwrap();
    assert_eq!(
        invoke(&mut r, &mut io, 50, [fd, pointer, 64]),
        SysResult::Return(64)
    );
    assert_eq!(io.calls.get(), 2);
    r.exit(replaced.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
