use super::{
    elf, runtime, Boot, Call, DeviceIo, Errno, Exit, IoResult, Spawn, SysResult, TestRuntime,
};
use crate::memory::{Access, Permissions, Source, PAGE_SIZE};
use crate::task_runtime::policy::{Bandwidth, IoShaper};
use crate::user_runtime::time::{AUTHENTICATED_COST, REQUEST_BYTES, RESPONSE_BYTES};
use core::{assert, assert_eq};

struct Io {
    calls: usize,
    fail: bool,
}
impl DeviceIo for Io {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        panic!("generic I/O must not authorize time");
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("generic I/O must not authorize time");
    }
    fn begin_authenticated_time(
        &mut self,
        object: u64,
        _: u64,
        bytes: &mut [u8],
    ) -> Result<(), Errno> {
        assert_eq!(object, 7);
        assert_eq!(bytes.len(), REQUEST_BYTES);
        self.calls += 1;
        bytes.fill(0x37);
        if self.fail {
            Err(Errno::Permission)
        } else {
            Ok(())
        }
    }
    fn complete_authenticated_time(
        &mut self,
        object: u64,
        _: u64,
        bytes: &[u8],
    ) -> Result<(), Errno> {
        assert_eq!(object, 7);
        assert_eq!(bytes, [0xa5; 392]);
        self.calls += 1;
        if self.fail {
            Err(Errno::Permission)
        } else {
            Ok(())
        }
    }
}
fn prepare() -> (TestRuntime, Boot, Io, u64, u64) {
    let mut r = runtime();
    let boot = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r.grant(boot.pid, 7, true, true).unwrap();
    // Cross a page boundary so both pins and full range access are required.
    let ptr = boot.stack - PAGE_SIZE - 512;
    r.memory
        .write(boot.space, ptr, &[0xa5; RESPONSE_BYTES])
        .unwrap();
    r.dispatch().unwrap();
    (
        r,
        boot,
        Io {
            calls: 0,
            fail: false,
        },
        fd,
        ptr,
    )
}
fn invoke(r: &mut TestRuntime, io: &mut Io, number: u64, args: [u64; 3]) -> SysResult {
    r.syscall(Call { number, args }, io)
}
fn unchanged(r: &mut TestRuntime, boot: Boot, ptr: u64) {
    let mut bytes = [0; RESPONSE_BYTES];
    r.memory.read(boot.space, ptr, &mut bytes).unwrap();
    assert!(
        bytes.iter().all(|byte| *byte == 0xa5),
        "authenticated-time failure must not publish a partial response"
    );
}
fn reclaimed(mut r: TestRuntime, boot: Boot) {
    r.exit(boot.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        r.stats().physical.free,
        128,
        "both user pages must be unpinned"
    );
}
#[test]
fn authenticated_exchange_requires_rw_handle_exact_length_and_full_access_before_io() {
    let (mut r, boot, mut io, fd, ptr) = prepare();
    let read = r.grant(boot.pid, 7, true, false).unwrap();
    let write = r.grant(boot.pid, 7, false, true).unwrap();
    let pipe = r.pipe(boot.pid, false).unwrap()[0];
    for number in [53, 54] {
        let len = if number == 53 { 1024 } else { 392 };
        for (args, error) in [
            ([fd + 999, ptr, len], Errno::BadHandle),
            ([read, ptr, len], Errno::Permission),
            ([write, ptr, len], Errno::Permission),
            ([pipe, ptr, len], Errno::Permission),
            ([fd, ptr, 0], Errno::Invalid),
            ([fd, ptr, 1473], Errno::Invalid),
            ([fd, 0, len], Errno::Fault),
            ([fd, u64::MAX, len], Errno::Fault),
            ([fd, crate::user_runtime::USER_END - 80, len], Errno::Fault),
        ] {
            assert_eq!(
                invoke(&mut r, &mut io, number, args),
                SysResult::Error(error)
            );
        }
    }
    for len in [1, 1023, 1025, 1472] {
        assert_eq!(
            invoke(&mut r, &mut io, 53, [fd, ptr, len]),
            SysResult::Error(Errno::Invalid)
        );
    }
    assert_eq!(
        invoke(&mut r, &mut io, 53, [fd, boot.entry, 1024]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(io.calls, 0);
    assert_eq!(r.io_totals(), (0, 0));
    unchanged(&mut r, boot, ptr);
    assert_eq!(
        invoke(&mut r, &mut io, 53, [fd, ptr, 1024]),
        SysResult::Return(1024)
    );
    let mut bytes = [0; 1024];
    r.memory.read(boot.space, ptr, &mut bytes).unwrap();
    assert_eq!(bytes, [0x37; 1024]);
    assert_eq!(io.calls, 1);
    assert_eq!(r.io_totals(), (AUTHENTICATED_COST, AUTHENTICATED_COST));
    reclaimed(r, boot);
}
#[test]
fn authenticated_exchange_failed_backend_is_charged_but_cannot_publish_partial_request() {
    for number in [53, 54] {
        let (mut r, boot, mut io, fd, ptr) = prepare();
        io.fail = true;
        let len = if number == 53 { 1024 } else { 392 };
        assert_eq!(
            invoke(&mut r, &mut io, number, [fd, ptr, len]),
            SysResult::Error(Errno::Permission)
        );
        unchanged(&mut r, boot, ptr);
        assert_eq!(io.calls, 1);
        assert_eq!(r.io_totals(), (AUTHENTICATED_COST, AUTHENTICATED_COST));
        reclaimed(r, boot);
    }
}
#[test]
fn authenticated_exchange_checks_both_pages_and_readonly_response_input() {
    let (mut r, boot, mut io, fd, _) = prepare();
    // Protection is a whole-region operation. Two separately owned VMAs prove
    // the range check does not stop at the first writable page.
    let base = crate::user_runtime::IMAGE_END;
    for page in [base, base + PAGE_SIZE] {
        r.memory
            .map(boot.space, page, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap();
    }
    let ptr = base + PAGE_SIZE - 512;
    r.memory
        .write(boot.space, ptr, &[0xa5; RESPONSE_BYTES])
        .unwrap();
    let second = base + PAGE_SIZE;
    r.memory
        .protect(boot.space, second, Permissions::READ)
        .unwrap();
    assert_eq!(
        invoke(&mut r, &mut io, 53, [fd, ptr, 1024]),
        SysResult::Error(Errno::Fault)
    );
    unchanged(&mut r, boot, ptr);
    assert_eq!(io.calls, 0);
    assert_eq!(r.io_totals(), (0, 0));
    // Input validation accepts read-only memory; no unnecessary write authority.
    r.memory
        .protect(boot.space, ptr & !(PAGE_SIZE - 1), Permissions::READ)
        .unwrap();
    assert!(r
        .memory
        .check_access(boot.space, ptr, 392, Access::Read)
        .is_ok());
    assert_eq!(
        invoke(&mut r, &mut io, 54, [fd, ptr, 392]),
        SysResult::Return(0)
    );
    assert_eq!(io.calls, 1);
    reclaimed(r, boot);
}
#[test]
fn authenticated_exchange_uses_original_budget_and_close_revokes_control() {
    for number in [53, 54] {
        let (mut r, boot, mut io, fd, ptr) = prepare();
        r.io = IoShaper::new(Bandwidth {
            bytes: AUTHENTICATED_COST,
            period: 100,
            burst: AUTHENTICATED_COST,
        })
        .unwrap();
        r.io.register(boot.task, Spawn::default().bandwidth)
            .unwrap();
        let len = if number == 53 { 1024 } else { 392 };
        io.fail = true;
        assert_eq!(
            invoke(&mut r, &mut io, number, [fd, ptr, len]),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(
            invoke(&mut r, &mut io, number, [fd, ptr, len]),
            SysResult::Error(Errno::Again)
        );
        assert_eq!(io.calls, 1);
        unchanged(&mut r, boot, ptr);
        assert_eq!(invoke(&mut r, &mut io, 8, [fd, 0, 0]), SysResult::Return(0));
        assert_eq!(
            invoke(&mut r, &mut io, number, [fd, ptr, len]),
            SysResult::Error(Errno::BadHandle)
        );
        reclaimed(r, boot);
    }
}
