use super::{
    elf, runtime, Boot, Call, DeviceIo, Errno, Exit, IoResult, Spawn, SysResult, TestRuntime,
};
use core::{assert, assert_eq};
struct Io {
    calls: usize,
    mode: u8,
    ticks: u64,
}
impl DeviceIo for Io {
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
    fn read_tls_time(&mut self, object: u64, ticks: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, 0x5000_0000_0000_0001);
        assert_eq!(out.len(), 160);
        self.calls += 1;
        self.ticks = ticks;
        out.fill(0x37);
        match self.mode {
            1 => IoResult::Complete(8),
            2 => IoResult::Failed {
                completed: 8,
                error: Errno::Stale,
            },
            3 => IoResult::Failed {
                completed: 0,
                error: Errno::Permission,
            },
            _ => IoResult::Complete(160),
        }
    }
}
fn prepare() -> (TestRuntime, Boot, Io, u64, u64) {
    let mut r = runtime();
    let boot = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r
        .grant(boot.pid, 0x5000_0000_0000_0001, true, false)
        .unwrap();
    let ptr = boot.stack - 256;
    r.memory.write(boot.space, ptr, &[0xa5; 160]).unwrap();
    r.dispatch().unwrap();
    (
        r,
        boot,
        Io {
            calls: 0,
            mode: 0,
            ticks: 0,
        },
        fd,
        ptr,
    )
}
fn invoke(r: &mut TestRuntime, io: &mut Io, args: [u64; 3]) -> SysResult {
    r.syscall(Call { number: 52, args }, io)
}
fn unchanged(r: &mut TestRuntime, boot: Boot, ptr: u64) {
    let mut out = [0; 160];
    r.memory.read(boot.space, ptr, &mut out).unwrap();
    assert_eq!(out, [0xa5; 160]);
}
#[test]
fn time_read_authorizes_handle_rights_exact_length_and_pinned_pages_before_backend() {
    let (mut r, boot, mut io, fd, ptr) = prepare();
    let write = r
        .grant(boot.pid, 0x5000_0000_0000_0001, false, true)
        .unwrap();
    let pipe = r.pipe(boot.pid, false).unwrap()[0];
    for (args, error) in [
        ([fd + 900, ptr, 160], Errno::BadHandle),
        ([write, ptr, 160], Errno::Permission),
        ([pipe, ptr, 160], Errno::Invalid),
        ([fd, ptr, 0], Errno::Invalid),
        ([fd, ptr, 159], Errno::Invalid),
        ([fd, ptr, 161], Errno::Invalid),
        ([fd, 0, 160], Errno::Fault),
        ([fd, u64::MAX, 160], Errno::Fault),
        ([fd, boot.entry, 160], Errno::Permission),
        ([fd, crate::user_runtime::USER_END - 80, 160], Errno::Fault),
    ] {
        assert_eq!(invoke(&mut r, &mut io, args), SysResult::Error(error));
    }
    assert_eq!(io.calls, 0);
    unchanged(&mut r, boot, ptr);
    assert_eq!(r.io_totals(), (0, 0));
    assert_eq!(
        invoke(&mut r, &mut io, [fd, ptr, 160]),
        SysResult::Return(160)
    );
    let mut out = [0; 160];
    r.memory.read(boot.space, ptr, &mut out).unwrap();
    assert_eq!(out, [0x37; 160]);
    assert_eq!(io.calls, 1);
    assert_eq!(io.ticks, r.now());
    r.exit(boot.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn short_failed_and_unapproved_time_never_publish_partial_snapshot() {
    for mode in 1..=3 {
        let (mut r, boot, mut io, fd, ptr) = prepare();
        io.mode = mode;
        assert_eq!(
            invoke(&mut r, &mut io, [fd, ptr, 160]).abi(),
            -([Errno::Io, Errno::Stale, Errno::Permission][(mode - 1) as usize] as i64)
        );
        unchanged(&mut r, boot, ptr);
        assert_eq!(io.calls, 1);
        r.exit(boot.pid, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        assert_eq!(r.stats().physical.free, 128);
    }
}
#[test]
fn time_read_consumes_original_io_budget_and_close_revokes_handle() {
    use crate::task_runtime::policy::{Bandwidth, IoShaper};
    let mut r = runtime();
    r.io = IoShaper::new(Bandwidth {
        bytes: 512,
        period: 100,
        burst: 512,
    })
    .unwrap();
    let boot = r.spawn(&elf(), Spawn::default()).unwrap();
    let fd = r
        .grant(boot.pid, 0x5000_0000_0000_0001, true, false)
        .unwrap();
    let ptr = boot.stack - 256;
    let mut io = Io {
        calls: 0,
        mode: 0,
        ticks: 0,
    };
    r.dispatch().unwrap();
    assert_eq!(invoke(&mut r, &mut io, [fd, ptr, 160]).abi(), 160);
    let before = r.io_totals();
    assert!(before.0 + before.1 >= 512);
    assert_eq!(
        invoke(&mut r, &mut io, [fd, ptr, 160]),
        SysResult::Error(Errno::Again)
    );
    assert_eq!(io.calls, 1);
    assert_eq!(
        r.syscall(
            Call {
                number: 8,
                args: [fd, 0, 0]
            },
            &mut io
        )
        .abi(),
        0
    );
    assert_eq!(
        invoke(&mut r, &mut io, [fd, ptr, 160]),
        SysResult::Error(Errno::BadHandle)
    );
}
