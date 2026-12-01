#![no_std]
#![no_main]
#[path = "../../../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../../mod.rs"]
pub mod device;
#[path = "../../../timekeeping/mod.rs"]
pub mod timekeeping;
#[path = "../spi.rs"]
mod hardware;
#[path = "../../../memory/mod.rs"]
pub mod memory;
use core::{
    arch::{asm, global_asm},
    fmt::{self, Write},
    format_args,
};
use device::spi::{Mode, Wiring};
use runtime_policy::{Bandwidth, IoAdmission, IoShaper, Scheduler};
global_asm!(".section .text.boot,\"ax\"\n.global _start\n_start:\ncpsid if\nmrs r0,cpsr\nand r0,r0,#31\ncmp r0,#26\nbne 1f\nmov r0,#0\nmcr p15,4,r0,c1,c1,2\nadr r0,1f\nmsr ELR_hyp,r0\nmov r0,#0xd3\nmsr SPSR_hyp,r0\neret\n1:\nldr sp, =0x20080000\nmrc p15,0,r0,c1,c0,2\norr r0,r0,#0xf00000\nmcr p15,0,r0,c1,c0,2\nisb\nmov r0,#0x40000000\nvmsr fpexc,r0\nbl kernel_main\nb .");
fn read(at: usize) -> u32 {
    unsafe { (at as *const u32).read_volatile() }
}
fn write(at: usize, value: u32) {
    unsafe {
        (at as *mut u32).write_volatile(value);
    }
}
struct Uart;
impl Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            unsafe {
                asm!("svc 0x123456", inout("r0") 3usize => _, in("r1") &byte, options(nostack));
            }
        }
        Ok(())
    }
}
fn exit(code: u32) -> ! {
    let block = [0x20026u32, code];
    unsafe {
        asm!("svc 0x123456",in("r0")0x20u32,in("r1")block.as_ptr(),options(noreturn));
    }
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = Uart.write_fmt(format_args!("FAIL {info}\n"));
    exit(1)
}
#[no_mangle]
extern "C" fn kernel_main() -> ! {
    let _ = Uart.write_str("ELARA_SPI_PROBE_BOOT\n");
    write(0xe0101008, 0);
    write(0xe0101000, u32::MAX);
    write(0xe0101008, 0xc2);
    let _ = Uart.write_fmt(format_args!(
        "SPI_PID {:x} {:x} {:x} {:x} CID {:x} {:x} {:x} {:x}\n",
        read(0xe0104fe0),
        read(0xe0104fe4),
        read(0xe0104fe8),
        read(0xe0104fec),
        read(0xe0104ff0),
        read(0xe0104ff4),
        read(0xe0104ff8),
        read(0xe0104ffc)
    ));
    let mut host = hardware::Pl022::new(0xe0104000).unwrap();
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 4096,
        period: 1000,
        burst: 4096,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(owner, budget).unwrap();
    for mode in [Mode::Mode0, Mode::Mode1, Mode::Mode2, Mode::Mode3] {
        let clock = host
            .configure(50_000_000, 1_000_000, mode, Wiring::ControllerLoopback)
            .unwrap();
        assert_eq!(clock.hz, 1_000_000);
        let tx: [u8; 256] = core::array::from_fn(|i| (i as u8).wrapping_mul(37));
        let mut rx = [0xa5; 256];
        let permit = match shaper.admit(owner, 256, 0) {
            IoAdmission::Permit(p) => p,
            _ => panic!("shared SPI budget"),
        };
        host.transfer(&tx, &mut rx, || (!read(0xe0101004)) as u64 / 50)
            .unwrap();
        assert_eq!(rx, tx);
        shaper.complete(permit, 256).unwrap();
    }
    assert_eq!(shaper.totals(), (1024, 1024));
    // The runner connects an actual SSI flash model to the first enumerated
    // SSP bus (AN536 SPI2). This transaction crosses the controller boundary.
    let mut external = hardware::Pl022::new(0xe0106000).unwrap();
    external
        .configure(50_000_000, 1_000_000, Mode::Mode0, Wiring::External)
        .unwrap();
    let permit = match shaper.admit(owner, 4, 0) {
        IoAdmission::Permit(p) => p,
        _ => panic!("SPI slave budget"),
    };
    let mut identity = [0xa5; 4];
    external
        .transfer(&[0x9f, 0, 0, 0], &mut identity, || {
            (!read(0xe0101004)) as u64 / 50
        })
        .unwrap();
    assert_eq!(
        &identity[1..],
        &[0x20, 0x20, 0x14],
        "SPI external JEDEC identity"
    );
    shaper.complete(permit, 4).unwrap();
    assert_eq!(shaper.totals(), (1028, 1028));
    external.stop().unwrap();
    let _ = Uart.write_str("PASS pl022_external_m25p80_jedec_shared_budget_1028\n");
    host.stop().unwrap();
    assert_eq!(
        host.transfer(&[0], &mut [0], || 0),
        Err(device::Error::NotRunning)
    );
    let _=Uart.write_str("PASS pl022_real_fifo_spi_four_modes_1024_bytes_shared_budget\nPASS pl022_stop_denies_transfer\n");
    exit(0)
}
