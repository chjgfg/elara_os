//! Each CPU owns a TSS/GDT and idle stack. Never share a busy TSS across cores.
use core::sync::atomic::{AtomicU8, Ordering};
use core::{arch::asm, ptr::addr_of_mut};

#[cfg(feature = "network-external-probe")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyError {
    Unsupported,
    Unavailable,
}

#[cfg(feature = "network-external-probe")]
enum SeedSample {
    Ready(u64),
    Retry,
}

/// Read one nonzero seed from the CPU's hardware entropy source.
///
/// The probe uses RDSEED rather than RDRAND because TCP initial sequence
/// numbers need fresh seed material. Unsupported CPUs and exhausted retries
/// fail closed; callers must not substitute a fixed seed.
#[cfg(feature = "network-external-probe")]
pub fn trusted_network_seed() -> Result<u64, EntropyError> {
    const MAX_RETRIES: usize = 16;
    let max_leaf = unsafe { core::arch::x86_64::__cpuid(0) }.eax;
    if max_leaf < 7 || unsafe { core::arch::x86_64::__cpuid_count(7, 0) }.ebx & (1 << 18) == 0 {
        return Err(EntropyError::Unsupported);
    }

    for _ in 0..MAX_RETRIES {
        let sample = unsafe {
            let value: u64;
            let carry: u8;
            asm!(
                "rdseed {value}",
                "setc {carry}",
                value = lateout(reg) value,
                carry = lateout(reg_byte) carry,
                options(nostack)
            );
            if carry == 1 && value != 0 {
                SeedSample::Ready(value)
            } else {
                SeedSample::Retry
            }
        };
        match sample {
            SeedSample::Ready(seed) => return Ok(seed),
            SeedSample::Retry => core::hint::spin_loop(),
        }
    }
    Err(EntropyError::Unavailable)
}

#[no_mangle]
pub static XSAVE_ENABLED: AtomicU8 = AtomicU8::new(0);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextMode {
    FxSave,
    Avx,
}
/// Explicit capability fallback. Only x87/SSE/AVX are enabled, never AVX-512.
pub extern "C" fn enable_fpu() -> u64 {
    let f = unsafe { core::arch::x86_64::__cpuid(1) };
    let supported = f.ecx & (1 << 26 | 1 << 28) == (1 << 26 | 1 << 28)
        && unsafe { core::arch::x86_64::__cpuid_count(13, 0) }.eax & 7 == 7;
    let mode = if supported {
        unsafe {
            asm!("mov rax,cr4","or rax,0x40000","mov cr4,rax",out("rax")_,options(nostack));
            asm!("xsetbv",in("ecx")0u32,in("eax")7u32,in("edx")0u32,options(nostack));
        }
        assert_eq!(
            unsafe { core::arch::x86_64::__cpuid_count(13, 0) }.ebx,
            832,
            "unsupported enabled XSAVE layout"
        );
        ContextMode::Avx
    } else {
        ContextMode::FxSave
    };
    let value = u8::from(mode == ContextMode::Avx);
    if crate::smp::cpu() == 0 {
        XSAVE_ENABLED.store(value, Ordering::Release);
    } else {
        assert_eq!(
            XSAVE_ENABLED.load(Ordering::Acquire),
            value,
            "heterogeneous FPU capabilities"
        );
    }
    value as u64
}
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Tss {
    reserved: u32,
    rsp: [u64; 3],
    reserved2: u64,
    ist: [u64; 7],
    reserved3: u64,
    reserved4: u16,
    iomap: u16,
}
const TSS: Tss = Tss {
    reserved: 0,
    rsp: [0; 3],
    reserved2: 0,
    ist: [0; 7],
    reserved3: 0,
    reserved4: 0,
    iomap: 104,
};
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Stack([u8; 65536]);
static mut TASKS: [Tss; 16] = [TSS; 16];
static mut TABLES: [[u64; 7]; 16] = [[0; 7]; 16];
static mut STACKS: [Stack; 16] = [Stack([0; 65536]); 16];
pub fn stack(cpu: usize) -> u64 {
    assert!(cpu < 16);
    unsafe {
        addr_of_mut!(STACKS)
            .cast::<Stack>()
            .add(cpu)
            .cast::<u8>()
            .add(65536) as u64
    }
}
pub fn initialize(cpu: usize) {
    assert!(cpu < 16);
    #[repr(C, packed)]
    struct Descriptor {
        limit: u16,
        address: u64,
    }
    unsafe {
        let task = addr_of_mut!(TASKS).cast::<Tss>().add(cpu);
        addr_of_mut!((*task).rsp)
            .cast::<u64>()
            .write_unaligned(stack(cpu));
        let base = task as u64;
        let gdt = addr_of_mut!(TABLES).cast::<[u64; 7]>().add(cpu);
        gdt.write([
            0,
            0x00af9a000000ffff,
            0x00cf92000000ffff,
            0x00affa000000ffff,
            0x00cff2000000ffff,
            103 | ((base & 0xffffff) << 16) | (0x89 << 40) | (((base >> 24) & 255) << 56),
            base >> 32,
        ]);
        let d = Descriptor {
            limit: 55,
            address: gdt as u64,
        };
        asm!("lgdt [{}]",in(reg)&d,options(readonly,nostack));
        asm!("mov ds,ax","mov es,ax","mov ss,ax",in("ax")0x10u16,options(nostack));
        asm!("ltr ax",in("ax")0x28u16,options(nostack));
    }
}
pub fn set_rsp0(cpu: usize, top: u64) {
    assert!(cpu < 16 && top.is_multiple_of(16));
    unsafe {
        addr_of_mut!((*addr_of_mut!(TASKS).cast::<Tss>().add(cpu)).rsp)
            .cast::<u64>()
            .write_unaligned(top);
    }
}
