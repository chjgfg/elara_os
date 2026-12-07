//! Guest-only Intel architectural PMU startup probe. This is neither continuous
//! PMU sampling nor the timer-profile source. No host/Windows setting is touched.
//! Local CLI excludes ordinary IRQ competitors, not NMI/SMI PMU users. Trusted
//! architectural CPUID/MSRs are required: this shim has no #GP fixup facility.
//! An advertised hypervisor is rejected before any MSR access; hidden or lying
//! hypervisors remain outside the trusted-platform contract.
use crate::diagnostics::pmu::{self, Backend, Capabilities, Outcome, Register};
use core::arch::{asm, x86_64::__cpuid};

struct Hardware {
    cpu: u16,
}

impl Backend for Hardware {
    fn capabilities(&mut self) -> Capabilities {
        // SAFETY: x86-64 CPUID is available; unsupported leaf 0AH is not queried.
        let base = unsafe { __cpuid(0) };
        let mut vendor = [0; 12];
        vendor[..4].copy_from_slice(&base.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&base.edx.to_le_bytes());
        vendor[8..].copy_from_slice(&base.ecx.to_le_bytes());
        let hypervisor = base.eax >= 1 && unsafe { __cpuid(1) }.ecx & (1 << 31) != 0;
        let (version, counters, width) = if base.eax >= 10 {
            let leaf = unsafe { __cpuid(10) };
            (
                (leaf.eax & 255) as u8,
                (leaf.edx & 31) as u8,
                ((leaf.edx >> 5) & 255) as u8,
            )
        } else {
            (0, 0, 0)
        };
        Capabilities {
            vendor,
            hypervisor,
            maximum_leaf: base.eax,
            version,
            counters,
            width,
            cpu: self.cpu,
        }
    }

    fn read_msr(&mut self, register: Register) -> u64 {
        let low: u32;
        let high: u32;
        // SAFETY: policy gates Intel architectural PMU v2+, fixed0, valid width;
        // the outer call holds local IRQs disabled. No arbitrary MSR is exposed.
        unsafe {
            asm!("lfence", "rdmsr", "lfence", in("ecx") register as u32,
            out("eax") low, out("edx") high, options(nostack));
        }
        u64::from(low) | (u64::from(high) << 32)
    }

    fn write_msr(&mut self, register: Register, value: u64) {
        // SAFETY: same enumeration/IRQ gate as read_msr. Policy preserves every
        // other enable field and W1C touches only newly introduced fixed0 status.
        unsafe {
            asm!("wrmsr", in("ecx") register as u32, in("eax") value as u32,
            in("edx") (value >> 32) as u32, options(nostack));
        }
    }

    fn work(&mut self, iterations: u32) {
        let value = 0x4d595df4d0f33173u64;
        // SAFETY: finite register-only integer work. Volatile asm cannot become
        // a synthetic constant; the exact policy supplies 4096 loop iterations.
        // The measured delta also includes ring-zero read/call wrapper work.
        unsafe {
            asm!("2:", "add {value}, 17", "rol {value}, 7",
            "xor {value}, 85", "dec {remaining:e}", "jnz 2b",
            value = inout(reg) value => _, remaining = inout(reg) iterations => _,
            options(nomem, nostack));
        }
    }
}

pub fn probe(cpu: u16) -> Outcome {
    let flags: u64;
    // SAFETY: kernel privilege, balanced stack, no MSR access before CLI. The
    // exact saved RFLAGS (including an originally clear IF) is restored below.
    unsafe {
        asm!("pushfq", "pop {}", "cli", out(reg) flags);
    }
    let outcome = pmu::probe(&mut Hardware { cpu });
    // SAFETY: restore only the trusted flags captured by this same kernel call.
    unsafe {
        asm!("push {}", "popfq", in(reg) flags);
    }
    outcome
}
