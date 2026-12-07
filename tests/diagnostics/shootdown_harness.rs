//! Host harness for the production TLB publication protocol; no hardware runs.
#![allow(dead_code)]
#![allow(non_upper_case_globals)]
mod memory {
    pub struct Affinity {
        pub apic: u32,
    }
    pub struct Topology;
    impl Topology {
        pub fn cpu_affinities(&self) -> core::iter::Empty<Affinity> {
            core::iter::empty()
        }
    }
}
mod machine {
    use core::unreachable;
    pub fn out8(_: u16, _: u8) {}
    pub fn print(_: core::fmt::Arguments<'_>) {}
    pub fn load_idt() {}
    pub unsafe fn probe_read(_: u64) -> u64 {
        unreachable!("hardware must not run in the host harness")
    }
    pub unsafe fn probe_write(_: u64, _: u64) {
        unreachable!("hardware must not run in the host harness")
    }
}
mod paging {
    pub fn trampoline(_: bool) {}
}
mod extended {
    pub fn heap_churn() -> u64 {
        0
    }
}
#[no_mangle]
static ap_begin: u8 = 0;
#[no_mangle]
static ap_end: u8 = 0;
#[no_mangle]
static boot_pml4: u64 = 0;
#[path = "../../src/memory/baremetal/smp.rs"]
mod smp;
