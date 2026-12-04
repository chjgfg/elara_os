//! Bounded startup instruction-count probe, not timer profiling or PMU sampling.
//! Intel SDM CPUID.0AH and architectural fixed-counter MSRs define this narrow
//! backend. Hardware must serialize the entire call with local IRQs disabled.
//! NMI/SMI ownership and a hypervisor lying about its MSRs are not arbitrated.

pub const WORK_ITERATIONS: u32 = 4096;
pub const FIXED0_ENABLE: u64 = 1 << 32;
const FIXED0_FIELDS: u64 = 15;
const COUNT_KERNEL_ONLY: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub vendor: [u8; 12],
    pub hypervisor: bool,
    pub maximum_leaf: u32,
    pub version: u8,
    pub counters: u8,
    pub width: u8,
    pub cpu: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Register {
    FixedCounter0 = 0x309,
    FixedControl = 0x38d,
    GlobalStatus = 0x38e,
    GlobalControl = 0x38f,
    GlobalOverflowControl = 0x390,
}

/// Implementations use only trusted architectural enumeration. No #GP recovery
/// is implied by this interface; an unsupported capability must never reach it.
pub trait Backend {
    fn capabilities(&mut self) -> Capabilities;
    fn read_msr(&mut self, register: Register) -> u64;
    fn write_msr(&mut self, register: Register, value: u64);
    fn work(&mut self, iterations: u32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum UnsupportedReason {
    ArchitecturalAbsent = 1,
    UnvalidatedVendor = 2,
    VersionTooOld = 3,
    NoFixedCounter = 4,
    InvalidWidth = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum UnavailableReason {
    Busy = 16,
    InvalidState = 17,
    NoProgress = 18,
    RestoreMismatch = 19,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Available {
        version: u8,
        counters: u8,
        width: u8,
        cpu: u16,
        delta: u64,
    },
    Unsupported(UnsupportedReason),
    Unavailable(UnavailableReason),
}

impl Outcome {
    /// First four words retain the diagnostic capability wire layout.
    pub const fn wire(self) -> [u64; 7] {
        match self {
            Self::Available {
                version,
                counters,
                width,
                cpu,
                delta,
            } => [
                1,
                version as u64,
                counters as u64,
                0,
                delta,
                width as u64,
                cpu as u64,
            ],
            Self::Unsupported(reason) => [0, 0, 0, reason as u64, 0, 0, 0],
            Self::Unavailable(reason) => [0, 0, 0, reason as u64, 0, 0, 0],
        }
    }
}

fn mask(width: u8) -> u64 {
    u64::MAX >> (64 - width)
}

fn counter_delta(before: u64, after: u64, width: u8) -> u64 {
    after.wrapping_sub(before) & mask(width)
}

/// Reserve fixed counter zero only when both local enable gates are unowned.
/// The caller must disable local IRQs before the first capability/MSR access
/// and restore its exact prior IRQ state after this function returns.
pub fn probe(backend: &mut impl Backend) -> Outcome {
    let caps = backend.capabilities();
    let unsupported = if caps.maximum_leaf < 10 || caps.version == 0 {
        Some(UnsupportedReason::ArchitecturalAbsent)
    } else if caps.vendor != *b"GenuineIntel" || caps.hypervisor {
        Some(UnsupportedReason::UnvalidatedVendor)
    } else if caps.version < 2 {
        Some(UnsupportedReason::VersionTooOld)
    } else if caps.counters == 0 {
        Some(UnsupportedReason::NoFixedCounter)
    } else if !(32..=64).contains(&caps.width) {
        Some(UnsupportedReason::InvalidWidth)
    } else {
        None
    };
    if let Some(reason) = unsupported {
        return Outcome::Unsupported(reason);
    }
    let control = backend.read_msr(Register::FixedControl);
    let global = backend.read_msr(Register::GlobalControl);
    if control & FIXED0_FIELDS != 0 || global & FIXED0_ENABLE != 0 {
        return Outcome::Unavailable(UnavailableReason::Busy);
    }
    let saved_counter = backend.read_msr(Register::FixedCounter0);
    if saved_counter & !mask(caps.width) != 0 {
        return Outcome::Unavailable(UnavailableReason::InvalidState);
    }
    let saved_status = backend.read_msr(Register::GlobalStatus);
    // Starting at zero avoids an ordinary bounded-work overflow even when the
    // saved, disabled counter was just below its architectural width boundary.
    backend.write_msr(Register::FixedCounter0, 0);
    backend.write_msr(Register::FixedControl, control | COUNT_KERNEL_ONLY);
    backend.write_msr(Register::GlobalControl, global | FIXED0_ENABLE);
    let before = backend.read_msr(Register::FixedCounter0);
    backend.work(WORK_ITERATIONS);
    let after = backend.read_msr(Register::FixedCounter0);
    backend.write_msr(Register::GlobalControl, global);
    let status = backend.read_msr(Register::GlobalStatus);
    if saved_status & FIXED0_ENABLE == 0 && status & FIXED0_ENABLE != 0 {
        // W1C only the fixed-zero overflow introduced during this probe. Never
        // clear a pre-existing overflow or another counter's sticky status.
        backend.write_msr(Register::GlobalOverflowControl, FIXED0_ENABLE);
    }
    backend.write_msr(Register::FixedCounter0, saved_counter);
    backend.write_msr(Register::FixedControl, control);
    backend.write_msr(Register::GlobalControl, global);
    let restored_control = backend.read_msr(Register::FixedControl);
    let restored_global = backend.read_msr(Register::GlobalControl);
    let restored_counter = backend.read_msr(Register::FixedCounter0);
    let restored_status = backend.read_msr(Register::GlobalStatus);
    if restored_control != control
        || restored_global != global
        || restored_counter != saved_counter
        || restored_status & FIXED0_ENABLE != saved_status & FIXED0_ENABLE
    {
        return Outcome::Unavailable(UnavailableReason::RestoreMismatch);
    }
    let delta = counter_delta(before, after, caps.width);
    if delta == 0 {
        return Outcome::Unavailable(UnavailableReason::NoProgress);
    }
    Outcome::Available {
        version: caps.version,
        counters: caps.counters,
        width: caps.width,
        cpu: caps.cpu,
        delta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{assert, assert_eq, matches, vec, vec::Vec};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Action {
        Read(Register),
        Write(Register, u64),
        Work(u32),
    }
    struct Mock {
        caps: Capabilities,
        control: u64,
        global: u64,
        counter: u64,
        status: u64,
        delta: u64,
        new_status: u64,
        ignore_restore: bool,
        actions: Vec<Action>,
    }
    impl Mock {
        fn new() -> Self {
            Self {
                caps: Capabilities {
                    vendor: *b"GenuineIntel",
                    hypervisor: false,
                    maximum_leaf: 10,
                    version: 2,
                    counters: 3,
                    width: 48,
                    cpu: 1,
                },
                control: 0x1230,
                global: 0xa5,
                counter: 12345,
                status: 8,
                delta: 24576,
                new_status: 0,
                ignore_restore: false,
                actions: Vec::new(),
            }
        }
    }
    impl Backend for Mock {
        fn capabilities(&mut self) -> Capabilities {
            self.caps
        }
        fn read_msr(&mut self, register: Register) -> u64 {
            self.actions.push(Action::Read(register));
            match register {
                Register::FixedControl => self.control,
                Register::GlobalControl => self.global,
                Register::FixedCounter0 => self.counter,
                Register::GlobalStatus => self.status,
                Register::GlobalOverflowControl => panic!("write-only W1C register"),
            }
        }
        fn write_msr(&mut self, register: Register, value: u64) {
            self.actions.push(Action::Write(register, value));
            match register {
                Register::FixedControl => self.control = value,
                Register::GlobalControl => self.global = value,
                Register::FixedCounter0 if self.ignore_restore && value == 12345 => {}
                Register::FixedCounter0 => self.counter = value,
                Register::GlobalOverflowControl => self.status &= !value,
                Register::GlobalStatus => panic!("read-only status register"),
            }
        }
        fn work(&mut self, iterations: u32) {
            self.actions.push(Action::Work(iterations));
            if self.control & FIXED0_FIELDS == COUNT_KERNEL_ONLY && self.global & FIXED0_ENABLE != 0
            {
                self.counter = self.counter.wrapping_add(self.delta) & mask(self.caps.width);
                self.status |= self.new_status;
            }
        }
    }

    #[test]
    fn unsupported_never_reads_or_writes_msrs() {
        let good = Mock::new().caps;
        for (caps, expected) in [
            (
                Capabilities {
                    maximum_leaf: 9,
                    ..good
                },
                UnsupportedReason::ArchitecturalAbsent,
            ),
            (
                Capabilities {
                    vendor: *b"AuthenticAMD",
                    version: 0,
                    ..good
                },
                UnsupportedReason::ArchitecturalAbsent,
            ),
            (
                Capabilities {
                    vendor: *b"AuthenticAMD",
                    ..good
                },
                UnsupportedReason::UnvalidatedVendor,
            ),
            (
                Capabilities {
                    hypervisor: true,
                    ..good
                },
                UnsupportedReason::UnvalidatedVendor,
            ),
            (
                Capabilities {
                    hypervisor: true,
                    version: 0,
                    ..good
                },
                UnsupportedReason::ArchitecturalAbsent,
            ),
            (
                Capabilities { version: 1, ..good },
                UnsupportedReason::VersionTooOld,
            ),
            (
                Capabilities {
                    counters: 0,
                    ..good
                },
                UnsupportedReason::NoFixedCounter,
            ),
            (
                Capabilities { width: 31, ..good },
                UnsupportedReason::InvalidWidth,
            ),
            (
                Capabilities { width: 65, ..good },
                UnsupportedReason::InvalidWidth,
            ),
        ] {
            let mut backend = Mock::new();
            backend.caps = caps;
            assert_eq!(probe(&mut backend), Outcome::Unsupported(expected));
            assert_eq!(backend.actions, vec![]);
        }
    }

    #[test]
    fn occupied_counter_never_writes_or_runs_work() {
        for (control, global) in [(1, 0), (2, 0), (4, 0), (8, 0), (0, FIXED0_ENABLE)] {
            let mut backend = Mock::new();
            backend.control = control;
            backend.global = global;
            assert_eq!(
                probe(&mut backend),
                Outcome::Unavailable(UnavailableReason::Busy)
            );
            assert_eq!(
                backend.actions,
                vec![
                    Action::Read(Register::FixedControl),
                    Action::Read(Register::GlobalControl)
                ]
            );
        }
    }

    #[test]
    fn real_delta_requires_enable_and_full_register_restore() {
        let mut backend = Mock::new();
        assert_eq!(probe(&mut backend).wire(), [1, 2, 3, 0, 24576, 48, 1]);
        assert_eq!(
            (
                backend.control,
                backend.global,
                backend.counter,
                backend.status
            ),
            (0x1230, 0xa5, 12345, 8)
        );
        let writes: Vec<_> = backend
            .actions
            .iter()
            .copied()
            .filter(|a| matches!(a, Action::Write(..) | Action::Work(..)))
            .collect();
        assert_eq!(
            writes,
            vec![
                Action::Write(Register::FixedCounter0, 0),
                Action::Write(Register::FixedControl, 0x1231),
                Action::Write(Register::GlobalControl, 0xa5 | FIXED0_ENABLE),
                Action::Work(4096),
                Action::Write(Register::GlobalControl, 0xa5),
                Action::Write(Register::FixedCounter0, 12345),
                Action::Write(Register::FixedControl, 0x1230),
                Action::Write(Register::GlobalControl, 0xa5),
            ]
        );
    }

    #[test]
    fn no_progress_and_restore_failure_never_report_available() {
        let mut backend = Mock::new();
        backend.delta = 0;
        assert_eq!(
            probe(&mut backend),
            Outcome::Unavailable(UnavailableReason::NoProgress)
        );
        assert_eq!(
            (backend.control, backend.global, backend.counter),
            (0x1230, 0xa5, 12345)
        );
        let mut backend = Mock::new();
        backend.ignore_restore = true;
        assert_eq!(
            probe(&mut backend),
            Outcome::Unavailable(UnavailableReason::RestoreMismatch)
        );
    }

    #[test]
    fn invalid_counter_state_does_not_write() {
        let mut backend = Mock::new();
        backend.caps.width = 32;
        backend.counter = 1 << 40;
        assert_eq!(
            probe(&mut backend),
            Outcome::Unavailable(UnavailableReason::InvalidState)
        );
        assert!(backend.actions.iter().all(|a| matches!(a, Action::Read(_))));
    }

    #[test]
    fn width_wrap_is_modulo_exact_architectural_width() {
        assert_eq!(counter_delta(u32::MAX as u64 - 1, 3, 32), 5);
        assert_eq!(counter_delta(u64::MAX - 1, 3, 64), 5);
        assert_eq!(counter_delta((1 << 48) - 1, 4, 48), 5);
        for width in [32, 48, 64] {
            let mut backend = Mock::new();
            backend.caps.width = width;
            backend.counter = mask(width) - 1;
            assert!(
                matches!(probe(&mut backend), Outcome::Available { width: w, .. } if w == width)
            );
            assert_eq!(backend.counter, mask(width) - 1);
        }
    }

    #[test]
    fn overflow_clear_preserves_preexisting_and_other_counter_status() {
        for (saved, introduced, expected_clear) in [
            (8, FIXED0_ENABLE | 16, true),
            (8 | FIXED0_ENABLE, 16, false),
            (8, 16, false),
        ] {
            let mut backend = Mock::new();
            backend.status = saved;
            backend.new_status = introduced;
            assert!(matches!(probe(&mut backend), Outcome::Available { .. }));
            assert_eq!(backend.status, saved | (introduced & !FIXED0_ENABLE));
            let clears: Vec<_> = backend
                .actions
                .iter()
                .copied()
                .filter(|a| matches!(a, Action::Write(Register::GlobalOverflowControl, _)))
                .collect();
            assert_eq!(
                clears,
                if expected_clear {
                    vec![Action::Write(
                        Register::GlobalOverflowControl,
                        FIXED0_ENABLE,
                    )]
                } else {
                    vec![]
                }
            );
        }
    }
}
