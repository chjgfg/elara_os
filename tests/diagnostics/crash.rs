#![cfg_attr(not(test), no_std)]
#[path = "../../src/task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[path = "../../src/diagnostics/crash.rs"]
pub mod crash;
#[path = "../../src/memory/mod.rs"]
pub mod memory;
#[path = "../../src/diagnostics/persistence.rs"]
pub mod persistence;
#[cfg(test)]
mod crash_tests {
    use super::{
        crash::*,
        memory::{BackendError, SectorDevice},
        persistence::*,
    };
    use std::{matches, sync::Arc, thread, vec, vec::Vec};
    #[derive(Clone)]
    struct Disk {
        data: Vec<[u8; 512]>,
        durable: Vec<[u8; 512]>,
        operations: usize,
        fail: usize,
        read_fail_sector: Option<usize>,
    }
    impl Disk {
        fn new() -> Self {
            Self {
                data: vec![[0; 512]; 64],
                durable: vec![[0; 512]; 64],
                operations: 0,
                fail: usize::MAX,
                read_fail_sector: None,
            }
        }
        fn operation(&mut self) -> Result<(), BackendError> {
            self.operations += 1;
            if self.operations == self.fail {
                Err(BackendError::Io)
            } else {
                Ok(())
            }
        }
        fn reboot(&mut self) {
            self.data = self.durable.clone();
            self.fail = usize::MAX;
            self.operations = 0;
        }
    }
    impl SectorDevice for Disk {
        fn sectors(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_sector(&mut self, s: u64, out: &mut [u8; 512]) -> Result<(), BackendError> {
            if self.read_fail_sector == Some(s as usize) {
                return Err(BackendError::Io);
            }
            out.copy_from_slice(&self.data[s as usize]);
            Ok(())
        }
        fn write_sector(&mut self, s: u64, b: &[u8; 512]) -> Result<(), BackendError> {
            self.operation()?;
            self.data[s as usize] = *b;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), BackendError> {
            self.operation()?;
            self.durable = self.data.clone();
            Ok(())
        }
    }
    const ID: DeviceIdentity = DeviceIdentity {
        instance: 17,
        generation: 3,
    };
    fn region() -> PreparedRegion {
        PreparedRegion::authorize(
            ID,
            64,
            16,
            REGION_SECTORS,
            &[Span {
                first: 0,
                sectors: 16,
            }],
        )
        .unwrap()
    }
    fn record() -> CrashRecord {
        let mut r = CrashRecord::EMPTY;
        r.boot = 5;
        r.build = [0x42; 32];
        r.cpus[0] = CpuCapture::Complete(Context {
            kind: FaultKind::KernelException,
            cpu: 0,
            flags: STACK_UNAVAILABLE,
            register_mask: (1 << 22) - 1,
            registers: [0x1234; 22],
            build: r.build,
            ..Context::EMPTY
        });
        r
    }
    #[test]
    fn capsule_roundtrip_strict_lengths_checksums_and_image() {
        let r = record();
        let bytes = r.encode().unwrap();
        assert_eq!(CrashRecord::decode(&bytes).unwrap(), r);
        for at in [0, 8, 16, 24, 512, 1024, 1536, 4095] {
            let mut bad = bytes;
            bad[at] ^= 1;
            assert!(CrashRecord::decode(&bad).is_err());
        }
        assert_eq!(
            CrashRecord::decode(&bytes[..4095]),
            Err(CapsuleError::Length)
        );
        assert_eq!(r.require_build(&[0; 32]), Err(CapsuleError::ImageMismatch));
        assert_eq!(r.require_build(&[0x42; 32]), Ok(()));
    }
    #[test]
    fn crc_known_vector_and_bad_context() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(Context::EMPTY.register_mask, 0);
        assert_ne!(CrashRecord::EMPTY.flags & RESOURCES_UNAVAILABLE, 0);
        assert_eq!(
            Context::EMPTY.flags & (VECTOR_UNAVAILABLE | ERROR_UNAVAILABLE | CR3_UNAVAILABLE),
            VECTOR_UNAVAILABLE | ERROR_UNAVAILABLE | CR3_UNAVAILABLE
        );
        let mut c = Context::EMPTY;
        c.stack_len = 9;
        assert_eq!(Context::decode(&c.encode()), Err(CapsuleError::Format));
    }
    #[test]
    fn coordinator_selects_one_primary_and_never_replaces_first_context() {
        let c = Arc::new(Coordinator::<2>::new());
        let a = c.clone();
        let h = thread::spawn(move || {
            a.begin(
                1,
                Context {
                    pid: 22,
                    ..Context::EMPTY
                },
            )
        });
        let role = c.begin(
            0,
            Context {
                pid: 11,
                ..Context::EMPTY
            },
        );
        let other = h.join().unwrap();
        assert!(matches!(
            (role, other),
            (Role::Primary, Role::Secondary) | (Role::Secondary, Role::Primary)
        ));
        let owner = if role == Role::Primary { 0 } else { 1 };
        let snapshot = c.collect(owner, 100).unwrap();
        assert!(!snapshot.partial);
        assert!(matches!(
            snapshot.cpus[0],
            CpuCapture::Complete(Context { pid: 11, .. })
        ));
        assert_eq!(c.begin(0, Context::EMPTY), Role::Reentrant);
        let retained = c.collect(owner, 100).unwrap();
        assert!(matches!(
            retained.cpus[0],
            CpuCapture::Complete(Context { pid: 11, .. })
        ));
        assert_eq!(c.begin(2, Context::EMPTY), Role::InvalidCpu);
    }
    #[test]
    fn missing_cpu_is_partial_not_stopped() {
        let c = Coordinator::<2>::new();
        assert_eq!(c.begin(0, Context::EMPTY), Role::Primary);
        let s = c.collect(0, 3).unwrap();
        assert!(s.partial);
        assert_eq!(s.cpus[1], CpuCapture::Missing);
        assert_eq!(c.collect(1, 0), Err(CapsuleError::Format));
    }
    #[test]
    fn serial_frames_have_bounded_sink_and_chunk_integrity() {
        let bytes = record().encode().unwrap();
        let mut frames = Vec::new();
        assert_eq!(
            serial_frames(&bytes, 8, |b| {
                frames.push(b.to_vec());
                true
            }),
            Ok(64)
        );
        for (i, f) in frames.iter().enumerate() {
            let s = std::str::from_utf8(f).unwrap();
            let fields: Vec<_> = s.split_whitespace().collect();
            assert_eq!(fields.len(), 7);
            assert_eq!(fields[0], "ELDCR01");
            assert_eq!(u64::from_str_radix(fields[2], 16).unwrap(), i as u64);
            assert_eq!(
                u32::from_str_radix(fields[5], 16).unwrap(),
                crc32(&bytes[i * 64..i * 64 + 64])
            );
        }
        let mut n = 0;
        assert_eq!(
            serial_frames(&bytes, 1, |_| {
                n += 1;
                n < 2
            }),
            Err(CapsuleError::Capacity)
        );
        assert_eq!(n, 2);
    }
    #[test]
    fn region_rejects_overlap_capacity_and_identity_before_io() {
        assert_eq!(
            PreparedRegion::authorize(
                ID,
                64,
                15,
                REGION_SECTORS,
                &[Span {
                    first: 0,
                    sectors: 16
                }]
            ),
            Err(StoreError::Overlap)
        );
        assert_eq!(
            PreparedRegion::authorize(ID, 20, 16, REGION_SECTORS, &[]),
            Err(StoreError::InvalidRegion)
        );
        let mut d = Disk::new();
        assert!(matches!(
            Store::recover(&mut d, DeviceIdentity { instance: 18, ..ID }, region()),
            Err(StoreError::Identity)
        ));
        assert_eq!(d.operations, 0);
    }
    #[test]
    fn durable_commit_roundtrip_retains_previous_and_costs() {
        let mut d = Disk::new();
        let mut s = Store::recover(&mut d, ID, region()).unwrap();
        let mut r = record();
        assert!(matches!(
            s.persist(&mut d, ID, &mut r),
            PersistResult::Persisted {
                sequence: 1,
                written_bytes: 4608,
                ..
            }
        ));
        r.boot = 6;
        assert!(matches!(
            s.persist(&mut d, ID, &mut r),
            PersistResult::Persisted { sequence: 2, .. }
        ));
        d.reboot();
        let recovered = Store::recover(&mut d, ID, region()).unwrap();
        assert!(matches!(
            recovered.recovery,
            Recovery::Recovered { sequence: 2, .. }
        ));
        let mut out = [0; CRASH_BYTES];
        recovered.read_latest(&mut d, ID, &mut out).unwrap();
        assert_eq!(CrashRecord::decode(&out).unwrap().boot, 6);
        assert_eq!(s.cost.logical_bytes, 8192);
        assert_eq!(s.cost.attempted_bytes, 9216);
        assert_eq!(s.cost.confirmed_bytes, 9216);
        assert_eq!(s.cost.flush_attempts, 4);
    }
    #[test]
    fn every_write_and_flush_boundary_keeps_previous_record() {
        for failed in 1..=11 {
            let mut d = Disk::new();
            let mut s = Store::recover(&mut d, ID, region()).unwrap();
            let mut r = record();
            assert!(matches!(
                s.persist(&mut d, ID, &mut r),
                PersistResult::Persisted { .. }
            ));
            d.operations = 0;
            d.fail = failed;
            r.boot = 9;
            assert!(matches!(
                s.persist(&mut d, ID, &mut r),
                PersistResult::Partial { .. }
            ));
            assert!(matches!(
                s.persist(&mut d, ID, &mut r),
                PersistResult::Unavailable {
                    reason: StoreError::Unprepared
                }
            ));
            d.reboot();
            let recovered = Store::recover(&mut d, ID, region()).unwrap();
            assert!(
                matches!(recovered.recovery, Recovery::Recovered { sequence: 1, .. }),
                "boundary {failed}"
            );
        }
    }
    #[test]
    fn corrupt_newest_falls_back_but_two_bad_banks_are_never_formatted() {
        let mut d = Disk::new();
        let mut s = Store::recover(&mut d, ID, region()).unwrap();
        let mut r = record();
        s.persist(&mut d, ID, &mut r);
        s.persist(&mut d, ID, &mut r);
        d.data[26][0] ^= 1;
        let recovered = Store::recover(&mut d, ID, region()).unwrap();
        assert!(matches!(
            recovered.recovery,
            Recovery::Recovered {
                sequence: 1,
                degraded: true,
                ..
            }
        ));
        d.data[17][0] ^= 1;
        let operations = d.operations;
        let mut broken = Store::recover(&mut d, ID, region()).unwrap();
        assert!(matches!(broken.recovery, Recovery::Damaged { .. }));
        assert_eq!(d.operations, operations);
        assert!(matches!(
            broken.persist(&mut d, ID, &mut r),
            PersistResult::Unavailable {
                reason: StoreError::Unprepared
            }
        ));
        broken.clear(&mut d, ID).unwrap();
        assert_eq!(
            Store::recover(&mut d, ID, region()).unwrap().recovery,
            Recovery::Empty
        );
    }
    #[test]
    fn unreadable_bank_quarantines_store_before_it_can_overwrite_newer_record() {
        let mut d = Disk::new();
        let mut s = Store::recover(&mut d, ID, region()).unwrap();
        let mut r = record();
        assert!(matches!(
            s.persist(&mut d, ID, &mut r),
            PersistResult::Persisted { sequence: 1, .. }
        ));
        assert!(matches!(
            s.persist(&mut d, ID, &mut r),
            PersistResult::Persisted { sequence: 2, .. }
        ));

        // Hide bank 1's header: bank 0 still decodes as sequence 1, but the
        // unreadable bank could contain sequence 2 and must not be overwritten.
        d.read_fail_sector = Some((region().first() + BANK_SECTORS) as usize);
        let before = d.data.clone();
        let mut recovered = Store::recover(&mut d, ID, region()).unwrap();
        assert!(matches!(
            recovered.recovery,
            Recovery::Recovered {
                sequence: 1,
                degraded: true,
                ..
            }
        ));
        assert!(matches!(
            recovered.persist(&mut d, ID, &mut r),
            PersistResult::Unavailable {
                reason: StoreError::ReadUncertain
            }
        ));
        assert_eq!(before, d.data, "no bank changed after uncertain recovery");
    }
    #[test]
    fn committed_identity_change_is_explicit_and_untouched() {
        let mut d = Disk::new();
        let mut s = Store::recover(&mut d, ID, region()).unwrap();
        s.persist(&mut d, ID, &mut record());
        let alternate = PreparedRegion::authorize(
            DeviceIdentity {
                generation: 4,
                ..ID
            },
            64,
            16,
            REGION_SECTORS,
            &[],
        )
        .unwrap();
        let before = d.data.clone();
        let reopened = Store::recover(&mut d, alternate.identity(), alternate).unwrap();
        assert!(matches!(
            reopened.recovery,
            Recovery::Damaged {
                banks: [BankState::IdentityMismatch, BankState::Empty]
            }
        ));
        assert_eq!(before, d.data);
    }
}
