//! Read-only CMOS snapshot before kernel publication. Only the acceptance
//! composition below asserts accuracy; this is not an authenticated time source.
use crate::timekeeping::{
    CenturyPolicy, ClockControl, ClockDomain, ClockSource, TickRate, TimeService, TlsTimeError,
    TlsTimePolicy,
};
use crate::user_runtime::{Errno, IoResult};
#[cfg(feature = "network-tls-time-probe")]
use core::assert_eq;
use core::format_args;
pub struct Platform {
    domain: ClockDomain,
    service: TimeService,
    control: ClockControl,
    reads: usize,
}
impl Platform {
    pub fn new() -> Self {
        let domain = ClockDomain::new(TickRate::new(1_193_182, 11_932).unwrap()).unwrap();
        let (mut service, control, _) = TimeService::bootstrap(&domain).unwrap();
        // This transaction runs once on the BSP before KERNEL_READY. No runtime
        // or AP path accesses CMOS, and no RTC data registers are written.
        let mut cmos = super::rtc_hardware::Cmos::acquire().expect("exclusive boot RTC");
        let date = super::rtc_device::read(&mut cmos, CenturyPolicy::Register(0x32))
            .expect("bounded RTC snapshot");
        if !cfg!(feature = "network-tls-time-uninitialized-control") {
            service
                .initialize(
                    domain.sample(0),
                    date.to_timestamp().unwrap(),
                    ClockSource::Rtc,
                    &control,
                )
                .unwrap();
        }
        super::machine::print(format_args!("TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion rtc_writes=0 unix={}\n",date.to_timestamp().unwrap().unix_seconds()));
        Self {
            domain,
            service,
            control,
            reads: 0,
        }
    }
    pub fn object(&self) -> u64 {
        self.service.tls_time_object()
    }
    pub fn prepare(&mut self, ticks: u64) {
        if cfg!(any(
            feature = "network-tls-time-unapproved-control",
            feature = "network-tls-time-uninitialized-control"
        )) {
            return;
        }
        let expired = cfg!(feature = "network-tls-time-expired-control");
        let at = if expired {
            ticks
                .checked_sub(2)
                .expect("probe starts after boot scenarios")
        } else {
            ticks
        };
        self.service
            .approve_tls_time(
                self.domain.sample(at),
                TlsTimePolicy {
                    uncertainty_ns: 1_000_000_000,
                    drift_ppm: if cfg!(any(
                        feature = "network-tls-root-store-probe",
                        feature = "network-https-shell-probe"
                    )) {
                        1_000
                    } else {
                        100_000
                    },
                    valid_for_ticks: if expired {
                        1
                    } else if cfg!(any(
                        feature = "network-tls-root-store-probe",
                        feature = "network-https-shell-probe"
                    )) {
                        60_000
                    } else {
                        1_000
                    },
                    provenance: [0x51; 32],
                },
                &self.control,
            )
            .unwrap();
        if cfg!(feature = "network-tls-time-revoked-control") {
            let reading = self.service.read(self.domain.sample(ticks)).unwrap();
            self.service
                .set(
                    self.domain.sample(ticks),
                    reading.utc,
                    reading.nanosecond,
                    ClockSource::Rtc,
                    &self.control,
                )
                .unwrap();
        }
    }
    pub fn read(&mut self, object: u64, ticks: u64, out: &mut [u8]) -> IoResult {
        self.reads += 1;
        let result = if object != self.object() {
            Err(Errno::Stale)
        } else if out.len() != 160 {
            Err(Errno::Invalid)
        } else {
            self.service
                .tls_time(self.domain.sample(ticks), u64::MAX)
                .map(|reading| reading.packet(object))
                .map_err(|e| match e {
                    TlsTimeError::Unapproved | TlsTimeError::Unauthorized => Errno::Permission,
                    TlsTimeError::Expired => Errno::Stale,
                    TlsTimeError::Clock(crate::timekeeping::ClockError::Uninitialized) => {
                        Errno::Again
                    }
                    _ => Errno::Io,
                })
        };
        match result {
            Ok(packet) => {
                out.copy_from_slice(&packet);
                IoResult::Complete(160)
            }
            Err(error) => IoResult::Failed {
                completed: 0,
                error,
            },
        }
    }
    #[cfg(feature = "network-tls-time-probe")]
    pub fn finish(&self) {
        if cfg!(feature = "network-tls-cert-chain-probe")
            && !cfg!(feature = "network-tls-time-denied-control")
            && !cfg!(feature = "network-tls-provider-denied-control")
            && Self::expected_error() == 0
        {
            assert!(
                (11..=43).contains(&self.reads),
                "certificate verifier must make bounded authorized time reads"
            );
            super::machine::print(format_args!(
                "TLS_TIME_KERNEL_GATE_OK reads={} object={} rtc_writes=0\n",
                self.reads,
                self.object()
            ));
            return;
        }
        assert_eq!(
            self.reads,
            if cfg!(feature = "network-tls-time-denied-control") {
                0
            } else if cfg!(feature = "network-tls-root-store-probe")
                && cfg!(any(
                    feature = "network-tls-root-store-missing-control",
                    feature = "network-tls-root-store-corrupt-control"
                ))
                && !cfg!(feature = "network-tls-provider-denied-control")
                && Self::expected_error() == 0
            {
                1
            } else if cfg!(feature = "network-tls-root-store-probe")
                && !cfg!(feature = "network-tls-provider-denied-control")
                && Self::expected_error() == 0
            {
                8
            } else {
                1
            }
        );
        super::machine::print(format_args!(
            "TLS_TIME_KERNEL_GATE_OK reads={} object={} rtc_writes=0\n",
            self.reads,
            self.object()
        ));
    }
    #[cfg(feature = "network-tls-time-probe")]
    pub const fn expected_error() -> u64 {
        if cfg!(feature = "network-tls-time-denied-control") {
            9
        } else if cfg!(any(
            feature = "network-tls-time-unapproved-control",
            feature = "network-tls-time-revoked-control"
        )) {
            13
        } else if cfg!(feature = "network-tls-time-expired-control") {
            116
        } else if cfg!(any(
            feature = "network-tls-time-uninitialized-control",
            feature = "network-tls-time-uncertain-control"
        )) {
            11
        } else {
            0
        }
    }
}
