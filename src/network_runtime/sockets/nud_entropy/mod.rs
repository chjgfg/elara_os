//! Bounded privileged sampling through the original Runtime and entropy packet.
//! No source, approval, task, clock or fallback is created here.
use super::*;
use crate::network::ipv6::nud::{
    Mode, Parameters, SampleResult, SamplingStatus, Timers, RESAMPLE_MS,
};
use crate::network::ipv6::rs::{Poll6, RouterSolicitation6};
use crate::user_runtime::{entropy::seed, IoResult, ServiceIo, ServiceIoError};
use core::{matches, unreachable};

pub const MAX_SAMPLES: u8 = 4;
pub const SAMPLE_PACKET_BYTES: usize = seed::HEADER_BYTES + 8;

/// Captured from the caller's existing approved service, never user ABI input.
pub struct SeedReader<F> {
    pub identity: seed::Identity,
    pub descriptor: seed::Descriptor,
    pub read: F,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Explicit opt-in before the first neighbor; does not migrate live modes.
    Enable(Parameters),
    Refresh,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    Length { reported: usize },
    Header,
    Source,
    Identity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    SlaacStarted {
        initial_delay_ms: u64,
    },
    Solicitation(RouterSolicitation6),
    ResolutionOnly,
    CallerProvided,
    Current,
    Installed {
        timers: Timers,
        identity: seed::Identity,
        virtualized: bool,
    },
    Network(Error),
    Wait {
        until: u64,
    },
    Denied(ServiceIoError),
    Unsupported,
    Failed {
        error: Errno,
        completed: usize,
    },
    InvalidPacket(PacketError),
    RejectedSamples,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub outcome: Outcome,
    /// Admission remains charged on source failure and modulo rejection.
    pub charged: u64,
    pub completed: u64,
    pub reads: u8,
}
impl Report {
    pub(super) fn new(outcome: Outcome) -> Self {
        Self {
            outcome,
            charged: 0,
            completed: 0,
            reads: 0,
        }
    }
}

impl Service<'_> {
    /// Read-only privileged observation; no new user grant or timer advance.
    pub fn ipv6_neighbor(
        &self,
        interface: InterfaceId,
        target: Ipv6,
    ) -> Result<crate::network::NeighborSnapshot6, Error> {
        self.network.ipv6_neighbor(interface, target)
    }

    pub fn ipv6_neighbor_timers(&self, interface: InterfaceId) -> Result<Mode, Error> {
        self.network.ipv6_neighbor_timers(interface)
    }
    /// Synchronous exclusive ownership prevents RA/refresh interleaving. The
    /// same Runtime/IoOwner pays every packet, including discarded samples.
    /// This is a kernel operation, not a new userspace grant or syscall.
    pub fn sample_ipv6_neighbor_timers<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        R,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        request: Request,
        source: SeedReader<R>,
    ) -> Report
    where
        R: FnMut(u64, &mut [u8]) -> IoResult,
    {
        let mode = match self.network.ipv6_neighbor_timers(interface) {
            Ok(mode) => mode,
            Err(error) => return Report::new(Outcome::Network(error)),
        };
        let (parameters, expected) = match (request, mode) {
            (Request::Enable(parameters), Mode::ResolutionOnly) => (parameters, None),
            (Request::Enable(_), Mode::Detect(_)) => {
                return Report::new(Outcome::Network(Error::TransportInUse))
            }
            (Request::Refresh, Mode::ResolutionOnly) => {
                return Report::new(Outcome::ResolutionOnly)
            }
            (Request::Refresh, Mode::Detect(timers)) => match timers.sampling_status(self.now_ms) {
                Ok(SamplingStatus::CallerProvided) => return Report::new(Outcome::CallerProvided),
                Ok(SamplingStatus::Sampled { .. }) => return Report::new(Outcome::Current),
                Ok(SamplingStatus::Required { parameters }) => (parameters, Some(timers)),
                Err(error) => return Report::new(Outcome::Network(error)),
            },
        };
        let snapshot = match self.network.interface_snapshot(interface) {
            Ok(snapshot) => snapshot,
            Err(error) => return Report::new(Outcome::Network(error)),
        };
        if !snapshot.up {
            return Report::new(Outcome::Network(Error::LinkDown));
        }
        if snapshot.ipv6.is_none()
            || !matches!(snapshot.config.link, crate::network::Link::Ethernet(_))
        {
            return Report::new(Outcome::Network(Error::InvalidConfig));
        }
        if self.now_ms.checked_add(RESAMPLE_MS).is_none() {
            return Report::new(Outcome::Network(Error::TimeOverflow));
        }
        let identity = source.identity;
        let virtualized = source.descriptor.virtualized;
        Self::draw(runtime, owner, source, |word| {
            match parameters.sample(word, self.now_ms) {
                Ok(SampleResult::Retry) => None,
                Err(error) => Some(Outcome::Network(error)),
                Ok(SampleResult::Sampled(timers)) => {
                    let installed = match expected {
                        None => self.network.set_ipv6_neighbor_detection(
                            interface,
                            Mode::Detect(timers),
                            self.now_ms,
                        ),
                        Some(previous) => self.network.refresh_ipv6_neighbor_timers(
                            interface,
                            previous,
                            timers,
                            self.now_ms,
                        ),
                    };
                    Some(match installed {
                        Ok(()) => Outcome::Installed {
                            timers,
                            identity,
                            virtualized,
                        },
                        Err(error) => Outcome::Network(error),
                    })
                }
            }
        })
    }

    /// Privileged snapshot at the core's last processed clock, without polling.
    pub fn ipv6_router_discovery(
        &self,
        interface: InterfaceId,
    ) -> Result<crate::network::ipv6::ra::RouterDiscovery6, Error> {
        self.network.ipv6_router_discovery(interface)
    }

    /// Kernel configuration only. Disabling also retires existing discovery
    /// traffic using the core's original egress revocation path.
    pub fn set_ipv6_router_discovery(
        &mut self,
        interface: InterfaceId,
        enabled: bool,
    ) -> Result<usize, Error> {
        self.network
            .set_ipv6_router_discovery(interface, enabled, self.now_ms)
    }

    /// Privileged worker poll. No new clock, owner, route or data socket is
    /// granted here. Only a new jitter interval consumes a fresh seed packet.
    pub fn poll_ipv6_router_discovery<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        R,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        interface: InterfaceId,
        source: SeedReader<R>,
    ) -> Report
    where
        R: FnMut(u64, &mut [u8]) -> IoResult,
    {
        if let Err(error) = runtime.validate_io_owner(owner) {
            return Report::new(Outcome::Denied(error));
        }
        match self
            .network
            .poll_ipv6_resilient_rs(interface, self.now_ms, None)
        {
            Err(error) => Report::new(Outcome::Network(error)),
            Ok(Poll6::Progress(state)) => Report::new(Outcome::Solicitation(state)),
            Ok(Poll6::NeedsSample) => Self::draw(runtime, owner, source, |word| {
                Some(
                    match self
                        .network
                        .poll_ipv6_resilient_rs(interface, self.now_ms, Some(word))
                    {
                        Ok(Poll6::Progress(state)) => Outcome::Solicitation(state),
                        Err(error) => Outcome::Network(error),
                        Ok(Poll6::NeedsSample) => {
                            unreachable!("sample supplied under exclusive ownership")
                        }
                    },
                )
            }),
        }
    }

    pub(super) fn draw<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        R,
    >(
        runtime: &mut Runtime<B, F, V, M, C>,
        owner: IoOwner,
        mut source: SeedReader<R>,
        mut accept: impl FnMut(u64) -> Option<Outcome>,
    ) -> Report
    where
        R: FnMut(u64, &mut [u8]) -> IoResult,
    {
        if source.identity.instance == 0
            || source.identity.generation == 0
            || source.identity.object & (1 << 62) == 0
        {
            return Report::new(Outcome::InvalidPacket(PacketError::Identity));
        }
        if !source.descriptor.supported {
            return Report::new(Outcome::Unsupported);
        }
        let reservation = seed::cost(SAMPLE_PACKET_BYTES)
            .expect("constant valid seed packet")
            .admission_bytes;
        let mut report = Report::new(Outcome::RejectedSamples);
        for _ in 0..MAX_SAMPLES {
            let mut packet = [0u8; SAMPLE_PACKET_BYTES];
            let result = runtime.service_io(owner, reservation, || {
                let result = (source.read)(source.identity.object, &mut packet);
                let reported = match result {
                    IoResult::Complete(bytes)
                    | IoResult::Failed {
                        completed: bytes, ..
                    } => bytes,
                };
                // Over-reporting cannot complete more bytes than authorized.
                let completed = if reported <= packet.len() {
                    reported as u64
                } else {
                    0
                };
                (result, completed)
            });
            let value = match result {
                ServiceIo::Wait { until } => {
                    report.outcome = Outcome::Wait { until };
                    return report;
                }
                ServiceIo::Denied(error) => {
                    report.outcome = Outcome::Denied(error);
                    return report;
                }
                ServiceIo::Complete {
                    value,
                    charged,
                    completed,
                } => {
                    report.reads += 1;
                    report.charged += charged;
                    report.completed += completed;
                    value
                }
            };
            let outcome = match value {
                IoResult::Complete(bytes) if bytes != packet.len() => {
                    Some(Outcome::InvalidPacket(PacketError::Length {
                        reported: bytes,
                    }))
                }
                IoResult::Failed { completed, .. } if completed > packet.len() => {
                    Some(Outcome::InvalidPacket(PacketError::Length {
                        reported: completed,
                    }))
                }
                IoResult::Failed { completed, error } => Some(Outcome::Failed { error, completed }),
                IoResult::Complete(_) => match word(&packet, source.identity, source.descriptor) {
                    Err(error) => Some(Outcome::InvalidPacket(error)),
                    Ok(word) => accept(word),
                },
            };
            if let Some(outcome) = outcome {
                report.outcome = outcome;
                return report;
            }
        }
        report
    }
}

#[cfg(test)]
#[test]
fn expired_sampling_is_a_retryable_socket_condition() {
    assert_eq!(super::errno(Error::NeighborTimersExpired), Errno::Again);
}

fn word(
    packet: &[u8; SAMPLE_PACKET_BYTES],
    identity: seed::Identity,
    descriptor: seed::Descriptor,
) -> Result<u64, PacketError> {
    let u16_at = |at| u16::from_le_bytes([packet[at], packet[at + 1]]);
    let u64_at =
        |at| u64::from_le_bytes(packet[at..at + 8].try_into().expect("fixed packet bounds"));
    if packet[..4] != *b"ERS1"
        || u16_at(4) != 1
        || u16_at(6) as usize != seed::HEADER_BYTES
        || u16_at(40) != 8
        || packet[42..48] != [0; 6]
    {
        return Err(PacketError::Header);
    }
    if u16_at(8) != descriptor.source as u16
        || u16_at(10) != descriptor.quality as u16
        || u32::from_le_bytes(packet[12..16].try_into().expect("fixed flags"))
            != u32::from(descriptor.virtualized)
    {
        return Err(PacketError::Source);
    }
    if u64_at(16) != identity.instance
        || u64_at(24) != identity.generation
        || u64_at(32) != identity.object
    {
        return Err(PacketError::Identity);
    }
    Ok(u64_at(seed::HEADER_BYTES))
}
