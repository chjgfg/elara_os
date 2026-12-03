//! Socket-owned byte fairness without a second packet queue or Runtime.
use super::*;
use crate::{
    network::{
        egress::{Egress, SelectionError},
        INTERFACES,
    },
    user_runtime::{sockets::SocketIoKind, ServiceIoError},
};
mod scheduler;
use scheduler::{Drr, Observation};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FairBlock {
    Wait { until: u64 },
    Denied(ServiceIoError),
    Network(Error),
    EarlierFlowPacket,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedFlow {
    pub egress: Egress,
    pub attribution: WireCharge,
    pub reason: FairBlock,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FairError {
    Wire(WireError),
    Selection(SelectionError),
}
/// A housekeeping failure after publication cannot conceal the paid attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FairStateUpdate {
    Reconciled,
    Reset(WireError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FairIdle {
    Empty,
    Blocked,
}
#[derive(Debug, PartialEq, Eq)]
pub struct FairAttempt<E> {
    pub packet: OwnedTransmit<E>,
    pub state: FairStateUpdate,
}
/// Keep one bounded reason array outside the attempt discriminant. This avoids
/// a large enum payload imbalance without allocation on the kernel TX path.
#[derive(Debug, PartialEq, Eq)]
pub struct FairTransmit<E> {
    pub result: Result<FairAttempt<E>, FairIdle>,
    pub blocked: [Option<BlockedFlow>; QUEUE_DEPTH],
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Socket { object: u64, kind: SocketIoKind },
    Control,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    class: Class,
    owner: IoOwner,
}
impl From<WireCharge> for Key {
    fn from(charge: WireCharge) -> Self {
        let class = match charge {
            WireCharge::Creator { object, kind, .. }
            | WireCharge::Inherited { object, kind, .. } => Class::Socket { object, kind },
            WireCharge::Control { .. } => Class::Control,
        };
        Self {
            class,
            owner: charge.owner(),
        }
    }
}
#[derive(Clone, Copy)]
struct Interface {
    id: InterfaceId,
    drr: Drr<Key>,
}
pub(super) struct State {
    interfaces: [Option<Interface>; INTERFACES],
}
impl State {
    pub const fn new() -> Self {
        Self {
            interfaces: [None; INTERFACES],
        }
    }
    fn interface(&mut self, id: InterfaceId) -> &mut Drr<Key> {
        let slot = &mut self.interfaces[id.slot];
        if slot.as_ref().is_none_or(|old| old.id != id) {
            *slot = Some(Interface {
                id,
                drr: Drr::new(),
            });
        }
        &mut slot.as_mut().expect("validated interface").drr
    }
    fn clear(&mut self, id: InterfaceId) {
        if let Some(slot) = self.interfaces.get_mut(id.slot) {
            if slot.as_ref().is_some_and(|old| old.id == id) {
                *slot = None;
            }
        }
    }
}
#[derive(Clone, Copy)]
struct Prepared {
    observed: Observation<Key>,
    attribution: WireCharge,
}
impl Prepared {
    fn blocked(self, reason: FairBlock) -> BlockedFlow {
        BlockedFlow {
            egress: self.observed.candidate.egress(),
            attribution: self.attribution,
            reason,
        }
    }
}
impl Service<'_> {
    /// Privileged observation of the original queue; not an admission permit.
    pub fn egress_candidates(
        &self,
        interface: InterfaceId,
    ) -> Result<[Option<crate::network::egress::EgressCandidate>; QUEUE_DEPTH], Error> {
        self.network.egress_candidates(interface)
    }
    /// Explicit privileged retirement gives up later ICMP association. Never
    /// inferred automatically from an untrusted incoming acknowledgement.
    pub fn forget_sent_packet(
        &mut self,
        packet: crate::network::SentPacketId,
    ) -> Result<(), Error> {
        self.network.forget_sent_packet(packet)
    }
    fn fair_candidates<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        control: IoOwner,
        interface: InterfaceId,
    ) -> Result<[Option<Prepared>; QUEUE_DEPTH], WireError> {
        let candidates = self
            .network
            .egress_candidates(interface)
            .map_err(WireError::Network)?;
        let mut prepared = [None; QUEUE_DEPTH];
        for (position, candidate) in candidates.into_iter().enumerate() {
            if let Some(candidate) = candidate {
                let attribution = self.attribute_wire(runtime, control, candidate.egress())?;
                prepared[position] = Some(Prepared {
                    observed: Observation {
                        key: attribution.into(),
                        candidate,
                    },
                    attribution,
                });
            }
        }
        Ok(prepared)
    }
    /// One actual backend attempt at most; blocked flows never borrow the
    /// control worker's credit. Called under the original Runtime serialization.
    pub fn transmit_fair<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        E,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        control: IoOwner,
        interface: InterfaceId,
        budget: &mut Budget,
        submit: impl FnOnce(&[u8]) -> TransmitStatus<E>,
    ) -> Result<FairTransmit<E>, FairError> {
        self.egress_gate(interface)
            .map_err(|error| FairError::Wire(WireError::DnsBinding(error)))?;
        let prepared = match self.fair_candidates(runtime, control, interface) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.fair.clear(interface);
                return Err(FairError::Wire(error));
            }
        };
        let observations = prepared.map(|entry| entry.map(|entry| entry.observed));
        self.fair.interface(interface).reconcile(&observations);
        if prepared.iter().all(Option::is_none) {
            return Ok(FairTransmit {
                result: Err(FairIdle::Empty),
                blocked: [None; QUEUE_DEPTH],
            });
        }
        let mut unavailable = [false; QUEUE_DEPTH];
        let mut blocked = [None; QUEUE_DEPTH];
        for (position, entry) in prepared.iter().enumerate() {
            if let Some(entry) = entry {
                if prepared[..position].iter().flatten().any(|previous| {
                    previous
                        .observed
                        .candidate
                        .same_flow(entry.observed.candidate)
                }) {
                    unavailable[position] = true;
                    blocked[position] = Some(entry.blocked(FairBlock::EarlierFlowPacket));
                }
            }
        }
        let mut submit = Some(submit);
        while let Some((slot, position)) = self
            .fair
            .interface(interface)
            .choose(&observations, &unavailable)
        {
            let selected = prepared[position].expect("selected prepared candidate");
            let result = match Session::open(
                runtime,
                &mut self.network,
                selected.attribution.owner(),
                interface,
            ) {
                Ok(mut session) => session.transmit_candidate(
                    selected.observed.candidate,
                    budget,
                    self.now_ms,
                    |bytes| {
                        submit
                            .take()
                            .expect("one actual backend attempt per service call")(
                            bytes
                        )
                    },
                ),
                Err(OpenError::Owner(error)) => Ok(Transmit::Denied(error)),
                Err(OpenError::Network(error)) => Err(SelectionError::Network(error)),
                Err(OpenError::DnsBinding(error)) => {
                    return Err(FairError::Wire(WireError::DnsBinding(error)))
                }
            };
            let reason = match result {
                Ok(Transmit::Wait { until }) => FairBlock::Wait { until },
                Ok(Transmit::Denied(error)) => FairBlock::Denied(error),
                Err(SelectionError::Network(error)) => FairBlock::Network(error),
                Err(error) => {
                    self.fair.clear(interface);
                    return Err(FairError::Selection(error));
                }
                Ok(outcome) => {
                    let cost = selected.observed.candidate.egress().wire_bytes;
                    self.fair.interface(interface).debit(slot, cost);
                    self.record_wire(selected.attribution, &outcome);
                    let state = match self.fair_candidates(runtime, control, interface) {
                        Ok(after) => {
                            self.fair
                                .interface(interface)
                                .reconcile(&after.map(|entry| entry.map(|entry| entry.observed)));
                            FairStateUpdate::Reconciled
                        }
                        Err(error) => {
                            self.fair.clear(interface);
                            FairStateUpdate::Reset(error)
                        }
                    };
                    return Ok(FairTransmit {
                        result: Ok(FairAttempt {
                            packet: OwnedTransmit {
                                egress: selected.observed.candidate.egress(),
                                attribution: selected.attribution,
                                outcome,
                            },
                            state,
                        }),
                        blocked,
                    });
                }
            };
            unavailable[position] = true;
            blocked[position] = Some(selected.blocked(reason));
            self.fair.interface(interface).block(slot);
        }
        Ok(FairTransmit {
            result: Err(FairIdle::Blocked),
            blocked,
        })
    }
}
