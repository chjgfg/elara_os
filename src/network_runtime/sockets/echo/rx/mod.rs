//! Read-only Echo Reply attribution; admission and ingest remain in Session.
use super::*;
use crate::{
    network::ingress::{Echo4Ingress, Echo4Skip},
    user_runtime::sockets::SocketOwnerError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EchoRxControl {
    Transport(Echo4Skip),
    PreviewError(Error),
    MissingDescription,
    AmbiguousDescription,
    NotWaiting,
    Revoked,
    NoReadRight,
    NoReferences,
    BindingChanged,
    ReplyMismatch,
    NoProcessCreator,
    NoActiveReader,
    ForeignRuntime,
}

#[cfg(test)]
impl Service<'_> {
    pub(crate) fn assert_echo_rx_description_guards<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &Runtime<B, F, V, M, C>,
        interface: InterfaceId,
        frame: &[u8],
        worker: IoOwner,
        object: u64,
    ) {
        let slot = self.echo_index(object).unwrap();
        let original = self.echoes[slot].unwrap();
        let mut foreign_network = Network::new().unwrap();
        let mut configuration = crate::network::InterfaceConfig::loopback();
        configuration.prefix = 16;
        let foreign_interface = foreign_network.add_interface(configuration).unwrap();
        let foreign_service = Self::new(foreign_network).unwrap();
        let crate::network::ingress::Echo4Preview::Candidate(foreign_ingress) = foreign_service
            .network
            .preview_echo4_ingress(foreign_interface, frame)
            .unwrap()
        else {
            panic!("foreign test frame must pass its original Network gates")
        };
        assert_eq!(
            self.echo_rx_attribution(runtime, foreign_ingress, worker),
            RxAttribution::EchoControl {
                owner: worker,
                reason: EchoRxControl::MissingDescription
            },
            "complete foreign InterfaceId cannot borrow an equal-tuple Echo reader"
        );
        for mode in 0..12 {
            let mut changed = original;
            let expected = match mode {
                0 => {
                    changed.references = 0;
                    EchoRxControl::NoReferences
                }
                1 => {
                    changed.read = false;
                    EchoRxControl::NoReadRight
                }
                2 => {
                    changed.state = State::Fresh;
                    EchoRxControl::NotWaiting
                }
                3 => {
                    changed.state = State::Received { sequence: 1 };
                    EchoRxControl::NotWaiting
                }
                4 => {
                    changed.state = State::Revoked {
                        retirement: super::lifecycle::Revocation::Purged,
                    };
                    EchoRxControl::Revoked
                }
                5 => {
                    changed.identifier = changed.identifier.wrapping_add(1);
                    EchoRxControl::ReplyMismatch
                }
                6 => {
                    changed.peer.address = Ipv4([127, 0, 0, 2]);
                    EchoRxControl::ReplyMismatch
                }
                7 => {
                    changed.state = State::Waiting {
                        source: Ipv4([127, 0, 0, 2]),
                        sequence: 1,
                    };
                    EchoRxControl::ReplyMismatch
                }
                8 => {
                    changed.state = State::Waiting {
                        source: Ipv4::LOOPBACK,
                        sequence: 2,
                    };
                    EchoRxControl::ReplyMismatch
                }
                9 => {
                    changed.creator = wire::Creator::UnattributedAccept;
                    EchoRxControl::NoProcessCreator
                }
                10 => {
                    changed.id = u64::MAX - 1;
                    EchoRxControl::NoActiveReader
                }
                _ => {
                    changed.interface.generation += 1;
                    EchoRxControl::MissingDescription
                }
            };
            self.echoes[slot] = Some(changed);
            assert_eq!(
                self.rx_attribution(runtime, interface, frame, worker),
                RxAttribution::EchoControl {
                    owner: worker,
                    reason: expected
                },
                "Echo RX description guard mode={mode}"
            );
            self.echoes[slot] = Some(original);
        }
        let unused = self.echoes.iter().position(Option::is_none).unwrap();
        self.echoes[unused] = Some(original);
        assert_eq!(
            self.rx_attribution(runtime, interface, frame, worker),
            RxAttribution::EchoControl {
                owner: worker,
                reason: EchoRxControl::AmbiguousDescription
            },
            "duplicate Echo descriptions cannot select a reader"
        );
        self.echoes[unused] = None;
        let alternate = foreign_service.echo_binding(foreign_interface).unwrap();
        self.echoes[slot].as_mut().unwrap().binding = alternate;
        assert_eq!(
            self.rx_attribution(runtime, interface, frame, worker),
            RxAttribution::EchoControl {
                owner: worker,
                reason: EchoRxControl::BindingChanged
            },
            "same local address does not replace the complete original binding"
        );
        self.echoes[slot] = Some(original);
    }
}

/// An observation of the original state, never a permission or a state change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchoRxState {
    Fresh,
    Waiting { source: Ipv4, sequence: u16 },
    Received { sequence: u16 },
    Revoked,
}

impl Service<'_> {
    /// Observe without revalidation, queue draining, or protocol progress.
    pub fn echo_rx_state_for_probe(&self, object: u64) -> Result<EchoRxState, Errno> {
        let at = self.echo_index(object).ok_or(Errno::BadHandle)?;
        Ok(match self.echoes[at].ok_or(Errno::BadHandle)?.state {
            State::Fresh => EchoRxState::Fresh,
            State::Waiting { source, sequence } => EchoRxState::Waiting { source, sequence },
            State::Received { sequence } => EchoRxState::Received { sequence },
            State::Revoked { .. } => EchoRxState::Revoked,
        })
    }

    pub(in crate::network_runtime::sockets) fn echo_rx_attribution<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        ingress: Echo4Ingress,
        control: IoOwner,
    ) -> RxAttribution {
        let fallback = |reason| RxAttribution::EchoControl {
            owner: control,
            reason,
        };
        let mut found = None;
        // Original Echo receive queues have one live capability per complete
        // interface identity. Any violation remains worker-owned, never guessed.
        for description in self.echoes.iter().flatten() {
            if description.interface != ingress.interface() {
                continue;
            }
            if found.is_some() {
                return fallback(EchoRxControl::AmbiguousDescription);
            }
            found = Some(*description);
        }
        let Some(description) = found else {
            return fallback(EchoRxControl::MissingDescription);
        };
        if description.references == 0 {
            return fallback(EchoRxControl::NoReferences);
        }
        if !description.read {
            return fallback(EchoRxControl::NoReadRight);
        }
        let (source, sequence) = match description.state {
            State::Waiting { source, sequence } => (source, sequence),
            State::Revoked { .. } => return fallback(EchoRxControl::Revoked),
            State::Fresh | State::Received { .. } => return fallback(EchoRxControl::NotWaiting),
        };
        if self.echo_binding(description.interface) != Ok(description.binding) {
            return fallback(EchoRxControl::BindingChanged);
        }
        if source != ingress.local()
            || description.peer.address != ingress.peer()
            || description.identifier != ingress.identifier()
            || sequence != ingress.sequence()
        {
            return fallback(EchoRxControl::ReplyMismatch);
        }
        let wire::Creator::Process(creator) = description.creator else {
            return fallback(EchoRxControl::NoProcessCreator);
        };
        let (owner, inherited) = match runtime.socket_read_io_owner(
            &self.key,
            description.id,
            SocketIoKind::Echo,
            creator,
        ) {
            Ok(SocketIoOwner::Creator(owner)) => (owner, false),
            Ok(SocketIoOwner::Inherited(owner)) => (owner, true),
            Ok(SocketIoOwner::Unreferenced) => return fallback(EchoRxControl::NoActiveReader),
            Err(SocketOwnerError::ForeignService) => {
                return fallback(EchoRxControl::ForeignRuntime)
            }
        };
        RxAttribution::Echo {
            object: description.id,
            interface: ingress.interface(),
            local: ingress.local(),
            peer: ingress.peer(),
            identifier: ingress.identifier(),
            sequence: ingress.sequence(),
            owner,
            inherited,
        }
    }
}
