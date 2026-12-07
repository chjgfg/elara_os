//! Read-only Echo6 attribution; Session owns admission and consume.
use super::super::*;
use super::description::State;
use crate::network::ingress::{Echo6Ingress, Echo6Skip};
use crate::user_runtime::sockets::SocketOwnerError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Echo6RxControl {
    Transport(Echo6Skip),
    PreviewError(Error),
    MissingDescription,
    AmbiguousDescription,
    NoReferences,
    NoReadRight,
    NotWaiting,
    Revoked,
    BindingChanged,
    ReplyMismatch,
    NoProcessCreator,
    NoActiveReader,
    ForeignRuntime,
}

impl Service<'_> {
    pub(in crate::network_runtime::sockets) fn echo6_rx_attribution<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        ingress: Echo6Ingress,
        control: IoOwner,
    ) -> RxAttribution {
        let fallback = |reason| RxAttribution::Echo6Control {
            owner: control,
            reason,
        };
        let mut found = None;
        for description in self.echoes6.iter().flatten() {
            if description.binding.interface() != ingress.interface() {
                continue;
            }
            if found.is_some() {
                return fallback(Echo6RxControl::AmbiguousDescription);
            }
            found = Some(*description);
        }
        let Some(description) = found else {
            return fallback(Echo6RxControl::MissingDescription);
        };
        if description.references == 0 {
            return fallback(Echo6RxControl::NoReferences);
        }
        if !description.read {
            return fallback(Echo6RxControl::NoReadRight);
        }
        match description.state {
            State::Revoked { .. } => return fallback(Echo6RxControl::Revoked),
            State::Fresh | State::Received { .. } => return fallback(Echo6RxControl::NotWaiting),
            State::Waiting { .. } => {}
        }
        if description.binding != ingress.binding()
            || self
                .network
                .validate_echo6_binding(description.binding)
                .is_err()
        {
            return fallback(Echo6RxControl::BindingChanged);
        }
        if !description.owns(crate::network::EchoInfo6 {
            source: ingress.peer(),
            destination: ingress.local(),
            identifier: ingress.identifier(),
            sequence: ingress.sequence(),
            bytes: 0,
        }) {
            return fallback(Echo6RxControl::ReplyMismatch);
        }
        let wire::Creator::Process(creator) = description.creator else {
            return fallback(Echo6RxControl::NoProcessCreator);
        };
        let (owner, inherited) = match runtime.socket_read_io_owner(
            &self.key,
            description.id,
            SocketIoKind::Echo,
            creator,
        ) {
            Ok(SocketIoOwner::Creator(owner)) => (owner, false),
            Ok(SocketIoOwner::Inherited(owner)) => (owner, true),
            Ok(SocketIoOwner::Unreferenced) => return fallback(Echo6RxControl::NoActiveReader),
            Err(SocketOwnerError::ForeignService) => {
                return fallback(Echo6RxControl::ForeignRuntime)
            }
        };
        RxAttribution::Echo6 {
            object: description.id,
            binding: ingress.binding(),
            peer: ingress.peer(),
            identifier: ingress.identifier(),
            sequence: ingress.sequence(),
            owner,
            inherited,
        }
    }
}

/// A read-only observation; it never revalidates, drains or advances the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo6RxState {
    Fresh,
    Waiting { sequence: u16 },
    Received { sequence: u16 },
    Revoked,
}

impl Service<'_> {
    pub fn echo6_rx_state_for_probe(&self, object: u64) -> Result<Echo6RxState, Errno> {
        let at = self.echo6_index(object).ok_or(Errno::BadHandle)?;
        Ok(match self.echoes6[at].ok_or(Errno::BadHandle)?.state {
            State::Fresh => Echo6RxState::Fresh,
            State::Waiting { sequence } => Echo6RxState::Waiting { sequence },
            State::Received { sequence } => Echo6RxState::Received { sequence },
            State::Revoked { .. } => Echo6RxState::Revoked,
        })
    }
}

// Test-only observations/mutations use the original Network and Runtime gates.
#[cfg(test)]
impl Service<'_> {
    pub(crate) fn echo6_rx_state_for_test(&self, object: u64) -> Result<(u8, u16), Errno> {
        let d = self.echoes6[self.echo6_index(object).ok_or(Errno::BadHandle)?]
            .ok_or(Errno::BadHandle)?;
        Ok(match d.state {
            State::Fresh => (0, 0),
            State::Waiting { sequence } => (1, sequence),
            State::Received { sequence } => (2, sequence),
            State::Revoked { .. } => (3, 0),
        })
    }
    pub(crate) fn echo6_cycle_link_for_test(
        &mut self,
        interface: InterfaceId,
    ) -> (crate::network::Echo6Binding, crate::network::Echo6Binding) {
        let old = self.network.echo6_binding(interface).unwrap();
        self.network.set_link(interface, false).unwrap();
        self.network.set_link(interface, true).unwrap();
        let fresh = self.network.echo6_binding(interface).unwrap();
        (old, fresh)
    }
    pub(crate) fn assert_echo6_rx_description_guards_for_test<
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
        let slot = self.echo6_index(object).unwrap();
        let original = self.echoes6[slot].unwrap();
        for mode in 0..10 {
            let mut changed = original;
            let expected = match mode {
                0 => {
                    changed.references = 0;
                    Echo6RxControl::NoReferences
                }
                1 => {
                    changed.read = false;
                    Echo6RxControl::NoReadRight
                }
                2 => {
                    changed.state = State::Fresh;
                    Echo6RxControl::NotWaiting
                }
                3 => {
                    changed.state = State::Received { sequence: 1 };
                    Echo6RxControl::NotWaiting
                }
                4 => {
                    changed.state = State::Revoked {
                        retirement: super::description::Revocation::Purged,
                    };
                    Echo6RxControl::Revoked
                }
                5 => {
                    changed.identifier = changed.identifier.wrapping_add(1);
                    Echo6RxControl::ReplyMismatch
                }
                6 => {
                    changed.peer = Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
                    Echo6RxControl::ReplyMismatch
                }
                7 => {
                    changed.state = State::Waiting { sequence: 2 };
                    Echo6RxControl::ReplyMismatch
                }
                8 => {
                    changed.creator = wire::Creator::UnattributedAccept;
                    Echo6RxControl::NoProcessCreator
                }
                _ => {
                    changed.id = u64::MAX - 1;
                    Echo6RxControl::NoActiveReader
                }
            };
            self.echoes6[slot] = Some(changed);
            assert_eq!(
                self.rx_attribution(runtime, interface, frame, worker),
                RxAttribution::Echo6Control {
                    owner: worker,
                    reason: expected
                },
                "Echo6 description guard mode={mode}"
            );
            self.echoes6[slot] = Some(original);
        }
        let unused = self.echoes6.iter().position(Option::is_none).unwrap();
        self.echoes6[unused] = Some(original);
        assert_eq!(
            self.rx_attribution(runtime, interface, frame, worker),
            RxAttribution::Echo6Control {
                owner: worker,
                reason: Echo6RxControl::AmbiguousDescription
            }
        );
        self.echoes6[unused] = None;
        let mut foreign = Network::new().unwrap();
        let foreign_interface = foreign
            .add_interface(crate::network::InterfaceConfig::loopback())
            .unwrap();
        let foreign_binding = foreign.echo6_binding(foreign_interface).unwrap();
        self.echoes6[slot].as_mut().unwrap().binding = foreign_binding;
        assert_eq!(
            self.rx_attribution(runtime, interface, frame, worker),
            RxAttribution::Echo6Control {
                owner: worker,
                reason: Echo6RxControl::MissingDescription
            }
        );
        self.echoes6[slot] = Some(original);
    }
}
