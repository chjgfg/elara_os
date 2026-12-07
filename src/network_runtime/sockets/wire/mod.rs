//! Actual original-queue TX charged to current socket holders or explicit control.
use super::*;
use crate::network::{
    egress::{ControlOrigin, Egress, Origin, TcpOrigin, Tuple},
    tcp::channels::WireBinding,
};
use crate::user_runtime::{
    sockets::{SocketIoKind, SocketIoOwner, SocketOwnerError},
    ServiceIoError,
};

#[derive(Clone, Copy)]
pub(super) enum Creator {
    Process(Pid),
    UnattributedAccept,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireControl {
    Protocol(ControlOrigin),
    Transport(TcpOrigin),
    UnmanagedDatagram,
    Unreferenced { object: u64, kind: SocketIoKind },
    UnattributedAccept { object: u64 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireCharge {
    Creator {
        object: u64,
        kind: SocketIoKind,
        owner: IoOwner,
    },
    Inherited {
        object: u64,
        kind: SocketIoKind,
        owner: IoOwner,
    },
    Control {
        reason: WireControl,
        owner: IoOwner,
    },
}
impl WireCharge {
    pub fn owner(self) -> IoOwner {
        match self {
            Self::Creator { owner, .. }
            | Self::Inherited { owner, .. }
            | Self::Control { owner, .. } => owner,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedTransmit<E> {
    pub egress: Egress,
    pub attribution: WireCharge,
    pub outcome: Transmit<E>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Network(Error),
    DnsBinding(Errno),
    Transport(TcpFailure),
    Provider(SocketOwnerError),
    ControlOwner(ServiceIoError),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WireStats {
    pub socket_charged: u64,
    pub socket_completed: u64,
    pub control_charged: u64,
    pub control_completed: u64,
}
impl Service<'_> {
    pub fn wire_stats(&self) -> WireStats {
        self.wire_stats
    }
    fn wire_description(&self, egress: Egress) -> Result<WireDescription, WireError> {
        match egress.origin {
            Origin::Control(reason) => Ok(WireDescription::Control(WireControl::Protocol(reason))),
            Origin::Udp { socket, tuple } => {
                for d in self.descriptions.iter().flatten() {
                    if d.socket != socket {
                        continue;
                    }
                    let exact = match (d.peer, tuple) {
                        (Peer::V4(expected), Tuple::V4 { local, peer }) => {
                            expected == peer
                                && self
                                    .network
                                    .udp_endpoint(socket)
                                    .map_err(WireError::Network)?
                                    == local
                        }
                        (Peer::V6(expected), Tuple::V6 { local, peer }) => {
                            expected == peer
                                && self
                                    .network
                                    .udp_endpoint6(socket)
                                    .map_err(WireError::Network)?
                                    == local
                        }
                        _ => false,
                    };
                    if exact {
                        return Ok(WireDescription::Socket {
                            object: d.id,
                            kind: SocketIoKind::Datagram,
                            creator: d.creator,
                        });
                    }
                }
                Ok(WireDescription::Control(WireControl::UnmanagedDatagram))
            }
            Origin::Tcp(origin) => {
                let pool = self
                    .tcp_pools
                    .iter()
                    .flatten()
                    .find(|(id, _)| *id == egress.interface);
                let Some((_, pool)) = pool else {
                    return Ok(WireDescription::Control(WireControl::Transport(origin)));
                };
                match pool
                    .wire_binding(&self.network, origin)
                    .map_err(WireError::Transport)?
                {
                    WireBinding::Stream(channel) => {
                        if let Some(d) = self
                            .tcp_descriptions
                            .iter()
                            .flatten()
                            .find(|d| d.interface == egress.interface && d.channel == channel)
                        {
                            return Ok(WireDescription::Socket {
                                object: d.id,
                                kind: SocketIoKind::Stream,
                                creator: d.creator,
                            });
                        }
                    }
                    WireBinding::Listener(listener) => {
                        if let Some(d) = self
                            .listeners
                            .iter()
                            .flatten()
                            .find(|d| d.listener == listener)
                        {
                            return Ok(WireDescription::Socket {
                                object: d.id,
                                kind: SocketIoKind::Listener,
                                creator: d.creator,
                            });
                        }
                    }
                    WireBinding::TransportControl => {}
                }
                Ok(WireDescription::Control(WireControl::Transport(origin)))
            }
            Origin::Echo6 { binding, destination, identifier, sequence } => {
                if let Some(d) = self.echoes6.iter().flatten().find(|d| {
                    d.binding == binding && binding.interface() == egress.interface
                        && d.peer == destination && d.identifier == identifier
                        && self.network.validate_echo6_binding(binding).is_ok()
                        && matches!(d.state, echo6::description::State::Waiting { sequence: expected } if expected == sequence)
                }) {
                    Ok(WireDescription::Socket { object: d.id, kind: SocketIoKind::Echo, creator: d.creator })
                } else {
                    Ok(WireDescription::Control(WireControl::Protocol(ControlOrigin::Icmp6 { kind: 128 })))
                }
            }
            Origin::Echo {
                source,
                destination,
                identifier,
                sequence,
            } => {
                if let Some(d) = self.echoes.iter().flatten().find(|d| {
                    d.interface == egress.interface
                        && d.peer.address == destination
                        && d.identifier == identifier
                        && d.owns(source, sequence)
                }) {
                    Ok(WireDescription::Socket {
                        object: d.id,
                        kind: SocketIoKind::Echo,
                        creator: d.creator,
                    })
                } else {
                    Ok(WireDescription::Control(WireControl::Protocol(
                        ControlOrigin::Icmp4 { kind: 8 },
                    )))
                }
            }
        }
    }
    pub(super) fn attribute_wire<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        control: IoOwner,
        egress: Egress,
    ) -> Result<WireCharge, WireError> {
        let attribution = match self.wire_description(egress)? {
            WireDescription::Control(reason) => WireCharge::Control {
                reason,
                owner: control,
            },
            WireDescription::Socket {
                object,
                kind,
                creator: Creator::UnattributedAccept,
            } => {
                let _ = kind;
                WireCharge::Control {
                    reason: WireControl::UnattributedAccept { object },
                    owner: control,
                }
            }
            WireDescription::Socket {
                object,
                kind,
                creator: Creator::Process(creator),
            } => {
                match runtime
                    .socket_io_owner(&self.key, object, kind, creator)
                    .map_err(WireError::Provider)?
                {
                    SocketIoOwner::Creator(owner) => WireCharge::Creator {
                        object,
                        kind,
                        owner,
                    },
                    SocketIoOwner::Inherited(owner) => WireCharge::Inherited {
                        object,
                        kind,
                        owner,
                    },
                    SocketIoOwner::Unreferenced => WireCharge::Control {
                        reason: WireControl::Unreferenced { object, kind },
                        owner: control,
                    },
                }
            }
        };
        Ok(attribution)
    }
    pub(super) fn record_wire<E>(&mut self, attribution: WireCharge, outcome: &Transmit<E>) {
        let (charged, completed) = match outcome {
            Transmit::Accepted { charged, .. } => (*charged, *charged),
            Transmit::Backpressured { charged } | Transmit::Rejected { charged, .. } => {
                (*charged, 0)
            }
            Transmit::Wait { .. } | Transmit::Denied(_) => (0, 0),
        };
        match attribution {
            WireCharge::Creator { .. } | WireCharge::Inherited { .. } => {
                self.wire_stats.socket_charged =
                    self.wire_stats.socket_charged.saturating_add(charged);
                self.wire_stats.socket_completed =
                    self.wire_stats.socket_completed.saturating_add(completed);
            }
            WireCharge::Control { .. } => {
                self.wire_stats.control_charged =
                    self.wire_stats.control_charged.saturating_add(charged);
                self.wire_stats.control_completed =
                    self.wire_stats.control_completed.saturating_add(completed);
            }
        }
    }
    /// Called under the same kernel serialization as Runtime syscalls. The
    /// control worker is used only for the explicit reasons returned to caller.
    /// Admission failure retains the packet and all original fragmentation state.
    pub fn transmit_owned<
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
    ) -> Result<OwnedTransmit<E>, WireError> {
        self.egress_gate(interface).map_err(WireError::DnsBinding)?;
        let egress = self
            .network
            .peek_egress(interface, budget)
            .map_err(WireError::Network)?;
        let attribution = self.attribute_wire(runtime, control, egress)?;
        if let WireCharge::Control { owner, .. } = attribution {
            runtime
                .validate_io_owner(owner)
                .map_err(WireError::ControlOwner)?;
        }
        let mut session = Session::open(runtime, &mut self.network, attribution.owner(), interface)
            .map_err(|error| match error {
                OpenError::Owner(e) => WireError::ControlOwner(e),
                OpenError::Network(e) => WireError::Network(e),
                OpenError::DnsBinding(e) => WireError::DnsBinding(e),
            })?;
        let outcome = session
            .transmit(budget, self.now_ms, submit)
            .map_err(WireError::Network)?;
        self.record_wire(attribution, &outcome);
        Ok(OwnedTransmit {
            egress,
            attribution,
            outcome,
        })
    }
}
enum WireDescription {
    Socket {
        object: u64,
        kind: SocketIoKind,
        creator: Creator,
    },
    Control(WireControl),
}
