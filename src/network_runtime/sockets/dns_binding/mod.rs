//! UDP descriptions constrained by one exact applied DHCP DNS publication.
use super::*;
use crate::user_runtime::sockets::{
    DnsBindingOpenError, DnsBindingReason, DnsBindingRetirement, DnsBindingStatus, DnsBoundOpen,
    DnsIdentity,
};

#[derive(Clone, Copy)]
pub(super) struct Ticket {
    pub interface: InterfaceId,
    pub publication: DnsPublication,
    pub identity: DnsIdentity,
    pub dns_slot: u64,
    pub server: Ipv4,
}
#[derive(Clone, Copy)]
pub(super) enum Binding {
    Plain,
    Applied(Ticket),
    Revoked {
        ticket: Ticket,
        reason: DnsBindingReason,
        retirement: DnsBindingRetirement,
    },
}
impl Binding {
    fn ticket(self) -> Option<Ticket> {
        match self {
            Self::Plain => None,
            Self::Applied(ticket) | Self::Revoked { ticket, .. } => Some(ticket),
        }
    }
}
impl Service<'_> {
    pub fn open_udp_dns(
        &mut self,
        caller: Pid,
        request: DnsBoundOpen,
    ) -> Result<u64, DnsBindingOpenError> {
        if !(1..=4).contains(&request.interface_index)
            || request.dns_slot > 1
            || request.local_port == 0
            || !(request.read || request.write)
        {
            return Err(DnsBindingOpenError::Errno(Errno::Invalid));
        }
        // The original UDP grant is checked independently and first.
        let policy = self
            .policy(caller, Protocol::Udp)
            .map_err(DnsBindingOpenError::Errno)?;
        let interface = self
            .query_interface(caller, request.interface_index)
            .map_err(DnsBindingOpenError::Errno)?;
        if policy.interface != interface {
            return Err(DnsBindingOpenError::State(
                DnsBindingReason::InterfaceMismatch,
            ));
        }
        if request.expected.interface_index() != request.interface_index {
            return Err(DnsBindingOpenError::State(DnsBindingReason::Stale));
        }
        let publication = match self.dns_snapshot(interface) {
            DnsSnapshot::Ready { publication, .. } => publication,
            DnsSnapshot::Unavailable(reason) => {
                return Err(DnsBindingOpenError::State(DnsBindingReason::Unavailable(
                    super::dns_query::unavailable(reason),
                )))
            }
            DnsSnapshot::Blocked(reason) => {
                return Err(DnsBindingOpenError::State(DnsBindingReason::Blocked(
                    super::dns_query::blocked(reason),
                )))
            }
        };
        let current_words = [
            publication.publisher(),
            interface.instance,
            interface.generation,
            publication.generation(),
        ];
        if request.expected.words()[0] != current_words[0] {
            return Err(DnsBindingOpenError::State(DnsBindingReason::ForeignService));
        }
        if request.expected.words() != current_words {
            return Err(DnsBindingOpenError::State(DnsBindingReason::Stale));
        }
        let server = publication.lease().dns[request.dns_slot as usize]
            .ok_or(DnsBindingOpenError::State(DnsBindingReason::NoServer))?;
        let udp = UdpOpen {
            local_port: request.local_port,
            peer: crate::user_runtime::SocketAddress {
                ipv4: server.0,
                port: 53,
            },
            read: request.read,
            write: request.write,
        };
        if !policy.allows(udp) {
            return Err(DnsBindingOpenError::Errno(Errno::Permission));
        }
        let at = self
            .descriptions
            .iter()
            .position(Option::is_none)
            .ok_or(DnsBindingOpenError::Errno(Errno::TooManyFiles))?;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| DnsBindingOpenError::Errno(Errno::Again))?;
        let socket = self
            .network
            .bind_udp(interface, request.local_port)
            .map_err(|error| DnsBindingOpenError::Errno(errno(error)))?;
        self.descriptions[at] = Some(Description {
            id,
            creator: wire::Creator::Process(caller),
            socket,
            interface,
            peer: Peer::V4(Endpoint {
                address: server,
                port: 53,
            }),
            references: 1,
            read: request.read,
            write: request.write,
            dns_binding: Binding::Applied(Ticket {
                interface,
                publication,
                identity: request.expected,
                dns_slot: request.dns_slot,
                server,
            }),
        });
        Ok(id)
    }

    pub fn dns_binding_status(
        &mut self,
        caller: Pid,
        object: u64,
    ) -> Result<DnsBindingStatus, Errno> {
        let at = self.index(object)?;
        let description = self.descriptions[at].expect("validated description");
        let ticket = description.dns_binding.ticket().ok_or(Errno::BadHandle)?;
        let policy = self.policy(caller, Protocol::Udp)?;
        let interface = self.query_interface(caller, ticket.identity.interface_index())?;
        if policy.interface != ticket.interface || interface != ticket.interface {
            return Err(Errno::Permission);
        }
        let _ = self.revalidate(at);
        let description = self.descriptions[at].expect("retained description");
        Ok(match description.dns_binding {
            Binding::Applied(ticket) => status(
                ticket,
                DnsBindingReason::Ready,
                DnsBindingRetirement::Active,
            ),
            Binding::Revoked {
                ticket,
                reason,
                retirement,
            } => status(ticket, reason, retirement),
            Binding::Plain => unreachable!("ticket was read above"),
        })
    }

    pub(super) fn revalidate(&mut self, at: usize) -> Result<(), Errno> {
        let Some(description) = self.descriptions[at] else {
            return Err(Errno::BadHandle);
        };
        match description.dns_binding {
            Binding::Plain => Ok(()),
            Binding::Applied(ticket) => match self.validate_dns(ticket.publication) {
                DnsValidation::Current => Ok(()),
                validation => {
                    let reason = validation_reason(validation);
                    self.descriptions[at]
                        .as_mut()
                        .expect("description")
                        .dns_binding = Binding::Revoked {
                        ticket,
                        reason,
                        retirement: DnsBindingRetirement::Pending,
                    };
                    self.retire_binding(at);
                    Err(Errno::Stale)
                }
            },
            Binding::Revoked { .. } => {
                self.retire_binding(at);
                Err(Errno::Stale)
            }
        }
    }

    fn retire_binding(&mut self, at: usize) {
        let Some(description) = self.descriptions[at] else {
            return;
        };
        let Binding::Revoked { ticket, reason, .. } = description.dns_binding else {
            return;
        };
        let retirement = match self.network.close_udp(description.socket) {
            Ok(()) | Err(Error::StaleSocket) => DnsBindingRetirement::Closed,
            Err(error) => DnsBindingRetirement::Failed(errno(error)),
        };
        self.descriptions[at]
            .as_mut()
            .expect("description")
            .dns_binding = Binding::Revoked {
            ticket,
            reason,
            retirement,
        };
    }

    pub(super) fn egress_gate(&mut self, interface: InterfaceId) -> Result<(), Errno> {
        self.echo_egress_gate(interface)?;
        self.echo6_egress_gate(interface)?;
        for at in 0..self.descriptions.len() {
            if self.descriptions[at].is_some_and(|description| {
                description
                    .dns_binding
                    .ticket()
                    .is_some_and(|t| t.interface == interface)
            }) {
                if let Err(error) = self.revalidate(at) {
                    let description = self.descriptions[at].expect("bounded live description");
                    match description.dns_binding {
                        Binding::Revoked {
                            retirement: DnsBindingRetirement::Closed,
                            ..
                        } => {}
                        Binding::Revoked {
                            retirement: DnsBindingRetirement::Failed(close_error),
                            ..
                        } => return Err(close_error),
                        _ => return Err(error),
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn refresh_bindings(&mut self) {
        for at in 0..self.descriptions.len() {
            if self.descriptions[at].is_some_and(|d| matches!(d.dns_binding, Binding::Applied(_))) {
                let _ = self.revalidate(at);
            }
        }
    }
}
fn validation_reason(validation: DnsValidation) -> DnsBindingReason {
    match validation {
        DnsValidation::Current => DnsBindingReason::Ready,
        DnsValidation::Stale => DnsBindingReason::Stale,
        DnsValidation::ForeignService => DnsBindingReason::ForeignService,
        DnsValidation::Unavailable(reason) => {
            DnsBindingReason::Unavailable(super::dns_query::unavailable(reason))
        }
        DnsValidation::Blocked(reason) => {
            DnsBindingReason::Blocked(super::dns_query::blocked(reason))
        }
    }
}
fn status(
    ticket: Ticket,
    reason: DnsBindingReason,
    retirement: DnsBindingRetirement,
) -> DnsBindingStatus {
    DnsBindingStatus {
        interface_index: ticket.identity.interface_index(),
        identity: ticket.identity,
        dns_slot: ticket.dns_slot,
        server: ticket.server.0,
        reason,
        retirement,
    }
}
