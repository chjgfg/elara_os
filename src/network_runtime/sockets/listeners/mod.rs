//! Capability-owned TCP listeners; accepted streams have independent references.
use super::*;
use crate::network::tcp::channels::ListenerId;

#[derive(Clone, Copy)]
pub(super) struct Description {
    pub id: u64,
    pub(super) creator: super::wire::Creator,
    pub(super) listener: ListenerId,
    pub(super) interface: InterfaceId,
    pub references: usize,
    read: bool,
    write: bool,
    policy: Policy,
    pub(super) backend: retirement::Backend,
}
impl Service<'_> {
    pub(super) fn listen_tcp(&mut self, caller: Pid, request: TcpListen) -> Result<u64, Errno> {
        self.listen_tcp_for(caller, request, Protocol::Tcp)
    }
    pub(super) fn listen_tcp_for(
        &mut self,
        caller: Pid,
        request: TcpListen,
        protocol: Protocol,
    ) -> Result<u64, Errno> {
        let policy = self.policy(caller, protocol)?;
        let allowed = match protocol {
            Protocol::Tcp => policy.allows_tcp(TcpOpen {
                local_port: request.local_port,
                peer: None,
                read: request.read,
                write: request.write,
            }),
            Protocol::Tcp6 => policy.allows_tcp6(Tcp6Open {
                local_port: request.local_port,
                peer: None,
                read: request.read,
                write: request.write,
            }),
            Protocol::Tcp443
            | Protocol::Udp
            | Protocol::UdpTime
            | Protocol::Udp6
            | Protocol::Echo
            | Protocol::Echo6 => false,
        };
        if !allowed {
            return Err(Errno::Permission);
        }
        let at = self
            .listeners
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Errno::Again)?;
        let pool_at = self.tcp_pool_index(policy.interface)?;
        let pool = &mut self.tcp_pools[pool_at]
            .as_mut()
            .ok_or(Errno::NotImplemented)?
            .1;
        let listener = match protocol {
            Protocol::Tcp => {
                pool.bind_listener(&mut self.network, request.local_port, request.backlog)
            }
            Protocol::Tcp6 => {
                pool.bind_listener6(&mut self.network, request.local_port, request.backlog)
            }
            Protocol::Tcp443
            | Protocol::Udp
            | Protocol::UdpTime
            | Protocol::Udp6
            | Protocol::Echo
            | Protocol::Echo6 => {
                unreachable!("TCP policy checked")
            }
        }
        .map_err(tcp_errno)?;
        self.listeners[at] = Some(Description {
            id,
            creator: super::wire::Creator::Process(caller),
            listener,
            interface: policy.interface,
            references: 1,
            read: request.read,
            write: request.write,
            policy,
            backend: retirement::Backend::Live,
        });
        Ok(id)
    }
    pub(super) fn accept_listener(
        &mut self,
        object: u64,
        read: bool,
        write: bool,
    ) -> Result<TcpAccepted, Errno> {
        let (object, peer) = self.accept_listener_for(object, read, write, Protocol::Tcp)?;
        let Peer::V4(peer) = peer else {
            unreachable!("IPv4 listener returns an IPv4 peer")
        };
        Ok(TcpAccepted {
            object,
            peer: crate::user_runtime::SocketAddress {
                ipv4: peer.address.0,
                port: peer.port,
            },
        })
    }
    pub(super) fn accept_listener_for(
        &mut self,
        object: u64,
        read: bool,
        write: bool,
        protocol: Protocol,
    ) -> Result<(u64, Peer), Errno> {
        let description = *self
            .listeners
            .iter()
            .flatten()
            .find(|d| d.id == object)
            .ok_or(Errno::BadHandle)?;
        if description.policy.protocol != protocol {
            return Err(Errno::Invalid);
        }
        if description.backend.retired() {
            return Err(Errno::BadHandle);
        }
        if !(read || write) || (read && !description.read) || (write && !description.write) {
            return Err(Errno::Permission);
        }
        // Capacity and identity are reserved before removing anything from the
        // backlog. Failed admission cannot lose an established peer.
        let at = self
            .tcp_descriptions
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::TooManyFiles)?;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Errno::Again)?;
        let pool_at = self.tcp_pool_index(description.interface)?;
        let pool = &mut self.tcp_pools[pool_at]
            .as_mut()
            .ok_or(Errno::NotImplemented)?
            .1;
        let (channel, peer, allowed) = match protocol {
            Protocol::Tcp => {
                let accepted = pool
                    .accept(&self.network, description.listener)
                    .map_err(tcp_errno)?;
                (
                    accepted.channel,
                    Peer::V4(accepted.peer),
                    description.policy.allows_endpoint(accepted.peer),
                )
            }
            Protocol::Tcp6 => {
                let accepted = pool
                    .accept6(&self.network, description.listener)
                    .map_err(tcp_errno)?;
                (
                    accepted.channel,
                    Peer::V6(accepted.peer),
                    description.policy.allows_endpoint6(accepted.peer),
                )
            }
            Protocol::Tcp443
            | Protocol::Udp
            | Protocol::UdpTime
            | Protocol::Udp6
            | Protocol::Echo
            | Protocol::Echo6 => {
                unreachable!("listener family checked")
            }
        };
        if !allowed {
            pool.release(&mut self.network, channel, TcpRemove::AbortUnconfirmed)
                .map_err(tcp_errno)?;
            return Err(Errno::Permission);
        }
        self.tcp_descriptions[at] = Some(TcpDescription {
            id,
            creator: super::wire::Creator::UnattributedAccept,
            channel,
            interface: description.interface,
            references: 1,
            read,
            write,
            policy: description.policy,
            access: TcpAccess::Allowed,
            backend: retirement::Backend::Live,
        });
        Ok((id, peer))
    }
    pub(super) fn retire_listener(&mut self, at: usize) -> Result<Retirement, Errno> {
        let description = self.listeners[at].as_mut().ok_or(Errno::BadHandle)?;
        if description.references > 1 {
            description.references -= 1;
            return Ok(Retirement::Retained {
                references: description.references,
            });
        }
        let description = *description;
        if description.backend.retired() {
            self.listeners[at] = None;
            return Ok(Retirement::AlreadyRemoved);
        }
        let pool_at = self.tcp_pool_index(description.interface)?;
        let pool = &mut self.tcp_pools[pool_at]
            .as_mut()
            .ok_or(Errno::NotImplemented)?
            .1;
        let result = pool
            .close_listener(&mut self.network, description.listener)
            .map_err(tcp_errno)?;
        self.listeners[at] = None;
        Ok(match result {
            TcpRelease::Reusable | TcpRelease::IdentityExhausted => Retirement::Closed,
            TcpRelease::Revoked => Retirement::AlreadyRemoved,
        })
    }
}
