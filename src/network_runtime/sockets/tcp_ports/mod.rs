//! Select only within an existing complete TCP tuple grant, under one Service.
use super::*;
use crate::network::tcp::channels::PortSelectionError;

/// Explicit TCP interval for the trusted, bounded CLI image profile.
/// The image builder reads this declaration; arguments grant no authority.
pub const CLI_TCP_PORTS: [u16; 2] = [54000, 54015];

/// Original bounded interval of the DHCP configuration Shell TCP grant.
/// Its HTTP image requests these same two ports without expanding authority.
pub const DHCP_CLI_TCP_PORTS: [u16; 2] = [54000, 54001];

pub(super) struct Prepared {
    policy: Policy,
    description: usize,
    pool: usize,
    peer: Endpoint,
}
fn transport(error: PortSelectionError) -> TcpBoundedError {
    match error {
        PortSelectionError::Exhausted => TcpBoundedError::Exhausted,
        PortSelectionError::Transport(error) => TcpBoundedError::Errno(tcp_errno(error)),
    }
}

impl Service<'_> {
    pub(super) fn prepare_bounded_tcp(
        &self,
        caller: Pid,
        request: TcpBoundedOpen,
    ) -> Result<Prepared, TcpBoundedError> {
        let prepare = || {
            let policy = self.tcp_policy(caller, Some(request.peer.port))?;
            for port in request.ports.bounds() {
                if !policy.allows_tcp(TcpOpen {
                    local_port: port,
                    peer: Some(request.peer),
                    read: request.read,
                    write: request.write,
                }) {
                    return Err(Errno::Permission);
                }
            }
            // Full InterfaceId validates instance and generation, not its slot.
            self.network.config(policy.interface).map_err(errno)?;
            let description = self
                .tcp_descriptions
                .iter()
                .position(Option::is_none)
                .ok_or(Errno::TooManyFiles)?;
            let pool = self.tcp_pool_index(policy.interface)?;
            if OBJECTS.load(Ordering::Relaxed) == u64::MAX {
                return Err(Errno::Again);
            }
            Ok(Prepared {
                policy,
                description,
                pool,
                peer: Endpoint {
                    address: Ipv4(request.peer.ipv4),
                    port: request.peer.port,
                },
            })
        };
        let prepared = prepare().map_err(TcpBoundedError::Errno)?;
        self.tcp_pools[prepared.pool]
            .as_ref()
            .map(|(_, pool)| pool)
            .ok_or(TcpBoundedError::Errno(Errno::NotImplemented))?
            .preflight_bounded_connect(&self.network, request.ports.bounds(), prepared.peer)
            .map_err(transport)?;
        Ok(prepared)
    }

    pub(super) fn open_bounded_tcp(
        &mut self,
        caller: Pid,
        request: TcpBoundedOpen,
    ) -> Result<u64, TcpBoundedError> {
        // Revalidate the complete request. No lock is released or Runtime,
        // interface, pool, port bitmap or clock is replaced between these calls.
        let prepared = self.prepare_bounded_tcp(caller, request)?;
        let id = OBJECTS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| TcpBoundedError::Errno(Errno::Again))?;
        let (channel, _) = self.tcp_pools[prepared.pool]
            .as_mut()
            .map(|(_, pool)| pool)
            .expect("preflight pool")
            .connect_bounded(&self.network, request.ports.bounds(), prepared.peer)
            .map_err(transport)?;
        self.tcp_descriptions[prepared.description] = Some(TcpDescription {
            id,
            creator: wire::Creator::Process(caller),
            channel,
            interface: prepared.policy.interface,
            references: 1,
            read: request.read,
            write: request.write,
            policy: prepared.policy,
            access: TcpAccess::Allowed,
            backend: retirement::Backend::Live,
        });
        Ok(id)
    }
}
