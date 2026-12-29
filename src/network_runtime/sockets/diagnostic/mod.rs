//! Privileged read-only IPv4 socket diagnostics over exact interface identities.
//! The table follows original descriptions, not caller handles or process IDs.
use super::*;
use crate::network::{tcp::Diagnostic4, INTERFACES};
use crate::user_runtime::sockets::{DIAGNOSTIC_BYTES, DIAGNOSTIC_RECORDS, DIAGNOSTIC_RECORD_BYTES};
use core::{assert, matches};

const _: () = assert!(DIAGNOSTIC_RECORDS == 2 * SOCKETS);
const _: () = assert!(64 + DIAGNOSTIC_RECORDS * DIAGNOSTIC_RECORD_BYTES <= DIAGNOSTIC_BYTES);
#[derive(Clone, Copy)]
pub(super) struct Grant {
    interfaces: [Option<InterfaceId>; INTERFACES],
}
impl Service<'_> {
    /// Trusted assignment independent of query, DHCP and socket rights. The
    /// whole exact-interface grant is checked before binding the original Runtime.
    pub fn authorize_diagnostic<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        const N: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
        interfaces: [InterfaceId; N],
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        if N == 0 || N > INTERFACES {
            return Err(Errno::Invalid);
        }
        let mut grant = Grant {
            interfaces: [None; INTERFACES],
        };
        for (at, id) in interfaces.into_iter().enumerate() {
            self.network.config(id).map_err(errno)?;
            if grant.interfaces.contains(&Some(id)) {
                return Err(Errno::Invalid);
            }
            grant.interfaces[at] = Some(id);
        }
        let existing = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|d| d.pid == pid));
        if existing.is_some_and(|at| self.domains[at].is_some_and(|d| d.diagnostic.is_some())) {
            return Err(Errno::Busy);
        }
        let at = existing
            .or_else(|| self.domains.iter().position(Option::is_none))
            .ok_or(Errno::Again)?;
        runtime.bind_socket_service(pid, &self.key)?;
        let previous = self.domains[at];
        self.domains[at] = Some(Domain {
            pid,
            policies: previous.and_then(|d| d.policies),
            query: previous.and_then(|d| d.query),
            diagnostic: Some(grant),
            dhcp: previous.and_then(|d| d.dhcp),
            manual: previous.and_then(|d| d.manual),
        });
        Ok(())
    }
    pub(super) fn diagnostic_snapshot(
        &self,
        caller: Pid,
        output: &mut [u8; DIAGNOSTIC_BYTES],
    ) -> Result<(), Errno> {
        let grant = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .and_then(|d| d.diagnostic)
            .ok_or(Errno::Permission)?;
        // One stale member invalidates the complete snapshot, even if the first
        // member has visible descriptions. Slot reuse never inherits authority.
        for id in grant.interfaces.iter().flatten().copied() {
            self.network.interface_snapshot(id).map_err(errno)?;
        }
        let mut bytes = [0; DIAGNOSTIC_BYTES];
        for (at, word) in [1, DIAGNOSTIC_BYTES as u64, 0, 40, 16, 4, 0, 0]
            .into_iter()
            .enumerate()
        {
            put(&mut bytes, at * 8, word);
        }
        let mut count = 0;
        // A description is one original backend with all dup/fork references.
        // Never iterate processes or user handles, nor emit backend/object IDs.
        for description in self.descriptions.iter().flatten() {
            let Peer::V4(remote) = description.peer else {
                continue;
            };
            if !grant.interfaces.contains(&Some(description.interface))
                || matches!(description.dns_binding, DnsBinding::Revoked { .. })
            {
                continue;
            }
            let (interface, local) = match self.network.udp_snapshot4(description.socket) {
                Ok(snapshot) => snapshot,
                // A physical link transition can retire the backend before the
                // owning description observes revocation. Omit that closed
                // socket only while its exact interface is down; an unexpected
                // stale handle on a live interface remains an atomic error.
                Err(crate::network::Error::StaleSocket) => {
                    if !self
                        .network
                        .interface_snapshot(description.interface)
                        .map_err(errno)?
                        .up
                    {
                        continue;
                    }
                    return Err(errno(crate::network::Error::StaleSocket));
                }
                Err(error) => return Err(errno(error)),
            };
            if interface != description.interface {
                return Err(Errno::Io);
            }
            record(&mut bytes, &mut count, 1, 1, interface, local, remote)?;
        }
        for description in self.tcp_descriptions.iter().flatten() {
            if !matches!(
                description.policy.protocol,
                Protocol::Tcp | Protocol::Tcp443
            ) || !grant.interfaces.contains(&Some(description.interface))
                || description.backend.retired()
                || matches!(description.access, TcpAccess::Denied)
            {
                continue;
            }
            let at = self.tcp_pool_index(description.interface)?;
            let snapshot = self.tcp_pools[at]
                .as_ref()
                .ok_or(Errno::NotImplemented)?
                .1
                .diagnostic4(&self.network, description.channel)
                .map_err(tcp_errno)?;
            match snapshot {
                Diagnostic4::Excluded(_) => {}
                Diagnostic4::Connection {
                    interface,
                    local,
                    remote,
                    state,
                } => {
                    if interface != description.interface {
                        return Err(Errno::Io);
                    }
                    record(
                        &mut bytes,
                        &mut count,
                        2,
                        state_code(state),
                        interface,
                        local,
                        remote,
                    )?;
                }
            }
        }
        put(&mut bytes, 16, count as u64);
        // A provider error discloses no header, row, partial table or old bytes.
        output.copy_from_slice(&bytes);
        Ok(())
    }
}
fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn record(
    bytes: &mut [u8; DIAGNOSTIC_BYTES],
    count: &mut usize,
    protocol: u64,
    state: u64,
    interface: InterfaceId,
    local: Endpoint,
    remote: Endpoint,
) -> Result<(), Errno> {
    if *count >= DIAGNOSTIC_RECORDS || local.port == 0 || remote.port == 0 {
        return Err(Errno::Io);
    }
    let start = 64 + *count * DIAGNOSTIC_RECORD_BYTES;
    let row = &mut bytes[start..start + DIAGNOSTIC_RECORD_BYTES];
    put(row, 0, protocol);
    put(row, 8, state);
    put(row, 16, (interface.slot + 1) as u64);
    row[24..28].copy_from_slice(&local.address.0);
    row[28..32].copy_from_slice(&remote.address.0);
    row[32..34].copy_from_slice(&local.port.to_le_bytes());
    row[34..36].copy_from_slice(&remote.port.to_le_bytes());
    *count += 1;
    Ok(())
}
fn state_code(state: crate::network::tcp::State) -> u64 {
    use crate::network::tcp::State;
    match state {
        State::Closed => 1,
        State::Listen => 2,
        State::SynSent => 3,
        State::SynReceived => 4,
        State::Established => 5,
        State::FinWait1 => 6,
        State::FinWait2 => 7,
        State::CloseWait => 8,
        State::Closing => 9,
        State::LastAck => 10,
        State::TimeWait => 11,
    }
}
#[cfg(test)]
mod tests;
