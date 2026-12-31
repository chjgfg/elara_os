//! An explicit read-only grant over exact interfaces in the original Network.
use super::*;
use crate::network::{AddressState6, Link, INTERFACES, ROUTES};
use crate::user_runtime::sockets::QUERY_BYTES;
mod ipv6;

#[derive(Clone, Copy)]
pub(super) struct Grant {
    interfaces: [Option<InterfaceId>; INTERFACES],
    ipv6_details: u8,
}
impl Service<'_> {
    pub(super) fn query_interface(&self, caller: Pid, index: u64) -> Result<InterfaceId, Errno> {
        self.query_target(caller, index).map(|(id, _)| id)
    }
    fn query_target(&self, caller: Pid, index: u64) -> Result<(InterfaceId, &Grant), Errno> {
        let grant = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .and_then(|d| d.query.as_ref())
            .ok_or(Errno::Permission)?;
        let interface = grant
            .interfaces
            .iter()
            .flatten()
            .copied()
            .find(|id| (id.slot + 1) as u64 == index)
            .ok_or(Errno::Permission)?;
        self.network.config(interface).map_err(errno)?;
        Ok((interface, grant))
    }
    /// Privileged assignment, independent of UDP/TCP rights. Adding this grant
    /// cannot open a socket, replace an existing grant, or mutate configuration.
    /// Fork/spawn inherit the same bounded grant; exit removes it with the domain.
    pub fn authorize_query<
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
            ipv6_details: 0,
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
        if existing.is_some_and(|at| self.domains[at].is_some_and(|d| d.query.is_some())) {
            return Err(Errno::Busy);
        }
        let at = existing
            .or_else(|| self.domains.iter().position(Option::is_none))
            .ok_or(Errno::Again)?;
        runtime.bind_socket_service(pid, &self.key)?;
        let policies = self.domains[at].and_then(|d| d.policies);
        let dhcp = self.domains[at].and_then(|d| d.dhcp);
        let diagnostic = self.domains[at].and_then(|d| d.diagnostic);
        self.domains[at] = Some(Domain {
            pid,
            policies,
            query: Some(grant),
            diagnostic,
            dhcp,
            manual: self.domains[at].and_then(|d| d.manual),
        });
        Ok(())
    }

    pub(super) fn query_snapshot(
        &self,
        caller: Pid,
        output: &mut [u8; QUERY_BYTES],
    ) -> Result<(), Errno> {
        let grant = self
            .domains
            .iter()
            .flatten()
            .find(|d| d.pid == caller)
            .and_then(|d| d.query)
            .ok_or(Errno::Permission)?;
        // Validate the whole grant before disclosing any bytes. An interface
        // removed and recreated in the same slot never inherits old authority.
        let mut snapshots = [None; INTERFACES];
        for (at, id) in grant.interfaces.iter().flatten().copied().enumerate() {
            snapshots[at] = Some(self.network.interface_snapshot(id).map_err(errno)?);
        }
        let mut bytes = [0; QUERY_BYTES];
        put(&mut bytes, 0, 1);
        put(&mut bytes, 8, snapshots.iter().flatten().count() as u64);
        put(&mut bytes, 24, QUERY_BYTES as u64);
        let mut routes = 0;
        for (at, snapshot) in snapshots.iter().flatten().enumerate() {
            let b = &mut bytes[32 + at * 96..32 + (at + 1) * 96];
            let index = (snapshot.id.slot + 1) as u64;
            put(b, 0, index);
            let loopback = snapshot.config.link() == Link::Loopback;
            put(b, 8, if loopback { 1 } else { 2 });
            put(b, 16, u64::from(snapshot.up));
            put(b, 24, snapshot.config.mtu() as u64);
            if let Link::Ethernet(mac) = snapshot.config.link() {
                b[32..38].copy_from_slice(&mac.0);
            }
            b[40..44].copy_from_slice(&snapshot.config.address().0);
            b[44] = snapshot.config.prefix;
            b[45] = u8::from(snapshot.config.address().0 != [0; 4]);
            if loopback {
                b[48..64].copy_from_slice(&Ipv6::LOOPBACK.0);
                b[64] = 128;
                b[65] = 2;
            } else if let Some((config, state)) = snapshot.ipv6 {
                b[48..64].copy_from_slice(&config.address().0);
                b[64] = config.prefix();
                b[65] = match state {
                    AddressState6::Preferred => 2,
                    AddressState6::Duplicate => 3,
                    AddressState6::ClockExhausted => 4,
                    _ => 1,
                };
                if let Some(gateway) = config.gateway() {
                    b[66] = 1;
                    b[72..88].copy_from_slice(&gateway.0);
                }
            }
            for ordinal in 0..ROUTES {
                let Some(route) = self
                    .network
                    .interface_route(snapshot.id, ordinal)
                    .map_err(errno)?
                else {
                    break;
                };
                assert!(routes < ROUTES, "original bounded route table");
                let b = &mut bytes[416 + routes * 48..416 + (routes + 1) * 48];
                put(b, 0, index);
                b[8..12].copy_from_slice(&route.network.0);
                b[12] = route.prefix;
                b[14..16].copy_from_slice(&route.metric.to_le_bytes());
                if let Some(gateway) = route.gateway {
                    b[13] = 1;
                    b[16..20].copy_from_slice(&gateway.0);
                }
                routes += 1;
            }
        }
        put(&mut bytes, 16, routes as u64);
        output.copy_from_slice(&bytes);
        Ok(())
    }
}
fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
