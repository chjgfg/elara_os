//! Read the original IPv4 tuple/state without accepting, polling or retiring it.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticExcluded4 {
    Closed,
    Listen,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic4 {
    Excluded(DiagnosticExcluded4),
    Connection {
        interface: InterfaceId,
        local: Endpoint,
        remote: Endpoint,
        state: State,
    },
}
impl Service<'_> {
    /// Full transport lease, entry generation and IPv4 binding gates precede
    /// observation. Exclusion is a protocol state, never a substituted error.
    pub fn diagnostic4(&self, network: &Network, id: Id) -> Result<Diagnostic4, Failure> {
        let entry = self.entry(network, id)?;
        if entry.family != AddressFamily::Ipv4 {
            return Err(Failure::Core(Error::AddressFamilyMismatch));
        }
        let handle = match entry.owned {
            Owned::Active(handle) => handle,
            Owned::Closed => return Ok(Diagnostic4::Excluded(DiagnosticExcluded4::Closed)),
        };
        let socket = self.sockets.get::<protocol::Socket>(handle);
        let state = socket.state();
        match state {
            State::Closed => return Ok(Diagnostic4::Excluded(DiagnosticExcluded4::Closed)),
            State::Listen => return Ok(Diagnostic4::Excluded(DiagnosticExcluded4::Listen)),
            _ => {}
        }
        let endpoint = |value: Option<smoltcp::wire::IpEndpoint>| {
            Peer::from(value.ok_or(Failure::InvalidState)?)
                .v4()
                .ok_or(Failure::Core(Error::AddressFamilyMismatch))
        };
        let local = endpoint(socket.local_endpoint())?;
        let remote = endpoint(socket.remote_endpoint())?;
        if local.port == 0 || remote.port == 0 || local.port != entry.port {
            return Err(Failure::InvalidState);
        }
        Ok(Diagnostic4::Connection {
            interface: self.lease.interface,
            local,
            remote,
            state,
        })
    }
}
#[cfg(test)]
mod tests;
