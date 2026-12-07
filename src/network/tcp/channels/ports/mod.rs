//! Bounded outbound selection retains the transport's lifetime non-reuse bitmap.
use super::{Channel, Endpoint, Failure, Network, Pool};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortSelectionError {
    Transport(Failure),
    Exhausted,
}
impl From<Failure> for PortSelectionError {
    fn from(error: Failure) -> Self {
        Self::Transport(error)
    }
}

impl Pool<'_> {
    /// Pure preflight. Permission belongs to the caller; this never reserves a
    /// port, consumes buffers, refreshes clocks or resets the non-reuse bitmap.
    pub fn preflight_bounded_connect(
        &self,
        network: &Network,
        ports: [u16; 2],
        peer: Endpoint,
    ) -> Result<u16, PortSelectionError> {
        if ports[0] == 0 || ports[0] > ports[1] || ports[1] - ports[0] >= 32 {
            return Err(Failure::InvalidConfig.into());
        }
        self.transport.validate(network)?;
        let (_, reserved) = self.free()?;
        self.transport.reusable(network, reserved)?;
        network
            .tcp_route(self.transport.lease, peer.address)
            .map_err(Failure::from)?;
        if peer.port == 0 {
            return Err(Failure::InvalidConfig.into());
        }
        for port in ports[0]..=ports[1] {
            match self.transport.unused_port(port) {
                Ok(()) => return Ok(port),
                Err(Failure::PortUsed) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(PortSelectionError::Exhausted)
    }

    /// Select and occupy under one exclusive Pool borrow. A released channel's
    /// source port stays used; only the original caller-owned buffers are reused.
    pub fn connect_bounded(
        &mut self,
        network: &Network,
        ports: [u16; 2],
        peer: Endpoint,
    ) -> Result<(Channel, u16), PortSelectionError> {
        let port = self.preflight_bounded_connect(network, ports, peer)?;
        let channel = self.connect(network, port, peer)?;
        Ok((channel, port))
    }
}
