//! Read-only views of the original interface and route tables.
use super::*;
use crate::network::{AddressState6, Ipv6Config};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub id: InterfaceId,
    pub config: InterfaceConfig,
    pub up: bool,
    pub ipv6: Option<(Ipv6Config, AddressState6)>,
}
impl Network {
    /// The clock used by lifetime snapshots, including before Service adoption.
    pub fn observation_time_ms(&self) -> u64 {
        self.now
    }

    /// Enumerate the original bounded cache without polling it or exposing
    /// co-resident IPv4 targets. The caller checks the NUD mode separately.
    pub fn ipv6_neighbor_targets(
        &self,
        id: InterfaceId,
    ) -> Result<impl Iterator<Item = Ipv6> + '_, Error> {
        let link = self.interface(self.interface_index(id)?);
        Ok(link
            .neighbors
            .iter()
            .flatten()
            .filter_map(|entry| match entry.address {
                NeighborAddress::Ipv6(target) => Some(target),
                NeighborAddress::Ipv4(_) => None,
            }))
    }

    /// Observe the exact original UDP4 socket and interface without polling,
    /// DNS publication updates, retirement, queue access or data authorization.
    pub fn udp_snapshot4(&self, id: SocketId) -> Result<(InterfaceId, Endpoint), Error> {
        let at = self.udp_family_index(id, AddressFamily::Ipv4)?;
        let socket = self.sockets[at].as_ref().expect("validated UDP4 socket");
        let interface = self.interface(self.interface_index(socket.interface)?);
        Ok((
            socket.interface,
            Endpoint {
                address: interface.config.address,
                port: socket.port,
            },
        ))
    }
    /// The complete instance/slot/generation is checked on every observation.
    /// This accessor neither advances the clock nor changes DAD or DHCP state.
    pub fn interface_snapshot(&self, id: InterfaceId) -> Result<InterfaceSnapshot, Error> {
        let interface = self.interface(self.interface_index(id)?);
        Ok(InterfaceSnapshot {
            id,
            config: interface.config,
            up: interface.up,
            ipv6: interface.ipv6.map(|a| (a.config, a.state)),
        })
    }
    /// Enumerate only explicit IPv4 routes belonging to this exact interface.
    /// Connected routes and static IPv6 configuration are in its snapshot.
    pub fn interface_route(&self, id: InterfaceId, ordinal: usize) -> Result<Option<Route>, Error> {
        self.interface_index(id)?;
        Ok(self
            .routes
            .iter()
            .flatten()
            .filter(|r| r.interface == id)
            .nth(ordinal)
            .copied())
    }
}
#[cfg(test)]
mod tests;
