//! RS shares the original bounded ND queue, filters and committed TX gate.
use super::*;
use crate::network::ipv6::{
    rs::{self, RouterSolicitation6, RS_ATTEMPTS, RS_INTERVAL_MS},
    wire as wire6,
};

impl Network {
    pub fn ipv6_router_solicitation(&self, id: InterfaceId) -> Result<RouterSolicitation6, Error> {
        let i = self.interface(self.interface_index(id)?);
        let a = i.ipv6.ok_or(Error::InvalidConfig)?;
        Ok(if !i.router_discovery.enabled {
            RouterSolicitation6::Disabled
        } else if a.config.gateway().is_some() {
            RouterSolicitation6::StaticGateway
        } else if a.state != super::super::AddressState6::Preferred {
            RouterSolicitation6::AwaitingAddress
        } else {
            i.router_discovery.solicitation
        })
    }
    /// The caller drives all time, including the first poll after acceptance.
    /// An idle observer never queues a packet or advances a retry deadline.
    pub fn poll_ipv6_router_solicitation(
        &mut self,
        id: InterfaceId,
        now: u64,
    ) -> Result<RouterSolicitation6, Error> {
        let at = self.interface_index(id)?;
        if !self.interface(at).up {
            return Err(Error::LinkDown);
        }
        let progress = self.ipv6_router_solicitation(id)?;
        self.time(now)?;
        let next = match progress {
            RouterSolicitation6::Submitted { accepted } => match now.checked_add(RS_INTERVAL_MS) {
                Some(retry_at) => RouterSolicitation6::Waiting { accepted, retry_at },
                None => RouterSolicitation6::ClockExhausted { accepted },
            },
            RouterSolicitation6::Waiting { accepted, retry_at } if now >= retry_at => {
                RouterSolicitation6::Ready { accepted }
            }
            other => other,
        };
        if let RouterSolicitation6::Ready { accepted } = next {
            let source = self.ipv6_source(at)?;
            let Link::Ethernet(mac) = self.interface(at).config.link else {
                return Err(Error::InvalidConfig);
            };
            self.enqueue(
                at,
                wire::wrap_ethernet(
                    rs::packet(source, mac),
                    mac,
                    rs::ALL_ROUTERS.multicast_mac(),
                ),
            )?;
            self.interface_mut(at).router_discovery.solicitation =
                RouterSolicitation6::Queued { accepted };
        } else if !matches!(
            next,
            RouterSolicitation6::Disabled
                | RouterSolicitation6::AwaitingAddress
                | RouterSolicitation6::StaticGateway
        ) {
            self.interface_mut(at).router_discovery.solicitation = next;
        }
        self.ipv6_router_solicitation(id)
    }
    pub(super) fn validate_rs_transmit(&self, at: usize, frame: &Frame) -> Result<(), Error> {
        if !solicitation(frame.as_bytes()) {
            return Ok(());
        }
        let i = self.interface(at);
        let a = i.ipv6.ok_or(Error::InvalidConfig)?;
        if !i.router_discovery.enabled
            || a.config.gateway().is_some()
            || !matches!(
                i.router_discovery.solicitation,
                RouterSolicitation6::Queued { .. }
            )
        {
            return Err(Error::NoRoute);
        }
        let source = self.ipv6_source(at)?;
        let Link::Ethernet(mac) = i.config.link else {
            return Err(Error::InvalidConfig);
        };
        let expected = wire::wrap_ethernet(
            rs::packet(source, mac),
            mac,
            rs::ALL_ROUTERS.multicast_mac(),
        );
        if frame.as_bytes() != expected.as_bytes() {
            return Err(Error::NoRoute);
        }
        Ok(())
    }
}
fn solicitation(bytes: &[u8]) -> bool {
    let Ok(ethernet) = wire::ethernet(bytes) else {
        return false;
    };
    if ethernet.protocol != 0x86dd {
        return false;
    }
    wire6::packet(ethernet.data).is_ok_and(|ip| ip.protocol == 58 && ip.data.first() == Some(&133))
}
pub(super) fn committed(i: &mut Interface, bytes: &[u8]) {
    if solicitation(bytes) {
        if let RouterSolicitation6::Queued { accepted } = i.router_discovery.solicitation {
            let accepted = accepted + 1;
            i.router_discovery.solicitation = if accepted == RS_ATTEMPTS {
                RouterSolicitation6::Exhausted { accepted }
            } else {
                RouterSolicitation6::Submitted { accepted }
            };
        }
    }
}
pub(super) fn discarded(i: &mut Interface, bytes: &[u8]) {
    if solicitation(bytes) {
        if let RouterSolicitation6::Queued { accepted } = i.router_discovery.solicitation {
            i.router_discovery.solicitation = RouterSolicitation6::Ready { accepted };
        }
    }
}

#[cfg(test)]
mod tests;
