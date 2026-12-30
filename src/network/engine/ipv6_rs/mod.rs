//! RS shares the original bounded ND queue, filters and committed TX gate.
use super::*;
use crate::network::ipv6::{
    addressing::PrefixRefresh,
    rs::{self, Poll6, Retry, RouterSolicitation6, RS_ATTEMPTS, RS_INTERVAL_MS},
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
    /// Resilient multicast discovery. Poll first without a sample. Only a
    /// transition that needs jitter requests entropy; under source pressure
    /// no deadline, queue entry or handoff count is synthesized.
    pub fn poll_ipv6_resilient_rs(
        &mut self,
        id: InterfaceId,
        now: u64,
        sample: Option<u64>,
    ) -> Result<Poll6, Error> {
        use RouterSolicitation6::{Ready, RouterReceived, Submitted};
        let at = self.interface_index(id)?;
        let progress = self.ipv6_router_solicitation(id)?;
        if progress == RouterSolicitation6::Disabled {
            return self
                .poll_ipv6_router_solicitation(id, now)
                .map(Poll6::Progress);
        }
        self.poll_ipv6_router_discovery(id, now)?;
        let i = self.interface_mut(at);
        let state = &mut i.router_discovery;
        // A missing default always wins: continue the same packet, deadline
        // and backoff as normal discovery, without the prefix-only cap.
        if !state.has_router() {
            i.addressing.refresh = PrefixRefresh::Idle;
        } else if i.addressing.refresh == PrefixRefresh::Soliciting
            && matches!(
                progress,
                Submitted {
                    accepted: RS_ATTEMPTS
                }
            )
        {
            i.addressing.refresh = PrefixRefresh::Idle;
            state.stop_soliciting();
            return Ok(Poll6::Progress(state.solicitation));
        }
        let (initial, accepted, previous) = match (progress, state.retry) {
            (Ready { accepted: 0 }, Retry::Bounded) => (true, 0, 0),
            (Submitted { accepted }, Retry::Resilient { previous_ms }) => {
                (false, accepted, previous_ms)
            }
            // Last default lost to expiry, withdrawal or NUD. Wait a fresh
            // IRT rather than letting route churn trigger immediate sends.
            (RouterReceived { .. }, _) if !state.has_router() => (false, 0, 0),
            (RouterReceived { .. }, _) if i.addressing.refresh == PrefixRefresh::Due => {
                (false, 0, 0)
            }
            (
                Submitted { .. }
                | RouterSolicitation6::Exhausted { .. }
                | RouterSolicitation6::Queued { .. }
                | RouterSolicitation6::Waiting { .. }
                | Ready { .. },
                Retry::Bounded,
            ) => return Err(Error::TransportInUse),
            _ => return self.drive_rs(id, at, progress, now).map(Poll6::Progress),
        };
        let Some(word) = sample else {
            return Ok(Poll6::NeedsSample);
        };
        let delay = if initial {
            rs::scale(word, 1000)
        } else {
            rs::interval(previous, word)
        };
        if i.addressing.refresh == PrefixRefresh::Due {
            i.addressing.refresh = PrefixRefresh::Soliciting;
        }
        state.retry = Retry::Resilient {
            previous_ms: if initial { 0 } else { delay },
        };
        state.solicitation = match now.checked_add(delay) {
            Some(retry_at) => RouterSolicitation6::Waiting { accepted, retry_at },
            None => RouterSolicitation6::ClockExhausted { accepted },
        };
        Ok(Poll6::Progress(state.solicitation))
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
        if self.interface(at).router_discovery.retry != Retry::Bounded {
            return Err(Error::TransportInUse);
        }
        self.drive_rs(id, at, progress, now)
    }
    fn drive_rs(
        &mut self,
        id: InterfaceId,
        at: usize,
        progress: RouterSolicitation6,
        now: u64,
    ) -> Result<RouterSolicitation6, Error> {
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
            let accepted = accepted.saturating_add(1);
            i.router_discovery.solicitation =
                if accepted == RS_ATTEMPTS && i.router_discovery.retry == Retry::Bounded {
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
