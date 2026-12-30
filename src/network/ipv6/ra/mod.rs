//! Opt-in RA routing on an existing static IPv6 address. The engine may use
//! a validated SLLA as a stale hint, never as reachability or SEND proof.
use super::{wire, Ipv6, Ipv6Config};
use crate::network::{Error, Mac, PacketError};

pub const RA_ROUTERS: usize = 2;
pub const RA_PREFIXES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime6 {
    Infinite,
    Until(u64),
}
impl Lifetime6 {
    pub(crate) fn live(self, now: u64) -> bool {
        match self {
            Self::Infinite => true,
            Self::Until(until) => now < until,
        }
    }
    pub(crate) fn seconds(value: u32, now: u64, infinite: bool) -> Result<Self, Error> {
        if infinite && value == u32::MAX {
            return Ok(Self::Infinite);
        }
        now.checked_add(u64::from(value) * 1000)
            .map(Self::Until)
            .ok_or(Error::TimeOverflow)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LearnedRouter6 {
    pub address: Ipv6,
    pub lifetime: Lifetime6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnLinkPrefix6 {
    pub network: Ipv6,
    pub length: u8,
    pub lifetime: Lifetime6,
}
impl OnLinkPrefix6 {
    fn contains(self, address: Ipv6) -> bool {
        (self.network.bits() ^ address.bits()) & Ipv6::mask(self.length) == 0
    }
}
// Bounded inline snapshot: no allocator or borrowed interface lease is required.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterDiscovery6 {
    Disabled,
    Enabled {
        routers: [Option<LearnedRouter6>; RA_ROUTERS],
        prefixes: [Option<OnLinkPrefix6>; RA_PREFIXES],
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route6 {
    StaticOnLink { next_hop: Ipv6 },
    StaticGateway { next_hop: Ipv6 },
    LearnedOnLink { next_hop: Ipv6 },
    LearnedRouter { next_hop: Ipv6 },
    Unavailable,
}
impl Route6 {
    pub fn next_hop(self) -> Result<Ipv6, Error> {
        match self {
            Self::StaticOnLink { next_hop }
            | Self::StaticGateway { next_hop }
            | Self::LearnedOnLink { next_hop }
            | Self::LearnedRouter { next_hop } => Ok(next_hop),
            Self::Unavailable => Err(Error::NoRoute),
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) struct State {
    pub enabled: bool,
    pub solicitation: super::rs::RouterSolicitation6,
    pub retry: super::rs::Retry,
    routers: [Option<LearnedRouter6>; RA_ROUTERS],
    prefixes: [Option<OnLinkPrefix6>; RA_PREFIXES],
}
impl State {
    pub(crate) fn stop_soliciting(&mut self) {
        self.solicitation = super::rs::RouterSolicitation6::RouterReceived {
            accepted: self.solicitation.accepted(),
        };
    }
    pub(crate) fn has_router(&self) -> bool {
        self.routers.iter().any(Option::is_some)
    }
    pub(crate) fn is_router(self, target: Ipv6, now: u64) -> bool {
        self.routers
            .iter()
            .flatten()
            .any(|r| r.address == target && r.lifetime.live(now))
    }
    pub(crate) fn remove_router(&mut self, target: Ipv6) {
        for router in &mut self.routers {
            if router.is_some_and(|r| r.address == target) {
                *router = None;
            }
        }
    }
    pub const fn new() -> Self {
        Self {
            enabled: false,
            retry: super::rs::Retry::Bounded,
            solicitation: super::rs::RouterSolicitation6::Ready { accepted: 0 },
            routers: [None; RA_ROUTERS],
            prefixes: [None; RA_PREFIXES],
        }
    }
    pub fn clear(&mut self) {
        self.retry = super::rs::Retry::Bounded;
        self.solicitation = super::rs::RouterSolicitation6::Ready { accepted: 0 };
        self.routers.fill(None);
        self.prefixes.fill(None);
    }
    pub fn expire(&mut self, now: u64) {
        for router in &mut self.routers {
            if router.is_some_and(|r| !r.lifetime.live(now)) {
                *router = None;
            }
        }
        for prefix in &mut self.prefixes {
            if prefix.is_some_and(|p| !p.lifetime.live(now)) {
                *prefix = None;
            }
        }
    }
    pub fn status(mut self, now: u64) -> RouterDiscovery6 {
        self.expire(now);
        if self.enabled {
            RouterDiscovery6::Enabled {
                routers: self.routers,
                prefixes: self.prefixes,
            }
        } else {
            RouterDiscovery6::Disabled
        }
    }
    pub fn route(self, config: Ipv6Config, destination: Ipv6, now: u64) -> Route6 {
        if config.on_link(destination) {
            return Route6::StaticOnLink {
                next_hop: destination,
            };
        }
        if let Some(next_hop) = config.gateway() {
            return Route6::StaticGateway { next_hop };
        }
        if self.enabled {
            if self
                .prefixes
                .iter()
                .flatten()
                .any(|p| p.lifetime.live(now) && p.contains(destination))
            {
                return Route6::LearnedOnLink {
                    next_hop: destination,
                };
            }
            if let Some(router) = self.routers.iter().flatten().find(|r| r.lifetime.live(now)) {
                return Route6::LearnedRouter {
                    next_hop: router.address,
                };
            }
        }
        Route6::Unavailable
    }
    /// Work on a value copy: malformed options, capacity and clock overflow
    /// never partially update a live interface's learned routing state.
    pub fn apply(mut self, advertisement: Advertisement<'_>, now: u64) -> Result<Self, Error> {
        self.expire(now);
        let lifetime = advertisement.router_lifetime;
        let existing = self
            .routers
            .iter()
            .position(|r| r.is_some_and(|r| r.address == advertisement.source));
        if lifetime == 0 {
            if let Some(slot) = existing {
                self.routers[slot] = None;
            }
        } else {
            let slot = existing
                .or_else(|| self.routers.iter().position(Option::is_none))
                .ok_or(Error::RouteFull)?;
            self.routers[slot] = Some(LearnedRouter6 {
                address: advertisement.source,
                lifetime: Lifetime6::seconds(u32::from(lifetime), now, false)?,
            });
        }
        let mut at = 16;
        while at < advertisement.bytes.len() {
            let option = &advertisement.bytes[at..];
            let size = usize::from(option[1]) * 8;
            if option[0] == 3 && option[3] & 0x80 != 0 {
                let length = option[2];
                let address = Ipv6(option[16..32].try_into().expect("validated prefix"));
                // Link-local PIOs do not alter the static link-local rule. A flag
                // clear is not a withdrawal; only an advertised L=1 lifetime=0 is.
                if !address.link_local() && address.0[0] != 0xff {
                    let network = Ipv6((address.bits() & Ipv6::mask(length)).to_be_bytes());
                    let valid =
                        u32::from_be_bytes(option[4..8].try_into().expect("validated lifetime"));
                    let existing = self.prefixes.iter().position(|p| {
                        p.is_some_and(|p| p.network == network && p.length == length)
                    });
                    if valid == 0 {
                        if let Some(slot) = existing {
                            self.prefixes[slot] = None;
                        }
                    } else {
                        let slot = existing
                            .or_else(|| self.prefixes.iter().position(Option::is_none))
                            .ok_or(Error::RouteFull)?;
                        self.prefixes[slot] = Some(OnLinkPrefix6 {
                            network,
                            length,
                            lifetime: Lifetime6::seconds(valid, now, true)?,
                        });
                    }
                }
            }
            at += size;
        }
        Ok(self)
    }
}
pub(crate) struct Advertisement<'a> {
    source: Ipv6,
    pub(crate) source_mac: Option<Mac>,
    router_lifetime: u16,
    bytes: &'a [u8],
}
impl<'a> Advertisement<'a> {
    pub(crate) fn neighbor_timers(&self) -> (u32, u32) {
        (
            u32::from_be_bytes(self.bytes[8..12].try_into().expect("RA fixed header")),
            u32::from_be_bytes(self.bytes[12..16].try_into().expect("RA fixed header")),
        )
    }
    pub(crate) fn options(&self) -> &'a [u8] {
        &self.bytes[16..]
    }
}
/// RFC 4861 6.1.2 validation precedes any state change. A supplied SLLA must
/// describe the actual Ethernet sender, but never creates Reachable evidence.
pub(crate) fn parse<'a>(
    ip: &wire::Packet<'a>,
    source_mac: Mac,
) -> Result<Advertisement<'a>, PacketError> {
    let data = ip.data;
    if ip.protocol != 58 || ip.hop_limit != 255 || data.len() < 16 || data[0] != 134 || data[1] != 0
    {
        return Err(PacketError::Icmp);
    }
    if !ip.source.link_local() || !ip.source.unicast() || !source_mac.unicast() {
        return Err(PacketError::Source);
    }
    if wire::transport_checksum(ip.source, ip.destination, 58, data) != 0 {
        return Err(PacketError::Checksum);
    }
    let mut at = 16;
    let mut source_option = None;
    while at < data.len() {
        if data.len() - at < 2 {
            return Err(PacketError::Options);
        }
        let size = usize::from(data[at + 1]) * 8;
        if size == 0 || size > data.len() - at {
            return Err(PacketError::Options);
        }
        match data[at] {
            1 => {
                if size != 8 || source_option.is_some() {
                    return Err(PacketError::Options);
                }
                let mac = Mac(data[at + 2..at + 8]
                    .try_into()
                    .expect("validated source option"));
                if mac != source_mac || !mac.unicast() {
                    return Err(PacketError::Source);
                }
                source_option = Some(mac);
            }
            3 if size != 32 || data[at + 2] > 128 => return Err(PacketError::Options),
            5 if size != 8 => return Err(PacketError::Options),
            _ => {}
        }
        at += size;
    }
    Ok(Advertisement {
        source: ip.source,
        source_mac: source_option,
        router_lifetime: u16::from_be_bytes([data[6], data[7]]),
        bytes: data,
    })
}
