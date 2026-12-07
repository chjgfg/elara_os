//! Ordered, bounded per-interface filtering. This is stateless, not conntrack.
use super::{ipv6, wire, Error, Ipv4, Ipv6, Link, PacketError, Prefix6, FRAME_BYTES};
use core::matches;
pub const FILTER_RULES: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Drop,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Ingress,
    Egress,
    Both,
}
pub(super) enum PartialDecision {
    Buffer,
    Drop(Decision),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    network: Ipv4,
    length: u8,
}
impl Prefix {
    pub fn new(network: Ipv4, length: u8) -> Result<Self, Error> {
        if length > 32 || network.bits() & !Ipv4::mask(length) != 0 {
            return Err(Error::InvalidFilter);
        }
        Ok(Self { network, length })
    }
    fn contains(self, address: Ipv4) -> bool {
        self.network.contains(address, self.length)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    first: u16,
    last: u16,
}
impl PortRange {
    pub fn new(first: u16, last: u16) -> Result<Self, Error> {
        if first > last {
            return Err(Error::InvalidFilter);
        }
        Ok(Self { first, last })
    }
    fn contains(self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Matcher {
    Any,
    Arp,
    Ipv6 {
        source: Option<Prefix6>,
        destination: Option<Prefix6>,
        protocol: Option<u8>,
        source_port: Option<PortRange>,
        destination_port: Option<PortRange>,
    },
    Ipv4 {
        source: Option<Prefix>,
        destination: Option<Prefix>,
        protocol: Option<u8>,
        source_port: Option<PortRange>,
        destination_port: Option<PortRange>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub direction: Direction,
    pub matcher: Matcher,
    pub action: Action,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    rules: [Option<Rule>; FILTER_RULES],
    len: usize,
    ingress: Action,
    egress: Action,
}
impl Policy {
    /// A matching port rule is undecidable until reassembly. Only a definite
    /// header/default drop can reject early; no fragment is admitted to a socket.
    pub(super) fn fragment(&self, packet: &wire::Ip<'_>) -> PartialDecision {
        let view = View::Ipv4 {
            source: packet.source,
            destination: packet.destination,
            protocol: packet.protocol,
            ports: None,
        };
        for (at, rule) in self.rules[..self.len].iter().flatten().enumerate() {
            if rule.direction == Direction::Egress {
                continue;
            }
            let (matcher, ports) = match rule.matcher {
                Matcher::Ipv4 {
                    source,
                    destination,
                    protocol,
                    source_port,
                    destination_port,
                } => (
                    Matcher::Ipv4 {
                        source,
                        destination,
                        protocol,
                        source_port: None,
                        destination_port: None,
                    },
                    source_port.is_some() || destination_port.is_some(),
                ),
                matcher => (matcher, false),
            };
            if !matcher.accepts(view) {
                continue;
            }
            if ports || rule.action == Action::Allow {
                return PartialDecision::Buffer;
            }
            return PartialDecision::Drop(Decision {
                action: Action::Drop,
                rule: Some(at),
            });
        }
        if self.ingress == Action::Drop {
            PartialDecision::Drop(Decision {
                action: Action::Drop,
                rule: None,
            })
        } else {
            PartialDecision::Buffer
        }
    }
    /// Explicit defaults. The core's trusted management API does not grant users authority.
    pub fn new(ingress: Action, egress: Action) -> Self {
        Self {
            rules: [None; FILTER_RULES],
            len: 0,
            ingress,
            egress,
        }
    }
    pub fn push(&mut self, rule: Rule) -> Result<(), Error> {
        if let Matcher::Ipv4 {
            protocol,
            source_port,
            destination_port,
            ..
        }
        | Matcher::Ipv6 {
            protocol,
            source_port,
            destination_port,
            ..
        } = rule.matcher
        {
            if (source_port.is_some() || destination_port.is_some())
                && !matches!(protocol, Some(6 | 17))
            {
                return Err(Error::InvalidFilter);
            }
        }
        if self.len == FILTER_RULES {
            return Err(Error::FilterFull);
        }
        self.rules[self.len] = Some(rule);
        self.len += 1;
        Ok(())
    }
    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules[..self.len].iter().flatten()
    }
    pub(crate) fn decide(&self, direction: Direction, packet: View) -> Decision {
        for (at, rule) in self.rules[..self.len].iter().flatten().enumerate() {
            if (rule.direction == Direction::Both || rule.direction == direction)
                && rule.matcher.accepts(packet)
            {
                return Decision {
                    action: rule.action,
                    rule: Some(at),
                };
            }
        }
        Decision {
            action: if direction == Direction::Ingress {
                self.ingress
            } else {
                self.egress
            },
            rule: None,
        }
    }
}
impl Matcher {
    fn accepts(self, view: View) -> bool {
        match (self, view) {
            (Self::Any, _) | (Self::Arp, View::Arp) => true,
            (
                Self::Ipv6 {
                    source: source6,
                    destination: destination6,
                    protocol: protocol6,
                    source_port: source_port6,
                    destination_port: destination_port6,
                },
                View::Ipv6 {
                    source: src6,
                    destination: dst6,
                    protocol: next6,
                    ports: ports6,
                },
            ) => {
                source6.is_none_or(|prefix6| prefix6.contains(src6))
                    && destination6.is_none_or(|prefix6| prefix6.contains(dst6))
                    && protocol6.is_none_or(|wanted6| wanted6 == next6)
                    && source_port6
                        .is_none_or(|range6| ports6.is_some_and(|(s, _)| range6.contains(s)))
                    && destination_port6
                        .is_none_or(|range6| ports6.is_some_and(|(_, d)| range6.contains(d)))
            }
            (
                Self::Ipv4 {
                    source,
                    destination,
                    protocol,
                    source_port,
                    destination_port,
                },
                View::Ipv4 {
                    source: s,
                    destination: d,
                    protocol: p,
                    ports,
                },
            ) => {
                source.is_none_or(|prefix| prefix.contains(s))
                    && destination.is_none_or(|prefix| prefix.contains(d))
                    && protocol.is_none_or(|wanted| wanted == p)
                    && source_port.is_none_or(|range| ports.is_some_and(|(s, _)| range.contains(s)))
                    && destination_port
                        .is_none_or(|range| ports.is_some_and(|(_, d)| range.contains(d)))
            }
            _ => false,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilterStats {
    pub ingress_allowed: u64,
    pub ingress_dropped: u64,
    pub ingress_drop_bytes: u64,
    pub egress_allowed: u64,
    pub egress_dropped: u64,
    pub egress_drop_bytes: u64,
    /// IP send attempts rejected before any ARP probe or packet is queued.
    pub blocked_sends: u64,
    pub rule_hits: [u64; FILTER_RULES],
}
impl FilterStats {
    pub(crate) fn record(&mut self, direction: Direction, decision: Decision, bytes: usize) {
        self.record_many(direction, decision, bytes, 1);
    }
    pub(crate) fn record_many(
        &mut self,
        direction: Direction,
        decision: Decision,
        bytes: usize,
        frames: usize,
    ) {
        if let Some(at) = decision.rule {
            self.rule_hits[at] = self.rule_hits[at].saturating_add(frames as u64);
        }
        let allowed = decision.action == Action::Allow;
        let count = match (direction, allowed) {
            (Direction::Ingress, true) => &mut self.ingress_allowed,
            (Direction::Ingress, false) => &mut self.ingress_dropped,
            (_, true) => &mut self.egress_allowed,
            (_, false) => &mut self.egress_dropped,
        };
        *count = count.saturating_add(frames as u64);
        if !allowed {
            let total = if direction == Direction::Ingress {
                &mut self.ingress_drop_bytes
            } else {
                &mut self.egress_drop_bytes
            };
            *total = total.saturating_add(bytes as u64);
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Decision {
    pub action: Action,
    pub rule: Option<usize>,
}
#[derive(Clone, Copy)]
pub(crate) enum View {
    Arp,
    Other,
    Ipv6 {
        source: Ipv6,
        destination: Ipv6,
        protocol: u8,
        ports: Option<(u16, u16)>,
    },
    Ipv4 {
        source: Ipv4,
        destination: Ipv4,
        protocol: u8,
        ports: Option<(u16, u16)>,
    },
}
pub(crate) fn ip(bytes: &[u8]) -> Result<View, Error> {
    let packet = wire::ip(bytes)?;
    let ports = match packet.protocol {
        17 => {
            let udp = wire::udp(&packet)?;
            Some((udp.source, udp.destination))
        }
        6 => Some(wire::tcp(&packet)?),
        _ => None,
    };
    Ok(View::Ipv4 {
        source: packet.source,
        destination: packet.destination,
        protocol: packet.protocol,
        ports,
    })
}
fn ip6(bytes: &[u8]) -> Result<View, Error> {
    let packet = ipv6::wire::packet(bytes)?;
    let ports = if packet.protocol == 17 {
        let udp = ipv6::wire::udp(&packet)?;
        Some((udp.source, udp.destination))
    } else if packet.protocol == 6 {
        Some(ipv6::wire::tcp(&packet)?)
    } else {
        None
    };
    Ok(View::Ipv6 {
        source: packet.source,
        destination: packet.destination,
        protocol: packet.protocol,
        ports,
    })
}
pub(crate) fn frame(link: Link, bytes: &[u8]) -> Result<View, Error> {
    if bytes.len() > FRAME_BYTES {
        return Err(PacketError::Oversize.into());
    }
    match wire::network_payload(link, bytes)? {
        wire::NetworkPayload::Ipv4(bytes) => ip(bytes),
        wire::NetworkPayload::Ipv6(bytes) => ip6(bytes),
        wire::NetworkPayload::Other => {
            let ethernet = wire::ethernet(bytes)?;
            match ethernet.protocol {
                0x0806 => {
                    wire::arp(ethernet.data)?;
                    Ok(View::Arp)
                }
                _ => Ok(View::Other),
            }
        }
    }
}
