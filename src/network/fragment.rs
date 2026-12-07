//! Bounded local IPv4 reassembly and lazy, FIFO-preserving fragmentation.
use super::{wire, Error, Frame, InterfaceId, Ipv4, Link, Mac, PacketError, MTU};
use core::matches;
use core::sync::atomic::{AtomicU64, Ordering};

pub const REASSEMBLIES: usize = 4;
pub const REASSEMBLY_MS: u64 = 60_000;
const PAYLOAD: usize = MTU - 20;
// Never reuse a non-atomic IPv4 ID during this kernel/process lifetime, even
// across Network instances or removed/recreated interfaces. Exhaustion is loud.
static IDENTIFIERS: AtomicU64 = AtomicU64::new(0);
// Separate from IPv4 IDs: a queued datagram is never confused with replacement
// bytes or another fragment, even when its FIFO position or port is reused.
static OUTBOUND_IDS: AtomicU64 = AtomicU64::new(1);

fn outbound_id(source: &AtomicU64) -> Result<u64, Error> {
    source
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| Error::IdentityExhausted)
}

pub(super) fn identifier(source: &AtomicU64) -> Result<u16, Error> {
    source
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n <= u16::MAX as u64).then(|| n + 1)
        })
        .map(|n| n as u16)
        .map_err(|_| Error::IdentityExhausted)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentProgress {
    pub received_bytes: usize,
    pub total_bytes: Option<usize>,
    pub expires_at: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReassemblyStats {
    pub accepted_fragments: u64,
    pub completed: u64,
    pub expired: u64,
    pub rejected: u64,
    pub capacity_drops: u64,
    pub discarded: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    interface: InterfaceId,
    source: Ipv4,
    destination: Ipv4,
    protocol: u8,
    identification: u16,
}
impl Key {
    fn new(interface: InterfaceId, ip: &wire::Ip<'_>) -> Self {
        Self {
            interface,
            source: ip.source,
            destination: ip.destination,
            protocol: ip.protocol,
            identification: ip.identification,
        }
    }
}
struct Entry {
    key: Key,
    source_mac: Option<Mac>,
    traffic: u8,
    deadline: u64,
    poisoned: bool,
    packet: Frame,
    present: [u8; PAYLOAD.div_ceil(8)],
    received: usize,
    highest: usize,
    total: Option<usize>,
    first: bool,
    wire_bytes: usize,
    wire_frames: usize,
}
pub(super) struct Reassembly {
    entries: [Option<Entry>; REASSEMBLIES],
    stats: ReassemblyStats,
}
// Both alternatives stay inline: no hidden allocation on the completed path.
#[allow(clippy::large_enum_variant)]
pub(super) enum Assembly {
    Pending(FragmentProgress),
    Complete {
        packet: Frame,
        quote: [u8; 28],
        wire_bytes: usize,
        wire_frames: usize,
    },
}
pub(super) enum Expired {
    Idle,
    Removed {
        interface: InterfaceId,
        quote: Result<[u8; 28], super::icmp::ErrorSuppression>,
    },
}
impl Reassembly {
    pub fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| None),
            stats: ReassemblyStats::default(),
        }
    }
    pub fn stats(&self) -> ReassemblyStats {
        self.stats
    }
    pub fn expire_at(&mut self, slot: usize, now: u64) -> Expired {
        if self.entries[slot].as_ref().is_none_or(|e| now < e.deadline) {
            return Expired::Idle;
        }
        let entry = self.entries[slot].take().expect("expired assembly");
        self.stats.expired = self.stats.expired.saturating_add(1);
        let quote = if entry.poisoned {
            Err(super::icmp::ErrorSuppression::PoisonedAssembly)
        } else if !entry.first {
            Err(super::icmp::ErrorSuppression::NoFirstFragment)
        } else {
            Ok(entry.packet.bytes[..28]
                .try_into()
                .expect("first fragment quote"))
        };
        Expired::Removed {
            interface: entry.key.interface,
            quote,
        }
    }
    pub fn clear(&mut self, interface: InterfaceId, protocol: Option<u8>) {
        for entry in &mut self.entries {
            if entry.as_ref().is_some_and(|e| {
                e.key.interface == interface && protocol.is_none_or(|p| e.key.protocol == p)
            }) {
                *entry = None;
                self.stats.discarded = self.stats.discarded.saturating_add(1);
            }
        }
    }
    /// Read-only lifecycle guard; incomplete or poisoned TCP fragments still own bytes.
    pub fn pending(&self, interface: InterfaceId, protocol: u8) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|entry| entry.key.interface == interface && entry.key.protocol == protocol)
    }
    pub fn insert(
        &mut self,
        interface: InterfaceId,
        ip_bytes: &[u8],
        source_mac: Option<Mac>,
        now: u64,
        wire_bytes: usize,
    ) -> Result<Assembly, Error> {
        let ip = wire::ip_header(ip_bytes)?;
        let start = ip.offset;
        let end = start + ip.data.len();
        if !ip.fragmented() || end > PAYLOAD {
            return Err(PacketError::Fragment.into());
        }
        let key = Key::new(interface, &ip);
        let at = match self
            .entries
            .iter()
            .position(|e| e.as_ref().is_some_and(|e| e.key == key))
        {
            Some(at) => at,
            None => {
                let Some(at) = self.entries.iter().position(Option::is_none) else {
                    self.stats.capacity_drops = self.stats.capacity_drops.saturating_add(1);
                    return Err(Error::ReassemblyFull);
                };
                let deadline = now.checked_add(REASSEMBLY_MS).ok_or(Error::TimeOverflow)?;
                self.entries[at] = Some(Entry {
                    key,
                    source_mac,
                    traffic: ip.traffic,
                    deadline,
                    poisoned: false,
                    packet: Frame::empty(),
                    present: [0; PAYLOAD.div_ceil(8)],
                    received: 0,
                    highest: 0,
                    total: None,
                    first: false,
                    wire_bytes: 0,
                    wire_frames: 0,
                });
                at
            }
        };
        let entry = self.entries[at].as_mut().expect("located assembly");
        // Reject the whole tuple on any overlap (including duplicates), terminal
        // conflict or source/header inconsistency. Retain poison until the
        // original deadline; later pieces cannot resurrect a mixed datagram.
        if entry.poisoned
            || entry.source_mac != source_mac
            || entry.traffic != ip.traffic
            || entry
                .total
                .is_some_and(|total| end > total || (ip.more && end >= total))
            || (!ip.more && (entry.total.is_some_and(|total| total != end) || entry.highest > end))
            || (start..end).any(|n| entry.present[n / 8] & (1 << (n % 8)) != 0)
        {
            entry.poisoned = true;
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return Err(PacketError::Fragment.into());
        }
        if start == 0 {
            entry.packet.bytes[..20].copy_from_slice(&ip_bytes[..20]);
            entry.first = true;
        }
        entry.packet.bytes[20 + start..20 + end].copy_from_slice(ip.data);
        for n in start..end {
            entry.present[n / 8] |= 1 << (n % 8);
        }
        entry.received += ip.data.len();
        entry.highest = entry.highest.max(end);
        entry.wire_bytes += wire_bytes;
        entry.wire_frames += 1;
        if !ip.more {
            entry.total = Some(end);
        }
        self.stats.accepted_fragments = self.stats.accepted_fragments.saturating_add(1);
        if entry.first && entry.total == Some(entry.received) {
            let entry = self.entries[at].take().expect("complete assembly");
            let quote: [u8; 28] = entry.packet.bytes[..28]
                .try_into()
                .expect("first fragment quote");
            let mut packet = entry.packet;
            packet.len = 20 + entry.received;
            let total = packet.len as u16;
            packet.bytes[2..4].copy_from_slice(&total.to_be_bytes());
            packet.bytes[6..8].fill(0);
            wire::fix_ip_checksum(&mut packet.bytes[..20]);
            self.stats.completed = self.stats.completed.saturating_add(1);
            return Ok(Assembly::Complete {
                packet,
                quote,
                wire_bytes: entry.wire_bytes,
                wire_frames: entry.wire_frames,
            });
        }
        Ok(Assembly::Pending(FragmentProgress {
            received_bytes: entry.received,
            total_bytes: entry.total,
            expires_at: entry.deadline,
        }))
    }
}

/// Full immutable datagram plus a per-entry cursor: purge and filter replacement
/// can still inspect original ports/payload after the first piece is handed off.
pub(super) struct Outbound {
    pub frame: Frame,
    id: u64,
    offset: usize,
    fragmented: bool,
}
impl core::ops::Deref for Outbound {
    type Target = Frame;
    fn deref(&self) -> &Frame {
        &self.frame
    }
}
impl Outbound {
    pub fn new(mut frame: Frame, link: Link, mtu: usize) -> Result<Self, Error> {
        let header = if link == Link::Loopback { 0 } else { 14 };
        let is_ip = match wire::network_payload(link, frame.as_bytes())? {
            wire::NetworkPayload::Ipv4(_) => true,
            wire::NetworkPayload::Ipv6(bytes) => {
                let packet = super::ipv6::wire::packet(bytes)?;
                if mtu < 1280 || packet.data.len() + 40 > mtu {
                    return Err(Error::MessageTooLarge);
                }
                false
            }
            wire::NetworkPayload::Other => false,
        };
        let fragmented = is_ip && wire::word(frame.as_bytes(), header + 2) as usize > mtu;
        if fragmented {
            let ip = wire::ip(&frame.as_bytes()[header..])?;
            if frame.bytes[header + 6] & 0x40 != 0 || ip.data.len() > PAYLOAD {
                return Err(Error::MessageTooLarge);
            }
        }
        if is_ip && frame.bytes[header + 6] & 0x40 == 0 {
            let id = identifier(&IDENTIFIERS)?;
            frame.bytes[header + 4..header + 6].copy_from_slice(&id.to_be_bytes());
            wire::fix_ip_checksum(&mut frame.bytes[header..header + 20]);
        }
        Ok(Self {
            frame,
            id: outbound_id(&OUTBOUND_IDS)?,
            offset: 0,
            fragmented,
        })
    }
    pub fn identity(&self) -> (u64, usize) {
        (self.id, self.offset)
    }
    pub fn next(&self, link: Link, mtu: usize) -> (Frame, usize) {
        if !self.fragmented {
            return (self.frame.clone(), 0);
        }
        let header = if link == Link::Loopback { 0 } else { 14 };
        let source = &self.frame.as_bytes()[header..];
        let length = wire::word(source, 2) as usize - 20;
        let amount = ((mtu - 20) / 8 * 8).min(length - self.offset);
        let end = self.offset + amount;
        let mut frame = Frame::empty();
        frame.bytes[..header + 20].copy_from_slice(&self.frame.bytes[..header + 20]);
        let total = (20 + amount) as u16;
        frame.bytes[header + 2..header + 4].copy_from_slice(&total.to_be_bytes());
        let flags = (self.offset / 8) as u16 | if end < length { 0x2000 } else { 0 };
        frame.bytes[header + 6..header + 8].copy_from_slice(&flags.to_be_bytes());
        wire::fix_ip_checksum(&mut frame.bytes[header..header + 20]);
        frame.bytes[header + 20..header + 20 + amount]
            .copy_from_slice(&source[20 + self.offset..20 + end]);
        frame.len = (header + 20 + amount).max(if header == 14 { 60 } else { 0 });
        (frame, if end == length { 0 } else { end })
    }
    pub fn advance(&mut self, offset: usize) {
        self.offset = offset;
    }
    pub fn cost(&self, link: Link, mtu: usize) -> (usize, usize) {
        Self::wire_cost(&self.frame, link, mtu, self.offset)
    }
    pub fn wire_cost(frame: &Frame, link: Link, mtu: usize, mut offset: usize) -> (usize, usize) {
        let header = if link == Link::Loopback { 0 } else { 14 };
        let is_ip = matches!(
            wire::network_payload(link, frame.as_bytes()).expect("validated outbound frame"),
            wire::NetworkPayload::Ipv4(_)
        );
        if !is_ip || wire::word(frame.as_bytes(), header + 2) as usize <= mtu {
            return (1, frame.len);
        }
        let length = wire::word(frame.as_bytes(), header + 2) as usize - 20;
        let (mut frames, mut bytes) = (0, 0);
        while offset < length {
            let amount = ((mtu - 20) / 8 * 8).min(length - offset);
            bytes += (header + 20 + amount).max(if header == 14 { 60 } else { 0 });
            frames += 1;
            offset += amount;
        }
        (frames, bytes)
    }
}

pub(super) fn allow(mut packet: Frame) -> Frame {
    packet.bytes[6..8].fill(0);
    wire::fix_ip_checksum(&mut packet.bytes[..20]);
    packet
}

#[cfg(test)]
mod tests;
