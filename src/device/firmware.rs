//! Untrusted ACPI/MCFG/DMAR parsing, independent of physical memory access.
use super::{
    pci::{Address, Config, Function},
    Error,
};
fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64le(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
pub fn acpi<'a>(bytes: &'a [u8], signature: &[u8; 4], minimum: usize) -> Result<&'a [u8], Error> {
    if bytes.len() < 36 || &bytes[..4] != signature {
        return Err(Error::Invalid);
    }
    let length = u32le(bytes, 4) as usize;
    if length < minimum.max(36) || length > 65536 || length > bytes.len() {
        return Err(Error::Invalid);
    }
    let table = &bytes[..length];
    if table.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
        return Err(Error::Protocol);
    }
    Ok(table)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamRegion {
    pub base: u64,
    pub segment: u16,
    pub first: u8,
    pub last: u8,
}
impl EcamRegion {
    /// MCFG base denotes bus zero, even for an allocation starting at bus > 0.
    pub fn address(self, segment: u16, a: Address, offset: u16) -> Result<u64, Error> {
        if segment != self.segment || !(self.first..=self.last).contains(&a.bus) {
            return Err(Error::Absent);
        }
        if offset >= 4096 || !offset.is_multiple_of(4) {
            return Err(Error::Invalid);
        }
        self.base
            .checked_add(
                (a.bus as u64) << 20
                    | (a.device() as u64) << 15
                    | (a.function() as u64) << 12
                    | offset as u64,
            )
            .ok_or(Error::Invalid)
    }
    pub fn span(self) -> Result<(u64, u64), Error> {
        let start = self
            .base
            .checked_add((self.first as u64) << 20)
            .ok_or(Error::Invalid)?;
        let bytes = (self.last as u64 + 1 - self.first as u64) << 20;
        start.checked_add(bytes).ok_or(Error::Invalid)?;
        Ok((start, bytes))
    }
}
pub fn mcfg<const N: usize>(bytes: &[u8]) -> Result<[Option<EcamRegion>; N], Error> {
    let b = acpi(bytes, b"MCFG", 44)?;
    if !(b.len() - 44).is_multiple_of(16) {
        return Err(Error::Invalid);
    }
    if b[36..44].iter().any(|v| *v != 0) {
        return Err(Error::Protocol);
    }
    let count = (b.len() - 44) / 16;
    if count == 0 {
        return Err(Error::Absent);
    }
    if count > N {
        return Err(Error::Capacity);
    }
    let mut result: [Option<EcamRegion>; N] = [None; N];
    for (i, at) in (44..b.len()).step_by(16).enumerate() {
        let region = EcamRegion {
            base: u64le(b, at),
            segment: u16le(b, at + 8),
            first: b[at + 10],
            last: b[at + 11],
        };
        if region.base == 0
            || !region.base.is_multiple_of(1 << 20)
            || region.first > region.last
            || b[at + 12..at + 16].iter().any(|v| *v != 0)
        {
            return Err(Error::Invalid);
        }
        let (start, len) = region.span()?;
        for old in result.iter().flatten().copied() {
            let (other, bytes) = old.span()?;
            if (old.segment == region.segment
                && region.first <= old.last
                && old.first <= region.last)
                || (start < other + bytes && other < start + len)
            {
                return Err(Error::Conflict);
            }
        }
        result[i] = Some(region);
    }
    Ok(result)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemappingUnit {
    pub segment: u16,
    pub register_base: u64,
    pub include_all: bool,
    pub endpoints: [Option<Address>; 32],
    pub scopes: [Option<DeviceScope>; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceScope {
    pub kind: u8,
    pub enumeration: u8,
    pub bus: u8,
    path: [(u8, u8); 8],
    length: usize,
}
impl DeviceScope {
    pub fn covers(self, c: &mut impl Config, target: Address) -> Result<bool, Error> {
        if self.kind != 1 && self.kind != 2 {
            return Ok(false);
        }
        let mut bus = self.bus;
        for (i, &(device, function)) in self.path[..self.length].iter().enumerate() {
            let address = Address::new(bus, device, function)?;
            if i + 1 == self.length && self.kind == 1 {
                return Ok(address == target);
            }
            let Some(f) = Function::read(c, address)? else {
                return Ok(false);
            };
            if f.header & 0x7f != 1 || f.class != 6 || f.subclass != 4 {
                return Err(Error::Protocol);
            }
            let buses = c.read32(address, 24)?;
            let secondary = (buses >> 8) as u8;
            let subordinate = (buses >> 16) as u8;
            if buses as u8 != bus || secondary <= bus || secondary > subordinate {
                return Err(Error::Protocol);
            }
            if i + 1 == self.length {
                return Ok((secondary..=subordinate).contains(&target.bus));
            }
            bus = secondary;
        }
        Ok(false)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dmar<const N: usize> {
    pub host_address_bits: u8,
    pub interrupt_remapping: bool,
    pub units: [Option<RemappingUnit>; N],
    pub reserved_regions: usize,
}
impl<const N: usize> Dmar<N> {
    /// Explicit endpoint/sub-hierarchy scopes override the segment fallback.
    pub fn unit_for(
        &self,
        c: &mut impl Config,
        segment: u16,
        target: Address,
    ) -> Result<RemappingUnit, Error> {
        let mut matched = None;
        let mut fallback = None;
        for unit in self.units.iter().flatten().filter(|u| u.segment == segment) {
            if unit.include_all {
                fallback = Some(*unit);
            }
            let mut covered = false;
            for scope in unit.scopes.iter().flatten() {
                covered |= scope.covers(c, target)?;
            }
            if covered {
                if matched.is_some() {
                    return Err(Error::Conflict);
                }
                matched = Some(*unit);
            }
        }
        matched.or(fallback).ok_or(Error::Absent)
    }
}
pub fn dmar<const N: usize>(bytes: &[u8]) -> Result<Dmar<N>, Error> {
    let b = acpi(bytes, b"DMAR", 48)?;
    if !(31..=63).contains(&b[36]) {
        return Err(Error::Invalid);
    }
    let mut result = Dmar {
        host_address_bits: b[36] + 1,
        interrupt_remapping: b[37] & 1 != 0,
        units: [None; N],
        reserved_regions: 0,
    };
    let mut at = 48;
    let mut count = 0;
    while at < b.len() {
        if at + 4 > b.len() {
            return Err(Error::Invalid);
        }
        let length = u16le(b, at + 2) as usize;
        let end = at
            .checked_add(length)
            .filter(|end| *end <= b.len())
            .ok_or(Error::Invalid)?;
        if length < 4 {
            return Err(Error::Invalid);
        }
        match u16le(b, at) {
            0 => {
                if length < 16 {
                    return Err(Error::Invalid);
                }
                if count == N {
                    return Err(Error::Capacity);
                }
                let scopes = scopes(&b[at + 16..end])?;
                let mut endpoints = [None; 32];
                for (i, scope) in scopes
                    .iter()
                    .flatten()
                    .filter(|s| s.kind == 1 && s.length == 1)
                    .enumerate()
                {
                    endpoints[i] = Some(Address::new(scope.bus, scope.path[0].0, scope.path[0].1)?);
                }
                let unit = RemappingUnit {
                    segment: u16le(b, at + 6),
                    register_base: u64le(b, at + 8),
                    include_all: b[at + 4] & 1 != 0,
                    endpoints,
                    scopes,
                };
                if unit.register_base == 0
                    || !unit.register_base.is_multiple_of(4096)
                    || result.units.iter().flatten().any(|u| {
                        u.register_base == unit.register_base
                            || (u.segment == unit.segment && u.include_all && unit.include_all)
                    })
                {
                    return Err(Error::Conflict);
                }
                result.units[count] = Some(unit);
                count += 1;
            }
            1 => {
                if length < 24 || u64le(b, at + 8) > u64le(b, at + 16) {
                    return Err(Error::Invalid);
                }
                scopes(&b[at + 24..end])?;
                result.reserved_regions += 1;
            }
            _ => {}
        }
        at = end;
    }
    if count == 0 {
        return Err(Error::Absent);
    }
    Ok(result)
}
fn scopes(mut b: &[u8]) -> Result<[Option<DeviceScope>; 32], Error> {
    let mut endpoints = [None; 32];
    let mut count = 0;
    while !b.is_empty() {
        if b.len() < 6 {
            return Err(Error::Invalid);
        }
        let length = b[1] as usize;
        if length < 8 || length > b.len() || !length.is_multiple_of(2) {
            return Err(Error::Invalid);
        }
        let count_path = (length - 6) / 2;
        if count_path > 8 || b[2..4] != [0, 0] {
            return Err(Error::Unsupported);
        }
        let mut scope = DeviceScope {
            kind: b[0],
            enumeration: b[4],
            bus: b[5],
            path: [(0, 0); 8],
            length: count_path,
        };
        for (i, path) in b[6..length].chunks_exact(2).enumerate() {
            if path[0] >= 32 || path[1] >= 8 {
                return Err(Error::Invalid);
            }
            scope.path[i] = (path[0], path[1]);
        }
        if b[0] == 1 || b[0] == 2 {
            if endpoints.contains(&Some(scope)) {
                return Err(Error::Conflict);
            }
            if count == endpoints.len() {
                return Err(Error::Capacity);
            }
            endpoints[count] = Some(scope);
            count += 1;
        }
        b = &b[length..];
    }
    Ok(endpoints)
}
