//! Bounded ACPI SRAT/SLIT topology. Firmware identifiers are never array indices.
use super::{PageError, PAGE_SIZE};
pub const NODES: usize = 8;
pub const CPUS: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Any,
    Bind(u8),
    Prefer(u8),
    Interleave(u8),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementCost {
    Local {
        node: u8,
    },
    Remote {
        preferred: u8,
        actual: u8,
        distance: u8,
    },
    Interleaved {
        requested: u8,
        actual: u8,
        distance: u8,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub struct Placed<T> {
    pub value: T,
    pub cost: PlacementCost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Affinity {
    pub start: u64,
    pub bytes: u64,
    pub node: u8,
    pub hotpluggable: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuAffinity {
    pub apic: u32,
    pub node: u8,
}
#[derive(Clone, Copy)]
pub struct Topology {
    domains: [Option<u32>; NODES],
    memory: [Option<Affinity>; 32],
    cpus: [Option<CpuAffinity>; CPUS],
    distances: [[u8; NODES]; NODES],
}
impl Default for Topology {
    fn default() -> Self {
        Self::flat()
    }
}
impl Topology {
    pub const fn empty() -> Self {
        Self {
            domains: [None; NODES],
            memory: [None; 32],
            cpus: [None; CPUS],
            distances: [[20; NODES]; NODES],
        }
    }
    pub const fn flat() -> Self {
        let mut t = Self::empty();
        t.domains[0] = Some(0);
        t.distances[0][0] = 10;
        t
    }
    pub fn node(&mut self, domain: u32) -> Result<u8, PageError> {
        if let Some(i) = self.domains.iter().position(|d| *d == Some(domain)) {
            return Ok(i as u8);
        }
        let i = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(PageError::Exhausted)?;
        self.domains[i] = Some(domain);
        self.distances[i][i] = 10;
        Ok(i as u8)
    }
    pub fn mask(&self) -> u8 {
        self.domains
            .iter()
            .enumerate()
            .fold(0, |m, (i, d)| m | if d.is_some() { 1 << i } else { 0 })
    }
    pub fn validate(&self, p: Placement) -> Result<(), PageError> {
        let mask = match p {
            Placement::Any => self.mask(),
            Placement::Bind(n) | Placement::Prefer(n) if (n as usize) < NODES => 1u8 << n,
            Placement::Interleave(mask) => mask,
            _ => return Err(PageError::Invalid),
        };
        if mask == 0 || mask & !self.mask() != 0 {
            return Err(PageError::Invalid);
        }
        Ok(())
    }
    pub fn add_memory(&mut self, a: Affinity) -> Result<(), PageError> {
        self.validate(Placement::Bind(a.node))?;
        let end = a.start.checked_add(a.bytes).ok_or(PageError::Invalid)?;
        if a.bytes == 0
            || !a.start.is_multiple_of(PAGE_SIZE)
            || !a.bytes.is_multiple_of(PAGE_SIZE)
            || self
                .memory
                .iter()
                .flatten()
                .any(|b| a.start < b.start + b.bytes && b.start < end)
        {
            return Err(PageError::Invalid);
        }
        let i = self
            .memory
            .iter()
            .position(Option::is_none)
            .ok_or(PageError::Exhausted)?;
        self.memory[i] = Some(a);
        Ok(())
    }
    pub fn add_cpu(&mut self, a: CpuAffinity) -> Result<(), PageError> {
        self.validate(Placement::Bind(a.node))?;
        if self.cpus.iter().flatten().any(|c| c.apic == a.apic) {
            return Err(PageError::Invalid);
        }
        let i = self
            .cpus
            .iter()
            .position(Option::is_none)
            .ok_or(PageError::Exhausted)?;
        self.cpus[i] = Some(a);
        Ok(())
    }
    /// A runtime hotplug event can refine a firmware hotpluggable aperture.
    /// Publish only after every split and capacity check succeeds.
    pub(crate) fn attach_memory(&self, a: Affinity) -> Result<Self, PageError> {
        self.validate(Placement::Bind(a.node))?;
        let end = a.start.checked_add(a.bytes).ok_or(PageError::Invalid)?;
        let mut next = *self;
        for i in 0..self.memory.len() {
            let Some(old) = self.memory[i] else { continue };
            let old_end = old.start + old.bytes;
            if old.start >= end || a.start >= old_end {
                continue;
            }
            if !old.hotpluggable {
                return Err(PageError::Invalid);
            }
            next.memory[i] = None;
            if old.start < a.start {
                next.add_memory(Affinity {
                    bytes: a.start - old.start,
                    ..old
                })?;
            }
            if end < old_end {
                next.add_memory(Affinity {
                    start: end,
                    bytes: old_end - end,
                    ..old
                })?;
            }
        }
        next.add_memory(a)?;
        Ok(next)
    }
    pub fn cpu_affinities(&self) -> impl Iterator<Item = &CpuAffinity> {
        self.cpus.iter().flatten()
    }
    pub fn memory_affinities(&self) -> impl Iterator<Item = &Affinity> {
        self.memory.iter().flatten()
    }
    pub fn node_at(&self, address: u64) -> Result<u8, PageError> {
        self.memory
            .iter()
            .flatten()
            .find(|a| {
                a.start <= address
                    && address
                        .checked_add(PAGE_SIZE)
                        .is_some_and(|end| end <= a.start + a.bytes)
            })
            .map(|a| a.node)
            .ok_or(PageError::Invalid)
    }
    pub fn distance(&self, from: u8, to: u8) -> u8 {
        self.distances[from as usize][to as usize]
    }
    pub fn set_distance(&mut self, from: u8, to: u8, distance: u8) -> Result<(), PageError> {
        self.validate(Placement::Bind(from))?;
        self.validate(Placement::Bind(to))?;
        if distance < 10 || (from == to && distance != 10) {
            return Err(PageError::Invalid);
        }
        self.distances[from as usize][to as usize] = distance;
        Ok(())
    }
    pub(crate) fn order(
        &self,
        p: Placement,
        cursor: u64,
    ) -> Result<([u8; NODES], usize, u8), PageError> {
        self.validate(p)?;
        let mut order = [0; NODES];
        let mut len = 0;
        let preferred = match p {
            Placement::Bind(n) | Placement::Prefer(n) => n,
            Placement::Any => self.mask().trailing_zeros() as u8,
            Placement::Interleave(mask) => {
                let wanted = cursor % (mask.count_ones() as u64);
                let mut seen = 0;
                let mut chosen = 0;
                for n in 0..NODES {
                    if mask & (1 << n) != 0 {
                        if seen == wanted {
                            chosen = n as u8;
                            break;
                        }
                        seen += 1;
                    }
                }
                chosen
            }
        };
        for n in 0..NODES {
            if self.mask() & (1 << n) == 0
                || (p == Placement::Bind(preferred) && n != preferred as usize)
            {
                continue;
            }
            if let Placement::Interleave(mask) = p {
                if mask & (1 << n) == 0 {
                    continue;
                }
            }
            order[len] = n as u8;
            len += 1;
        }
        order[..len].sort_unstable_by_key(|&n| (n != preferred, self.distance(preferred, n), n));
        Ok((order, len, preferred))
    }
    pub(crate) fn cost(&self, p: Placement, preferred: u8, actual: u8) -> PlacementCost {
        if let Placement::Interleave(_) = p {
            PlacementCost::Interleaved {
                requested: preferred,
                actual,
                distance: self.distance(preferred, actual),
            }
        } else if preferred == actual || p == Placement::Any {
            PlacementCost::Local { node: actual }
        } else {
            PlacementCost::Remote {
                preferred,
                actual,
                distance: self.distance(preferred, actual),
            }
        }
    }
    pub fn from_srat(table: &[u8]) -> Result<Self, PageError> {
        let t = acpi_table(table, b"SRAT", 48)?;
        let mut this = Self::empty();
        let mut at = 48;
        while at < t.len() {
            if at + 2 > t.len() {
                return Err(PageError::Invalid);
            }
            let kind = t[at];
            let len = t[at + 1] as usize;
            if len < 2 || at + len > t.len() {
                return Err(PageError::Invalid);
            }
            let a = &t[at..at + len];
            match kind {
                0 if len >= 16 && u32le(a, 4)? & 1 != 0 => {
                    let domain = u32::from_le_bytes([a[2], a[9], a[10], a[11]]);
                    let node = this.node(domain)?;
                    this.add_cpu(CpuAffinity {
                        apic: a[3] as u32,
                        node,
                    })?;
                }
                1 if len >= 40 && u32le(a, 28)? & 1 != 0 => {
                    let node = this.node(u32le(a, 2)?)?;
                    this.add_memory(Affinity {
                        start: u64le(a, 8)?,
                        bytes: u64le(a, 16)?,
                        node,
                        hotpluggable: u32le(a, 28)? & 2 != 0,
                    })?;
                }
                2 if len >= 24 && u32le(a, 12)? & 1 != 0 => {
                    let node = this.node(u32le(a, 4)?)?;
                    this.add_cpu(CpuAffinity {
                        apic: u32le(a, 8)?,
                        node,
                    })?;
                }
                0 if len < 16 => return Err(PageError::Invalid),
                1 if len < 40 => return Err(PageError::Invalid),
                2 if len < 24 => return Err(PageError::Invalid),
                _ => {}
            }
            at += len;
        }
        if this.mask() == 0 {
            return Err(PageError::Invalid);
        }
        Ok(this)
    }
    pub fn apply_slit(&mut self, table: &[u8]) -> Result<(), PageError> {
        let t = acpi_table(table, b"SLIT", 44)?;
        let count = u64le(t, 36)?;
        let size = count
            .checked_mul(count)
            .and_then(|v| v.checked_add(44))
            .ok_or(PageError::Invalid)?;
        if size != t.len() as u64 {
            return Err(PageError::Invalid);
        }
        let mut next = *self;
        for i in 0..NODES {
            for j in 0..NODES {
                if let (Some(a), Some(b)) = (self.domains[i], self.domains[j]) {
                    if a as u64 >= count || b as u64 >= count {
                        return Err(PageError::Invalid);
                    }
                    next.set_distance(
                        i as u8,
                        j as u8,
                        t[44 + a as usize * count as usize + b as usize],
                    )?;
                }
            }
        }
        *self = next;
        Ok(())
    }
}
pub fn acpi_table<'a>(
    t: &'a [u8],
    signature: &[u8; 4],
    minimum: usize,
) -> Result<&'a [u8], PageError> {
    if t.len() < minimum || &t[..4] != signature {
        return Err(PageError::Invalid);
    }
    let len = u32le(t, 4)? as usize;
    if len < minimum || len > t.len() || t[..len].iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
        return Err(PageError::Invalid);
    }
    Ok(&t[..len])
}
fn u32le(t: &[u8], at: usize) -> Result<u32, PageError> {
    Ok(u32::from_le_bytes(
        t.get(at..at + 4)
            .ok_or(PageError::Invalid)?
            .try_into()
            .map_err(|_| PageError::Invalid)?,
    ))
}
fn u64le(t: &[u8], at: usize) -> Result<u64, PageError> {
    Ok(u64::from_le_bytes(
        t.get(at..at + 8)
            .ok_or(PageError::Invalid)?
            .try_into()
            .map_err(|_| PageError::Invalid)?,
    ))
}
