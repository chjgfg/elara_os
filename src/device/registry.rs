use super::{instance, pci::Function, Error};
use core::matches;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceId {
    namespace: u64,
    slot: usize,
    generation: u64,
}
impl DeviceId {
    pub const fn slot(self) -> usize {
        self.slot
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Driver {
    Ata,
    VirtioBlock,
    VirtioNet,
    Edu,
    Ahci,
    Nvme,
    Xhci,
    BochsVga,
    Ich9Smbus,
    E1000,
}
impl Driver {
    pub fn matches(self, f: &Function) -> bool {
        match self {
            Self::Ata => f.class == 1 && f.subclass == 1,
            Self::VirtioBlock => f.vendor == 0x1af4 && f.device == 0x1042,
            Self::VirtioNet => f.vendor == 0x1af4 && f.device == 0x1041 && f.class == 2,
            Self::Edu => f.vendor == 0x1234 && f.device == 0x11e8,
            Self::Ahci => f.class == 1 && f.subclass == 6 && f.interface == 1,
            Self::Nvme => f.class == 1 && f.subclass == 8 && f.interface == 2,
            Self::Xhci => f.class == 12 && f.subclass == 3 && f.interface == 0x30,
            Self::BochsVga => f.vendor == 0x1234 && f.device == 0x1111 && f.class == 3,
            Self::Ich9Smbus => {
                f.vendor == 0x8086 && f.device == 0x2930 && f.class == 12 && f.subclass == 5
            }
            Self::E1000 => {
                f.vendor == 0x8086 && f.device == 0x100e && f.class == 2 && f.subclass == 0
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Discovered,
    Bound,
    Running,
    Draining,
    Stopped,
    Suspended,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    Port,
    Mmio,
    Irq,
    /// Level-triggered INTx may share only with explicitly shared claimants.
    SharedIrq,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource {
    pub kind: ResourceKind,
    pub start: u64,
    pub length: u64,
}
impl Resource {
    fn end(self) -> Result<u64, Error> {
        let end = self.start.checked_add(self.length).ok_or(Error::Invalid)?;
        if self.length == 0
            || (self.kind == ResourceKind::Port && end > 65536)
            || (matches!(self.kind, ResourceKind::Irq | ResourceKind::SharedIrq)
                && (self.length != 1 || self.start >= 256))
        {
            return Err(Error::Invalid);
        }
        Ok(end)
    }
    pub fn contains(self, start: u64, length: u64) -> bool {
        length != 0
            && start >= self.start
            && start
                .checked_add(length)
                .zip(self.end().ok())
                .is_some_and(|(a, b)| a <= b)
    }
    fn overlaps(self, other: Self) -> bool {
        let irq = |kind| matches!(kind, ResourceKind::Irq | ResourceKind::SharedIrq);
        let same_domain = self.kind == other.kind || (irq(self.kind) && irq(other.kind));
        let shared = self.kind == ResourceKind::SharedIrq && other.kind == ResourceKind::SharedIrq;
        same_domain
            && !shared
            && self.start < other.start + other.length
            && other.start < self.start + self.length
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quiescence {
    Complete,
    Pending,
}
/// Trusted driver boundary: Complete proves reset acknowledgement, masked IRQs
/// and no further DMA. A timeout must retain all DMA buffers and claims.
pub trait Control {
    /// A hardware isolation proof is bound to its unique endpoint identity.
    fn owner(&self) -> Option<DeviceId> {
        None
    }
    fn quiesce(&mut self) -> Result<Quiescence, Error>;
}
/// Trusted device power boundary. Suspend runs only after quiescence; resume
/// must restore D0, controller state and queues before returning success.
pub trait PowerControl: Control {
    fn suspend(&mut self) -> Result<(), Error>;
    fn resume(&mut self) -> Result<(), Error>;
}
#[derive(Clone, Copy, Debug)]
pub struct DeviceInfo {
    pub function: Function,
    pub driver: Option<Driver>,
    pub state: State,
}
#[derive(Clone, Copy)]
struct Entry {
    id: DeviceId,
    info: DeviceInfo,
    dma_leases: usize,
}
#[derive(Clone, Copy)]
struct Claim {
    owner: DeviceId,
    resource: Resource,
}
pub struct Registry<const N: usize = 32, const R: usize = 64> {
    namespace: u64,
    generation: u64,
    entries: [Option<Entry>; N],
    claims: [Option<Claim>; R],
}
impl<const N: usize, const R: usize> Default for Registry<N, R> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize, const R: usize> Registry<N, R> {
    pub fn new() -> Self {
        Self {
            namespace: instance(),
            generation: 0,
            entries: [None; N],
            claims: [None; R],
        }
    }
    fn entry(&self, id: DeviceId) -> Result<&Entry, Error> {
        self.entries
            .get(id.slot)
            .and_then(Option::as_ref)
            .filter(|e| e.id == id)
            .ok_or(Error::Stale)
    }
    fn entry_mut(&mut self, id: DeviceId) -> Result<&mut Entry, Error> {
        self.entries
            .get_mut(id.slot)
            .and_then(Option::as_mut)
            .filter(|e| e.id == id)
            .ok_or(Error::Stale)
    }
    pub fn discover(&mut self, f: Function) -> Result<DeviceId, Error> {
        if self
            .entries
            .iter()
            .flatten()
            .any(|e| e.info.function.address == f.address)
        {
            return Err(Error::Conflict);
        }
        let slot = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Capacity)?;
        let generation = self.generation.checked_add(1).ok_or(Error::Capacity)?;
        let id = DeviceId {
            namespace: self.namespace,
            slot,
            generation,
        };
        self.generation = generation;
        self.entries[slot] = Some(Entry {
            id,
            info: DeviceInfo {
                function: f,
                driver: None,
                state: State::Discovered,
            },
            dma_leases: 0,
        });
        Ok(id)
    }
    pub fn info(&self, id: DeviceId) -> Result<DeviceInfo, Error> {
        Ok(self.entry(id)?.info)
    }
    /// All resource checks precede mutation: failed probe/bind has no half claims.
    pub fn bind(
        &mut self,
        id: DeviceId,
        driver: Driver,
        resources: &[Resource],
    ) -> Result<(), Error> {
        let info = self.info(id)?;
        if info.state != State::Discovered {
            return Err(Error::Busy);
        }
        if !driver.matches(&info.function) {
            return Err(Error::Unsupported);
        }
        if resources.is_empty()
            || resources.len() > self.claims.iter().filter(|c| c.is_none()).count()
        {
            return Err(Error::Capacity);
        }
        for (i, &resource) in resources.iter().enumerate() {
            resource.end()?;
            if resources[..i].iter().any(|&r| r.overlaps(resource))
                || self
                    .claims
                    .iter()
                    .flatten()
                    .any(|c| c.resource.overlaps(resource))
            {
                return Err(Error::Conflict);
            }
        }
        for &resource in resources {
            let slot = self
                .claims
                .iter_mut()
                .find(|c| c.is_none())
                .expect("preflight");
            *slot = Some(Claim {
                owner: id,
                resource,
            });
        }
        let e = self.entry_mut(id)?;
        e.info.driver = Some(driver);
        e.info.state = State::Bound;
        Ok(())
    }
    pub fn authorize(
        &self,
        id: DeviceId,
        kind: ResourceKind,
        start: u64,
        length: u64,
    ) -> Result<(), Error> {
        if !matches!(self.info(id)?.state, State::Bound | State::Running) {
            return Err(Error::NotRunning);
        }
        if self
            .claims
            .iter()
            .flatten()
            .any(|c| c.owner == id && c.resource.kind == kind && c.resource.contains(start, length))
        {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    pub fn start(&mut self, id: DeviceId) -> Result<(), Error> {
        let e = self.entry_mut(id)?;
        if e.info.state != State::Bound {
            return Err(Error::Busy);
        }
        e.info.state = State::Running;
        Ok(())
    }
    pub fn running(&self, id: DeviceId) -> Result<(), Error> {
        if self.info(id)?.state == State::Running {
            Ok(())
        } else {
            Err(Error::NotRunning)
        }
    }
    pub fn stop(&mut self, id: DeviceId, control: &mut impl Control) -> Result<Quiescence, Error> {
        if control.owner().is_some_and(|owner| owner != id) {
            return Err(Error::Stale);
        }
        let e = self.entry_mut(id)?;
        if e.info.state == State::Suspended {
            return Err(Error::Busy);
        }
        if e.info.state == State::Stopped {
            return Ok(Quiescence::Complete);
        }
        e.info.state = State::Draining;
        let outcome = control.quiesce()?;
        if outcome == Quiescence::Complete {
            self.entry_mut(id)?.info.state = State::Stopped;
        }
        Ok(outcome)
    }
    pub fn suspend(
        &mut self,
        id: DeviceId,
        driver: &mut impl PowerControl,
    ) -> Result<Quiescence, Error> {
        if driver.owner().is_some_and(|owner| owner != id) {
            return Err(Error::Stale);
        }
        if self.info(id)?.state == State::Suspended {
            return Ok(Quiescence::Complete);
        }
        if self.stop(id, driver)? == Quiescence::Pending {
            return Ok(Quiescence::Pending);
        }
        driver.suspend()?;
        self.entry_mut(id)?.info.state = State::Suspended;
        Ok(Quiescence::Complete)
    }
    pub fn resume(&mut self, id: DeviceId, driver: &mut impl PowerControl) -> Result<(), Error> {
        if driver.owner().is_some_and(|owner| owner != id) {
            return Err(Error::Stale);
        }
        if self.info(id)?.state != State::Suspended {
            return Err(Error::Busy);
        }
        driver.resume()?;
        self.entry_mut(id)?.info.state = State::Running;
        Ok(())
    }
    /// Replace a stopped, DMA-free device's claims atomically and rotate its
    /// identity. The trusted hardware caller must program/read back the BARs
    /// before starting the returned Bound identity. Conflicts mutate nothing.
    pub fn rebalance(&mut self, id: DeviceId, resources: &[Resource]) -> Result<DeviceId, Error> {
        let entry = *self.entry(id)?;
        if entry.info.state != State::Stopped || entry.dma_leases != 0 {
            return Err(Error::Busy);
        }
        if resources.is_empty()
            || resources.len()
                > self
                    .claims
                    .iter()
                    .filter(|c| c.is_none_or(|c| c.owner == id))
                    .count()
        {
            return Err(Error::Capacity);
        }
        let generation = self.generation.checked_add(1).ok_or(Error::Capacity)?;
        for (i, &resource) in resources.iter().enumerate() {
            resource.end()?;
            if resources[..i].iter().any(|&r| r.overlaps(resource))
                || self
                    .claims
                    .iter()
                    .flatten()
                    .any(|c| c.owner != id && c.resource.overlaps(resource))
            {
                return Err(Error::Conflict);
            }
        }
        for claim in &mut self.claims {
            if claim.is_some_and(|c| c.owner == id) {
                *claim = None;
            }
        }
        let next = DeviceId { generation, ..id };
        for &resource in resources {
            *self
                .claims
                .iter_mut()
                .find(|c| c.is_none())
                .expect("preflight") = Some(Claim {
                owner: next,
                resource,
            });
        }
        self.entries[id.slot] = Some(Entry {
            id: next,
            info: DeviceInfo {
                state: State::Bound,
                ..entry.info
            },
            ..entry
        });
        self.generation = generation;
        Ok(next)
    }
    pub(crate) fn retain_dma(&mut self, id: DeviceId) -> Result<(), Error> {
        let e = self.entry_mut(id)?;
        if !matches!(e.info.state, State::Bound | State::Running) {
            return Err(Error::NotRunning);
        }
        e.dma_leases = e.dma_leases.checked_add(1).ok_or(Error::Capacity)?;
        Ok(())
    }
    pub(crate) fn release_dma(&mut self, id: DeviceId) -> Result<(), Error> {
        let e = self.entry_mut(id)?;
        e.dma_leases = e.dma_leases.checked_sub(1).ok_or(Error::Protocol)?;
        Ok(())
    }
    pub fn remove(&mut self, id: DeviceId) -> Result<(), Error> {
        let e = self.entry(id)?;
        if !matches!(e.info.state, State::Discovered | State::Stopped) || e.dma_leases != 0 {
            return Err(Error::Busy);
        }
        for c in &mut self.claims {
            if c.is_some_and(|c| c.owner == id) {
                *c = None;
            }
        }
        self.entries[id.slot] = None;
        Ok(())
    }
    pub fn claims(&self) -> usize {
        self.claims.iter().flatten().count()
    }
}
