//! Explicit bounded swap device. Data is durable before a frame can be freed.
//! Checksums detect corruption; this format is not encryption or authentication.
use super::{instance, Backend, BackendError, Permissions, SpaceId, PAGE_BYTES};
use core::matches;
pub trait SectorDevice {
    fn sectors(&self) -> u64;
    fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError>;
    fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError>;
    fn flush(&mut self) -> Result<(), BackendError>;
    fn flush_normal(&mut self) -> Result<(), BackendError> {
        self.flush()
    }
    fn flush_emergency(&mut self) -> Result<(), BackendError> {
        self.flush()
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct SwapPage {
    store: u64,
    slot: usize,
    generation: u64,
    checksum: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapIo {
    pub read_bytes: usize,
    pub written_bytes: usize,
    pub flushes: usize,
}
/// Attempted device bytes/barriers, including partial or failed operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapFailure {
    pub error: BackendError,
    pub io: SwapIo,
}
impl From<BackendError> for SwapFailure {
    fn from(error: BackendError) -> Self {
        Self {
            error,
            io: SwapIo::default(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Free,
    Live { generation: u64, checksum: u64 },
    Quarantined,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapStats {
    pub live: usize,
    pub free: usize,
    pub quarantined: usize,
    pub io: SwapIo,
}
pub struct Stored {
    pub page: SwapPage,
    pub io: SwapIo,
}
pub struct SwapStore<D: SectorDevice, const S: usize> {
    id: u64,
    sequence: u64,
    device: D,
    first: u64,
    slots: [Slot; S],
    io: SwapIo,
}
fn checksum(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325, |a, &b| {
        (a ^ b as u64).wrapping_mul(0x100000001b3)
    })
}
impl<D: SectorDevice, const S: usize> SwapStore<D, S> {
    pub fn new(device: D, first: u64) -> Result<Self, BackendError> {
        if S == 0
            || first
                .checked_add((S as u64).checked_mul(9).ok_or(BackendError::Capacity)?)
                .is_none_or(|end| end > device.sectors())
        {
            return Err(BackendError::Capacity);
        }
        Ok(Self {
            id: instance(),
            sequence: 0,
            device,
            first,
            slots: [Slot::Free; S],
            io: SwapIo::default(),
        })
    }
    fn header(&self, slot: usize, generation: u64, hash: u64) -> [u8; 512] {
        let mut h = [0; 512];
        h[..8].copy_from_slice(b"ELSWAP01");
        for (i, value) in [self.id, slot as u64, generation, hash].iter().enumerate() {
            h[8 + i * 8..16 + i * 8].copy_from_slice(&value.to_le_bytes());
        }
        let hash = checksum(&h[..40]);
        h[40..48].copy_from_slice(&hash.to_le_bytes());
        h
    }
    fn valid(&self, p: &SwapPage) -> Result<(), BackendError> {
        if p.store != self.id
            || self.slots.get(p.slot)
                != Some(&Slot::Live {
                    generation: p.generation,
                    checksum: p.checksum,
                })
        {
            return Err(BackendError::Stale);
        }
        Ok(())
    }
    fn write(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError> {
        self.io.written_bytes += 512;
        self.device.write_sector(sector, data)
    }
    fn sync(&mut self) -> Result<(), BackendError> {
        self.io.flushes += 1;
        self.device.flush()
    }
    /// Three barriers: invalidate old header; persist bytes; publish commit
    /// header. A failed slot is quarantined rather than silently reused.
    pub fn store(&mut self, data: &[u8; PAGE_BYTES]) -> Result<Stored, SwapFailure> {
        if self.io.written_bytes.checked_add(5120).is_none()
            || self.io.flushes.checked_add(3).is_none()
        {
            return Err(BackendError::Capacity.into());
        }
        let slot = self
            .slots
            .iter()
            .position(|s| *s == Slot::Free)
            .ok_or(BackendError::Capacity)?;
        let generation = self.sequence.checked_add(1).ok_or(BackendError::Capacity)?;
        self.sequence = generation;
        let prior = self.io;
        let sector = self.first + slot as u64 * 9;
        let hash = checksum(data);
        let header = self.header(slot, generation, hash);
        let result = (|| {
            self.write(sector, &[0; 512])?;
            self.sync()?;
            for (i, chunk) in data.chunks_exact(512).enumerate() {
                self.write(sector + 1 + i as u64, chunk.try_into().expect("sector"))?;
            }
            self.sync()?;
            self.write(sector, &header)?;
            self.sync()
        })();
        if let Err(e) = result {
            self.slots[slot] = Slot::Quarantined;
            return Err(SwapFailure {
                error: e,
                io: SwapIo {
                    read_bytes: 0,
                    written_bytes: self.io.written_bytes - prior.written_bytes,
                    flushes: self.io.flushes - prior.flushes,
                },
            });
        }
        self.slots[slot] = Slot::Live {
            generation,
            checksum: hash,
        };
        Ok(Stored {
            page: SwapPage {
                store: self.id,
                slot,
                generation,
                checksum: hash,
            },
            io: SwapIo {
                read_bytes: 0,
                written_bytes: self.io.written_bytes - prior.written_bytes,
                flushes: self.io.flushes - prior.flushes,
            },
        })
    }
    pub fn load(
        &mut self,
        page: &SwapPage,
        data: &mut [u8; PAGE_BYTES],
    ) -> Result<(), BackendError> {
        self.valid(page)?;
        if self.io.read_bytes.checked_add(4608).is_none() {
            return Err(BackendError::Capacity);
        }
        let sector = self.first + page.slot as u64 * 9;
        let mut header = [0; 512];
        self.io.read_bytes += 512;
        self.device.read_sector(sector, &mut header)?;
        if header != self.header(page.slot, page.generation, page.checksum) {
            return Err(BackendError::Corrupt);
        }
        let mut staged = [0; PAGE_BYTES];
        for (i, chunk) in staged.chunks_exact_mut(512).enumerate() {
            self.io.read_bytes += 512;
            self.device
                .read_sector(sector + 1 + i as u64, chunk.try_into().expect("sector"))?;
        }
        if checksum(&staged) != page.checksum {
            return Err(BackendError::Corrupt);
        }
        *data = staged;
        Ok(())
    }
    pub fn release(&mut self, page: SwapPage) -> Result<(), (BackendError, SwapPage)> {
        if let Err(e) = self.valid(&page) {
            return Err((e, page));
        }
        // Slot ownership is volatile by design. Reuse always invalidates and
        // flushes the old header first; reboot never resurrects a stale token.
        self.slots[page.slot] = Slot::Free;
        Ok(())
    }
    pub fn stats(&self) -> SwapStats {
        SwapStats {
            live: self
                .slots
                .iter()
                .filter(|s| matches!(s, Slot::Live { .. }))
                .count(),
            free: self.slots.iter().filter(|s| **s == Slot::Free).count(),
            quarantined: self
                .slots
                .iter()
                .filter(|s| **s == Slot::Quarantined)
                .count(),
            io: self.io,
        }
    }
    pub fn device(&self) -> &D {
        &self.device
    }
    pub fn into_device(self) -> D {
        self.device
    }
}
/// Decorates the existing physical/file backend; never creates a second RAM pool.
pub struct Swapping<B: Backend, D: SectorDevice, const S: usize> {
    inner: B,
    swap: SwapStore<D, S>,
}
impl<B: Backend, D: SectorDevice, const S: usize> Swapping<B, D, S> {
    pub fn new(inner: B, swap: SwapStore<D, S>) -> Self {
        Self { inner, swap }
    }
    pub fn inner(&self) -> &B {
        &self.inner
    }
    pub fn swap_stats(&self) -> SwapStats {
        self.swap.stats()
    }
}
impl<B: Backend, D: SectorDevice, const S: usize> Backend for Swapping<B, D, S> {
    fn create(&mut self, s: SpaceId) -> Result<(), BackendError> {
        self.inner.create(s)
    }
    fn destroy(&mut self, s: SpaceId) {
        self.inner.destroy(s);
    }
    fn activate(&mut self, s: Option<SpaceId>) {
        self.inner.activate(s);
    }
    fn is_active(&self, s: SpaceId) -> bool {
        self.inner.is_active(s)
    }
    fn prepare(&mut self, s: SpaceId, v: u64) -> Result<(), BackendError> {
        self.inner.prepare(s, v)
    }
    fn install(&mut self, s: SpaceId, v: u64, p: u64, a: Permissions) {
        self.inner.install(s, v, p, a);
    }
    fn remove(&mut self, s: SpaceId, v: u64) {
        self.inner.remove(s, v);
    }
    fn read(&self, p: u64, d: &mut [u8; PAGE_BYTES]) {
        self.inner.read(p, d);
    }
    fn write(&mut self, p: u64, d: &[u8; PAGE_BYTES]) {
        self.inner.write(p, d);
    }
    fn load(&mut self, o: u64, p: u64, d: &mut [u8; PAGE_BYTES]) -> Result<(), BackendError> {
        self.inner.load(o, p, d)
    }
    fn store(&mut self, o: u64, p: u64, d: &[u8; PAGE_BYTES]) -> Result<(), BackendError> {
        self.inner.store(o, p, d)
    }
    fn prepare_huge(&mut self, s: SpaceId, v: u64) -> Result<(), BackendError> {
        self.inner.prepare_huge(s, v)
    }
    fn install_huge(&mut self, s: SpaceId, v: u64, p: u64, a: Permissions) {
        self.inner.install_huge(s, v, p, a);
    }
    fn swap_out(&mut self, d: &[u8; PAGE_BYTES]) -> Result<Stored, SwapFailure> {
        self.swap.store(d)
    }
    fn swap_in(&mut self, p: &SwapPage, d: &mut [u8; PAGE_BYTES]) -> Result<(), BackendError> {
        self.swap.load(p, d)
    }
    fn swap_release(&mut self, p: SwapPage) {
        self.swap.release(p).expect("swap ownership");
    }
}
#[cfg(test)]
mod invariant_tests {
    use super::*;
    use core::{assert, assert_eq, matches};
    struct Disk {
        data: [[u8; 512]; 18],
        calls: usize,
        fail: usize,
    }
    impl Disk {
        fn new(fail: usize) -> Self {
            Self {
                data: [[0; 512]; 18],
                calls: 0,
                fail,
            }
        }
        fn step(&mut self) -> Result<(), BackendError> {
            self.calls += 1;
            if self.calls == self.fail {
                Err(BackendError::Io)
            } else {
                Ok(())
            }
        }
    }
    impl SectorDevice for Disk {
        fn sectors(&self) -> u64 {
            18
        }
        fn read_sector(&mut self, n: u64, b: &mut [u8; 512]) -> Result<(), BackendError> {
            self.step()?;
            *b = self.data[n as usize];
            Ok(())
        }
        fn write_sector(&mut self, n: u64, b: &[u8; 512]) -> Result<(), BackendError> {
            self.step()?;
            self.data[n as usize] = *b;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), BackendError> {
            self.step()
        }
    }
    #[test]
    fn stale_slot_generation_and_sequence_exhaustion_cannot_publish_or_release() {
        let mut s = SwapStore::<_, 1>::new(Disk::new(0), 0).unwrap();
        let p = s.store(&[7; PAGE_BYTES]).unwrap().page;
        let stale = SwapPage {
            store: p.store,
            slot: p.slot,
            generation: p.generation,
            checksum: p.checksum,
        };
        s.release(p).unwrap();
        let p = s.store(&[7; PAGE_BYTES]).unwrap().page;
        let before = s.stats();
        let mut b = [0xa5; PAGE_BYTES];
        assert_eq!(s.load(&stale, &mut b), Err(BackendError::Stale));
        assert_eq!(b, [0xa5; PAGE_BYTES]);
        assert_eq!(s.stats(), before);
        assert_eq!(s.release(stale).unwrap_err().0, BackendError::Stale);
        s.release(p).unwrap();
        s.sequence = u64::MAX;
        let before = s.stats();
        assert!(matches!(
            s.store(&[1; PAGE_BYTES]),
            Err(SwapFailure {
                error: BackendError::Capacity,
                ..
            })
        ));
        assert_eq!(s.stats(), before);
    }
    #[test]
    fn every_swap_write_or_flush_failure_quarantines_without_committing() {
        for fail in 1..=13 {
            let mut s = SwapStore::<_, 1>::new(Disk::new(fail), 0).unwrap();
            assert!(
                matches!(
                    s.store(&[0x53; PAGE_BYTES]),
                    Err(SwapFailure {
                        error: BackendError::Io,
                        ..
                    })
                ),
                "operation {}",
                fail
            );
            assert_eq!(s.stats().live, 0);
            assert_eq!(s.stats().quarantined, 1);
            assert_eq!(s.stats().free, 0);
        }
    }
    #[test]
    fn every_swap_read_failure_leaves_output_and_ownership_unchanged() {
        for fail in 1..=9 {
            let mut s = SwapStore::<_, 1>::new(Disk::new(0), 0).unwrap();
            let p = s.store(&[0x82; PAGE_BYTES]).unwrap().page;
            s.device.fail = s.device.calls + fail;
            let mut b = [0x25; PAGE_BYTES];
            assert_eq!(s.load(&p, &mut b), Err(BackendError::Io));
            assert_eq!(b, [0x25; PAGE_BYTES]);
            assert_eq!(s.stats().live, 1);
        }
    }
}
