use super::*;
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    MemoryManager<B, F, V, M, C>
{
    pub fn set_placement(&mut self, id: SpaceId, p: Placement) -> Result<(), VmError> {
        self.space(id)?;
        self.pool.topology().validate(p)?;
        let s = self.spaces[id.slot].as_mut().expect("space");
        s.placement = p;
        s.cursor = 0;
        Ok(())
    }
    pub fn placement_cost(&self, id: SpaceId) -> Result<Option<PlacementCost>, VmError> {
        Ok(self.space(id)?.placement_cost)
    }
    pub fn physical_address(&self, id: SpaceId, address: u64) -> Result<u64, VmError> {
        self.space(id)?;
        let at = self
            .mapped(id, address & !(PAGE_SIZE - 1))
            .ok_or(VmError::Missing)?;
        match &self.mappings[at].as_ref().expect("mapping").backing {
            Backing::Resident(p) => Ok(self.pool.address(p)?),
            _ => Err(VmError::Missing),
        }
    }
    /// Shared/cache aliases move together. Pinned/external/kernel owners block
    /// movement. Old frames cannot be released before all shootdown ACKs.
    pub fn migrate(
        &mut self,
        id: SpaceId,
        address: u64,
        node: u8,
    ) -> Result<PlacementCost, VmError> {
        let physical = self.physical_address(id, address)?;
        self.migrate_frame(physical, node)
    }
    fn migrate_frame(&mut self, physical: u64, node: u8) -> Result<PlacementCost, VmError> {
        let page = self
            .mappings
            .iter()
            .flatten()
            .find_map(|m| match &m.backing {
                Backing::Resident(p) if self.pool.address(p) == Ok(physical) => Some(p),
                _ => None,
            })
            .or_else(|| {
                self.cache
                    .iter()
                    .flatten()
                    .find(|c| self.pool.address(&c.page) == Ok(physical))
                    .map(|c| &c.page)
            })
            .ok_or(VmError::Busy)?;
        if self.pool.is_pinned(page)? {
            return Err(VmError::Pinned);
        }
        let count = self
            .mappings
            .iter()
            .flatten()
            .filter(
                |m| matches!(&m.backing,Backing::Resident(p) if self.pool.address(p)==Ok(physical)),
            )
            .count()
            + self
                .cache
                .iter()
                .flatten()
                .filter(|c| self.pool.address(&c.page) == Ok(physical))
                .count();
        if count != self.pool.references(page)? as usize || count >= u16::MAX as usize {
            return Err(VmError::Busy);
        }
        let placed = self.pool.allocate_on(true, Placement::Bind(node), 0)?;
        let new = placed.value;
        let target = self.pool.address(&new)?;
        for m in self.mappings.iter().flatten() {
            if matches!(&m.backing,Backing::Resident(p) if self.pool.address(p)==Ok(physical)) {
                self.backend.remove(m.space, m.address);
            }
        }
        let mut data = [0; PAGE_BYTES];
        self.backend.read(physical, &mut data);
        self.backend.write(target, &data);
        for c in self.cache.iter_mut().flatten() {
            if self.pool.address(&c.page) == Ok(physical) {
                let old = core::mem::replace(
                    &mut c.page,
                    self.pool.retain(&new).expect("preflight references"),
                );
                self.pool.release(old).expect("cache alias");
            }
        }
        for i in 0..M {
            if self.mappings[i].as_ref().is_some_and(
                |m| matches!(&m.backing,Backing::Resident(p) if self.pool.address(p)==Ok(physical)),
            ) {
                let old = core::mem::replace(
                    &mut self.mappings[i].as_mut().expect("mapping").backing,
                    Backing::Resident(self.pool.retain(&new).expect("references")),
                );
                self.install(i);
                if let Backing::Resident(p) = old {
                    self.pool.release(p).expect("migrated owner");
                }
            }
        }
        self.pool.release(new).expect("temporary migration owner");
        Ok(placed.cost)
    }
    pub fn add_memory(&mut self, span: Span, node: u8) -> Result<(), VmError> {
        Ok(self.pool.add_region(span, node)?)
    }
    pub fn begin_offline(&mut self, span: Span) -> Result<OfflineRegion, VmError> {
        Ok(self.pool.begin_offline(span)?)
    }
    pub fn finish_offline(&mut self, r: &OfflineRegion) -> Result<(), VmError> {
        Ok(self.pool.finish_offline(r)?)
    }
    pub fn online(&mut self, r: OfflineRegion) -> Result<(), (PageError, OfflineRegion)> {
        self.pool.online(r)
    }
    /// One committed page per call. Callers retain progress on a pinned/busy
    /// range and can cancel via online rather than losing a half-drained span.
    pub fn drain_one(&mut self, r: &OfflineRegion, target: u8) -> Result<bool, VmError> {
        self.pool.validate_offline(r)?;
        let physical = self
            .mappings
            .iter()
            .flatten()
            .filter_map(|m| match &m.backing {
                Backing::Resident(p) => self.pool.address(p).ok(),
                _ => None,
            })
            .chain(
                self.cache
                    .iter()
                    .flatten()
                    .filter_map(|c| self.pool.address(&c.page).ok()),
            )
            .find(|&a| r.start() <= a && a < r.start() + r.bytes());
        if let Some(p) = physical {
            self.migrate_frame(p, target)?;
            Ok(true)
        } else {
            self.finish_offline(r)?;
            Ok(false)
        }
    }
    /// Populate one aligned anonymous 2-MiB region from a same-pool PageRun.
    /// Metadata and backend capacity are prepared before any allocation/commit.
    pub fn populate_huge(&mut self, id: SpaceId, start: u64) -> Result<PlacementCost, VmError> {
        const PAGES: usize = 512;
        let r = self.region(id, start)?;
        let end = start
            .checked_add(PAGES as u64 * PAGE_SIZE)
            .ok_or(VmError::Invalid)?;
        if !start.is_multiple_of(PAGES as u64 * PAGE_SIZE)
            || r.end < end
            || r.source != Source::Anonymous
        {
            return Err(VmError::Invalid);
        }
        if self
            .mappings
            .iter()
            .flatten()
            .any(|m| m.space == id && start <= m.address && m.address < end)
        {
            return Err(VmError::Overlap);
        }
        if self.mappings.iter().filter(|m| m.is_none()).count() < PAGES {
            return Err(VmError::MetadataFull);
        }
        self.backend.prepare_huge(id, start)?;
        let s = self.space(id)?;
        let next = s.cursor.checked_add(1).ok_or(VmError::MetadataFull)?;
        let run =
            self.pool
                .allocate_run_on(PAGES, PAGES, s.limit.protected, s.placement, s.cursor)?;
        let physical = self.pool.run_address(&run.value)?;
        let zero = [0; PAGE_BYTES];
        for (i, page) in self
            .pool
            .split_run(run.value)
            .map_err(|(e, _)| VmError::Physical(e))?
            .enumerate()
        {
            self.backend.write(self.pool.address(&page)?, &zero);
            let at = self
                .mappings
                .iter()
                .position(Option::is_none)
                .expect("preflight metadata");
            self.mappings[at] = Some(Mapping {
                space: id,
                address: start + i as u64 * PAGE_SIZE,
                backing: Backing::Resident(page),
                cow: false,
                locked: None,
            });
        }
        self.backend
            .install_huge(id, start, physical, r.permissions);
        let s = self.spaces[id.slot].as_mut().expect("space");
        s.cursor = next;
        s.placement_cost = Some(run.cost);
        Ok(run.cost)
    }
    /// Split a VMA without changing commitment or mapped bytes. Source offsets
    /// advance with the split; splitting metadata does not split ownership.
    pub fn split_region(&mut self, id: SpaceId, address: u64) -> Result<(), VmError> {
        let r = self.region(id, address)?;
        if address == r.start || !address.is_multiple_of(PAGE_SIZE) {
            return Err(VmError::Invalid);
        }
        let free = self
            .regions
            .iter()
            .position(Option::is_none)
            .ok_or(VmError::MetadataFull)?;
        let old = self
            .regions
            .iter()
            .position(|v| v.is_some_and(|v| v.space == id && v.start == r.start))
            .expect("region");
        let mut right = r;
        right.start = address;
        if let Source::Object { first, .. } = &mut right.source {
            *first += (address - r.start) / PAGE_SIZE;
        }
        self.regions[free] = Some(right);
        self.regions[old].as_mut().expect("region").end = address;
        Ok(())
    }
    pub fn swap_one(&mut self) -> Reclaim {
        for i in 0..M {
            let Some(m) = &self.mappings[i] else { continue };
            let Backing::Resident(p) = &m.backing else {
                continue;
            };
            if self.pool.references(p) != Ok(1) || self.pool.is_pinned(p) != Ok(false) {
                continue;
            }
            let space = m.space;
            let address = m.address;
            let physical = self.pool.address(p).expect("page");
            self.backend.remove(space, address);
            let mut data = [0; PAGE_BYTES];
            self.backend.read(physical, &mut data);
            let stored = match self.backend.swap_out(&data) {
                Ok(stored) => stored,
                Err(super::super::SwapFailure {
                    error: BackendError::Unsupported,
                    io,
                }) if io == super::super::SwapIo::default() => {
                    self.install(i);
                    return self.reclaim_blocked();
                }
                Err(e) => {
                    self.install(i);
                    return Reclaim::SwapFailed(e);
                }
            };
            let old = core::mem::replace(
                &mut self.mappings[i].as_mut().expect("mapping").backing,
                Backing::Swapped(stored.page),
            );
            if let Backing::Resident(p) = old {
                self.pool.release(p).expect("durable swapped owner");
            }
            self.mappings[i].as_mut().expect("mapping").cow = false;
            return Reclaim::Swapped {
                written_bytes: stored.io.written_bytes,
                flushes: stored.io.flushes,
            };
        }
        self.reclaim_blocked()
    }
    fn reclaim_blocked(&self) -> Reclaim {
        let mut pinned = 0;
        let mut shared = 0;
        let mut incompressible = 0;
        for m in self.mappings.iter().flatten() {
            if let Backing::Resident(p) = &m.backing {
                if self.pool.is_pinned(p) == Ok(true) {
                    pinned += 1;
                } else if self.pool.references(p) != Ok(1) {
                    shared += 1;
                } else {
                    incompressible += 1;
                }
            }
        }
        Reclaim::Blocked {
            pinned,
            shared,
            incompressible,
            store_full: self.compressed.iter().all(Option::is_some),
        }
    }
}
