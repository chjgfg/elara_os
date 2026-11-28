//! Shared persistent views over the existing two-root block allocator.
//! Payload keys are stable across views; snapshots only add reference metadata.
use super::{
    block_store::{self, Device, Key, Records},
    shared_catalog::Catalog,
};
use crate::sha256::sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::{matches, write};
#[derive(Debug)]
pub enum Error {
    WorkingSet { requested: usize, reserved: usize, limit: usize },
    Storage(block_store::Error),
    Invalid,
    Bounds,
    NotFound,
    Exists,
    ReadOnly,
    Busy,
    Stale { expected: u64, actual: u64 },
    Conflict(Vec<Key>),
}
impl From<block_store::Error> for Error {
    fn from(e: block_store::Error) -> Self {
        Self::Storage(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "shared store: {self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ViewKind {
    Branch,
    Snapshot,
    Overlay { base: u64 },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewInfo {
    pub id: u64,
    pub name: String,
    pub revision: u64,
    pub kind: ViewKind,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stats {
    pub reserved_working_bytes: usize,
    pub storage: block_store::Stats,
    pub views: usize,
    pub unique_blobs: usize,
    pub unique_bytes: u64,
    pub referenced_bytes: u64,
}
pub struct Store<D> {
    memory: super::working_set::Reservation,
    disk: block_store::Store<D>,
    catalog: Catalog,
    blobs: BTreeMap<u64, Vec<u8>>,
}
impl<D: Device> Store<D> {
    pub fn format(device: D, slots: u32, cache_pages: usize) -> Result<Self, Error> {
        let memory=super::working_set::default_budget().reserve(super::working_set::estimate(0,0)?)?;
        let catalog = Catalog::default();
        let blobs = BTreeMap::new();
        let records = catalog.encode(&blobs)?;
        block_store::Store::<D>::validate_initial(&records, slots, cache_pages)?;
        let mut disk = block_store::Store::format(device, slots, cache_pages)?;
        disk.commit(&records)?;
        Ok(Self {
            memory,
            disk,
            catalog,
            blobs,
        })
    }
    pub fn validate_named(
        name: &str,
        records: &Records,
        slots: u32,
        cache_pages: usize,
    ) -> Result<(), Error> {
        let _memory=super::working_set::default_budget().reserve(super::working_set::records_cost(records)?)?;
        let (catalog, blobs) = Self::initial(name, records)?;
        block_store::Store::<D>::validate_two_roots(&catalog.encode(&blobs)?, slots, cache_pages)?;
        Ok(())
    }
    fn initial(name: &str, records: &Records) -> Result<(Catalog, BTreeMap<u64, Vec<u8>>), Error> {
        let mut catalog = Catalog::default();
        let mut blobs = BTreeMap::new();
        let refs = Self::intern(&mut catalog, &mut blobs, records)?;
        catalog.add(name, ViewKind::Branch, refs)?;
        Ok((catalog, blobs))
    }
    pub fn format_named(
        device: D,
        slots: u32,
        cache_pages: usize,
        name: &str,
        records: &Records,
    ) -> Result<Self, Error> {
        let memory=super::working_set::default_budget().reserve(super::working_set::records_cost(records)?)?;
        Self::validate_named(name, records, slots, cache_pages)?;
        let (catalog, blobs) = Self::initial(name, records)?;
        let wire = catalog.encode(&blobs)?;
        let mut disk = block_store::Store::format(device, slots, cache_pages)?;
        disk.commit(&wire)?;
        disk.commit(&wire)?;
        Ok(Self {
            memory,
            disk,
            catalog,
            blobs,
        })
    }
    pub fn open(device: D, cache_pages: usize) -> Result<Self, Error> {
        Self::open_with_budget(device,cache_pages,super::working_set::default_budget())
    }
    pub fn open_with_budget(device:D,cache_pages:usize,budget:std::sync::Arc<super::PoolMemoryBudget>)->Result<Self,Error>{
        let mut disk = block_store::Store::open(device, cache_pages)?;
        let (bytes,entries)=disk.materialized_shape()?;
        let memory=budget.reserve(super::working_set::estimate(bytes,entries)?)?;
        let (catalog, blobs) = Catalog::decode(&disk.records()?)?;
        Ok(Self {
            memory,
            disk,
            catalog,
            blobs,
        })
    }
    pub fn recovery(&self) -> block_store::Recovery {
        self.disk.recovery()
    }
    pub fn views(&self) -> Vec<ViewInfo> {
        self.catalog.views.iter().map(|v| v.info()).collect()
    }
    pub fn info(&self, id: u64) -> Result<ViewInfo, Error> {
        Ok(self.catalog.view(id)?.info())
    }
    pub fn lookup(&self, name: &str) -> Result<ViewInfo, Error> {
        self.catalog
            .views
            .iter()
            .find(|v| v.name == name)
            .map(|v| v.info())
            .ok_or(Error::NotFound)
    }
    pub fn records(&self, id: u64) -> Result<Records, Error> {
        self.catalog
            .view(id)?
            .records
            .iter()
            .map(|(key, blob)| Ok((*key, self.blobs.get(blob).ok_or(Error::Invalid)?.clone())))
            .collect()
    }
    pub fn stats(&self) -> Stats {
        Stats {
            reserved_working_bytes:self.memory.bytes(),
            storage: self.disk.stats(),
            views: self.catalog.views.len(),
            unique_blobs: self.blobs.len(),
            unique_bytes: self.blobs.values().map(|v| v.len() as u64).sum(),
            referenced_bytes: self
                .catalog
                .views
                .iter()
                .flat_map(|v| &v.records)
                .map(|(_, id)| self.blobs[id].len() as u64)
                .sum(),
        }
    }
    fn writable(&self) -> Result<(), Error> {
        if self.recovery() != block_store::Recovery::Clean {
            Err(Error::ReadOnly)
        } else {
            Ok(())
        }
    }
    fn reserve_candidate(&mut self, records: &Records) -> Result<(), Error> {
        let references = self.catalog.views.iter().try_fold(0usize, |n,v| n.checked_add(v.records.len())).ok_or(Error::Bounds)?;
        self.memory.grow(super::working_set::candidate_cost(&self.blobs, references, records)?)
    }
    fn reserve_view(&mut self, source: u64) -> Result<(), Error> {
        let extra = self.catalog.view(source)?.records.len();
        let references = self.catalog.views.iter().try_fold(extra, |n,v| n.checked_add(v.records.len())).ok_or(Error::Bounds)?;
        self.memory.grow(super::working_set::candidate_cost(&self.blobs, references, &Records::new())?)
    }
    fn expected(&self, id: u64, revision: u64) -> Result<(), Error> {
        let actual = self.catalog.view(id)?.revision;
        if actual != revision {
            Err(Error::Stale {
                expected: revision,
                actual,
            })
        } else {
            Ok(())
        }
    }
    fn publish(
        &mut self,
        catalog: Catalog,
        mut blobs: BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), Error> {
        self.writable()?;
        let used = catalog.used();
        blobs.retain(|id, _| used.contains(id));
        self.disk.commit(&catalog.encode(&blobs)?)?;
        self.catalog = catalog;
        self.blobs = blobs;
        Ok(())
    }
    fn intern(
        catalog: &mut Catalog,
        blobs: &mut BTreeMap<u64, Vec<u8>>,
        records: &Records,
    ) -> Result<Vec<(Key, u64)>, Error> {
        if records.len() > 32768
            || records
                .values()
                .any(|v| v.is_empty() || v.len() > block_store::BLOCK)
        {
            return Err(Error::Bounds);
        }
        let mut index: BTreeMap<[u8; 32], Vec<u64>> = BTreeMap::new();
        for (&id, bytes) in blobs.iter() {
            index.entry(sha256(bytes)).or_default().push(id);
        }
        let mut refs = Vec::new();
        for (&key, bytes) in records {
            let digest = sha256(bytes);
            let found = index
                .get(&digest)
                .and_then(|ids| ids.iter().copied().find(|id| blobs.get(id) == Some(bytes)));
            let id = match found {
                Some(id) => id,
                None => {
                    let id = catalog.next_blob;
                    catalog.next_blob = id.checked_add(1).ok_or(Error::Bounds)?;
                    blobs.insert(id, bytes.clone());
                    index.entry(digest).or_default().push(id);
                    id
                }
            };
            refs.push((key, id));
        }
        Ok(refs)
    }
    pub fn create(&mut self, name: &str, records: &Records) -> Result<ViewInfo, Error> {
        self.writable()?;
        self.reserve_candidate(records)?;
        let mut catalog = self.catalog.clone();
        let mut blobs = self.blobs.clone();
        let refs = Self::intern(&mut catalog, &mut blobs, records)?;
        let id = catalog.add(name, ViewKind::Branch, refs)?;
        self.publish(catalog, blobs)?;
        self.info(id)
    }
    pub fn commit(&mut self, id: u64, revision: u64, records: &Records) -> Result<ViewInfo, Error> {
        self.writable()?;
        self.expected(id, revision)?;
        if self.catalog.view(id)?.kind == ViewKind::Snapshot {
            return Err(Error::ReadOnly);
        }
        self.reserve_candidate(records)?;
        let mut catalog = self.catalog.clone();
        let mut blobs = self.blobs.clone();
        let refs = Self::intern(&mut catalog, &mut blobs, records)?;
        let view = catalog.view_mut(id)?;
        if refs == view.records {
            return self.info(id);
        }
        view.records = refs;
        view.revision = revision.checked_add(1).ok_or(Error::Bounds)?;
        self.publish(catalog, blobs)?;
        self.info(id)
    }
    pub fn snapshot(&mut self, source: u64, revision: u64, name: &str) -> Result<ViewInfo, Error> {
        self.writable()?;
        self.expected(source, revision)?;
        self.reserve_view(source)?;
        let mut catalog = self.catalog.clone();
        let refs = catalog.view(source)?.records.clone();
        let id = catalog.add(name, ViewKind::Snapshot, refs)?;
        self.publish(catalog, self.blobs.clone())?;
        self.info(id)
    }
    pub fn overlay(&mut self, base: u64, name: &str) -> Result<ViewInfo, Error> {
        self.writable()?;
        if self.catalog.view(base)?.kind != ViewKind::Snapshot {
            return Err(Error::ReadOnly);
        }
        self.reserve_view(base)?;
        let mut catalog = self.catalog.clone();
        let refs = catalog.view(base)?.records.clone();
        let id = catalog.add(name, ViewKind::Overlay { base }, refs)?;
        self.publish(catalog, self.blobs.clone())?;
        self.info(id)
    }
    pub fn merge(
        &mut self,
        overlay: u64,
        revision: u64,
        target: u64,
        target_revision: u64,
    ) -> Result<ViewInfo, Error> {
        let records = self.merged_records(overlay, revision, target, target_revision)?;
        self.commit(target, target_revision, &records)
    }
    pub fn merged_records(
        &self,
        overlay: u64,
        revision: u64,
        target: u64,
        target_revision: u64,
    ) -> Result<Records, Error> {
        self.writable()?;
        self.expected(overlay, revision)?;
        self.expected(target, target_revision)?;
        let source = self.catalog.view(overlay)?;
        let ViewKind::Overlay { base } = source.kind else {
            return Err(Error::Invalid);
        };
        if overlay == target || matches!(self.catalog.view(target)?.kind, ViewKind::Snapshot) {
            return Err(Error::ReadOnly);
        }
        let baseline: BTreeMap<_, _> = self.catalog.view(base)?.records.iter().copied().collect();
        let changes: BTreeMap<_, _> = source.records.iter().copied().collect();
        let mut destination: BTreeMap<_, _> =
            self.catalog.view(target)?.records.iter().copied().collect();
        let keys: BTreeSet<_> = baseline.keys().chain(changes.keys()).copied().collect();
        let mut conflicts = Vec::new();
        for key in keys {
            let old = baseline.get(&key);
            let next = changes.get(&key);
            let current = destination.get(&key);
            if next == old {
                continue;
            }
            if current != old && current != next {
                conflicts.push(key);
                continue;
            }
            match next {
                Some(id) => {
                    destination.insert(key, *id);
                }
                None => {
                    destination.remove(&key);
                }
            }
        }
        if !conflicts.is_empty() {
            return Err(Error::Conflict(conflicts));
        }
        destination
            .into_iter()
            .map(|(key, id)| Ok((key, self.blobs.get(&id).ok_or(Error::Invalid)?.clone())))
            .collect()
    }
    pub fn remove(&mut self, id: u64, revision: u64) -> Result<(), Error> {
        self.writable()?;
        self.expected(id, revision)?;
        if self
            .catalog
            .views
            .iter()
            .any(|v| v.kind == (ViewKind::Overlay { base: id }))
        {
            return Err(Error::Busy);
        }
        let mut catalog = self.catalog.clone();
        catalog.views.retain(|v| v.id != id);
        self.publish(catalog, self.blobs.clone())
    }
    pub fn repair(&mut self) -> Result<u64, Error> {
        Ok(self.disk.repair()?)
    }
}
