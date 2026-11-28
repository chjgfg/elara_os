//! Independent image pools sharing one authenticated domain's physical blob arena.
//! Pool roots, revisions and retry receipts are published in the same COW commit.
use super::block_store::{self, Device, Key, Records, BLOCK};
use crate::sha256::sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::matches;

const MAGIC: &[u8] = b"ELARADM1";
const MAX_CATALOG: usize = 2 * 1024 * 1024;
pub use super::shared_store::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolInfo {
    pub id: u64,
    pub name: String,
    pub revision: u64,
    pub frozen: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    request: [u8; 16],
    digest: [u8; 32],
    revision: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pool {
    info: PoolInfo,
    records: Vec<(Key, u64)>,
    receipts: Vec<Receipt>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    next_pool: u64,
    next_blob: u64,
    pools: Vec<Pool>,
}
#[derive(Clone, Debug)]
pub struct Stats {
    pub reserved_working_bytes: usize,
    pub storage: block_store::Stats,
    pub pools: Vec<PoolInfo>,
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
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
fn fingerprint(revision: u64, records: &Records) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(&revision.to_le_bytes());
    for ((kind, inode, page), bytes) in records {
        context.update(&[*kind]);
        context.update(&inode.to_le_bytes());
        context.update(&page.to_le_bytes());
        context.update(&(bytes.len() as u64).to_le_bytes());
        context.update(bytes);
    }
    context.finish().as_ref().try_into().expect("SHA256 length")
}
impl Catalog {
    fn encode(&self, blobs: &BTreeMap<u64, Vec<u8>>) -> Result<Records, Error> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        if bytes.len() > MAX_CATALOG {
            return Err(Error::Bounds);
        }
        let mut wire = Records::from([((0, 0, 0), MAGIC.to_vec())]);
        for (i, b) in bytes.chunks(BLOCK).enumerate() {
            wire.insert((1, 0, i as u32), b.to_vec());
        }
        for (&id, b) in blobs {
            wire.insert((2, id, 0), b.clone());
        }
        Ok(wire)
    }
    fn validate(&self, blobs: &BTreeMap<u64, Vec<u8>>) -> Result<(), Error> {
        if self.pools.len() > 64 || self.next_pool == 0 || self.next_blob == 0 {
            return Err(Error::Invalid);
        }
        let mut previous = 0;
        let mut names = BTreeSet::new();
        let mut used = BTreeSet::new();
        for p in &self.pools {
            if p.info.id <= previous
                || p.info.id >= self.next_pool
                || p.info.revision == 0
                || !valid_name(&p.info.name)
                || !names.insert(&p.info.name)
                || p.records.len() > 32768
                || p.receipts.len() > 64
            {
                return Err(Error::Invalid);
            }
            previous = p.info.id;
            let mut key = None;
            for (k, id) in &p.records {
                if key.is_some_and(|old| old >= *k) || !blobs.contains_key(id) {
                    return Err(Error::Invalid);
                }
                key = Some(*k);
                used.insert(*id);
            }
            let mut ids = BTreeSet::new();
            let mut rev = 0;
            for r in &p.receipts {
                if !ids.insert(r.request) || r.revision <= rev || r.revision > p.info.revision {
                    return Err(Error::Invalid);
                }
                rev = r.revision;
            }
        }
        if used != blobs.keys().copied().collect()
            || blobs
                .iter()
                .any(|(id, b)| *id == 0 || *id >= self.next_blob || b.is_empty() || b.len() > BLOCK)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
impl<D: Device> Store<D> {
    pub fn format(device: D, slots: u32, cache: usize) -> Result<Self, Error> {
        let memory = super::working_set::default_budget().reserve(super::working_set::estimate(0,0)?)?;
        let catalog = Catalog {
            next_pool: 1,
            next_blob: 1,
            pools: Vec::new(),
        };
        let blobs = BTreeMap::new();
        let wire = catalog.encode(&blobs)?;
        block_store::Store::<D>::validate_two_roots(&wire, slots, cache)?;
        let mut disk = block_store::Store::format(device, slots, cache)?;
        disk.commit(&wire)?;
        disk.commit(&wire)?;
        Ok(Self {
            memory,
            disk,
            catalog,
            blobs,
        })
    }
    pub fn open(device: D, cache: usize) -> Result<Self, Error> {
        Self::open_with_budget(device, cache, super::working_set::default_budget())
    }
    pub fn open_with_budget(device: D, cache: usize, budget: std::sync::Arc<super::PoolMemoryBudget>) -> Result<Self, Error> {
        let mut disk = block_store::Store::open(device, cache)?;
        let (bytes, entries) = disk.materialized_shape()?;
        let memory = budget.reserve(super::working_set::estimate(bytes, entries)?)?;
        let (catalog, blobs) = decode_portable(&disk.records()?)?;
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
    pub(crate) fn portable_wire(&self) -> Result<Records, Error> {
        if self.recovery() != block_store::Recovery::Clean { return Err(Error::ReadOnly); }
        self.catalog.encode(&self.blobs)
    }
    pub(crate) fn validate_portable(wire: &Records, slots: u32) -> Result<(), Error> {
        let _memory = super::working_set::default_budget().reserve(super::working_set::records_cost(wire)?)?;
        let (catalog, blobs) = decode_portable(wire)?;
        for pool in &catalog.pools {
            let records: Records = pool.records.iter().map(|(k,id)| (*k, blobs[id].clone())).collect();
            let volume = super::Volume::load_block_records(&records, false).map_err(|_| Error::Invalid)?;
            if volume.stats().map_err(|_| Error::Invalid)?.access != super::VolumeAccess::ReadWrite { return Err(Error::Invalid); }
        }
        block_store::Store::<D>::validate_two_roots(wire, slots, 2)?;
        Ok(())
    }
    pub(crate) fn install_portable(&mut self, wire: &Records) -> Result<(), Error> {
        if !self.catalog.pools.is_empty() { return Err(Error::Busy); }
        self.memory.grow(super::working_set::records_cost(wire)?)?;
        let (catalog, blobs) = decode_portable(wire)?;
        self.publish(catalog, blobs)
    }
    pub fn stats(&self) -> Stats {
        Stats {
            reserved_working_bytes: self.memory.bytes(),
            storage: self.disk.stats(),
            pools: self.catalog.pools.iter().map(|p| p.info.clone()).collect(),
            unique_blobs: self.blobs.len(),
            unique_bytes: self.blobs.values().map(|b| b.len() as u64).sum(),
            referenced_bytes: self
                .catalog
                .pools
                .iter()
                .flat_map(|p| &p.records)
                .map(|(_, id)| self.blobs[id].len() as u64)
                .sum(),
        }
    }
    pub fn lookup(&self, name: &str) -> Result<PoolInfo, Error> {
        self.catalog
            .pools
            .iter()
            .find(|p| p.info.name == name)
            .map(|p| p.info.clone())
            .ok_or(Error::NotFound)
    }
    pub fn info(&self, id: u64) -> Result<PoolInfo, Error> {
        self.catalog
            .pools
            .iter()
            .find(|p| p.info.id == id)
            .map(|p| p.info.clone())
            .ok_or(Error::NotFound)
    }
    pub fn records(&self, id: u64) -> Result<Records, Error> {
        self.catalog
            .pools
            .iter()
            .find(|p| p.info.id == id)
            .ok_or(Error::NotFound)?
            .records
            .iter()
            .map(|(k, id)| Ok((*k, self.blobs.get(id).ok_or(Error::Invalid)?.clone())))
            .collect()
    }
    fn publish(
        &mut self,
        catalog: Catalog,
        mut blobs: BTreeMap<u64, Vec<u8>>,
    ) -> Result<(), Error> {
        if self.recovery() != block_store::Recovery::Clean {
            return Err(Error::ReadOnly);
        }
        let used: BTreeSet<_> = catalog
            .pools
            .iter()
            .flat_map(|p| p.records.iter().map(|(_, id)| *id))
            .collect();
        blobs.retain(|id, _| used.contains(id));
        catalog.validate(&blobs)?;
        self.disk.commit(&catalog.encode(&blobs)?)?;
        self.catalog = catalog;
        self.blobs = blobs;
        Ok(())
    }
    fn reserve_candidate(&mut self, records: &Records) -> Result<(), Error> {
        let references = self.catalog.pools.iter().try_fold(0usize, |n,p| n.checked_add(p.records.len())).ok_or(Error::Bounds)?;
        self.memory.grow(super::working_set::candidate_cost(&self.blobs, references, records)?)
    }
    fn intern(
        catalog: &mut Catalog,
        blobs: &mut BTreeMap<u64, Vec<u8>>,
        records: &Records,
    ) -> Result<Vec<(Key, u64)>, Error> {
        if records.len() > 32768 || records.values().any(|b| b.is_empty() || b.len() > BLOCK) {
            return Err(Error::Bounds);
        }
        let mut index: BTreeMap<[u8; 32], Vec<u64>> = BTreeMap::new();
        for (&id, b) in blobs.iter() {
            index.entry(sha256(b)).or_default().push(id);
        }
        let mut refs = Vec::new();
        for (&k, b) in records {
            let hash = sha256(b);
            let id = match index
                .get(&hash)
                .and_then(|ids| ids.iter().copied().find(|id| blobs.get(id) == Some(b)))
            {
                Some(id) => id,
                None => {
                    let id = catalog.next_blob;
                    catalog.next_blob = id.checked_add(1).ok_or(Error::Bounds)?;
                    blobs.insert(id, b.clone());
                    index.entry(hash).or_default().push(id);
                    id
                }
            };
            refs.push((k, id));
        }
        Ok(refs)
    }
    pub fn create(
        &mut self,
        name: &str,
        records: &Records,
        frozen: bool,
    ) -> Result<PoolInfo, Error> {
        if !valid_name(name) || self.catalog.pools.len() >= 64 {
            return Err(Error::Bounds);
        }
        if self.lookup(name).is_ok() {
            return Err(Error::Exists);
        }
        self.reserve_candidate(records)?;
        let mut catalog = self.catalog.clone();
        let mut blobs = self.blobs.clone();
        let refs = Self::intern(&mut catalog, &mut blobs, records)?;
        let info = PoolInfo {
            id: catalog.next_pool,
            name: name.into(),
            revision: 1,
            frozen,
        };
        catalog.next_pool = info.id.checked_add(1).ok_or(Error::Bounds)?;
        catalog.pools.push(Pool {
            info: info.clone(),
            records: refs,
            receipts: Vec::new(),
        });
        self.publish(catalog, blobs)?;
        Ok(info)
    }
    pub fn commit(
        &mut self,
        id: u64,
        expected: u64,
        request: [u8; 16],
        records: &Records,
    ) -> Result<PoolInfo, Error> {
        let p = self
            .catalog
            .pools
            .iter()
            .find(|p| p.info.id == id)
            .ok_or(Error::NotFound)?;
        let digest = fingerprint(expected, records);
        if let Some(r) = p.receipts.iter().find(|r| r.request == request) {
            if r.digest != digest {
                return Err(Error::Invalid);
            }
            return Ok(PoolInfo {
                revision: r.revision,
                ..p.info.clone()
            });
        }
        if p.info.frozen {
            return Err(Error::ReadOnly);
        }
        if p.info.revision != expected {
            return Err(Error::Stale {
                expected,
                actual: p.info.revision,
            });
        }
        self.reserve_candidate(records)?;
        let mut catalog = self.catalog.clone();
        let mut blobs = self.blobs.clone();
        let refs = Self::intern(&mut catalog, &mut blobs, records)?;
        let p = catalog
            .pools
            .iter_mut()
            .find(|p| p.info.id == id)
            .ok_or(Error::NotFound)?;
        p.info.revision = expected.checked_add(1).ok_or(Error::Bounds)?;
        p.records = refs;
        p.receipts.push(Receipt {
            request,
            digest,
            revision: p.info.revision,
        });
        if p.receipts.len() > 64 {
            p.receipts.remove(0);
        }
        let info = p.info.clone();
        self.publish(catalog, blobs)?;
        Ok(info)
    }
    pub fn remove(&mut self, id: u64) -> Result<(), Error> {
        self.info(id)?;
        let mut catalog = self.catalog.clone();
        catalog.pools.retain(|p| p.info.id != id);
        self.publish(catalog, self.blobs.clone())
    }
    pub fn repair(&mut self) -> Result<u64, Error> {
        Ok(self.disk.repair()?)
    }
}

fn decode_portable(records: &Records) -> Result<(Catalog, BTreeMap<u64, Vec<u8>>), Error> {
    if records.get(&(0,0,0)).map(Vec::as_slice) != Some(MAGIC) { return Err(Error::Invalid); }
    let mut bytes = Vec::new();
    let mut blobs = BTreeMap::new();
    for (&key, value) in records {
        match key {
            (0,0,0) => {},
            (1,0,i) if i as usize * BLOCK == bytes.len() && !value.is_empty() && value.len() <= BLOCK => {
                if bytes.len() + value.len() > MAX_CATALOG { return Err(Error::Bounds); }
                bytes.extend(value);
            },
            (2,id,0) if id > 0 => { blobs.insert(id,value.clone()); },
            _ => return Err(Error::Invalid),
        }
    }
    let catalog: Catalog = serde_json::from_slice(&bytes).map_err(|_|Error::Invalid)?;
    catalog.validate(&blobs)?;
    if catalog.encode(&blobs)? != *records { return Err(Error::Invalid); }
    Ok((catalog,blobs))
}
