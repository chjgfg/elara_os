//! A canonical catalog of immutable blob references, published by one COW root.
use super::{
    block_store::{Key, Records, BLOCK},
    shared_store::{Error, ViewInfo, ViewKind},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
const MAGIC: &[u8] = b"ELARASH1";
const MAX_VIEWS: usize = 64;
const MAX_CATALOG: usize = 2 * 1024 * 1024;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct View {
    pub id: u64,
    pub name: String,
    pub revision: u64,
    pub kind: ViewKind,
    pub records: Vec<(Key, u64)>,
}
impl View {
    pub fn info(&self) -> ViewInfo {
        ViewInfo {
            id: self.id,
            name: self.name.clone(),
            revision: self.revision,
            kind: self.kind,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Catalog {
    pub next_view: u64,
    pub next_blob: u64,
    pub views: Vec<View>,
}
impl Default for Catalog {
    fn default() -> Self {
        Self {
            next_view: 1,
            next_blob: 1,
            views: Vec::new(),
        }
    }
}
impl Catalog {
    pub fn view(&self, id: u64) -> Result<&View, Error> {
        self.views
            .iter()
            .find(|v| v.id == id)
            .ok_or(Error::NotFound)
    }
    pub fn view_mut(&mut self, id: u64) -> Result<&mut View, Error> {
        self.views
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or(Error::NotFound)
    }
    pub fn add(
        &mut self,
        name: &str,
        kind: ViewKind,
        records: Vec<(Key, u64)>,
    ) -> Result<u64, Error> {
        if self.views.len() == MAX_VIEWS {
            return Err(Error::Bounds);
        }
        if !valid_name(name) {
            return Err(Error::Bounds);
        }
        if self.views.iter().any(|v| v.name == name) {
            return Err(Error::Exists);
        }
        let id = self.next_view;
        self.next_view = id.checked_add(1).ok_or(Error::Bounds)?;
        self.views.push(View {
            id,
            name: name.into(),
            revision: 1,
            kind,
            records,
        });
        Ok(id)
    }
    pub fn used(&self) -> BTreeSet<u64> {
        self.views
            .iter()
            .flat_map(|v| v.records.iter().map(|(_, id)| *id))
            .collect()
    }
    pub fn validate(&self, blobs: &BTreeMap<u64, Vec<u8>>) -> Result<(), Error> {
        if self.views.len() > MAX_VIEWS || self.next_view == 0 || self.next_blob == 0 {
            return Err(Error::Invalid);
        }
        let mut previous = 0;
        let mut names = BTreeSet::new();
        for view in &self.views {
            if view.id <= previous
                || view.id >= self.next_view
                || view.revision == 0
                || !valid_name(&view.name)
                || !names.insert(&view.name)
            {
                return Err(Error::Invalid);
            }
            previous = view.id;
            let mut key = None;
            for (next, blob) in &view.records {
                if key.is_some_and(|k| k >= *next) || !blobs.contains_key(blob) {
                    return Err(Error::Invalid);
                }
                key = Some(*next);
            }
            if let ViewKind::Overlay { base } = view.kind {
                if base == view.id || !matches!(self.view(base)?.kind, ViewKind::Snapshot) {
                    return Err(Error::Invalid);
                }
            }
        }
        if self.used() != blobs.keys().copied().collect()
            || blobs.iter().any(|(id, bytes)| {
                *id == 0 || *id >= self.next_blob || bytes.is_empty() || bytes.len() > BLOCK
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn encode(&self, blobs: &BTreeMap<u64, Vec<u8>>) -> Result<Records, Error> {
        self.validate(blobs)?;
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        if bytes.len() > MAX_CATALOG {
            return Err(Error::Bounds);
        }
        let mut records = Records::from([((0, 0, 0), MAGIC.to_vec())]);
        for (page, bytes) in bytes.chunks(BLOCK).enumerate() {
            records.insert((1, 0, page as u32), bytes.to_vec());
        }
        for (&id, bytes) in blobs {
            records.insert((2, id, 0), bytes.clone());
        }
        Ok(records)
    }
    pub fn decode(records: &Records) -> Result<(Self, BTreeMap<u64, Vec<u8>>), Error> {
        if records.get(&(0, 0, 0)).map(Vec::as_slice) != Some(MAGIC) {
            return Err(Error::Invalid);
        }
        let mut bytes = Vec::new();
        let mut page = 0;
        let mut blobs = BTreeMap::new();
        for (&key, value) in records {
            match key {
                (0, 0, 0) => {}
                (1, 0, next)
                    if next == page
                        && !value.is_empty()
                        && value.len() <= BLOCK
                        && bytes.len() % BLOCK == 0 =>
                {
                    bytes.extend(value);
                    page += 1;
                    if bytes.len() > MAX_CATALOG {
                        return Err(Error::Invalid);
                    }
                }
                (2, id, 0) if id > 0 => {
                    blobs.insert(id, value.clone());
                }
                _ => return Err(Error::Invalid),
            }
        }
        let catalog: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        catalog.validate(&blobs)?;
        // Reject ambiguous duplicate fields/keys and noncanonical wire encodings.
        if serde_json::to_vec(&catalog).map_err(|_| Error::Invalid)? != bytes {
            return Err(Error::Invalid);
        }
        Ok((catalog, blobs))
    }
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}
use std::matches;
