//! Runtime backend copied from the accepted retirement fixture; no host network.
//! Separate trusted Runtime fixture; service descriptions stay private.
use crate::{memory::*, task_runtime::policy::Bandwidth, user_runtime::*};
use std::{collections::BTreeMap, vec, vec::Vec};

pub(super) struct Ram {
    data: Vec<[u8; 4096]>,
    active: Option<SpaceId>,
    maps: BTreeMap<(usize, u64), u64>,
}
impl Backend for Ram {
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        Ok(())
    }
    fn destroy(&mut self, space: SpaceId) {
        self.maps.retain(|(slot, _), _| *slot != space.slot());
    }
    fn activate(&mut self, space: Option<SpaceId>) {
        self.active = space;
    }
    fn is_active(&self, space: SpaceId) -> bool {
        self.active == Some(space)
    }
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        Ok(())
    }
    fn install(&mut self, space: SpaceId, virtual_page: u64, physical: u64, _: Permissions) {
        self.maps.insert((space.slot(), virtual_page), physical);
    }
    fn remove(&mut self, space: SpaceId, virtual_page: u64) {
        self.maps.remove(&(space.slot(), virtual_page));
    }
    fn read(&self, physical: u64, out: &mut [u8; 4096]) {
        out.copy_from_slice(&self.data[physical as usize / 4096]);
    }
    fn write(&mut self, physical: u64, bytes: &[u8; 4096]) {
        self.data[physical as usize / 4096].copy_from_slice(bytes);
    }
}
pub(super) type TestRuntime = Runtime<Ram, 128, 64, 128, 2>;
fn bandwidth(burst: u64) -> Bandwidth {
    Bandwidth {
        bytes: burst,
        period: 1,
        burst,
    }
}
pub(super) fn runtime(burst: u64) -> TestRuntime {
    let pool = PhysicalMemory::new(
        0,
        &[MemoryRegion {
            start: 0,
            bytes: 128 * 4096,
            kind: MemoryKind::Usable,
        }],
        &[],
        0,
    )
    .unwrap();
    Runtime::with_bandwidth(
        MemoryManager::new(
            pool,
            Ram {
                data: vec![[0; 4096]; 128],
                active: None,
                maps: BTreeMap::new(),
            },
        ),
        bandwidth(burst),
    )
    .unwrap()
}
pub(super) fn elf() -> Vec<u8> {
    let mut bytes = vec![0; 8192];
    bytes[..7].copy_from_slice(&[127, 69, 76, 70, 2, 1, 1]);
    for (at, value, size) in [
        (16, 2u64, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, USER_BASE + 4096, 8),
        (32, 64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 1, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, 4096, 8),
        (80, USER_BASE + 4096, 8),
        (96, 16, 8),
        (104, 4096, 8),
        (112, 4096, 8),
    ] {
        bytes[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
    }
    bytes[4096..4112].copy_from_slice(b"ELARA ELF BYTES!");
    bytes
}
pub(super) fn spawn(runtime: &mut TestRuntime, burst: u64) -> Boot {
    runtime
        .spawn(
            &elf(),
            Spawn {
                bandwidth: bandwidth(burst),
                ..Spawn::default()
            },
        )
        .unwrap()
}
