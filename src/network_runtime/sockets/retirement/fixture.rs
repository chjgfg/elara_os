//! Separate trusted Runtime fixture; service descriptions stay private.
use crate::{memory::*, task_runtime::policy::Bandwidth, user_runtime::*};
use core::{assert_eq, panic};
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

/// Only executable bytes and usercopy fixture reads are synthetic. All network
/// ownership, user handles, domain inheritance and close paths use real code.
pub(super) struct Actual<'s, 'p> {
    pub service: &'s mut super::Service<'p>,
    input: Vec<u8>,
    image: Vec<u8>,
    key: ServiceKey,
}
impl<'s, 'p> Actual<'s, 'p> {
    pub(super) fn new(service: &'s mut super::Service<'p>) -> Self {
        Self {
            service,
            input: Vec::new(),
            image: elf(),
            key: ServiceKey::new().unwrap(),
        }
    }
}
impl DeviceIo for Actual<'_, '_> {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self.service)
    }
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(out.len(), self.input.len());
        out.copy_from_slice(&self.input);
        IoResult::Complete(out.len())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("retirement fixture has no host I/O")
    }
}
impl FileServices for Actual<'_, '_> {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn executable(&mut self, _: Pid, path: &str, limit: usize) -> Result<&[u8], Errno> {
        assert_eq!(path, "/bin/prog");
        if limit < self.image.len() {
            return Err(Errno::TooBig);
        }
        Ok(&self.image)
    }
    fn inherit(&mut self, _: Pid, _: Pid) -> Result<(), Errno> {
        Ok(())
    }
}
pub(super) fn invoke(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    number: u64,
    args: [u64; 3],
) -> SysResult {
    r.syscall(Call { number, args }, io)
}
pub(super) fn abi(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    fixture: u64,
    op: u64,
    words: [u64; 8],
) -> SysResult {
    let mut bytes = [0; 64];
    for (at, word) in words.into_iter().enumerate() {
        bytes[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    io.input = bytes.to_vec();
    assert_eq!(
        invoke(r, io, 0, [fixture, STACK_BASE, 64]),
        SysResult::Return(64)
    );
    invoke(r, io, 49, [op, STACK_BASE, 64])
}
pub(super) fn socket(
    r: &mut TestRuntime,
    io: &mut Actual<'_, '_>,
    fixture: u64,
    port: u64,
    flags: u64,
) -> u64 {
    let peer = super::global(18).0;
    let high = u64::from_be_bytes(peer[..8].try_into().unwrap());
    let low = u64::from_be_bytes(peer[8..].try_into().unwrap());
    let opened = abi(r, io, fixture, 0, [6, port, high, low, 3, flags, 80, 0]);
    match opened {
        SysResult::Return(handle) if handle > 0 => handle as u64,
        other => panic!("actual syscall49 open: {other:?}"),
    }
}
