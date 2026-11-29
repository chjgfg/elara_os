use super::*;
use crate::{
    filesystem::{DataRoot, FileMode},
    task_runtime::policy::Scheduler,
};
use std::{assert, assert_eq, fs, matches, vec, vec::Vec};
struct Pages(Vec<[u8; PAGE_BYTES]>);
impl Backend for Pages {
    fn create(&mut self, _: SpaceId) -> Result<(), BackendError> {
        Ok(())
    }
    fn destroy(&mut self, _: SpaceId) {}
    fn activate(&mut self, _: Option<SpaceId>) {}
    fn prepare(&mut self, _: SpaceId, _: u64) -> Result<(), BackendError> {
        Ok(())
    }
    fn install(&mut self, _: SpaceId, _: u64, _: u64, _: Permissions) {}
    fn remove(&mut self, _: SpaceId, _: u64) {}
    fn read(&self, p: u64, d: &mut [u8; PAGE_BYTES]) {
        *d = self.0[(p / PAGE_SIZE) as usize];
    }
    fn write(&mut self, p: u64, d: &[u8; PAGE_BYTES]) {
        self.0[(p / PAGE_SIZE) as usize] = *d;
    }
}
fn limit() -> Limit {
    Limit {
        pages: 3,
        priority: 10,
        killable: true,
        protected: false,
    }
}
#[test]
fn capability_file_mapping_roundtrips_real_fs_and_preserves_partial_eof() {
    let path = crate::test_support::marked_root("memory-map-file");
    fs::write(path.join("home/page"), vec![0x33u8; PAGE_BYTES + 7]).unwrap();
    let root = DataRoot::open(&path).unwrap();
    let file = root
        .open_file(
            "/home/page",
            FileMode::new(
                crate::filesystem::FileAccess::ReadWrite,
                crate::filesystem::FileCreation::Existing,
                crate::filesystem::FileBehavior::Preserve,
            )
            .unwrap(),
        )
        .unwrap();
    let mut backend = FileBackend::<_, 4>::new(Pages(vec![[0; PAGE_BYTES]; 16]));
    let window = backend.grant(10, file).unwrap();
    assert_eq!(window.pages, 2);
    let mut m: MemoryManager<_, 16, 16, 16, 4> = MemoryManager::new(super::tests::pool(1), backend);
    let mut s = Scheduler::new();
    let t = s.spawn(10, None, None).unwrap();
    let id = m.create(t, limit()).unwrap();
    let object = m
        .file_object(window.cookie, window.pages, window.writable)
        .unwrap();
    m.map(
        id,
        PAGE_SIZE,
        2,
        Permissions::WRITE,
        Source::Object {
            id: object,
            first: 0,
            mode: MapMode::Shared,
        },
    )
    .unwrap();
    let mut bytes = [0xff; 16];
    m.read(id, 2 * PAGE_SIZE, &mut bytes).unwrap();
    assert_eq!(&bytes[..7], &[0x33; 7]);
    assert_eq!(&bytes[7..], &[0; 9]);
    m.write(id, PAGE_SIZE + 3, b"mapped").unwrap();
    m.write(id, 2 * PAGE_SIZE + 5, b"XYpadding").unwrap();
    assert_eq!(m.sync(object), Ok(2));
    let raw = fs::read(path.join("home/page")).unwrap();
    assert_eq!(raw.len(), PAGE_BYTES + 7);
    assert_eq!(&raw[3..9], b"mapped");
    assert_eq!(&raw[PAGE_BYTES + 5..], b"XY");
    m.unmap(id, PAGE_SIZE).unwrap();
    m.close_object(object).unwrap();
    assert_eq!(m.stats().physical.resident, 0);
}
#[test]
fn descriptor_alias_is_refused_before_a_second_cache_can_be_created() {
    let path = crate::test_support::marked_root("memory-map-alias");
    fs::write(path.join("home/page"), [1; PAGE_BYTES]).unwrap();
    let root = DataRoot::open(&path).unwrap();
    let file = root.open_file("/home/page", FileMode::READ).unwrap();
    let mut b = FileBackend::<_, 4>::new(Pages(vec![[0; PAGE_BYTES]; 16]));
    b.grant(1, file.clone()).unwrap();
    assert!(matches!(
        b.grant(2, file),
        Err(FileGrantError::Duplicate) | Err(FileGrantError::IdentityUnconfirmed)
    ));
}
#[test]
fn external_truncate_is_explicit_failure_and_does_not_publish_a_page() {
    let path = crate::test_support::marked_root("memory-map-truncate");
    fs::write(path.join("home/page"), [1; PAGE_BYTES]).unwrap();
    let root = DataRoot::open(&path).unwrap();
    let file = root.open_file("/home/page", FileMode::READ).unwrap();
    let mut b = FileBackend::<_, 4>::new(Pages(vec![[0; PAGE_BYTES]; 16]));
    b.grant(1, file).unwrap();
    fs::write(path.join("home/page"), [1]).unwrap();
    assert_eq!(b.load(1, 0, &mut [0; PAGE_BYTES]), Err(BackendError::Io));
}
#[test]
fn authorized_swap_window_flushes_real_bytes_and_never_writes_sentinels() {
    let path = crate::test_support::marked_root("memory-file-swap");
    fs::write(path.join("home/swap"), vec![0x5a; 32 * 512]).unwrap();
    let root = DataRoot::open(&path).unwrap();
    let mode = FileMode::new(
        crate::filesystem::FileAccess::ReadWrite,
        crate::filesystem::FileCreation::Existing,
        crate::filesystem::FileBehavior::Preserve,
    )
    .unwrap();
    let file = root.open_file("/home/swap", mode).unwrap();
    let device = FileSwap::grant(file, 4, 18).unwrap();
    let mut swap = SwapStore::<_, 2>::new(device, 0).unwrap();
    let page = core::array::from_fn(|i| (i % 251) as u8);
    let stored = swap.store(&page).unwrap();
    assert_eq!(
        stored.io,
        SwapIo {
            read_bytes: 0,
            written_bytes: 5120,
            flushes: 3
        }
    );
    let disk = fs::read(path.join("home/swap")).unwrap();
    assert_eq!(&disk[..4 * 512], &vec![0x5a; 4 * 512]);
    assert_eq!(&disk[22 * 512..], &vec![0x5a; 10 * 512]);
    assert_eq!(&disk[5 * 512..13 * 512], &page);
    let mut restored = [0; PAGE_BYTES];
    swap.load(&stored.page, &mut restored).unwrap();
    assert_eq!(restored, page);
    swap.release(stored.page).unwrap();
    assert_eq!(swap.stats().live, 0);
}
#[test]
fn swap_readonly_overflow_and_external_resize_fail_before_io() {
    let path = crate::test_support::marked_root("memory-file-swap-grants");
    fs::write(path.join("home/swap"), [0x64; 18 * 512]).unwrap();
    let root = DataRoot::open(&path).unwrap();
    let file = root.open_file("/home/swap", FileMode::READ).unwrap();
    assert!(matches!(
        FileSwap::grant(file, 0, 18),
        Err(FileGrantError::Invalid)
    ));
    let mode = FileMode::new(
        crate::filesystem::FileAccess::ReadWrite,
        crate::filesystem::FileCreation::Existing,
        crate::filesystem::FileBehavior::Preserve,
    )
    .unwrap();
    let file = root.open_file("/home/swap", mode).unwrap();
    assert!(matches!(
        FileSwap::grant(file.clone(), u64::MAX, 1),
        Err(FileGrantError::Invalid)
    ));
    let mut device = FileSwap::grant(file, 0, 18).unwrap();
    let mut data = [0x55; 512];
    assert_eq!(device.read_sector(18, &mut data), Err(BackendError::Io));
    assert_eq!(data, [0x55; 512]);
    fs::write(path.join("home/swap"), [7; 512]).unwrap();
    assert_eq!(device.read_sector(0, &mut data), Err(BackendError::Io));
    assert_eq!(device.write_sector(0, &[0; 512]), Err(BackendError::Io));
    assert_eq!(fs::read(path.join("home/swap")).unwrap(), vec![7; 512]);
}
