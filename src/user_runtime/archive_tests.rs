use super::*;
use crate::user_runtime::archive::BootArchive;
use std::format;
#[derive(Clone)]
struct Disk {
    data: Vec<[u8; 512]>,
    fail: Option<u64>,
}
impl SectorDevice for Disk {
    fn sectors(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_sector(&mut self, at: u64, out: &mut [u8; 512]) -> Result<(), BackendError> {
        if self.fail == Some(at) {
            return Err(BackendError::Io);
        }
        out.copy_from_slice(self.data.get(at as usize).ok_or(BackendError::Io)?);
        Ok(())
    }
    fn write_sector(&mut self, _: u64, _: &[u8; 512]) -> Result<(), BackendError> {
        panic!("read-only archive wrote disk")
    }
    fn flush(&mut self) -> Result<(), BackendError> {
        panic!("read-only archive flushed disk")
    }
}
fn checksum(header: &mut [u8; 512]) {
    header[148..156].fill(32);
    let sum: u64 = header.iter().map(|b| *b as u64).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}
fn disk() -> Disk {
    let mut data = vec![[0; 512]; 8];
    let h = &mut data[1];
    h[..10].copy_from_slice(b"home/input");
    h[100..108].copy_from_slice(b"0000444\0");
    h[124..136].copy_from_slice(b"00000000004\0");
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar\x0000");
    checksum(h);
    data[2][..4].copy_from_slice(b"data");
    Disk { data, fail: None }
}
#[test]
fn boot_archive_bounds_checksum_paths_types_extent_duplicates_and_numeric_terminators_are_checked()
{
    for mode in 0..8 {
        let mut d = disk();
        let h = &mut d.data[1];
        match mode {
            0 => h[148] ^= 1,
            1 => {
                h[..100].fill(0);
                h[..7].copy_from_slice(b"../evil");
            }
            2 => h[156] = b'2',
            3 => h[100..108].copy_from_slice(b"0006444\0"),
            4 => h[124..136].copy_from_slice(b"77777777777\0"),
            5 => h[124..136].copy_from_slice(b"0\x000000000004"),
            6 => h[257] = b'x',
            _ => h[107] = b'8',
        }
        if mode != 0 {
            checksum(h);
        }
        assert!(
            BootArchive::mount(d, 1, 7).is_err(),
            "archive mutation {mode}"
        );
    }
    let mut d = disk();
    d.data[3] = d.data[1];
    d.data[4] = d.data[2];
    assert!(BootArchive::mount(d, 1, 7).is_err());
    let d = disk();
    assert!(BootArchive::mount(d.clone(), u64::MAX, 7).is_err());
    assert!(BootArchive::mount(d, 1, 8).is_err());
}
#[test]
fn boot_archive_authorization_shared_positions_short_io_and_closed_ids_use_one_description() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let mut f = BootArchive::mount(disk(), 1, 7).unwrap();
    assert_eq!(
        f.open(p.pid, "/home/input", OpenOptions(1)),
        Err(Errno::Permission)
    );
    f.bind(p.pid).unwrap();
    assert_eq!(
        f.executable(p.pid, "/home/input", EXEC_BYTES).unwrap_err(),
        Errno::Permission
    );
    assert_eq!(
        f.open(p.pid, "/home/input", OpenOptions(2)),
        Err(Errno::Permission)
    );
    let id = f.open(p.pid, "/home/input", OpenOptions(1)).unwrap();
    f.retain(id).unwrap();
    let mut b = [0; 3];
    assert_eq!(f.read(id, &mut b), IoResult::Complete(3));
    assert_eq!(&b, b"dat");
    f.close(id);
    assert_eq!(f.read(id, &mut b), IoResult::Complete(1));
    assert_eq!(b[0], b'a');
    assert_eq!(f.seek(id, -3, 1), Ok(1));
    f.close(id);
    assert_eq!(f.length(id), Err(Errno::BadHandle));
    assert_eq!(f.open_descriptions(), 0);
    let mut d = disk();
    d.fail = Some(2);
    let mut f = BootArchive::mount(d, 1, 7).unwrap();
    f.bind(p.pid).unwrap();
    let id = f.open(p.pid, "/home/input", OpenOptions(1)).unwrap();
    assert_eq!(
        f.read(id, &mut b),
        IoResult::Failed {
            completed: 0,
            error: Errno::Io
        }
    );
}
fn interpreter_disk(mode: u64) -> Disk {
    let main = super::interpreter_tests::main_image();
    let loader = super::interpreter_tests::interpreter();
    let mut data = vec![[0; 512]];
    for (name, bytes, mode) in [
        ("bin/interpreted", main, 0o111),
        ("lib/ld-elara.so", loader, mode),
    ] {
        let mut h = [0; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        checksum(&mut h);
        data.push(h);
        for chunk in bytes.chunks(512) {
            let mut s = [0; 512];
            s[..chunk.len()].copy_from_slice(chunk);
            data.push(s);
        }
    }
    data.extend([[0; 512]; 2]);
    Disk { data, fail: None }
}
#[test]
fn archive_interpreter_uses_bound_execute_authority_and_the_same_total_limit() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    for mode in [0o111, 0o444] {
        let d = interpreter_disk(mode);
        let sectors = d.sectors() - 1;
        let mut f = BootArchive::mount(d, 1, sectors).unwrap();
        assert!(matches!(
            f.executable_set(p.pid, "/bin/interpreted", EXEC_SET_BYTES),
            Err(Errno::Permission)
        ));
        f.bind(p.pid).unwrap();
        let set = f.executable_set(p.pid, "/bin/interpreted", EXEC_SET_BYTES);
        if mode == 0o444 {
            assert!(
                matches!(set, Err(Errno::Permission)),
                "interpreter execute gate ignored"
            );
        } else {
            let set = set.unwrap();
            assert_eq!(set.bytes(), 32768);
            let child = r.spawn_set(&set, Spawn::default()).unwrap();
            assert_eq!(child.entry, INTERPRETER_BASE + 0x400);
            r.exit(child.pid, Exit::Code(0)).unwrap();
        }
    }
}
#[test]
fn archive_interpreter_budget_rejects_before_reading_its_payload() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let mut d = interpreter_disk(0o111);
    d.fail = Some(35); // second file payload, after two headers and main's 32 sectors
    let sectors = d.sectors() - 1;
    let mut f = BootArchive::mount(d, 1, sectors).unwrap();
    f.bind(p.pid).unwrap();
    assert!(
        matches!(
            f.executable_set(p.pid, "/bin/interpreted", 32767),
            Err(Errno::TooBig)
        ),
        "interpreter bytes bypassed the total budget"
    );
    assert!(matches!(
        f.executable_set(p.pid, "/bin/interpreted", 32768),
        Err(Errno::Io)
    ));
}
