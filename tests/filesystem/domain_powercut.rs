//! Real file IO and a host-controlled VM stop, not an IO-error simulation.
//! The ignored helper is only armed by tools/linux_acceptance.py inside Linux.
use crate::filesystem::vfs::sealed::SealedDevice;
use crate::filesystem::vfs::{block_store::Device, block_store::Records, domain_store};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::{assert, assert_eq, env, fs, println, vec};
use zeroize::Zeroizing;

#[derive(Default)]
struct Control {
    armed: bool,
    calls: usize,
    boundary: usize,
}

struct RealFile {
    file: fs::File,
    control: Arc<Mutex<Control>>,
}

impl RealFile {
    fn completed(&self, kind: &str) {
        let (number, stop) = {
            let mut control = self.control.lock().unwrap();
            if !control.armed {
                return;
            }
            control.calls += 1;
            (control.calls, control.calls == control.boundary)
        };
        println!("VM_IO boundary={number} kind={kind}");
        if stop {
            println!("VM_CUT_READY boundary={number} kind={kind}");
            io::stdout().flush().unwrap();
            loop {
                std::thread::park();
            }
        }
    }
}

impl Read for RealFile {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.file.read(bytes)
    }
}

impl Write for RealFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.file.write(bytes)?;
        self.completed("write");
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for RealFile {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}

impl Device for RealFile {
    fn sync(&mut self) -> io::Result<()> {
        self.file.sync_all()?;
        self.completed("sync");
        Ok(())
    }

    fn resize(&mut self, bytes: u64) -> io::Result<()> {
        self.file.set_len(bytes)
    }
}

fn device(file: fs::File, control: &Arc<Mutex<Control>>) -> SealedDevice<RealFile> {
    SealedDevice::new(
        RealFile {
            file,
            control: control.clone(),
        },
        Zeroizing::new(vec![27; 32]),
        [1; 16],
        [2; 16],
    )
    .unwrap()
}

#[test]
#[ignore = "host-controlled Linux VM power-cut helper"]
fn domain_vm_powercut_helper() {
    let Ok(action) = env::var("ELARA_VM_ACTION") else {
        return;
    };
    assert_eq!(env::consts::OS, "linux");
    let directory = PathBuf::from(env::var("ELARA_VM_DIRECTORY").unwrap());
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-data");
    assert_eq!(directory.parent(), Some(base.as_path()));
    let old = Records::from([((8, 1, 0), b"old-domain-record".to_vec())]);
    let next = Records::from([((8, 1, 0), b"new-domain-record".to_vec())]);
    let control = Arc::new(Mutex::new(Control::default()));
    let arena = directory.join("arena");
    if action == "prepare" {
        fs::create_dir_all(&base).unwrap();
        fs::create_dir(&directory).unwrap();
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&arena)
            .unwrap();
        let mut disk = domain_store::Store::format(device(file, &control), 128, 2).unwrap();
        let pool = disk.create("pool", &old, false).unwrap();
        assert_eq!(pool.id, 1);
        assert_eq!(disk.commit(1, 1, [1; 16], &old).unwrap().revision, 2);
        drop(disk);
        fs::File::open(&directory).unwrap().sync_all().unwrap();
        fs::File::open(&base).unwrap().sync_all().unwrap();
        println!("VM_BASE_DURABLE revision=2");
        return;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&arena)
        .unwrap();
    let mut disk = domain_store::Store::open(device(file, &control), 2).unwrap();
    if action == "write" {
        let boundary: usize = env::var("ELARA_VM_BOUNDARY").unwrap().parse().unwrap();
        {
            let mut value = control.lock().unwrap();
            value.armed = true;
            value.boundary = boundary;
        }
        assert_eq!(disk.commit(1, 2, [2; 16], &next).unwrap().revision, 3);
        assert_eq!(boundary, 0, "requested VM boundary was not reached");
        let calls = control.lock().unwrap().calls;
        assert_eq!(
            calls, 6,
            "host matrix must match the actual write/sync protocol"
        );
        println!("VM_COMMIT_ACK revision=3 boundaries={calls}");
        return;
    }
    assert_eq!(action, "verify");
    let revision = disk.info(1).unwrap().revision;
    assert!(revision == 2 || revision == 3);
    assert_eq!(
        disk.records(1).unwrap(),
        if revision == 2 { old } else { next.clone() }
    );
    if env::var("ELARA_VM_EXPECT_NEW").unwrap() == "1" {
        assert_eq!(
            revision, 3,
            "completed final sync must survive VM power loss"
        );
    }
    println!(
        "VM_RECOVERED revision={revision} recovery={:?}",
        disk.recovery()
    );
    if revision == 2 {
        if disk.recovery() != crate::filesystem::vfs::block_store::Recovery::Clean {
            disk.repair().unwrap();
        }
        assert_eq!(disk.commit(1, 2, [2; 16], &next).unwrap().revision, 3);
    }
    assert_eq!(disk.commit(1, 2, [2; 16], &next).unwrap().revision, 3);
    assert!(disk
        .commit(
            1,
            2,
            [2; 16],
            &Records::from([((8, 1, 0), b"changed-body".to_vec())])
        )
        .is_err());
    println!("VM_POWER_VERIFY_OK old_or_new=complete receipt=atomic retry_revision=3");
}
