//! Deterministic storage-failure model. This is not a physical power-cut test.
use crate::filesystem::vfs::{
    block_store::{self, Device, Records},
    domain_store,
    sealed::SealedDevice,
};
use std::{assert, assert_eq, println, vec};
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;
struct State {
    volatile: Vec<u8>,
    stable: Vec<u8>,
    calls: usize,
    fail: Option<usize>,
    after: bool,
}
struct Memory {
    state: Arc<Mutex<State>>,
    position: u64,
}
impl Read for Memory {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let s = self.state.lock().unwrap();
        let start = (self.position as usize).min(s.volatile.len());
        let n = out.len().min(s.volatile.len() - start);
        out[..n].copy_from_slice(&s.volatile[start..start + n]);
        self.position += n as u64;
        Ok(n)
    }
}
impl Write for Memory {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut s = self.state.lock().unwrap();
        s.calls += 1;
        let fail = s.fail == Some(s.calls);
        let start = self.position as usize;
        let n = if fail && !s.after {
            b.len() / 2
        } else {
            b.len()
        };
        let end = start.checked_add(n).ok_or(io::ErrorKind::InvalidInput)?;
        if end > s.volatile.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        s.volatile[start..end].copy_from_slice(&b[..n]);
        self.position += n as u64;
        if fail {
            s.stable = s.volatile.clone();
            return Err(io::Error::other("modeled torn/ack-lost write"));
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Seek for Memory {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        let len = self.state.lock().unwrap().volatile.len() as i128;
        let n = match p {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::Current(n) => i128::from(self.position) + i128::from(n),
            SeekFrom::End(n) => len + i128::from(n),
        };
        self.position = n.try_into().map_err(|_| io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}
impl Device for Memory {
    fn sync(&mut self) -> io::Result<()> {
        let mut s = self.state.lock().unwrap();
        s.calls += 1;
        let fail = s.fail == Some(s.calls);
        if !fail || s.after {
            s.stable = s.volatile.clone();
        }
        if fail {
            Err(io::Error::other("modeled sync/ack-lost sync"))
        } else {
            Ok(())
        }
    }
    fn resize(&mut self, n: u64) -> io::Result<()> {
        self.state.lock().unwrap().volatile.resize(n as usize, 0);
        Ok(())
    }
}
fn memory(bytes: Vec<u8>) -> Arc<Mutex<State>> {
    Arc::new(Mutex::new(State {
        volatile: bytes.clone(),
        stable: bytes,
        calls: 0,
        fail: None,
        after: false,
    }))
}
fn device(state: &Arc<Mutex<State>>) -> SealedDevice<Memory> {
    SealedDevice::new(
        Memory {
            state: state.clone(),
            position: 0,
        },
        Zeroizing::new(vec![27; 32]),
        [1; 16],
        [2; 16],
    )
    .unwrap()
}
#[test]
fn domain_faults_every_write_sync_boundary_keeps_atomic_data_and_receipt() {
    let old = Records::from([((8, 1, 0), b"old-domain-record".to_vec())]);
    let next = Records::from([((8, 1, 0), b"new-domain-record".to_vec())]);
    let state = memory(Vec::new());
    let mut disk = domain_store::Store::format(device(&state), 128, 2).unwrap();
    let p = disk.create("pool", &old, false).unwrap();
    disk.commit(p.id, 1, [1; 16], &old).unwrap();
    drop(disk);
    let stable = state.lock().unwrap().stable.clone();
    let success = memory(stable.clone());
    let mut disk = domain_store::Store::open(device(&success), 2).unwrap();
    success.lock().unwrap().calls = 0;
    disk.commit(p.id, 2, [2; 16], &next).unwrap();
    drop(disk);
    let count = success.lock().unwrap().calls;
    assert!(count >= 4);
    for after in [false, true] {
        for boundary in 1..=count {
            let s = memory(stable.clone());
            let mut d = domain_store::Store::open(device(&s), 2).unwrap();
            {
                let mut m = s.lock().unwrap();
                m.calls = 0;
                m.fail = Some(boundary);
                m.after = after;
            }
            assert!(d.commit(p.id, 2, [2; 16], &next).is_err());
            drop(d);
            {
                let mut m = s.lock().unwrap();
                m.volatile = m.stable.clone();
                m.fail = None;
            }
            let mut reopened = domain_store::Store::open(device(&s), 2).unwrap();
            let info = reopened.info(p.id).unwrap();
            let r = reopened.records(p.id).unwrap();
            assert!(
                info.revision == 2 || info.revision == 3,
                "boundary={boundary} after={after}"
            );
            assert_eq!(
                r,
                if info.revision == 2 {
                    old.clone()
                } else {
                    next.clone()
                }
            );
            if info.revision == 3 {
                assert_eq!(
                    reopened.commit(p.id, 2, [2; 16], &next).unwrap().revision,
                    3
                );
            }
            if reopened.recovery() != block_store::Recovery::Clean {
                reopened.repair().unwrap();
            }
            if info.revision == 2 {
                assert_eq!(
                    reopened.commit(p.id, 2, [2; 16], &next).unwrap().revision,
                    3
                );
            }
        }
    }
    println!(
        "DOMAIN_FAULT_MODEL_OK boundaries={count} cases={}",
        count * 2
    );
}
#[test]
fn domain_faults_capacity_refusal_keeps_both_pool_and_receipt_unpublished() {
    let state = memory(Vec::new());
    let mut disk = domain_store::Store::format(device(&state), 32, 2).unwrap();
    let old = Records::from([((8, 1, 0), b"old".to_vec())]);
    let p = disk.create("pool", &old, false).unwrap();
    let huge: Records = (0..64).map(|i| ((8, 1, i), vec![i as u8; 4096])).collect();
    assert!(std::matches!(
        disk.commit(p.id, 1, [3; 16], &huge),
        Err(domain_store::Error::Storage(block_store::Error::NoSpace))
    ));
    assert_eq!(disk.info(p.id).unwrap().revision, 1);
    assert_eq!(disk.records(p.id).unwrap(), old);
    drop(disk);
    let disk = domain_store::Store::open(device(&state), 2).unwrap();
    assert_eq!(disk.info(p.id).unwrap().revision, 1);
}
