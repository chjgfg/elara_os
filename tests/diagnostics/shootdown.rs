use super::{PublishError, ShootdownMailbox};
use core::matches;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

// This substitutes only CR3 reload and CPU identification. Publication,
// release/acquire ordering and exact ACK matching are the production methods.
fn respond(mailbox: &ShootdownMailbox, cpu: usize, flushed: &[AtomicU64; 2]) {
    let (epoch, root) = mailbox.request();
    flushed[cpu].store(root, Ordering::Release);
    mailbox.acknowledge(cpu, epoch);
}

#[test]
fn unacknowledged_publication_cannot_be_overwritten() {
    let mailbox = ShootdownMailbox::new();
    let first = mailbox.publish(0x1000).unwrap();
    mailbox.acknowledge(0, first.epoch);
    assert!(!first.acknowledged(1));
    let competing = mailbox.publish(0x2000);
    assert!(
        matches!(competing, Err(PublishError::Busy)),
        "unacknowledged root/epoch was overwritten by a competing publisher"
    );
    assert_eq!(mailbox.request(), (first.epoch, 0x1000));
    // The competing CPU can process the owner's IPI without acquiring the
    // publication gate, even while retaining its original Runtime lock.
    let flushed = [const { AtomicU64::new(0) }; 2];
    respond(&mailbox, 1, &flushed);
    assert!(first.acknowledged(0));
    assert!(first.acknowledged(1));
    assert_eq!(flushed[1].load(Ordering::Acquire), 0x1000);
    let old_epoch = first.epoch;
    drop(first);
    let second = mailbox.publish(0x2000).unwrap();
    assert_eq!(second.epoch, old_epoch + 1);
    assert_eq!(mailbox.request(), (second.epoch, 0x2000));
}

#[test]
fn stale_acknowledgement_never_completes_a_new_publication() {
    let mailbox = ShootdownMailbox::new();
    let old = mailbox.publish(0x1000).unwrap();
    let old_epoch = old.epoch;
    mailbox.acknowledge(0, old_epoch);
    mailbox.acknowledge(1, old_epoch);
    assert!(old.acknowledged(1));
    drop(old);
    let new = mailbox.publish(0x2000).unwrap();
    assert!(!new.acknowledged(0));
    assert!(!new.acknowledged(1));
    mailbox.acknowledge(1, old_epoch);
    assert!(!new.acknowledged(1));
    mailbox.acknowledge(1, new.epoch);
    assert!(new.acknowledged(1));
}

#[test]
fn epoch_exhaustion_is_typed_and_never_wraps_or_replaces_root() {
    let mailbox = ShootdownMailbox::new();
    mailbox.epoch.store(u64::MAX, Ordering::Relaxed);
    mailbox.root.store(0x1000, Ordering::Relaxed);
    assert!(matches!(
        mailbox.publish(0x2000),
        Err(PublishError::Exhausted)
    ));
    assert_eq!(mailbox.request(), (u64::MAX, 0x1000));
    assert!(!mailbox.publishing.load(Ordering::Acquire));
}

#[test]
fn two_cpu_publishers_serve_each_others_ipis_while_contending() {
    let mailbox = Arc::new(ShootdownMailbox::new());
    let flushed = Arc::new([const { AtomicU64::new(0) }; 2]);
    let done = Arc::new([const { AtomicU64::new(0) }; 2]);
    let barrier = Arc::new(Barrier::new(2));
    let mut workers = Vec::new();
    for cpu in 0..2 {
        let mailbox = Arc::clone(&mailbox);
        let flushed = Arc::clone(&flushed);
        let done = Arc::clone(&done);
        let barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            barrier.wait();
            for turn in 0..100 {
                let root = 0x1000 * (1 + cpu as u64) + 0x10000 * turn;
                let mut publication = None;
                for _ in 0..1_000_000 {
                    match mailbox.publish(root) {
                        Ok(published) => {
                            publication = Some(published);
                            break;
                        }
                        Err(PublishError::Busy) => respond(&mailbox, cpu, &flushed),
                        Err(PublishError::Exhausted) => panic!("unexpected epoch exhaustion"),
                    }
                    thread::yield_now();
                }
                let publication = publication.expect("publisher made no bounded progress");
                respond(&mailbox, cpu, &flushed);
                for _ in 0..1_000_000 {
                    if publication.acknowledged(1 - cpu) {
                        break;
                    }
                    thread::yield_now();
                }
                assert!(publication.acknowledged(cpu));
                assert!(publication.acknowledged(1 - cpu));
                assert_eq!(flushed[1 - cpu].load(Ordering::Acquire), root);
                drop(publication);
                // A finished CPU continues serving its peer's outstanding IPI.
                done[cpu].store(turn + 1, Ordering::Release);
                for _ in 0..1_000_000 {
                    if done[1 - cpu].load(Ordering::Acquire) >= turn + 1 {
                        break;
                    }
                    respond(&mailbox, cpu, &flushed);
                    thread::yield_now();
                }
                assert!(done[1 - cpu].load(Ordering::Acquire) >= turn + 1);
            }
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(mailbox.epoch.load(Ordering::Acquire), 200);
}
