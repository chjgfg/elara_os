//! Wire-driven DHCP fixture, never a host DHCP client.
use super::*;
use crate::network::dhcp::{self, Config, Event, Phase, Progress, Status};
use std::{vec, vec::Vec};
#[path = "ipv4_retirement.rs"]
mod ipv4_retirement;
const MAC: Mac = Mac([2, 0, 0, 0, 0, 1]);
const SERVER_MAC: Mac = Mac([2, 0, 0, 0, 0, 99]);
const SERVER: Ipv4 = Ipv4([10, 0, 0, 99]);
fn option(bytes: &mut Vec<u8>, code: u8, value: &[u8]) {
    bytes.extend_from_slice(&[code, value.len() as u8]);
    bytes.extend_from_slice(value);
}
fn reply(message: u8, xid: u32, address: Ipv4) -> Frame {
    let mut bytes = vec![0; 240];
    bytes[..4].copy_from_slice(&[2, 1, 6, 0]);
    bytes[4..8].copy_from_slice(&xid.to_be_bytes());
    if message != 6 {
        bytes[16..20].copy_from_slice(&address.0);
    }
    bytes[28..34].copy_from_slice(&MAC.0);
    bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
    option(&mut bytes, 53, &[message]);
    option(&mut bytes, 54, &SERVER.0);
    if message != 6 {
        option(&mut bytes, 1, &[255, 255, 255, 0]);
        option(&mut bytes, 3, &SERVER.0);
        option(&mut bytes, 51, &40u32.to_be_bytes());
        option(&mut bytes, 58, &20u32.to_be_bytes());
        option(&mut bytes, 59, &35u32.to_be_bytes());
    }
    bytes.push(255);
    bytes.resize(300, 0);
    let udp = wire::udp_packet(SERVER, dhcp::BROADCAST, 67, 68, &bytes);
    wire::wrap_ethernet(
        wire::ipv4(SERVER, dhcp::BROADCAST, 17, udp.as_bytes()),
        SERVER_MAC,
        Mac::BROADCAST,
    )
}
fn started() -> (Network, InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(InterfaceConfig::ethernet_unconfigured(MAC, 1500).unwrap())
        .unwrap();
    network
        .start_dhcp(interface, Config::bounded(0x01020304), 0)
        .unwrap();
    (network, interface)
}
fn lease(network: &mut Network, interface: InterfaceId) -> dhcp::Lease {
    acquire(network, interface, 0, 0x01020304)
}

fn acquire(network: &mut Network, interface: InterfaceId, start: u64, xid: u32) -> dhcp::Lease {
    let bound_at = probe_candidate(network, interface, start, xid);
    let Progress::Bound(lease) = network.poll_dhcp(interface, bound_at).unwrap() else {
        panic!("applied DHCP Bound required");
    };
    lease
}

fn probe_candidate(network: &mut Network, interface: InterfaceId, start: u64, xid: u32) -> u64 {
    assert!(matches!(
        network.poll_dhcp(interface, start),
        Ok(Progress::Queued {
            phase: Phase::Selecting
        })
    ));
    network.take_transmit(interface, &mut credit()).unwrap();
    for (message, now, event) in [
        (2, start + 1, Event::OfferAccepted),
        (5, start + 2, Event::LeaseAcknowledged),
    ] {
        let frame = reply(message, xid, Ipv4([10, 0, 0, 1]));
        assert_eq!(
            network.ingest(interface, frame.as_bytes(), now, &mut credit()),
            Ok(Receive::Dhcp(event))
        );
        network.poll_dhcp(interface, now).unwrap();
        network.take_transmit(interface, &mut credit()).unwrap();
    }
    assert!(matches!(
        network.poll_dhcp(interface, start + 3),
        Ok(Progress::Waiting {
            phase: Phase::Probing,
            ..
        })
    ));
    start + 1003
}
#[test]
fn candidate_stays_unapplied_until_idle_suspend_then_new_address_uses_same_pool() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let mut storage = [SocketStorage::EMPTY; 2];
            let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut pool =
                Pool::deferred(&network, interface, &mut storage, &mut buffers, 0, 42, 5000)
                    .unwrap();
            let old = lease(&mut network, interface);
            pool.resume(&mut network, 1003).unwrap();
            assert!(matches!(
                network.poll_dhcp(interface, old.renew_at),
                Ok(Progress::Resolving { .. })
            ));
            network.take_transmit(interface, &mut credit()).unwrap();
            let arp = wire::arp_packet(2, SERVER_MAC, SERVER, MAC, old.address);
            network
                .ingest(interface, arp.as_bytes(), old.renew_at + 1, &mut credit())
                .unwrap();
            assert_eq!(
                network.poll_dhcp(interface, old.renew_at + 1),
                Ok(Progress::Queued {
                    phase: Phase::Renewing
                })
            );
            network.take_transmit(interface, &mut credit()).unwrap();
            let Status::Active(state) = network.dhcp_status(interface).unwrap() else {
                panic!("active DHCP");
            };
            let replacement = Ipv4([10, 0, 0, 7]);
            let ack = reply(5, state.transaction_id, replacement);
            let t = old.renew_at + 2;
            assert_eq!(
                network.ingest(interface, ack.as_bytes(), t, &mut credit()),
                Ok(Receive::Dhcp(Event::LeaseAcknowledged))
            );
            assert_eq!(
                network.poll_dhcp(interface, t),
                Ok(Progress::Queued {
                    phase: Phase::Probing
                })
            );
            network.take_transmit(interface, &mut credit()).unwrap();
            network.poll_dhcp(interface, t + 1).unwrap();
            assert_eq!(
                network.poll_dhcp(interface, t + 1001),
                Ok(Progress::ApplyBlocked(Error::TransportInUse))
            );
            assert_eq!(network.config(interface).unwrap().address(), old.address);
            assert_eq!(
                pool.suspend(&mut network),
                Ok(Lifecycle::Suspended { epoch: 1 })
            );
            assert_eq!(
                pool.resume(&mut network, t + 1001),
                Ok(Lifecycle::Attached { epoch: 2 })
            );
            assert_eq!(
                pool.transport.bound_ipv4.0, old.address,
                "resume reads applied configuration, never an offered candidate"
            );
            pool.suspend(&mut network).unwrap();
            let Progress::Bound(applied) = network.poll_dhcp(interface, t + 1002).unwrap() else {
                panic!("suspended original transport unblocks DHCP apply");
            };
            assert_eq!(applied.address, replacement);
            assert_eq!(
                pool.resume(&mut network, t + 1002),
                Ok(Lifecycle::Attached { epoch: 3 })
            );
            assert_eq!(pool.transport.bound_ipv4.0, replacement);
            let mut a = Node {
                network,
                interface,
                pool,
            };
            let mut bs = [SocketStorage::EMPTY; 2];
            let (mut br, mut bt) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut bb = paired_buffers(&mut br, &mut bt);
            let mut b = numbered_node(2, &mut bs, &mut bb);
            let server = b.pool.listen(&b.network, 80).unwrap();
            let client = a.pool.connect(&a.network, 53001, peer()).unwrap();
            let mut now = t + 1002;
            for _ in 0..100 {
                exchange(&mut a, &mut b, now);
                now += 10;
                if a.pool.state(&a.network, client) == Ok(State::Established)
                    && b.pool.state(&b.network, server) == Ok(State::Established)
                {
                    break;
                }
            }
            assert_eq!(a.pool.state(&a.network, client), Ok(State::Established));
            let Accept::Connected(remote) = b.pool.peer(&b.network, server).unwrap() else {
                panic!("native TCP accepted new address");
            };
            assert_eq!(
                remote.address, replacement,
                "new TCP handshake uses current DHCP address on original buffers"
            );
            let payload = b"after-rebind\x00\xfe";
            a.pool.send(&a.network, client, payload).unwrap();
            let mut out = [0; 128];
            let mut read = Read::WouldBlock;
            for _ in 0..100 {
                exchange(&mut a, &mut b, now);
                now += 10;
                read = b.pool.receive(&b.network, server, &mut out).unwrap();
                if matches!(read, Read::Bytes(_)) {
                    break;
                }
            }
            assert_eq!(read, Read::Bytes(payload.len()));
            assert_eq!(&out[..payload.len()], payload);
        })
        .unwrap()
        .join()
        .unwrap();
}
#[test]
fn deferred_pool_retries_first_lease_then_real_tcp_binary_exchange_on_original_buffers() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let mut storage = [SocketStorage::EMPTY; 2];
            let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
            let rx_pointer = rx.as_ptr();
            let tx_pointer = tx.as_ptr();
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut pool =
                Pool::deferred(&network, interface, &mut storage, &mut buffers, 0, 42, 5000)
                    .unwrap();
            assert!(buffers.iter().all(Option::is_none));
            assert_eq!(
                pool.attachment(&network),
                Ok(Attachment::Suspended { epoch: 0 })
            );
            for _ in 0..3 {
                assert_eq!(
                    pool.resume(&mut network, 0),
                    Err(LifecycleError::Transport(Failure::Core(Error::NoRoute))),
                    "first DHCP retry must keep the original deferred resources"
                );
                assert_eq!(pool.stats().free, 2);
            }
            let applied = lease(&mut network, interface);
            assert_eq!(applied.address, Ipv4([10, 0, 0, 1]));
            assert_eq!(
                pool.resume(&mut network, 1003),
                Ok(Lifecycle::Attached { epoch: 1 })
            );
            let mut a = Node {
                network,
                interface,
                pool,
            };
            let mut bs = [SocketStorage::EMPTY; 2];
            let (mut br, mut bt) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut bb = paired_buffers(&mut br, &mut bt);
            let mut b = numbered_node(2, &mut bs, &mut bb);
            let server = b.pool.listen(&b.network, 80).unwrap();
            let client = a.pool.connect(&a.network, 53000, peer()).unwrap();
            let mut now = 1003;
            for _ in 0..100 {
                exchange(&mut a, &mut b, now);
                now += 10;
                if a.pool.state(&a.network, client) == Ok(State::Established)
                    && b.pool.state(&b.network, server) == Ok(State::Established)
                {
                    break;
                }
            }
            assert_eq!(a.pool.state(&a.network, client), Ok(State::Established));
            let payload = b"original-buffer\x00\xff\x01";
            assert_eq!(a.pool.send(&a.network, client, payload), Ok(payload.len()));
            let mut out = [0; 128];
            let mut read = Read::WouldBlock;
            for _ in 0..100 {
                exchange(&mut a, &mut b, now);
                now += 10;
                read = b.pool.receive(&b.network, server, &mut out).unwrap();
                if matches!(read, Read::Bytes(_)) {
                    break;
                }
            }
            assert_eq!(read, Read::Bytes(payload.len()));
            assert_eq!(&out[..payload.len()], payload);
            let response = b"back-to-original-RX\x00\xfe";
            b.pool.send(&b.network, server, response).unwrap();
            for _ in 0..100 {
                exchange(&mut a, &mut b, now);
                now += 10;
                read = a.pool.receive(&a.network, client, &mut out).unwrap();
                if matches!(read, Read::Bytes(_)) {
                    break;
                }
            }
            assert_eq!(read, Read::Bytes(response.len()));
            assert_eq!(&out[..response.len()], response);
            a.pool
                .release(&mut a.network, client, Remove::AbortUnconfirmed)
                .unwrap();
            assert!(matches!(
                a.pool.suspend(&mut a.network),
                Ok(Lifecycle::Suspended { epoch: 1 })
            ));
            assert_eq!(
                a.pool.resume(&mut a.network, now),
                Ok(Lifecycle::Attached { epoch: 2 })
            );
            drop(a);
            assert_eq!(rx.as_ptr(), rx_pointer);
            assert_eq!(tx.as_ptr(), tx_pointer);
            assert!(
                rx.iter().any(|buffer| buffer
                    .windows(response.len())
                    .any(|bytes| bytes == response)),
                "actual traffic wrote original caller RX storage"
            );
            assert!(
                tx.iter()
                    .any(|buffer| buffer.windows(payload.len()).any(|bytes| bytes == payload)),
                "actual traffic read original caller TX storage"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}
#[test]
fn expired_or_forced_lost_lease_stays_suspended_instead_of_silently_resuming() {
    std::thread::Builder::new().stack_size(8*1024*1024).spawn(|| {
        let (mut network,interface)=started(); let mut storage=[SocketStorage::EMPTY];
        let (mut rx,mut tx)=([[0;128]],[[0;128]]); let mut buffers=paired_buffers(&mut rx,&mut tx);
        let mut pool=Pool::deferred(&network,interface,&mut storage,&mut buffers,0,42,5000).unwrap();
        let applied=lease(&mut network,interface);
        assert_eq!(pool.resume(&mut network,applied.expires_at),Err(LifecycleError::ConfigurationLost),"expired lease cannot silently become a usable TCP binding");
        assert_eq!(pool.attachment(&network),Ok(Attachment::Suspended{epoch:0}));
        assert_eq!(network.config(interface).unwrap().address(),applied.address);
        pool.resume(&mut network,1003).unwrap(); pool.suspend(&mut network).unwrap();
        network.expire_fragments(applied.expires_at).unwrap();
        assert!(matches!(network.dhcp_status(interface),Ok(Status::Active(state)) if state.last_loss.is_some()));
        assert_eq!(pool.resume(&mut network,applied.expires_at),Err(LifecycleError::ConfigurationLost));
        assert_eq!(pool.attachment(&network),Ok(Attachment::Suspended{epoch:1}));
    }).unwrap().join().unwrap();
}
#[test]
fn attached_resume_also_validates_expiry_without_mutating_lease_or_clock() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let mut storage = [SocketStorage::EMPTY];
            let (mut rx, mut tx) = ([[0; 128]], [[0; 128]]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut pool =
                Pool::deferred(&network, interface, &mut storage, &mut buffers, 0, 42, 5000)
                    .unwrap();
            let applied = lease(&mut network, interface);
            pool.resume(&mut network, 1003).unwrap();
            let before = network.dhcp_status(interface).unwrap();
            assert_eq!(
                pool.resume(&mut network, applied.expires_at),
                Err(LifecycleError::ConfigurationLost),
                "already attached is not proof that its IPv4 lease remains usable"
            );
            assert_eq!(network.dhcp_status(interface).unwrap(), before);
            assert_eq!(
                pool.attachment(&network),
                Ok(Attachment::Attached { epoch: 1 })
            );
            assert_eq!(
                pool.resume(&mut network, 1003),
                Ok(Lifecycle::Attached { epoch: 1 })
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn suspended_pool_cannot_resume_after_same_address_is_reacquired() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let applied = lease(&mut network, interface);
            let mut storage = [SocketStorage::EMPTY];
            let (mut rx, mut tx) = ([[0; 128]], [[0; 128]]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut pool = Pool::open(
                &mut network,
                interface,
                &mut storage,
                &mut buffers,
                1003,
                42,
                5000,
            )
            .unwrap();
            assert_eq!(
                pool.suspend(&mut network),
                Ok(Lifecycle::Suspended { epoch: 1 })
            );
            let before = pool.stats();
            network.stop_dhcp(interface, 1004).unwrap();
            assert_eq!(network.dhcp_status(interface), Ok(Status::Disabled));
            let xid = 0x05060708;
            network
                .start_dhcp(interface, Config::bounded(xid), 1005)
                .unwrap();
            let reapplied = acquire(&mut network, interface, 1005, xid);
            assert_eq!(reapplied.address, applied.address);
            assert_eq!(reapplied.prefix, applied.prefix);
            assert!(
                matches!(network.dhcp_status(interface), Ok(Status::Active(state))
                if state.phase == Phase::Bound && state.last_loss.is_none())
            );

            let now = 2008;
            assert_eq!(
                pool.resume(&mut network, now),
                Err(LifecycleError::ConfigurationLost),
                "same address cannot hide a forced DHCP loss from a suspended TCP pool"
            );
            assert_eq!(
                pool.attachment(&network),
                Ok(Attachment::Suspended { epoch: 1 })
            );
            assert_eq!(pool.stats(), before);

            // A new pool gets its own epoch. When it closes, the old pool must
            // still fail the epoch check even though both are now inactive.
            let mut replacement_storage = [SocketStorage::EMPTY];
            let (mut replacement_rx, mut replacement_tx) = ([[0; 128]], [[0; 128]]);
            let mut replacement_buffers = paired_buffers(&mut replacement_rx, &mut replacement_tx);
            let mut replacement = Pool::open(
                &mut network,
                interface,
                &mut replacement_storage,
                &mut replacement_buffers,
                now,
                43,
                5000,
            )
            .unwrap();
            assert_eq!(
                replacement.resume(&mut network, now),
                Ok(Lifecycle::Attached { epoch: 2 })
            );
            assert_eq!(replacement.shutdown(&mut network), Ok(Retirement::Closed));
            assert_eq!(
                pool.resume(&mut network, now),
                Err(Error::StaleTransport.into())
            );
            assert_eq!(pool.shutdown(&mut network), Ok(Retirement::AlreadyRemoved));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn attached_pool_reports_loss_after_stop_restart_and_cannot_unblock_candidate_by_suspending() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let applied = lease(&mut network, interface);
            let mut storage = [SocketStorage::EMPTY];
            let (mut rx, mut tx) = ([[0; 128]], [[0; 128]]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut pool = Pool::open(
                &mut network,
                interface,
                &mut storage,
                &mut buffers,
                1003,
                42,
                5000,
            )
            .unwrap();
            network.stop_dhcp(interface, 1004).unwrap();
            let xid = 0x05060708;
            network
                .start_dhcp(interface, Config::bounded(xid), 1005)
                .unwrap();
            let now = probe_candidate(&mut network, interface, 1005, xid);
            assert_eq!(
                network.poll_dhcp(interface, now),
                Ok(Progress::ApplyBlocked(Error::TransportInUse))
            );
            assert!(
                matches!(network.dhcp_status(interface), Ok(Status::Active(state))
                if state.candidate.is_some_and(|candidate| candidate.address == applied.address)
                    && state.last_loss.is_none())
            );
            let before = pool.stats();
            assert_eq!(
                pool.suspend(&mut network),
                Err(LifecycleError::ConfigurationLost),
                "an active TCP pool cannot mask forced DHCP loss as a missing lease"
            );
            assert_eq!(
                pool.resume(&mut network, now),
                Err(LifecycleError::ConfigurationLost)
            );
            assert_eq!(pool.stats(), before);
            assert_eq!(
                pool.attachment(&network),
                Ok(Attachment::Attached { epoch: 1 })
            );
            assert_eq!(pool.shutdown(&mut network), Ok(Retirement::Closed));
            assert!(
                matches!(network.poll_dhcp(interface, now), Ok(Progress::Bound(lease))
                if lease.address == applied.address && lease.prefix == applied.prefix)
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn dhcp_loss_before_first_tcp_epoch_does_not_poison_the_deferred_pool() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let (mut network, interface) = started();
            let mut storage = [SocketStorage::EMPTY];
            let (mut rx, mut tx) = ([[0; 128]], [[0; 128]]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let mut pool =
                Pool::deferred(&network, interface, &mut storage, &mut buffers, 0, 42, 5000)
                    .unwrap();
            network.stop_dhcp(interface, 1).unwrap();
            let xid = 0x05060708;
            network
                .start_dhcp(interface, Config::bounded(xid), 2)
                .unwrap();
            acquire(&mut network, interface, 2, xid);
            assert_eq!(
                pool.resume(&mut network, 1005),
                Ok(Lifecycle::Attached { epoch: 1 }),
                "DHCP loss before first TCP attachment cannot poison deferred storage"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn same_client_reacquisition_preserves_history_and_only_new_tcp_epoch_becomes_usable() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            for attached in [false, true] {
                let (mut network, interface) = started();
                let mut storage = [SocketStorage::EMPTY];
                let (mut rx, mut tx) = ([[0; 128]], [[0; 128]]);
                let mut buffers = paired_buffers(&mut rx, &mut tx);
                let mut pool =
                    Pool::deferred(&network, interface, &mut storage, &mut buffers, 0, 42, 5000)
                        .unwrap();
                let applied = lease(&mut network, interface);
                if attached {
                    pool.resume(&mut network, 1003).unwrap();
                    pool.suspend(&mut network).unwrap();
                }
                network.expire_fragments(applied.expires_at).unwrap();
                let Status::Active(lost) = network.dhcp_status(interface).unwrap() else {
                    panic!("same DHCP client remains enabled");
                };
                assert_eq!(lost.last_loss, Some(dhcp::Loss::Expired));
                let renewed = acquire(
                    &mut network,
                    interface,
                    lost.next_at,
                    lost.transaction_id + 1,
                );
                assert_eq!(renewed.address, applied.address);
                assert!(
                    matches!(network.dhcp_status(interface), Ok(Status::Active(state))
                    if state.phase == Phase::Bound && state.last_loss == lost.last_loss)
                );
                let now = lost.next_at + 1003;
                if !attached {
                    assert_eq!(
                        pool.resume(&mut network, now),
                        Ok(Lifecycle::Attached { epoch: 1 }),
                        "historical DHCP loss cannot revoke a TCP epoch that never existed"
                    );
                    continue;
                }
                let old = pool.transport.lease;
                assert_eq!(
                    pool.resume(&mut network, now),
                    Err(LifecycleError::ConfigurationLost)
                );
                assert_eq!(pool.shutdown(&mut network), Ok(Retirement::AlreadyRemoved));
                let mut replacement_storage = [SocketStorage::EMPTY];
                let (mut replacement_rx, mut replacement_tx) = ([[0; 128]], [[0; 128]]);
                let mut replacement_buffers =
                    paired_buffers(&mut replacement_rx, &mut replacement_tx);
                let mut replacement = Pool::open(
                    &mut network,
                    interface,
                    &mut replacement_storage,
                    &mut replacement_buffers,
                    now,
                    43,
                    5000,
                )
                .unwrap();
                assert_eq!(
                    replacement.resume(&mut network, now),
                    Ok(Lifecycle::Attached { epoch: 2 }),
                    "new TCP epoch is not poisoned by the same DHCP clients historical loss"
                );
                replacement.shutdown(&mut network).unwrap();
                assert_eq!(
                    network.tcp_rebind_config(old, false, now),
                    Err(Error::StaleTransport.into())
                );
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
