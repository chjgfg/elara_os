#![no_std]
#![no_main]
#[path = "../../mod.rs"]
pub mod device;
#[path = "../../../timekeeping/mod.rs"]
pub mod timekeeping;
#[path = "../../../memory/mod.rs"]
pub mod memory;
#[path = "../../../task_runtime/policy/mod.rs"]
pub mod runtime_policy;
pub mod task_runtime {
    pub use crate::runtime_policy as policy;
}
#[allow(dead_code)]
#[path = "../io.rs"]
mod io;
#[allow(dead_code)]
#[path = "../irq.rs"]
mod irq;
#[allow(dead_code)]
#[path = "../../../memory/baremetal/machine.rs"]
mod machine;
#[path = "../../../network/mod.rs"]
pub mod network;
#[path = "../../../user_runtime/mod.rs"]
pub mod user_runtime;
#[path = "../../../network_runtime/mod.rs"]
pub mod network_runtime;
#[allow(dead_code)]
#[path = "../../../memory/baremetal/paging.rs"]
mod paging;
#[allow(dead_code)]
#[path = "../../../memory/baremetal/smp.rs"]
mod smp;
mod runtime_dma;
mod extended {
    pub fn heap_churn() -> u64 {
        panic!("single-BSP network image does not run AP heap commands")
    }
}
#[path = "../net.rs"]
mod nic;
use core::{format_args, matches};
use device::pci::Config;
use network::{
    Budget, Endpoint, InterfaceConfig, InterfaceId, Ipv4, Mac, Network, RecordedTransmit,
    SendOutcome, TransmitStatus, TransmitTracking,
};

fn pass(name: &str) {
    machine::print(format_args!("PASS {name}\n"));
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Missing,
    Timeout,
    Poison,
    Irq,
    IrqMissing,
    IrqTimeout,
    IrqPoison,
    Fragments,
    IrqFragments,
    Errors,
    IrqErrors,
    DeferredErrors,
    IrqDeferredErrors,
    Runtime,
    IrqRuntime,
}
impl Mode {
    fn interrupt(self) -> bool {
        matches!(
            self,
            Self::Irq
                | Self::IrqMissing
                | Self::IrqTimeout
                | Self::IrqPoison
                | Self::IrqFragments
                | Self::IrqErrors
                | Self::IrqDeferredErrors
                | Self::IrqRuntime
        )
    }
    fn missing(self) -> bool {
        matches!(self, Self::Missing | Self::IrqMissing)
    }
    fn fault(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Poison | Self::IrqTimeout | Self::IrqPoison
        )
    }
    fn poison(self) -> bool {
        matches!(self, Self::Poison | Self::IrqPoison)
    }
    fn fragments(self) -> bool {
        matches!(
            self,
            Self::Fragments
                | Self::IrqFragments
                | Self::Errors
                | Self::IrqErrors
                | Self::DeferredErrors
                | Self::IrqDeferredErrors
        )
    }
    fn errors(self) -> bool {
        matches!(
            self,
            Self::Errors | Self::IrqErrors | Self::DeferredErrors | Self::IrqDeferredErrors
        )
    }
    fn deferred(self) -> bool {
        matches!(self, Self::DeferredErrors | Self::IrqDeferredErrors)
    }
}
fn mode(info: u32) -> Mode {
    // Multiboot's boot-owned command line, bounded inside identity-mapped RAM.
    unsafe {
        let info = info as usize;
        if (info as *const u32).read_unaligned() & 4 == 0 {
            return Mode::Normal;
        }
        let at = ((info + 16) as *const u32).read_unaligned() as usize;
        if at == 0 || at > 0x3fffff00 {
            return Mode::Normal;
        }
        for i in 0..255 {
            let b = ((at + i) as *const u8).read();
            if b == 0 {
                break;
            }
            if b == b'=' {
                let mut name = [0; 32];
                let mut len = 0;
                while len < name.len() && i + 1 + len < 256 {
                    let value = ((at + i + 1 + len) as *const u8).read();
                    if value == 0 || value == b' ' {
                        break;
                    }
                    name[len] = value;
                    len += 1;
                }
                return match &name[..len] {
                    b"normal" => Mode::Normal,
                    b"runtime" => Mode::Runtime,
                    b"irq-runtime" => Mode::IrqRuntime,
                    b"missing" => Mode::Missing,
                    b"timeout" => Mode::Timeout,
                    b"poison" => Mode::Poison,
                    b"irq" => Mode::Irq,
                    b"irq-missing" => Mode::IrqMissing,
                    b"irq-timeout" => Mode::IrqTimeout,
                    b"irq-poison" => Mode::IrqPoison,
                    b"fragments" => Mode::Fragments,
                    b"irq-fragments" => Mode::IrqFragments,
                    b"errors" => Mode::Errors,
                    b"irq-errors" => Mode::IrqErrors,
                    b"deferred-errors" => Mode::DeferredErrors,
                    b"irq-deferred-errors" => Mode::IrqDeferredErrors,
                    _ => panic!("invalid network boot mode"),
                };
            }
        }
    }
    Mode::Normal
}
fn trace(index: usize, bytes: &[u8]) {
    machine::print(format_args!("NIC_TX index={index} hex="));
    for b in bytes {
        machine::print(format_args!("{b:02x}"));
    }
    machine::print(format_args!("\n"));
}
fn pump(
    stack: &mut nic::Stack,
    index: usize,
    n: &mut Network,
    id: InterfaceId,
    now: u64,
    budget: &mut Budget,
) {
    for _ in 0..4 {
        match n.transmit_recorded_with(id, budget, now, |bytes| {
            match stack.transmit(index, bytes) {
                Ok(nic::Transmit::Accepted) => {
                    trace(index, bytes);
                    TransmitStatus::Accepted
                }
                Ok(nic::Transmit::Backpressured) => TransmitStatus::Backpressured,
                Err(e) => TransmitStatus::Rejected(e),
            }
        }) {
            Ok(RecordedTransmit::Accepted(_)) => {}
            Ok(RecordedTransmit::Backpressured)
            | Err(network::Error::WouldBlock | network::Error::BudgetExhausted) => break,
            other => panic!("NIC transmit {other:?}"),
        }
    }
    let mut bytes = [0; network::FRAME_BYTES];
    for _ in 0..4 {
        match stack.receive(index, &mut bytes).unwrap() {
            nic::Receive::Empty => break,
            nic::Receive::Frame(len) => {
                let before = budget.remaining();
                let result = n.ingest(id, &bytes[..len], now, budget);
                if budget.remaining().packets == before.packets {
                    assert_eq!(result, Err(network::Error::BudgetExhausted));
                    break;
                }
                stack.consume_receive(index).unwrap();
                result.unwrap();
            }
        }
    }
}
fn endpoint(n: u8, port: u16) -> Endpoint {
    Endpoint {
        address: Ipv4([10, 0, 0, n]),
        port,
    }
}
fn error_exchange(
    stack: &mut nic::Stack,
    a: &mut Network,
    ai: InterfaceId,
    b: &mut Network,
    bi: InterfaceId,
    retry: bool,
) {
    let sa = a.bind_udp(ai, 1100).unwrap();
    let began = io::now();
    let mut sent = false;
    loop {
        assert!(io::now() - began < 5000, "NIC_ERROR_PORT_REQUIRED");
        let now = io::now();
        if !sent {
            sent = matches!(
                a.send_udp(sa, endpoint(2, 9999), b"nic\0closed", now)
                    .unwrap(),
                SendOutcome::Queued { .. }
            );
        }
        let mut budget = Budget::new(65536, 65536, 64);
        pump(stack, 0, a, ai, now, &mut budget);
        pump(stack, 1, b, bi, now, &mut budget);
        match a.receive_icmp_notification(ai) {
            Ok(notification) => {
                let error = notification.error;
                assert_eq!(
                    error.kind,
                    network::IcmpErrorKind::DestinationUnreachable {
                        code: 3,
                        next_hop_mtu: 0
                    },
                    "NIC_ERROR_PORT_KIND"
                );
                assert_eq!(
                    (
                        error.quote.source(),
                        error.quote.destination(),
                        error.quote.protocol()
                    ),
                    (endpoint(1, 0).address, endpoint(2, 0).address, 17)
                );
                assert_eq!(&error.quote.transport_prefix()[..4], &[4, 76, 39, 15]);
                let network::IcmpAssociation::Candidate(packet) = notification.association else {
                    panic!("NIC_ERROR_SENT_CANDIDATE {:?}", notification.association);
                };
                assert_eq!(packet.origin, network::SentOrigin::Udp(sa));
                assert_eq!(packet.interface, ai);
                assert_eq!(packet.quote, error.quote);
                assert!(packet.accepted_at <= now && now < packet.expires_at);
                assert_eq!(a.sent_packet(packet.id, now), Ok(packet));
                break;
            }
            Err(network::Error::WouldBlock) => {}
            other => panic!("NIC_ERROR_PORT {other:?}"),
        }
    }
    pass("virtio_icmp_port_error_original_quote");
    pass("virtio_icmp_sent_candidate_original_udp_generation");
    let data = core::array::from_fn::<_, { network::UDP_BYTES }, _>(|n| n as u8);
    assert!(matches!(
        a.send_udp_fragmented(sa, endpoint(2, 9999), &data, io::now())
            .unwrap(),
        SendOutcome::Queued { .. }
    ));
    let began = io::now();
    let mut original = [0; 28];
    let fragment_sent = loop {
        assert!(io::now() - began < 5000, "NIC_ERROR_FRAGMENT_TRANSMIT");
        let mut budget = Budget::new(65536, 65536, 64);
        match a
            .transmit_recorded_with(ai, &mut budget, io::now(), |bytes| {
                match stack.transmit(0, bytes) {
                    Ok(nic::Transmit::Accepted) => {
                        original.copy_from_slice(&bytes[14..42]);
                        trace(0, bytes);
                        TransmitStatus::Accepted
                    }
                    Ok(nic::Transmit::Backpressured) => TransmitStatus::Backpressured,
                    Err(e) => TransmitStatus::Rejected(e),
                }
            })
            .unwrap()
        {
            RecordedTransmit::Accepted(TransmitTracking::Recorded(packet)) => {
                assert_eq!(packet.origin, network::SentOrigin::Udp(sa));
                assert_eq!(packet.quote.as_bytes(), &original);
                break packet.id;
            }
            RecordedTransmit::Backpressured => {}
            other => panic!("NIC_ERROR_FRAGMENT {other:?}"),
        }
    };
    assert_eq!(a.purge_udp_transmit(sa, |_| true), Ok(1));
    let began = io::now();
    while b.reassembly_stats().accepted_fragments == 0 {
        assert!(io::now() - began < 5000, "NIC_ERROR_FRAGMENT_RECEIVE");
        let mut budget = Budget::new(65536, 65536, 64);
        let now = io::now();
        pump(stack, 0, a, ai, now, &mut budget);
        pump(stack, 1, b, bi, now, &mut budget);
    }
    let now = if retry {
        // Expire both original neighbor leases. The error must own its quote
        // while learning through a new, real two-NIC ARP exchange.
        io::now() + network::REASSEMBLY_MS + 1
    } else {
        // Refresh the original ARP authority before its lease expires. Advance
        // caller-owned logical time; this is not a real 60-second PIT wait.
        let refresh = io::now() + network::REASSEMBLY_MS - 1000;
        // Link-down revokes history. Prove the original records have expired
        // before using that existing ARP-refresh fixture, rather than counting
        // legitimate link revocations as expirations after the fact.
        assert_eq!(
            a.sent_packet(fragment_sent, refresh),
            Err(network::Error::StaleSentPacket),
            "NIC_ERROR_HISTORY_EXPIRES_BEFORE_LINK_REVOKE"
        );
        assert_eq!(a.sent_stats().expired, 2);
        a.set_link(ai, false).unwrap();
        a.set_link(ai, true).unwrap();
        let began = io::now();
        sent = false;
        loop {
            assert!(io::now() - began < 5000, "NIC_ERROR_ARP_REFRESH");
            if !sent {
                sent = matches!(
                    a.send_echo(ai, endpoint(2, 0).address, 77, 88, b"refresh", refresh)
                        .unwrap(),
                    SendOutcome::Queued { .. }
                );
            }
            let mut budget = Budget::new(65536, 65536, 64);
            pump(stack, 0, a, ai, refresh, &mut budget);
            pump(stack, 1, b, bi, refresh, &mut budget);
            match a.receive_echo(ai, &mut [0; 16]) {
                Ok(_) => break,
                Err(network::Error::WouldBlock) => {}
                other => panic!("NIC_ERROR_REFRESH {other:?}"),
            }
        }
        assert_eq!(b.reassembly_stats().expired, 0);
        refresh + 1001
    };
    let report = b.expire_fragments(now).unwrap();
    assert_eq!(report.expired, 1, "NIC_ERROR_TIMEOUT_EXPIRES");
    let ticket = if retry {
        let network::FragmentExpiry::Removed {
            interface,
            reply:
                network::ErrorReply::Deferred {
                    id,
                    retry_at,
                    expires_at,
                },
        } = report.entries[0]
        else {
            panic!("NIC_DEFERRED_TIMEOUT_OWNS_QUOTE {report:?}")
        };
        assert_eq!(interface, bi);
        assert_eq!(retry_at, now + network::ARP_RETRY_MS);
        assert_eq!(expires_at, now + network::ERROR_DEADLINE_MS);
        assert_eq!(b.take_deferred_error(id), Err(network::Error::WouldBlock));
        assert_eq!(b.poll_icmp_errors(now, 0).unwrap().attempted, 0);
        Some(id)
    } else {
        assert_eq!(
            report.entries[0],
            network::FragmentExpiry::Removed {
                interface: bi,
                reply: network::ErrorReply::Queued { bytes: 56 }
            },
            "NIC_ERROR_TIMEOUT_QUEUED"
        );
        None
    };
    let began = io::now();
    loop {
        assert!(io::now() - began < 5000, "NIC_ERROR_TIMEOUT_REQUIRED");
        if retry {
            b.poll_icmp_errors(now, 4).unwrap();
        }
        let mut budget = Budget::new(65536, 65536, 64);
        pump(stack, 0, a, ai, now, &mut budget);
        pump(stack, 1, b, bi, now, &mut budget);
        match a.receive_icmp_notification(ai) {
            Ok(notification) => {
                let error = notification.error;
                assert_eq!(
                    notification.association,
                    network::IcmpAssociation::Unmatched(network::AssociationMiss::NoRetainedPacket)
                );
                assert_eq!(a.sent_stats().expired, 2);
                assert_eq!(
                    a.sent_packet(fragment_sent, now),
                    Err(network::Error::StaleSentPacket)
                );
                assert_eq!(
                    error.kind,
                    network::IcmpErrorKind::TimeExceeded { reassembly: true }
                );
                assert_eq!(
                    error.quote.as_bytes(),
                    &original,
                    "NIC_ERROR_TIMEOUT_ORIGINAL_QUOTE"
                );
                break;
            }
            Err(network::Error::WouldBlock) => {}
            other => panic!("NIC_ERROR_TIMEOUT {other:?}"),
        }
    }
    assert_eq!(
        (a.icmp_stats().notifications, b.icmp_stats().queued),
        (2, 2)
    );
    assert_eq!(
        (b.icmp_stats().failed, b.icmp_stats().deferred),
        (0, u64::from(retry))
    );
    pass("virtio_icmp_reassembly_timeout_original_quote_logical_clock");
    pass("virtio_icmp_expired_sent_history_not_reassociated");
    if let Some(id) = ticket {
        assert_eq!(
            b.take_deferred_error(id),
            Ok(network::DeferredErrorCompletion::Queued { bytes: 56 })
        );
        assert_eq!(b.poll_icmp_errors(now, 4).unwrap().attempted, 0);
        assert_eq!(
            b.deferred_error_status(id),
            Err(network::Error::StaleDeferredError)
        );
        pass("virtio_icmp_deferred_quote_after_real_arp_exactly_once");
    }
}
fn fragment_exchange(
    stack: &mut nic::Stack,
    a: &mut Network,
    ai: InterfaceId,
    b: &mut Network,
    bi: InterfaceId,
) {
    let sa = a.bind_udp(ai, 1100).unwrap();
    let sb = b.bind_udp(bi, 2200).unwrap();
    let data = core::array::from_fn::<_, { network::UDP_BYTES }, _>(|n| n as u8);
    let response = core::array::from_fn::<_, { network::UDP_BYTES }, _>(|n| (n as u8) ^ 0xa5);
    let (mut sent, mut replied, mut done) = (false, false, false);
    let began = io::now();
    while io::now() - began < 10000 {
        let now = io::now();
        if !sent {
            sent = matches!(
                a.send_udp_fragmented(sa, endpoint(2, 2200), &data, now)
                    .expect("NIC_FRAGMENT_SEND"),
                SendOutcome::Queued { .. }
            );
        }
        let mut credit = Budget::new(65536, 65536, 64);
        pump(stack, 0, a, ai, now, &mut credit);
        pump(stack, 1, b, bi, now, &mut credit);
        let mut output = [0; network::UDP_BYTES];
        if !replied {
            match b.receive_udp(sb, &mut output) {
                Ok(info) => {
                    assert_eq!(
                        (info.bytes, output),
                        (data.len(), data),
                        "NIC_FRAGMENT_UDP_REQUEST"
                    );
                    assert!(matches!(
                        b.send_udp_fragmented(sb, info.source, &response, now)
                            .unwrap(),
                        SendOutcome::Queued { .. }
                    ));
                    replied = true;
                }
                Err(network::Error::WouldBlock) => {}
                other => panic!("NIC_FRAGMENT_UDP_RECEIVE {other:?}"),
            }
        }
        match a.receive_udp(sa, &mut output) {
            Ok(info) => {
                assert_eq!(
                    (info.bytes, output),
                    (response.len(), response),
                    "NIC_FRAGMENT_UDP_RESPONSE"
                );
                done = true;
                break;
            }
            Err(network::Error::WouldBlock) => {}
            other => panic!("NIC_FRAGMENT_UDP_RECEIVE {other:?}"),
        }
    }
    assert!(done, "NIC_FRAGMENT_UDP_REQUIRED");
    pass("virtio_fragmented_udp_1472_roundtrip");
    a.send_echo_fragmented(ai, endpoint(2, 0).address, 123, 456, &data, io::now())
        .unwrap();
    let began = io::now();
    done = false;
    while io::now() - began < 10000 {
        let now = io::now();
        let mut credit = Budget::new(65536, 65536, 64);
        pump(stack, 0, a, ai, now, &mut credit);
        pump(stack, 1, b, bi, now, &mut credit);
        let mut output = [0; network::UDP_BYTES];
        match a.receive_echo(ai, &mut output) {
            Ok(info) => {
                assert_eq!(
                    (info.identifier, info.sequence, info.bytes),
                    (123, 456, data.len())
                );
                assert_eq!(output, data, "NIC_FRAGMENT_ICMP_RESPONSE");
                done = true;
                break;
            }
            Err(network::Error::WouldBlock) => {}
            other => panic!("NIC_FRAGMENT_ICMP_RECEIVE {other:?}"),
        }
    }
    assert!(done, "NIC_FRAGMENT_ICMP_REQUIRED");
    for n in [a, b] {
        let stats = n.reassembly_stats();
        assert_eq!((stats.accepted_fragments, stats.completed), (62, 2));
        assert_eq!(
            (
                stats.rejected,
                stats.expired,
                stats.capacity_drops,
                stats.discarded
            ),
            (0, 0, 0, 0)
        );
    }
    pass("virtio_fragmented_icmp_1472_roundtrip");
}
fn reset_observed(
    descriptions: &[(device::pci::Function, device::pci::VirtioCaps); 2],
    completion: device::CompletionMode,
) {
    for (function, caps) in descriptions {
        assert_eq!(
            io::read8(caps.common.address + 20),
            0,
            "NIC_RESET_STATUS_ZERO"
        );
        assert_eq!(io::Pci.read32(function.address, 4).unwrap() & 4, 0);
    }
    if completion == device::CompletionMode::Interrupt {
        for index in 0..2 {
            assert_eq!(
                irq::source_count(index),
                Err(device::Error::NotRunning),
                "NIC_IRQ_SOURCE_MASKED_BEFORE_RECLAIM"
            );
        }
    }
}
fn receive_credit(stack: &mut nic::Stack, b: &mut Network, bi: InterfaceId) {
    let mut frame = [0; 60];
    frame[..6].copy_from_slice(&stack.mac(1).unwrap());
    frame[6..12].copy_from_slice(&stack.mac(0).unwrap());
    frame[12..14].copy_from_slice(&[0x88, 0xb5]);
    assert_eq!(stack.transmit(0, &frame), Ok(nic::Transmit::Accepted));
    trace(0, &frame);
    let start = io::now();
    loop {
        match stack.transmit_state(0) {
            Ok(nic::TransmitState::Idle) => break,
            Ok(nic::TransmitState::InFlight) => {
                assert!(io::now() - start < 5000, "NIC_TX_EVENT_DEADLINE")
            }
            Err(error) => panic!("NIC_TX_EVENT_COMPLETION {error:?}"),
        }
    }
    let mut copy = [0; network::FRAME_BYTES];
    loop {
        if let nic::Receive::Frame(n) = stack.receive(1, &mut copy).unwrap() {
            assert_eq!(&copy[..n], &frame);
            break;
        }
        assert!(io::now() - start < 5000, "NIC_RX_EVENT_DEADLINE");
    }
    let before = stack.stats(1).unwrap();
    let mut no_credit = Budget::new(0, 0, 0);
    assert_eq!(
        b.ingest(bi, &frame, io::now(), &mut no_credit),
        Err(network::Error::BudgetExhausted)
    );
    assert_eq!(stack.receive(1, &mut [0; 59]), Err(device::Error::Capacity));
    assert_eq!(stack.receive(1, &mut copy), Ok(nic::Receive::Frame(60)));
    assert_eq!(&copy[..60], &frame);
    assert_eq!(stack.stats(1).unwrap(), before);
    assert_eq!(
        b.ingest(bi, &frame, io::now(), &mut Budget::new(60, 0, 1))
            .unwrap(),
        network::Receive::Ignored(network::Ignore::UnsupportedProtocol)
    );
    stack.consume_receive(1).unwrap();
    assert_eq!(stack.stats(1).unwrap().received, before.received + 1);
    pass("rx_credit_and_short_copy_retain_dma_frame");
}

fn tcp_exchange(
    stack: &mut nic::Stack,
    a: &mut Network,
    ai: InterfaceId,
    b: &mut Network,
    bi: InterfaceId,
) {
    use network::tcp;
    let mut ac = [tcp::SocketStorage::EMPTY];
    let mut bc = [tcp::SocketStorage::EMPTY];
    let (mut ar, mut at, mut br, mut bt) = ([0; 512], [0; 32], [0; 512], [0; 32]);
    use tcp::channels::{Buffers, Pool, Release};
    let mut ab = [Some(Buffers::new(&mut ar, &mut at).unwrap())];
    let mut bb = [Some(Buffers::new(&mut br, &mut bt).unwrap())];
    let mut client = Pool::open(a, ai, &mut ac, &mut ab, io::now(), 0x12345678, 5000).unwrap();
    let mut server = Pool::open(b, bi, &mut bc, &mut bb, io::now(), 0x87654321, 5000).unwrap();
    let sid = server.listen(b, 80).unwrap();
    let cid = client.connect(a, 53000, endpoint(2, 80)).unwrap();
    let payload =
        b"real NIC TCP\0payload crosses the bounded borrowed transmit buffer more than once";
    let reply = b"reply after NIC EOF";
    let (mut received, mut echoed, mut sent) = (0, 0, 0);
    let (mut closed, mut peer_eof, mut own_eof) = (false, false, false);
    let (mut inbound, mut outbound) = ([0; 128], [0; 64]);
    let start = io::now();
    loop {
        let now = io::now();
        assert!(now - start < 5000, "NIC TCP absolute deadline");
        client.poll(a, now, 4).unwrap();
        pump(stack, 0, a, ai, now, &mut Budget::new(65536, 65536, 64));
        server.poll(b, now, 4).unwrap();
        pump(stack, 1, b, bi, now, &mut Budget::new(65536, 65536, 64));
        if !closed && client.state(a, cid).unwrap() == tcp::State::Established {
            match client.send(a, cid, &payload[sent..]) {
                Ok(n) => sent += n,
                Err(tcp::Failure::WouldBlock) => {}
                other => panic!("NIC TCP write {other:?}"),
            }
            if sent == payload.len() {
                client.close_write(a, cid).unwrap();
                closed = true;
            }
        }
        if !peer_eof
            && matches!(
                server.state(b, sid).unwrap(),
                tcp::State::Established | tcp::State::CloseWait
            )
        {
            match server.receive(b, sid, &mut inbound[received..]).unwrap() {
                tcp::Read::Bytes(n) => received += n,
                tcp::Read::WouldBlock => {}
                tcp::Read::EndOfStream => {
                    assert_eq!(&inbound[..received], payload);
                    assert_eq!(server.send(b, sid, reply).unwrap(), reply.len());
                    server.close_write(b, sid).unwrap();
                    peer_eof = true;
                }
            }
        }
        if !own_eof
            && matches!(
                client.state(a, cid).unwrap(),
                tcp::State::Established
                    | tcp::State::FinWait1
                    | tcp::State::FinWait2
                    | tcp::State::Closing
                    | tcp::State::TimeWait
            )
        {
            match client.receive(a, cid, &mut outbound[echoed..]).unwrap() {
                tcp::Read::Bytes(n) => echoed += n,
                tcp::Read::WouldBlock => {}
                tcp::Read::EndOfStream => own_eof = true,
            }
        }
        if peer_eof && own_eof && server.state(b, sid).unwrap() == tcp::State::Closed {
            break;
        }
    }
    assert_eq!(&outbound[..echoed], reply);
    assert_eq!(
        client.release(a, cid, tcp::Remove::AbortUnconfirmed),
        Ok(Release::Reusable)
    );
    assert_eq!(
        server.release(b, sid, tcp::Remove::OnlyClosed),
        Ok(Release::Reusable)
    );
    assert_eq!(client.stats().free, 1);
    assert_eq!(server.stats().free, 1);
    assert_eq!(
        client.send(a, cid, b"stale"),
        Err(tcp::Failure::StaleSocket)
    );
    assert_eq!(
        server.receive(b, sid, &mut [0; 1]),
        Err(tcp::Failure::StaleSocket)
    );
    let rearmed = server.listen(b, 80).unwrap();
    assert_ne!(rearmed, sid);
    machine::print(format_args!(
        "NIC_TCP_CHANNEL_POOL released=2 old_tokens_rejected=true passive_rearmed=true\n"
    ));
    client.shutdown(a).unwrap();
    server.shutdown(b).unwrap();
    machine::print(format_args!(
        "NIC_TCP_STREAM sent={received} reply={echoed} both_eof=true\n"
    ));
    pass("virtio_tcp_partial_stream_fin_and_peer_ack");
}

#[no_mangle]
extern "C" fn kernel_main(magic: u32, information: u32) -> ! {
    machine::serial_init();
    machine::initialize();
    machine::print(format_args!("ELARA_NETWORK_NIC_BOOT\n"));
    let mut pool = machine::physical::<32768>(magic, information);
    let initial = pool.stats();
    let mut stack = nic::Stack::new();
    let selection = mode(information);
    let completion = if selection.interrupt() {
        device::CompletionMode::Interrupt
    } else {
        device::CompletionMode::Polled
    };
    if matches!(selection, Mode::Runtime | Mode::IrqRuntime) {
        runtime_dma::run(pool, completion);
    }
    let probed = if completion == device::CompletionMode::Polled {
        stack.probe(&mut pool)
    } else {
        stack.probe_mode(&mut pool, completion)
    };
    let count = match probed {
        Ok(count) => count,
        Err(e) => {
            stack.shutdown(&mut pool).unwrap();
            assert_eq!(pool.stats(), initial);
            assert_eq!(stack.registry.claims(), 0);
            if selection.missing() {
                assert_eq!(e, device::Error::Absent);
                pass("missing_nic_no_fallback");
                machine::print(format_args!("NETWORK_NIC_ACCEPTANCE_OK mode=missing\n"));
                machine::exit(true);
            }
            panic!("NIC probe {e:?}");
        }
    };
    assert_eq!(count, 2);
    assert_eq!(pool.stats().pinned, initial.pinned + 6);
    assert_eq!(pool.stats().free, initial.free - 6);
    pass("shared_physical_dma_six_pages");
    assert_eq!(stack.completion_mode(), completion);
    if completion == device::CompletionMode::Interrupt {
        io::restore(true);
    }
    let descriptions = [stack.description(0).unwrap(), stack.description(1).unwrap()];
    if completion == device::CompletionMode::Interrupt {
        machine::print(format_args!(
            "NIC_IRQ_ROUTING first={} second={} shared={}\n",
            descriptions[0].0.irq,
            descriptions[1].0.irq,
            descriptions[0].0.irq == descriptions[1].0.irq
        ));
    }
    if selection.fault() {
        stack.fault_probe(0, selection.poison()).unwrap();
        assert_eq!(stack.dma.stats().pages, 6);
        assert_eq!(pool.stats().pinned, initial.pinned + 6);
        pass(if !selection.poison() {
            "tx_timeout_retains_dma"
        } else {
            "malformed_used_quarantines_dma"
        });
        stack.shutdown(&mut pool).unwrap();
        reset_observed(&descriptions, completion);
        assert_eq!(pool.stats(), initial);
        assert_eq!(stack.registry.claims(), 0);
        pass("fault_reset_before_dma_reclaim");
        machine::print(format_args!("NETWORK_NIC_ACCEPTANCE_OK mode=fault\n"));
        machine::exit(true);
    }
    assert!(stack.link(0).unwrap() && stack.link(1).unwrap());
    let old = stack.id(0).unwrap();
    let mut a = Network::new().unwrap();
    let mut b = Network::new().unwrap();
    let ai = a
        .add_interface(
            InterfaceConfig::ethernet(
                Mac(stack.mac(0).unwrap()),
                Ipv4([10, 0, 0, 1]),
                24,
                if selection.fragments() {
                    68
                } else {
                    stack.mtu(0).unwrap()
                },
            )
            .unwrap(),
        )
        .unwrap();
    let bi = b
        .add_interface(
            InterfaceConfig::ethernet(
                Mac(stack.mac(1).unwrap()),
                Ipv4([10, 0, 0, 2]),
                24,
                if selection.fragments() {
                    68
                } else {
                    stack.mtu(1).unwrap()
                },
            )
            .unwrap(),
        )
        .unwrap();
    let sa = a.bind_udp(ai, 1000).unwrap();
    let sb = b.bind_udp(bi, 2000).unwrap();
    receive_credit(&mut stack, &mut b, bi);
    if selection.errors() {
        error_exchange(&mut stack, &mut a, ai, &mut b, bi, selection.deferred());
    } else if selection.fragments() {
        fragment_exchange(&mut stack, &mut a, ai, &mut b, bi);
    } else {
        let began = io::now();
        let mut sent = false;
        let mut replied = false;
        let mut done = false;
        while io::now() - began < 5000 {
            let now = io::now();
            if !sent {
                sent = matches!(
                    a.send_udp(sa, endpoint(2, 2000), b"nic\0udp", now).unwrap(),
                    SendOutcome::Queued { .. }
                );
            }
            let mut budget = Budget::new(65536, 65536, 64);
            pump(&mut stack, 0, &mut a, ai, now, &mut budget);
            pump(&mut stack, 1, &mut b, bi, now, &mut budget);
            let mut bytes = [0; 16];
            if !replied {
                match b.receive_udp(sb, &mut bytes) {
                    Ok(info) => {
                        assert_eq!(&bytes[..info.bytes], b"nic\0udp");
                        b.send_udp(sb, info.source, b"nic\0reply", now).unwrap();
                        replied = true;
                    }
                    Err(network::Error::WouldBlock) => {}
                    other => panic!("UDP receive {other:?}"),
                }
            }
            if let Ok(info) = a.receive_udp(sa, &mut bytes) {
                assert_eq!(&bytes[..info.bytes], b"nic\0reply");
                done = true;
                break;
            }
            core::hint::spin_loop();
        }
        assert!(done);
        pass("virtio_arp_udp_real_dma_roundtrip");
        a.send_echo(ai, Ipv4([10, 0, 0, 2]), 123, 7, b"nic\0icmp", io::now())
            .unwrap();
        let began = io::now();
        done = false;
        while io::now() - began < 5000 {
            let now = io::now();
            let mut budget = Budget::new(65536, 65536, 64);
            pump(&mut stack, 0, &mut a, ai, now, &mut budget);
            pump(&mut stack, 1, &mut b, bi, now, &mut budget);
            let mut bytes = [0; 16];
            if let Ok(info) = a.receive_echo(ai, &mut bytes) {
                assert_eq!((info.identifier, info.sequence), (123, 7));
                assert_eq!(&bytes[..info.bytes], b"nic\0icmp");
                done = true;
                break;
            }
        }
        assert!(done);
        pass("virtio_icmp_real_dma_roundtrip");
        tcp_exchange(&mut stack, &mut a, ai, &mut b, bi);
    }
    if completion == device::CompletionMode::Interrupt {
        for index in 0..2 {
            let count = stack.interrupt_count(index).unwrap();
            assert!(count > 0, "NIC_REAL_IRQ_REQUIRED");
            machine::print(format_args!("NIC_IRQ index={index} events={count}\n"));
        }
        pass("nic_irq_gates_both_receive_and_transmit_completions");
    }
    machine::print(format_args!(
        "NIC_STATS a={:?} b={:?}\n",
        stack.stats(0).unwrap(),
        stack.stats(1).unwrap()
    ));
    let mut raw = [0; 60];
    raw[..6].copy_from_slice(&stack.mac(1).unwrap());
    raw[6..12].copy_from_slice(&stack.mac(0).unwrap());
    raw[12..14].copy_from_slice(&[0x88, 0xb5]);
    assert_eq!(stack.transmit(0, &raw), Ok(nic::Transmit::Accepted));
    stack.cancel_transmit(0).unwrap();
    assert_eq!(stack.dma.stats().pages, 6);
    assert!(stack.transmit(0, &raw).is_err());
    pass("cancelled_tx_retains_dma_until_reset");
    stack.shutdown(&mut pool).unwrap();
    reset_observed(&descriptions, completion);
    assert_eq!(pool.stats(), initial);
    assert_eq!(stack.registry.claims(), 0);
    assert_eq!(stack.dma.stats().leases, 0);
    assert_eq!(stack.registry.info(old).unwrap_err(), device::Error::Stale);
    pass("reset_ack_busmaster_off_before_dma_reclaim");
    assert_eq!(stack.probe_mode(&mut pool, completion).unwrap(), 2);
    assert_ne!(stack.id(0).unwrap(), old);
    stack.shutdown(&mut pool).unwrap();
    assert_eq!(pool.stats(), initial);
    pass("reprobe_old_generation_rejected");
    machine::print(format_args!(
        "NETWORK_NIC_ACCEPTANCE_OK backend=qemu_internal_hub\n"
    ));
    machine::exit(true)
}
#[no_mangle]
extern "C" fn kernel_page_fault(_: *mut u64) {
    panic!("network page fault");
}
#[no_mangle]
extern "C" fn kernel_fatal() -> ! {
    panic!("network exception");
}
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    machine::print(format_args!("FAIL {info}\n"));
    machine::exit(false)
}
