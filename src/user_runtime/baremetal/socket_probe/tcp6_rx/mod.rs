//! Independent real-wire witnesses for Established TCP6 receive ownership and first FIN.
use super::{machine, Processes};
use crate::{
    network::{
        tcp::{PollReport, State},
        BudgetRemaining, InterfaceId, Receive, QUEUE_DEPTH,
    },
    network_runtime::sockets::{RxAttribution, Service, WireCharge},
    user_runtime::{IoOwner, ServiceIo},
};
use core::format_args;
mod phase;
use phase::Observation;

const KINDS: usize = if cfg!(feature = "network-tcp6-finwait-rx-probe") {
    5
} else {
    3
};
// The current engine also owns a first FIN and eligible half-close traffic.
// Classify every supported frame without enlarging this fixture's Wait roster.
const WAIT_KINDS: usize = if cfg!(feature = "network-tcp6-fin-rx-probe") {
    KINDS
} else {
    2
};

#[derive(Clone, Copy)]
pub(super) struct Packet {
    flags: u8,
    low_header_bits: u8,
    seq: u32,
    ack: u32,
    payload: usize,
    ingress: Observation,
}
impl Packet {
    fn kind(self) -> usize {
        if self.low_header_bits != 0 {
            return KINDS;
        }
        match (self.flags, self.payload) {
            (0x10 | 0x18, 1..) => 0,
            (0x10, 0) => 1,
            (0x11, 0) if self.low_header_bits == 0 => 2,
            _ => KINDS,
        }
    }
}
#[derive(Clone, Copy)]
struct Waiting {
    index: usize,
    len: usize,
    hash: u64,
    kind: usize,
    observed: bool,
}
pub(super) struct Admission {
    pub(super) charged: u64,
    pub(super) actual: Option<(IoOwner, u64)>,
    pub(super) totals: ((u64, u64), (u64, u64)),
}
pub(super) struct Probe {
    readers: [Option<IoOwner>; 2],
    objects: [Option<u64>; 2],
    observed: [Observation; 2],
    fin_end: [Option<u32>; 2],
    polled_received: [usize; 2],
    expect_fin_wait2: [bool; 2],
    fin_ack_polled: [bool; 2],
    syn: [Option<u32>; 2],
    sent_end: [Option<u32>; 2],
    established: [bool; 2],
    local_fin: [bool; 2],
    peer_fin: [bool; 2],
    pending: [[Option<Packet>; QUEUE_DEPTH]; 2],
    pending_len: [usize; 2],
    injected: [bool; WAIT_KINDS],
    retried: [bool; WAIT_KINDS],
    waiting: Option<Waiting>,
    bytes: [u64; KINDS],
    frames: [u64; KINDS],
    creator: (u64, u64),
    inherited: (u64, u64),
    control: u64,
    #[cfg(feature = "network-tcp6-fin-rx-probe")]
    fin_receivers: [bool; 2],
}
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    })
}
fn label(kind: usize) -> &'static str {
    match kind {
        0 => "data",
        1 => "ack",
        2 => "fin",
        #[cfg(feature = "network-tcp6-finwait-rx-probe")]
        3 => "fin_ack",
        #[cfg(feature = "network-tcp6-finwait-rx-probe")]
        4 => "halfclosed_data",
        _ => "control",
    }
}
impl Probe {
    pub(super) fn new() -> Self {
        Self {
            readers: [None; 2],
            objects: [None; 2],
            observed: [Observation::Unbound; 2],
            fin_end: [None; 2],
            polled_received: [0; 2],
            expect_fin_wait2: [false; 2],
            fin_ack_polled: [false; 2],
            syn: [None; 2],
            sent_end: [None; 2],
            established: [false; 2],
            local_fin: [false; 2],
            peer_fin: [false; 2],
            pending: [[None; QUEUE_DEPTH]; 2],
            pending_len: [0; 2],
            injected: [false; WAIT_KINDS],
            retried: [false; WAIT_KINDS],
            waiting: None,
            bytes: [0; KINDS],
            frames: [0; KINDS],
            creator: (0, 0),
            inherited: (0, 0),
            control: 0,
            #[cfg(feature = "network-tcp6-fin-rx-probe")]
            fin_receivers: [false; 2],
        }
    }
    /// Parse fixture bytes independently of all production preview/attribution.
    pub(super) fn packet(source: usize, bytes: &[u8]) -> Option<Packet> {
        if bytes.len() < 74
            || bytes[12..14] != [0x86, 0xdd]
            || bytes[14] >> 4 != 6
            || bytes[20] != 6
        {
            return None;
        }
        let payload = usize::from(u16::from_be_bytes([bytes[18], bytes[19]]));
        let tcp_header = usize::from(bytes[66] >> 4) * 4;
        if tcp_header < 20 || payload < tcp_header || bytes.len() != 54 + payload {
            return None;
        }
        let mut src = [0; 16];
        src[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        src[15] = (source + 1) as u8;
        let mut dst = src;
        dst[15] = (2 - source) as u8;
        if bytes[22..38] != src
            || bytes[38..54] != dst
            || u16::from_be_bytes([bytes[54], bytes[55]]) != 23000 + source as u16
            || u16::from_be_bytes([bytes[56], bytes[57]]) != 23001 - source as u16
        {
            return None;
        }
        Some(Packet {
            flags: bytes[67],
            low_header_bits: bytes[66] & 0x0f,
            seq: u32::from_be_bytes(bytes[58..62].try_into().unwrap()),
            ack: u32::from_be_bytes(bytes[62..66].try_into().unwrap()),
            payload: payload - tcp_header,
            ingress: Observation::Unbound,
        })
    }
    pub(super) fn transmitted(&mut self, index: usize, packet: Option<Packet>, charge: WireCharge) {
        let Some(packet) = packet else {
            return;
        };
        if packet.flags & 2 != 0 {
            self.syn[index] = Some(packet.seq);
        }
        if packet.flags & 1 != 0 {
            self.local_fin[index] = true;
            self.fin_end[index] = Some(
                packet
                    .seq
                    .wrapping_add(packet.payload as u32)
                    .wrapping_add(1),
            );
            machine::print(format_args!(
                "TCP6_RX_FIN_TX index={} seq={} ack={}\n",
                index, packet.seq, packet.ack
            ));
        }
        match charge {
            WireCharge::Creator { object, kind, .. }
            | WireCharge::Inherited { object, kind, .. } => {
                self.readers[index] = Some(charge.owner());
                if kind == crate::user_runtime::sockets::SocketIoKind::Stream {
                    self.objects[index] = Some(object);
                }
            }
            WireCharge::Control { .. } => {}
        }
        if packet.kind() == 0 {
            self.sent_end[index] = Some(packet.seq.wrapping_add(packet.payload as u32));
        }
    }
    pub(super) fn queued(&mut self, index: usize, bytes: &[u8], result: Receive) {
        let packet = Self::packet(1 - index, bytes);
        assert_eq!(
            packet.is_some(),
            result == Receive::Tcp,
            "TCP6_RX_RAW_QUEUE_KIND"
        );
        let Some(mut packet) = packet else {
            return;
        };
        packet.ingress = self.observed[index];
        let len = self.pending_len[index];
        assert!(len < QUEUE_DEPTH, "TCP6_RX_RAW_FIFO_CAPACITY");
        self.pending[index][len] = Some(packet);
        self.pending_len[index] += 1;
    }
    /// Only the original TCP device's actual receives advance either endpoint.
    /// ND and packets merely queued by ingest never advance the handshake.
    pub(super) fn polled(&mut self, index: usize, report: PollReport) {
        let received = report.received;
        self.polled_received[index] += received;
        assert!(
            received <= self.pending_len[index],
            "TCP6_RX_RAW_FIFO_CONSUMPTION"
        );
        for _ in 0..received {
            let packet = self.pending[index][0].take().expect("raw TCP FIFO head");
            for at in 1..self.pending_len[index] {
                self.pending[index][at - 1] = self.pending[index][at].take();
            }
            self.pending_len[index] -= 1;
            self.phase_polled(index, packet);
            if let (Some(client), Some(server)) = (self.syn[0], self.syn[1]) {
                if (index == 0
                    && packet.flags == 0x12
                    && packet.seq == server
                    && packet.ack == client.wrapping_add(1))
                    || (index == 1
                        && packet.kind() == 1
                        && packet.seq == client.wrapping_add(1)
                        && packet.ack == server.wrapping_add(1))
                {
                    self.established[index] = true;
                }
            }
            if packet.flags & 1 != 0 {
                self.peer_fin[index] = true;
            }
        }
        if received != 0 {
            machine::print(format_args!(
                "TCP6_RX_POLL index={} received={} pending={} established={} local_fin={} peer_fin={}\n",
                index, received, self.pending_len[index], self.established[index] as u8,
                self.local_fin[index] as u8, self.peer_fin[index] as u8
            ));
        }
    }
    fn candidate(&self, index: usize, packet: Option<Packet>) -> bool {
        let Some(packet) = packet else {
            return false;
        };
        self.phase_candidate(index, packet)
    }
    pub(super) fn prepare(
        &mut self,
        service: &Service<'_>,
        runtime: &mut Processes,
        id: InterfaceId,
        index: usize,
        owners: [IoOwner; 2],
        bytes: &[u8],
    ) -> (IoOwner, RxAttribution) {
        let control = owners[1 - index];
        self.observe(service, index, owners, bytes);
        let packet = Self::packet(1 - index, bytes);
        if let Some(wait) = self.waiting.filter(|w| w.index == index) {
            assert_eq!(
                (bytes.len(), hash(bytes)),
                (wait.len, wait.hash),
                "TCP6_RX_RETAINED_FRAME"
            );
        }
        // Never let the production result decide whether the negative control
        // exhausts a reader: deleting the preview must still hit this drain.
        if self.candidate(index, packet) && self.waiting.is_none() {
            let packet = packet.unwrap();
            let kind = self.phase_kind(index, packet);
            // A window-update/older ACK is still established traffic. For the
            // budget injection additionally require prior data from its own
            // sender, independently witnessed at accepted NIC TX.
            if kind < WAIT_KINDS
                && !self.injected[kind]
                && self.injection_ready(index, packet, kind)
            {
                self.injected[kind] = true;
                let expected = self.readers[index].unwrap_or(owners[index]);
                runtime.validate_io_owner(expected).unwrap();
                let mut reservation =
                    (crate::user_runtime::EXEC_SET_BYTES as u64).next_power_of_two() / 2;
                while reservation != 0 {
                    match runtime.service_io(expected, reservation, || ((), 0)) {
                        ServiceIo::Complete { .. } | ServiceIo::Wait { .. } => {}
                        denied => panic!("TCP6_RX_DRAIN {denied:?}"),
                    }
                    reservation /= 2;
                }
                self.waiting = Some(Waiting {
                    index,
                    len: bytes.len(),
                    hash: hash(bytes),
                    kind,
                    observed: false,
                });
            }
        }
        (control, service.rx_attribution(runtime, id, bytes, control))
    }
    pub(super) fn wait(
        &mut self,
        service: &Service<'_>,
        index: usize,
        bytes: &[u8],
        before: (BudgetRemaining, (u64, u64)),
        after: (BudgetRemaining, (u64, u64)),
    ) {
        self.phase_unchanged(service, index);
        self.phase_wait(index, bytes);
        assert_eq!(before, after, "TCP6_RX_WAIT_BUDGET_RUNTIME");
        if let Some(wait) = self.waiting.as_mut().filter(|w| w.index == index) {
            assert_eq!(
                (bytes.len(), hash(bytes)),
                (wait.len, wait.hash),
                "TCP6_RX_WAIT_FRAME"
            );
            if !wait.observed {
                machine::print(format_args!(
                    "TCP6_RX_WAIT kind={} index={} bytes={} preserved=1\n",
                    label(wait.kind),
                    index,
                    bytes.len()
                ));
                #[cfg(feature = "network-tcp6-fin-rx-probe")]
                if wait.kind == 2 {
                    machine::print(format_args!(
                        "TCP6_FIN_RX_WAIT index={} bytes={} hash={} preserved=1 witness=0\n",
                        index,
                        bytes.len(),
                        hash(bytes)
                    ));
                }
            }
            wait.observed = true;
        }
    }
    pub(super) fn processed(
        &mut self,
        service: &Service<'_>,
        index: usize,
        owners: [IoOwner; 2],
        attribution: RxAttribution,
        bytes: &[u8],
        admission: Admission,
    ) {
        self.phase_unchanged(service, index);
        self.phase_object(index, attribution);
        let Admission {
            charged,
            actual,
            totals,
        } = admission;
        let actual_owner =
            {
                let (owner, actual_charged) = actual.expect("TCP6_FIN_RX_COMPLETE_WITNESS");
                assert_eq!(actual_charged, charged, "TCP6_FIN_RX_ACTUAL_CHARGE");
                // Before must-wait: both negative controls retain evidence of the
                // wrong actual admission while still failing the original gate.
                machine::print(format_args!(
                "TCP6_FIN_RX_CHARGE index={} bytes={} charged={} hash={} task={} owner={owner:?}\n",
                index, bytes.len(), actual_charged, hash(bytes), owner.task().slot()
            ));
                owner
            };
        self.phase_charge(index, bytes, charged, actual_owner);
        assert_eq!(charged, bytes.len() as u64, "TCP6_RX_EXACT_WIRE_CHARGE");
        assert_eq!(
            totals.1,
            (totals.0 .0 + charged, totals.0 .1 + charged),
            "TCP6_RX_EXACT_RUNTIME_CHARGE_ONCE"
        );
        if let Some(wait) = self.waiting.filter(|w| w.index == index) {
            assert!(
                wait.observed,
                "TCP6_RX_INJECTED_MUST_WAIT kind={}",
                label(wait.kind)
            );
            assert_eq!(
                (bytes.len(), hash(bytes)),
                (wait.len, wait.hash),
                "TCP6_RX_RETRY_FRAME"
            );
            assert!(!self.retried[wait.kind], "TCP6_RX_UNIQUE_RETRY");
            self.retried[wait.kind] = true;
            self.waiting = None;
            machine::print(format_args!(
                "TCP6_RX_RETRY kind={} index={} bytes={} preserved=1\n",
                label(wait.kind),
                index,
                bytes.len()
            ));
        }
        assert_eq!(
            actual_owner,
            attribution.owner(),
            "TCP6_FIN_RX_FULL_ADMISSION_OWNER"
        );
        let packet = Self::packet(1 - index, bytes);
        let kind = packet.map_or(KINDS, |packet| self.phase_kind(index, packet));
        let expected = self.readers[index].unwrap_or(owners[index]);
        let candidate = self.candidate(index, packet);
        let class = match attribution {
            RxAttribution::Stream6 {
                local,
                peer,
                owner,
                inherited,
                ..
            } => {
                assert!(candidate, "TCP6_RX_ESTABLISHED_RAW_STAGE");
                assert_eq!(owner, expected, "TCP6_RX_EXACT_TASK");
                assert_eq!(
                    (local.port, peer.port),
                    (23000 + index as u16, 23001 - index as u16),
                    "TCP6_RX_EXACT_PORTS"
                );
                assert_eq!(inherited, index == 0, "TCP6_RX_INHERITANCE");
                assert_eq!(owner == owners[index], !inherited, "TCP6_RX_ORIGIN_READER");
                #[cfg(feature = "network-tcp6-fin-rx-probe")]
                if kind == 2 {
                    self.fin_receivers[index] = true;
                }
                self.frames[kind] += 1;
                self.bytes[kind] += charged;
                if inherited {
                    self.inherited.0 += 1;
                    self.inherited.1 += charged;
                    "inherited"
                } else {
                    self.creator.0 += 1;
                    self.creator.1 += charged;
                    "creator"
                }
            }
            RxAttribution::StreamControl6 { .. }
            | RxAttribution::Control {
                candidate: None, ..
            } => {
                assert!(!candidate, "TCP6_RX_CANDIDATE_FELL_BACK");
                assert_eq!(
                    attribution.owner(),
                    owners[1 - index],
                    "TCP6_RX_WORKER_CONTROL"
                );
                self.control += charged;
                "control"
            }
            other => panic!("TCP6_RX_UNEXPECTED {other:?}"),
        };
        machine::print(format_args!("TCP6_RX_WIRE index={} hex=", index));
        for byte in bytes {
            machine::print(format_args!("{:02x}", byte));
        }
        machine::print(format_args!("\nTCP6_RX_FRAME index={} bytes={} charged={} kind={} class={} task={} creator={} reader={}\n",
            index, bytes.len(), charged, label(kind), class, actual_owner.task().slot(),
            owners[index].task().slot(), expected.task().slot()));
    }
    pub(super) fn done(&self, total: u64) {
        self.phase_done();
        assert_eq!(self.established, [true; 2], "TCP6_RX_REAL_HANDSHAKES");
        assert_eq!(self.local_fin, [true; 2], "TCP6_RX_REAL_LOCAL_FINS");
        assert_eq!(self.peer_fin, [true; 2], "TCP6_RX_REAL_PEER_FINS");
        assert_eq!(self.pending_len, [0; 2], "TCP6_RX_NO_PENDING_RAW_TCP");
        assert_eq!(
            self.injected, [true; WAIT_KINDS],
            "TCP6_RX_DATA_ACK_WAIT_INJECTED"
        );
        assert_eq!(
            self.retried, [true; WAIT_KINDS],
            "TCP6_RX_DATA_ACK_WAIT_RETRIED"
        );
        assert!(self.waiting.is_none(), "TCP6_RX_NO_PENDING_WAIT");
        assert!(
            self.frames[0] + self.frames.get(4).copied().unwrap_or(0) >= 3 && self.frames[1] >= 2,
            "TCP6_RX_DATA_ACK_FRAMES"
        );
        assert!(
            self.creator.0 > 0 && self.inherited.0 > 0,
            "TCP6_RX_CREATOR_INHERITED"
        );
        assert_eq!(
            self.bytes.iter().sum::<u64>() + self.control,
            total,
            "TCP6_RX_TOTAL_WIRE"
        );
        assert_eq!(
            self.creator.1 + self.inherited.1,
            self.bytes.iter().sum::<u64>(),
            "TCP6_RX_CLASS_TOTAL"
        );
        #[cfg(not(feature = "network-tcp6-fin-rx-probe"))]
        {
            machine::print(format_args!("TCP6_RX_SEMANTICS phase_exact_v2\n"));
            machine::print(format_args!(
                "TCP6_RX_RESULT data_frames={} data_bytes={} ack_frames={} ack_bytes={}",
                self.frames[0], self.bytes[0], self.frames[1], self.bytes[1]
            ));
            if self.frames[2] != 0 {
                machine::print(format_args!(
                    " fin_frames={} fin_bytes={}",
                    self.frames[2], self.bytes[2]
                ));
            }
            machine::print(format_args!(" control_bytes={} creator_frames={} creator_bytes={} inherited_frames={} inherited_bytes={} data_wait=1 ack_wait=1\n",
                self.control, self.creator.0, self.creator.1, self.inherited.0, self.inherited.1));
        }
        #[cfg(feature = "network-tcp6-fin-rx-probe")]
        {
            let (fin_index, direction) = if cfg!(feature = "network-tcp6-finwait-rx-probe") {
                if cfg!(feature = "network-tcp6-finwait-creator-probe") {
                    (0, "inherited")
                } else {
                    (1, "creator")
                }
            } else if cfg!(feature = "network-tcp6-fin-creator-probe") {
                (1, "creator")
            } else {
                (0, "inherited")
            };
            let mut receivers = [false; 2];
            receivers[fin_index] = true;
            assert_eq!(self.fin_receivers, receivers, "TCP6_FIN_RX_RECEIVER");
            assert_eq!(self.frames[2], 1, "TCP6_FIN_RX_ONE_FIRST_FIN");
            assert!(self.bytes[2] >= 74, "TCP6_FIN_RX_COMPLETE_WIRE");
            machine::print(format_args!("TCP6_FIN_RX_RESULT data_frames={} data_bytes={} ack_frames={} ack_bytes={} fin_frames={} fin_bytes={} control_bytes={} creator_frames={} creator_bytes={} inherited_frames={} inherited_bytes={} data_wait=1 ack_wait=1 fin_wait=1{}\n",
                self.frames[0], self.bytes[0], self.frames[1], self.bytes[1], self.frames[2], self.bytes[2], self.control,
                self.creator.0, self.creator.1, self.inherited.0, self.inherited.1,
                if cfg!(feature = "network-tcp6-finwait-rx-probe") { " fin_ack_wait=1 halfclosed_data_wait=1" } else { "" }));
            machine::print(format_args!(
                "TCP6_FIN_RX_DONE direction={} fin_index={} fin_frames=1 fin_wait=1 actual_owner=1 pending=0\n",
                direction, fin_index
            ));
        }
    }
}
