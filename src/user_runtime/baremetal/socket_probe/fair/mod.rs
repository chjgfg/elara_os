//! Acceptance pacing only. Payloads and ACKs are produced by Ring3 syscall 49.
use super::{machine, Service};
use crate::network::{
    egress::{Egress, Origin, Tuple},
    InterfaceId, SentPacketId, TransmitTracking, SENT_PACKETS, SENT_PACKET_MS,
};
use core::format_args;
const PACKETS: usize = 256;
pub(super) struct Probe {
    sent: usize,
    pending: [Option<Pending>; SENT_PACKETS],
    acknowledged: usize,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Packet {
    side: usize,
    flow: u8,
    sequence: u16,
}
#[derive(Clone, Copy)]
struct Pending {
    packet: Packet,
    receipt: SentPacketId,
}
impl Probe {
    pub const fn new() -> Self {
        Self {
            sent: 0,
            pending: [None; SENT_PACKETS],
            acknowledged: 0,
        }
    }
    pub fn packet(side: usize, frame: &[u8]) -> Option<Packet> {
        if frame.len() < 45 || frame[12..14] != [8, 0] || frame[14] != 0x45 || frame[23] != 17 {
            return None;
        }
        let source = u16::from_be_bytes([frame[34], frame[35]]);
        let target = u16::from_be_bytes([frame[36], frame[37]]);
        let size = u16::from_be_bytes([frame[38], frame[39]]) as usize;
        let base = if side == 0 { 22000 } else { 23000 };
        let flow = source.checked_sub(base)? as usize;
        if flow > 1 || target != (if side == 0 { 23000 } else { 22000 }) + flow as u16 {
            return None;
        }
        let expected = if side == 1 {
            11
        } else if flow == 0 {
            28
        } else {
            1208
        };
        if size != expected || frame.len() < 34 + size || frame[42] != flow as u8 {
            return None;
        }
        Some(Packet {
            side,
            flow: flow as u8,
            sequence: u16::from_le_bytes([frame[43], frame[44]]),
        })
    }
    fn flow(egress: Egress) -> Option<usize> {
        let Origin::Udp {
            tuple: Tuple::V4 { local, peer },
            ..
        } = egress.origin
        else {
            return None;
        };
        match (local.port, peer.port, egress.wire_bytes) {
            (22000, 23000, 62) => Some(0),
            (22001, 23001, 1242) => Some(1),
            _ => None,
        }
    }
    pub fn ready(&self, service: &Service<'_>, interface: InterfaceId) -> bool {
        let candidates = service.egress_candidates(interface).unwrap();
        let mut counts = [0; 2];
        for candidate in candidates.into_iter().flatten() {
            if let Some(flow) = Self::flow(candidate.egress()) {
                counts[flow] += 1;
            }
        }
        if counts == [0, 0] || self.sent >= PACKETS - 3 {
            return true;
        }
        if counts != [2, 2] {
            return false;
        }
        machine::print(format_args!(
            "SOCKET_FAIR_WINDOW sent={} small=2 large=2\n",
            self.sent
        ));
        true
    }
    pub fn accepted(&mut self, egress: Egress, tracking: TransmitTracking, packet: Option<Packet>) {
        let Some(packet) = packet else { return };
        let TransmitTracking::Recorded(record) = tracking else {
            panic!("RING3_SOCKET_FAIR_ORIGINAL_HISTORY");
        };
        let slot = self
            .pending
            .iter_mut()
            .find(|entry| entry.is_none())
            .expect("bounded original receipts");
        *slot = Some(Pending {
            packet,
            receipt: record.id,
        });
        if packet.side == 0 {
            assert!(Self::flow(egress).is_some());
            self.sent += 1;
            assert!(self.sent <= PACKETS, "RING3_SOCKET_FAIR_PACKET_LIMIT");
        }
    }
    pub fn acknowledged(&mut self, service: &mut Service<'_>, frame: &[u8]) {
        // This private-hub test knowingly retires both local history receipts
        // only after the original ingest gate accepts the real receiver ACK.
        // It is not a generic UDP delivery guarantee or authenticated ACK API.
        let Some(ack) = Self::packet(1, frame) else {
            return;
        };
        for side in [0, 1] {
            let expected = Packet { side, ..ack };
            let slot = self
                .pending
                .iter_mut()
                .find(|entry| entry.is_some_and(|p| p.packet == expected))
                .expect("actual data and ACK receipts precede receiver observation");
            service
                .forget_sent_packet(slot.take().unwrap().receipt)
                .unwrap();
        }
        self.acknowledged += 1;
    }
    pub fn done(&self) {
        assert_eq!(self.sent, PACKETS, "RING3_SOCKET_FAIR_PACKET_COUNT");
        assert_eq!(self.acknowledged, PACKETS, "RING3_SOCKET_FAIR_ACK_COUNT");
        assert!(
            self.pending.iter().all(Option::is_none),
            "RING3_SOCKET_FAIR_HISTORY_DRAINED"
        );
        machine::print(format_args!(
            "SOCKET_FAIR_HISTORY acknowledged={} forgotten={} capacity={} lifetime_ms={}\n",
            self.acknowledged,
            self.acknowledged * 2,
            SENT_PACKETS,
            SENT_PACKET_MS
        ));
    }
}
