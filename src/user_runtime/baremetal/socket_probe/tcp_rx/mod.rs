//! Witness real established TCP4 data/ACK bytes and retained NIC frames.
use super::*;
use core::matches;

#[derive(Clone, Copy)]
struct Waiting {
    index: usize,
    len: usize,
    hash: u64,
    kind: usize,
    observed: bool,
}
pub(super) struct Probe {
    injected: [bool; 2],
    retried: [bool; 2],
    waiting: Option<Waiting>,
    bytes: [u64; 2],
    frames: [u64; 2],
    control: u64,
}
fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, b| {
        (hash ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    })
}
fn packet_kind(bytes: &[u8]) -> usize {
    if bytes.len() >= 54 && bytes[12..14] == [8, 0] && bytes[23] == 6 {
        let total = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
        let header = ((bytes[46] >> 4) as usize) * 4;
        if bytes[47] & 0x3f == 0x10 && total >= 20 + header {
            return usize::from(total == 20 + header);
        }
        if bytes[47] & 0x3f == 0x18 && total > 20 + header {
            return 0;
        }
    }
    2
}
fn label(kind: usize) -> &'static str {
    match kind {
        0 => "data",
        1 => "ack",
        _ => "control",
    }
}
impl Probe {
    pub(super) fn new() -> Self {
        Self {
            injected: [false; 2],
            retried: [false; 2],
            waiting: None,
            bytes: [0; 2],
            frames: [0; 2],
            control: 0,
        }
    }
    pub(super) fn before(
        &mut self,
        service: &Service<'_>,
        runtime: &mut Processes,
        id: InterfaceId,
        index: usize,
        bytes: &[u8],
        owners: (IoOwner, IoOwner),
    ) -> RxAttribution {
        let (control, expected) = owners;
        let attribution = service.rx_attribution(runtime, id, bytes, control);
        if let Some(wait) = self.waiting.filter(|w| w.index == index) {
            assert_eq!(
                (bytes.len(), hash(bytes)),
                (wait.len, wait.hash),
                "TCP4_RX_RETAINED_FRAME"
            );
        }
        if let RxAttribution::Stream {
            local,
            peer,
            owner,
            inherited,
            ..
        } = attribution
        {
            assert!(!inherited, "TCP4_RX_CREATOR_PATH");
            assert_eq!(owner, expected, "TCP4_RX_EXACT_TASK");
            assert_eq!(
                (local.port, peer.port),
                (21000 + index as u16, 21001 - index as u16),
                "TCP4_RX_EXACT_PORTS"
            );
            assert!(packet_kind(bytes) < 2, "TCP4_RX_ESTABLISHED_ONLY");
        }
        let kind = packet_kind(bytes);
        // Once real data has crossed RX, its peer's standalone ACK must use
        // the expected reader even if a broken preview falls back to worker.
        let candidate = matches!(attribution, RxAttribution::Stream { .. })
            || (kind == 1 && self.frames[0] > 0);
        if candidate && kind < 2 && !self.injected[kind] && self.waiting.is_none() {
            self.injected[kind] = true;
            let mut reservation =
                (crate::user_runtime::EXEC_SET_BYTES as u64).next_power_of_two() / 2;
            while reservation != 0 {
                match runtime.service_io(expected, reservation, || ((), 0)) {
                    crate::user_runtime::ServiceIo::Complete { .. }
                    | crate::user_runtime::ServiceIo::Wait { .. } => {}
                    other => panic!("TCP4_RX_DRAIN {other:?}"),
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
        attribution
    }
    pub(super) fn waiting(&mut self, index: usize, bytes: &[u8]) {
        if let Some(wait) = self.waiting.as_mut().filter(|w| w.index == index) {
            assert_eq!((bytes.len(), hash(bytes)), (wait.len, wait.hash));
            if !wait.observed {
                machine::print(format_args!(
                    "TCP4_RX_WAIT kind={} index={} bytes={} preserved=1\n",
                    label(wait.kind),
                    index,
                    bytes.len()
                ));
            }
            wait.observed = true;
        }
    }
    pub(super) fn processed(
        &mut self,
        index: usize,
        bytes: &[u8],
        attribution: RxAttribution,
        charged: u64,
        expected: IoOwner,
    ) {
        assert_eq!(charged, bytes.len() as u64, "TCP4_RX_EXACT_WIRE_CHARGE");
        if let Some(wait) = self.waiting.filter(|w| w.index == index) {
            assert!(
                wait.observed,
                "TCP4_RX_INJECTED_MUST_WAIT kind={}",
                label(wait.kind)
            );
            assert_eq!((bytes.len(), hash(bytes)), (wait.len, wait.hash));
            self.retried[wait.kind] = true;
            self.waiting = None;
            machine::print(format_args!(
                "TCP4_RX_RETRY kind={} index={} bytes={} preserved=1\n",
                label(wait.kind),
                index,
                bytes.len()
            ));
        }
        let kind = packet_kind(bytes);
        let class = if matches!(attribution, RxAttribution::Stream { .. }) {
            assert!(kind < 2);
            self.bytes[kind] += charged;
            self.frames[kind] += 1;
            assert_eq!(attribution.owner(), expected);
            "socket"
        } else {
            self.control += charged;
            "control"
        };
        machine::print(format_args!("TCP4_RX_WIRE index={} hex=", index));
        for b in bytes {
            machine::print(format_args!("{:02x}", b));
        }
        machine::print(format_args!("\n"));
        machine::print(format_args!(
            "TCP4_RX_FRAME index={} bytes={} charged={} kind={} class={} task={} creator={}\n",
            index,
            bytes.len(),
            charged,
            label(kind),
            class,
            attribution.owner().task().slot(),
            expected.task().slot()
        ));
    }
    pub(super) fn done(&self, total: u64) {
        assert_eq!(self.injected, [true; 2], "TCP4_RX_DATA_ACK_WAIT_INJECTED");
        assert_eq!(self.retried, [true; 2], "TCP4_RX_DATA_ACK_WAIT_RETRIED");
        assert!(self.waiting.is_none());
        assert!(self.frames[0] >= 2 && self.frames[1] >= 1);
        assert_eq!(
            self.bytes[0] + self.bytes[1] + self.control,
            total,
            "TCP4_RX_TOTAL_WIRE"
        );
        machine::print(format_args!("TCP4_RX_RESULT data_frames={} data_bytes={} ack_frames={} ack_bytes={} control_bytes={} data_wait=1 ack_wait=1\n",self.frames[0],self.bytes[0],self.frames[1],self.bytes[1],self.control));
    }
}
