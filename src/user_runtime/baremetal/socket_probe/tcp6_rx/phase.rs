//! Independent observations of the original pool; never production preview phases.
use super::{hash, IoOwner, Packet, Probe, Service, State};
use crate::{network_runtime::sockets::RxAttribution, user_runtime::Errno};
use core::{assert, assert_eq, format_args, matches};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Observation {
    Unbound,
    Live { object: u64, state: State },
    Unavailable { object: u64, error: Errno },
}

impl Probe {
    pub(super) fn observe(
        &mut self,
        service: &Service<'_>,
        index: usize,
        owners: [IoOwner; 2],
        bytes: &[u8],
    ) {
        self.observed[index] = match self.objects[index] {
            None => {
                super::machine::print(format_args!(
                    "TCP6_HALF_RX_UNBOUND index={} reason=NoPublishedStreamObject bytes={} hash={}\n",
                    index, bytes.len(), hash(bytes)));
                Observation::Unbound
            }
            Some(object) => match service.tcp_state(object) {
                Ok(state) => {
                    let reader = self.readers[index].unwrap_or(owners[index]);
                    super::machine::print(format_args!(
                        "TCP6_HALF_RX_PHASE index={} object={} state={state:?} bytes={} hash={} reader={reader:?}\n",
                        index, object, bytes.len(), hash(bytes)));
                    Observation::Live { object, state }
                }
                Err(error) => {
                    super::machine::print(format_args!(
                        "TCP6_HALF_RX_STATE_ERROR index={} object={} error={error:?} bytes={} hash={}\n",
                        index, object, bytes.len(), hash(bytes)));
                    Observation::Unavailable { object, error }
                }
            },
        };
    }
    pub(super) fn phase_candidate(&self, index: usize, packet: Packet) -> bool {
        if !self.established[index] || self.peer_fin[index] {
            return false;
        }
        match self.observed[index] {
            Observation::Live {
                state: State::Established,
                ..
            } => !self.local_fin[index] && matches!(packet.kind(), 0..=2),
            Observation::Live {
                state: State::FinWait1,
                ..
            } => self.local_fin[index] && packet.kind() == 1,
            Observation::Live {
                state: State::FinWait2,
                ..
            } => self.local_fin[index] && packet.kind() == 0,
            _ => false,
        }
    }
    pub(super) fn phase_kind(&self, index: usize, packet: Packet) -> usize {
        if cfg!(feature = "network-tcp6-finwait-rx-probe") {
            match (self.observed[index], packet.kind()) {
                (
                    Observation::Live {
                        state: State::FinWait1,
                        ..
                    },
                    1,
                ) => return 3,
                (
                    Observation::Live {
                        state: State::FinWait2,
                        ..
                    },
                    0,
                ) => return 4,
                _ => {}
            }
        }
        packet.kind()
    }
    pub(super) fn injection_ready(&self, index: usize, packet: Packet, kind: usize) -> bool {
        if kind == 2 {
            // A first pure FIN does not require this reader to have sent data.
            // Bind its exact sequence to the opposite accepted NIC FIN instead.
            return self.fin_end[1 - index] == Some(packet.seq.wrapping_add(1));
        }
        if kind == 3 {
            // Only the original reverse ACK of this accepted local FIN is drained.
            return self.fin_end[index] == Some(packet.ack);
        }
        if kind == 4 {
            assert!(
                self.fin_ack_polled[index],
                "TCP6_HALF_RX_DATA_AFTER_FIN_ACK_POLL"
            );
        }
        kind == 0 || self.sent_end[index].is_some()
    }
    pub(super) fn phase_unchanged(&self, service: &Service<'_>, index: usize) {
        match self.observed[index] {
            Observation::Live { object, state } => assert_eq!(
                service.tcp_state(object),
                Ok(state),
                "TCP6_HALF_RX_NO_PRE_POLL_STATE_CHANGE"
            ),
            Observation::Unavailable { object, error } => assert_eq!(
                service.tcp_state(object),
                Err(error),
                "TCP6_HALF_RX_UNAVAILABLE_UNCHANGED"
            ),
            Observation::Unbound => {}
        }
    }
    pub(super) fn phase_wait(&self, index: usize, bytes: &[u8]) {
        if let Observation::Live { object, state } = self.observed[index] {
            super::machine::print(format_args!(
                "TCP6_HALF_RX_WAIT index={} object={} state={state:?} bytes={} hash={} preserved=1 witness=0\n",
                index, object, bytes.len(), hash(bytes)));
        }
    }
    pub(super) fn phase_charge(&self, index: usize, bytes: &[u8], charged: u64, owner: IoOwner) {
        if let Observation::Live { object, state } = self.observed[index] {
            super::machine::print(format_args!(
                "TCP6_HALF_RX_CHARGE index={} object={} state={state:?} bytes={} charged={} hash={} task={} owner={owner:?}\n",
                index, object, bytes.len(), charged, hash(bytes), owner.task().slot()));
        }
    }
    pub(super) fn phase_object(&self, index: usize, attribution: RxAttribution) {
        if let RxAttribution::Stream6 { object, .. } = attribution {
            assert!(
                matches!(self.observed[index], Observation::Live { object: actual, .. } if actual == object),
                "TCP6_HALF_RX_EXACT_OBSERVED_OBJECT"
            );
        }
    }
    pub(super) fn phase_polled(&mut self, index: usize, packet: Packet) {
        if cfg!(feature = "network-tcp6-finwait-rx-probe")
            && matches!(
                packet.ingress,
                Observation::Live {
                    state: State::FinWait1,
                    ..
                }
            )
            && packet.kind() == 1
            && self.fin_end[index] == Some(packet.ack)
        {
            self.fin_ack_polled[index] = true;
            self.expect_fin_wait2[index] = true;
        }
    }
    pub(in super::super) fn after_poll(&mut self, service: &Service<'_>) {
        for index in 0..2 {
            let received = core::mem::take(&mut self.polled_received[index]);
            if received == 0 {
                continue;
            }
            if let Some(object) = self.objects[index] {
                match service.tcp_state(object) {
                    Ok(state) => {
                        if core::mem::take(&mut self.expect_fin_wait2[index]) {
                            assert_eq!(
                                state,
                                State::FinWait2,
                                "TCP6_HALF_RX_ORIGINAL_ACK_POLL_TO_FIN_WAIT2"
                            );
                        }
                        super::machine::print(format_args!(
                            "TCP6_HALF_RX_POLL index={} object={} state={state:?} received={} pending={}\n",
                            index, object, received, self.pending_len[index]));
                    }
                    Err(error) => {
                        assert!(
                            !self.expect_fin_wait2[index],
                            "TCP6_HALF_RX_FIN_ACK_STATE_AVAILABLE"
                        );
                        super::machine::print(format_args!(
                            "TCP6_HALF_RX_POLL_ERROR index={} object={} error={error:?} received={} pending={}\n",
                            index, object, received, self.pending_len[index]));
                    }
                }
            } else {
                super::machine::print(format_args!(
                    "TCP6_HALF_RX_POLL_UNBOUND index={} reason=NoPublishedStreamObject received={} pending={}\n",
                    index, received, self.pending_len[index]));
            }
        }
    }
    pub(super) fn phase_done(&self) {
        #[cfg(feature = "network-tcp6-finwait-rx-probe")]
        {
            let index = usize::from(cfg!(feature = "network-tcp6-finwait-creator-probe"));
            let mut expected = [false; 2];
            expected[index] = true;
            assert_eq!(
                self.fin_ack_polled, expected,
                "TCP6_HALF_RX_EXACT_FIRST_CLOSER"
            );
            assert_eq!(
                self.expect_fin_wait2, [false; 2],
                "TCP6_HALF_RX_NO_PENDING_PHASE_CHECK"
            );
            assert!(
                self.frames[3] > 0 && self.frames[4] > 0,
                "TCP6_HALF_RX_BOTH_PHASE_FRAMES"
            );
            super::machine::print(format_args!(
                "TCP6_HALF_RX_DONE closer={} fin_ack_frames={} fin_ack_bytes={} halfclosed_data_frames={} halfclosed_data_bytes={} fin_ack_wait=1 halfclosed_data_wait=1 actual_state=1 actual_owner=1 pending=0\n",
                if index == 0 { "inherited" } else { "creator" },
                self.frames[3], self.bytes[3], self.frames[4], self.bytes[4]));
        }
    }
}
