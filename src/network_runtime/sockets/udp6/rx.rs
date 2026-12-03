//! Exact readable UDP6 ownership; uncertain or unreferenced candidates stay
//! on the existing network worker's original Runtime budget.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlReason6 {
    NoReadableDescription,
    AmbiguousDescription,
    NoProcessCreator,
    NoActiveReader,
}

impl Service<'_> {
    pub(in crate::network_runtime::sockets) fn udp6_rx_attribution<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        candidate: (SocketId, Endpoint6, Endpoint6),
        control: IoOwner,
    ) -> RxAttribution {
        let (socket, local, peer) = candidate;
        let fallback = |reason| RxAttribution::Control6 {
            owner: control,
            candidate,
            reason,
        };
        let mut description = None;
        for entry in self.descriptions.iter().flatten() {
            let Peer::V6(expected_peer) = entry.peer else {
                continue;
            };
            if entry.socket != socket
                || entry.references == 0
                || !entry.read
                || expected_peer != peer
                || self.network.udp_endpoint6(entry.socket).ok() != Some(local)
            {
                continue;
            }
            if description.is_some() {
                return fallback(ControlReason6::AmbiguousDescription);
            }
            description = Some((entry.id, entry.creator));
        }
        let Some((object, creator)) = description else {
            return fallback(ControlReason6::NoReadableDescription);
        };
        let wire::Creator::Process(creator) = creator else {
            return fallback(ControlReason6::NoProcessCreator);
        };
        match runtime.socket_read_io_owner(&self.key, object, SocketIoKind::Datagram, creator) {
            Ok(SocketIoOwner::Creator(owner)) => RxAttribution::Datagram6 {
                object,
                socket,
                local,
                peer,
                owner,
                inherited: false,
            },
            Ok(SocketIoOwner::Inherited(owner)) => RxAttribution::Datagram6 {
                object,
                socket,
                local,
                peer,
                owner,
                inherited: true,
            },
            Ok(SocketIoOwner::Unreferenced) | Err(_) => fallback(ControlReason6::NoActiveReader),
        }
    }
}

#[cfg(test)]
impl Service<'_> {
    pub(crate) fn assert_udp6_rx_description_guards<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &Runtime<B, F, V, M, C>,
        interface: InterfaceId,
        own_frame: &[u8],
        worker_owner: IoOwner,
        target: u64,
    ) {
        let target_slot = self
            .descriptions
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.id == target))
            .unwrap();
        let original = self.descriptions[target_slot].unwrap();
        self.descriptions[target_slot].as_mut().unwrap().read = false;
        assert!(
            matches!(self.rx_attribution(runtime, interface, own_frame, worker_owner),
        RxAttribution::Control6 { owner, reason: ControlReason6::NoReadableDescription, .. }
        if owner == worker_owner),
            "UDP6 write-only descriptions cannot supply an RX owner"
        );
        self.descriptions[target_slot] = Some(original);
        self.descriptions[target_slot].as_mut().unwrap().references = 0;
        assert!(matches!(
            self.rx_attribution(runtime, interface, own_frame, worker_owner),
            RxAttribution::Control6 {
                reason: ControlReason6::NoReadableDescription,
                ..
            }
        ));
        self.descriptions[target_slot] = Some(original);
        let unused = self.descriptions.iter().position(Option::is_none).unwrap();
        self.descriptions[unused] = Some(original);
        assert!(
            matches!(self.rx_attribution(runtime, interface, own_frame, worker_owner),
        RxAttribution::Control6 { owner, reason: ControlReason6::AmbiguousDescription, .. }
        if owner == worker_owner),
            "UDP6 ambiguous descriptions remain worker owned"
        );
        self.descriptions[unused] = None;
        self.descriptions[target_slot].as_mut().unwrap().id = u64::MAX - 1;
        assert!(
            matches!(
                self.rx_attribution(runtime, interface, own_frame, worker_owner),
                RxAttribution::Control6 {
                    reason: ControlReason6::NoActiveReader,
                    ..
                }
            ),
            "UDP6 descriptions without owned Runtime references remain worker owned"
        );
        self.descriptions[target_slot] = Some(original);
    }
}
