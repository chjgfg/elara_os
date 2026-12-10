//! Wire bytes of one established TCP4/TCP6 connection; not TCP CPU cost.
use super::*;
use crate::network::{
    ingress::{Tcp4Ingress, Tcp6Ingress},
    tcp::channels::{IngressBinding, ReadBinding6, ReadPhase6},
};
use core::matches;
#[cfg(test)]
use core::{assert, assert_eq};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpRxControl {
    Transport,
    Ambiguous,
    MissingDescription,
    IneligibleDescription,
    Unreferenced,
}

#[cfg(test)]
impl Service<'_> {
    pub(crate) fn assert_tcp6_rx_description_guards<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &Runtime<B, F, V, M, C>,
        interface: InterfaceId,
        frame: &[u8],
        worker: IoOwner,
        target: u64,
    ) {
        let slot = self.tcp_index(target).unwrap();
        let original = self.tcp_descriptions[slot].unwrap();
        for mode in 0..10 {
            let mut changed = original;
            let wanted = match mode {
                0 => {
                    changed.references = 0;
                    TcpRxControl::IneligibleDescription
                }
                1 => {
                    changed.read = false;
                    TcpRxControl::IneligibleDescription
                }
                2 => {
                    changed.policy.protocol = Protocol::Tcp;
                    TcpRxControl::IneligibleDescription
                }
                3 => {
                    changed.access = TcpAccess::Pending;
                    TcpRxControl::IneligibleDescription
                }
                4 => {
                    changed.access = TcpAccess::Denied;
                    TcpRxControl::IneligibleDescription
                }
                5 => {
                    changed.policy.local = [81; 2];
                    TcpRxControl::IneligibleDescription
                }
                6 => {
                    changed.policy.remote = [53001; 2];
                    TcpRxControl::IneligibleDescription
                }
                7 => {
                    changed.policy.network = PolicyAddress::V6(Ipv6::UNSPECIFIED);
                    changed.policy.prefix = 128;
                    TcpRxControl::IneligibleDescription
                }
                8 => {
                    changed.creator = wire::Creator::UnattributedAccept;
                    TcpRxControl::Unreferenced
                }
                9 => {
                    changed.id = u64::MAX;
                    TcpRxControl::Unreferenced
                }
                _ => unreachable!(),
            };
            self.tcp_descriptions[slot] = Some(changed);
            let before = runtime.io_totals();
            assert!(
                matches!(self.rx_attribution(runtime, interface, frame, worker),
                    RxAttribution::StreamControl6 { owner, reason, .. }
                    if owner == worker && reason == wanted),
                "TCP6 description gate {mode} must retain explicit worker ownership"
            );
            assert_eq!(runtime.io_totals(), before, "preview cannot charge a task");
            self.tcp_descriptions[slot] = Some(original);
        }
        self.tcp_descriptions[slot] = None;
        assert!(matches!(
            self.rx_attribution(runtime, interface, frame, worker),
            RxAttribution::StreamControl6 {
                reason: TcpRxControl::MissingDescription,
                ..
            }
        ));
        self.tcp_descriptions[slot] = Some(original);
        let spare = self
            .tcp_descriptions
            .iter()
            .position(Option::is_none)
            .unwrap();
        self.tcp_descriptions[spare] = Some(original);
        assert!(
            matches!(
                self.rx_attribution(runtime, interface, frame, worker),
                RxAttribution::StreamControl6 { owner, reason: TcpRxControl::Ambiguous, .. } if owner == worker
            ),
            "two matching descriptions must never pick the first reader"
        );
        self.tcp_descriptions[spare] = None;
    }
}
impl Service<'_> {
    #[cfg(test)]
    pub(crate) fn tcp_rx_state_for_test(&self, object: u64) -> crate::network::tcp::State {
        let d = self.tcp_descriptions[self.tcp_index(object).unwrap()].unwrap();
        let at = self.tcp_pool_index(d.interface).unwrap();
        self.tcp_pools[at]
            .as_ref()
            .unwrap()
            .1
            .state(&self.network, d.channel)
            .unwrap()
    }
    #[cfg(test)]
    pub(crate) fn tcp_rx_debug_for_test(&self, object: u64) -> (usize, std::string::String) {
        let d = self.tcp_descriptions[self.tcp_index(object).unwrap()].unwrap();
        let at = self.tcp_pool_index(d.interface).unwrap();
        self.tcp_pools[at]
            .as_ref()
            .unwrap()
            .1
            .ingress_debug_for_test(&self.network, d.channel)
            .unwrap()
    }
    pub(super) fn tcp_rx_attribution<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        ingress: Tcp4Ingress,
        control: IoOwner,
    ) -> RxAttribution {
        let fallback = |reason| RxAttribution::StreamControl {
            owner: control,
            local: ingress.local(),
            peer: ingress.peer(),
            reason,
        };
        let Ok(at) = self.tcp_pool_index(ingress.interface()) else {
            return fallback(TcpRxControl::Transport);
        };
        let Some((_, pool)) = self.tcp_pools[at].as_ref() else {
            return fallback(TcpRxControl::Transport);
        };
        let channel = match pool.ingress_binding(&self.network, ingress) {
            Ok(IngressBinding::Established(channel)) => channel,
            Ok(IngressBinding::Ambiguous) => return fallback(TcpRxControl::Ambiguous),
            Ok(IngressBinding::TransportControl) | Err(_) => {
                return fallback(TcpRxControl::Transport)
            }
        };
        let mut found = None;
        for d in self.tcp_descriptions.iter().flatten() {
            if d.interface != ingress.interface() || d.channel != channel {
                continue;
            }
            if found.is_some() {
                return fallback(TcpRxControl::Ambiguous);
            }
            found = Some(*d);
        }
        let Some(d) = found else {
            return fallback(TcpRxControl::MissingDescription);
        };
        if d.references == 0
            || !d.read
            || !matches!(d.policy.protocol, Protocol::Tcp | Protocol::Tcp443)
            || !matches!(d.access, TcpAccess::Allowed)
            || !d.policy.allows_endpoint(ingress.peer())
            || !(d.policy.local[0]..=d.policy.local[1]).contains(&ingress.local().port)
        {
            return fallback(TcpRxControl::IneligibleDescription);
        }
        let wire::Creator::Process(creator) = d.creator else {
            return fallback(TcpRxControl::Unreferenced);
        };
        let (owner, inherited) =
            match runtime.socket_read_io_owner(&self.key, d.id, SocketIoKind::Stream, creator) {
                Ok(SocketIoOwner::Creator(owner)) => (owner, false),
                Ok(SocketIoOwner::Inherited(owner)) => (owner, true),
                Ok(SocketIoOwner::Unreferenced) | Err(_) => {
                    return fallback(TcpRxControl::Unreferenced)
                }
            };
        RxAttribution::Stream {
            object: d.id,
            channel,
            local: ingress.local(),
            peer: ingress.peer(),
            owner,
            inherited,
        }
    }
    pub(super) fn tcp6_rx_attribution<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &self,
        runtime: &Runtime<B, F, V, M, C>,
        ingress: Tcp6Ingress,
        control: IoOwner,
    ) -> RxAttribution {
        let fallback = |reason| RxAttribution::StreamControl6 {
            owner: control,
            local: ingress.local(),
            peer: ingress.peer(),
            reason,
        };
        let Ok(at) = self.tcp_pool_index(ingress.interface()) else {
            return fallback(TcpRxControl::Transport);
        };
        let Some((_, pool)) = self.tcp_pools[at].as_ref() else {
            return fallback(TcpRxControl::Transport);
        };
        let (channel, phase) = match pool.ingress_read_binding6(&self.network, ingress) {
            Ok(ReadBinding6::Reader { channel, phase }) => (channel, phase),
            Ok(ReadBinding6::Ambiguous) => return fallback(TcpRxControl::Ambiguous),
            Ok(ReadBinding6::TransportControl) | Err(_) => {
                return fallback(TcpRxControl::Transport)
            }
        };
        let mut found = None;
        for d in self.tcp_descriptions.iter().flatten() {
            if d.interface != ingress.interface() || d.channel != channel {
                continue;
            }
            if found.is_some() {
                return fallback(TcpRxControl::Ambiguous);
            }
            found = Some(*d);
        }
        let Some(d) = found else {
            return fallback(TcpRxControl::MissingDescription);
        };
        // The original accept gate intentionally rejects half-closed sockets.
        // Revalidate those peers through a separate exact-phase read gate,
        // retaining the same actual-peer policy check without changing accept.
        let peer_allowed = match phase {
            ReadPhase6::Established => matches!(self.stream_peer_access(d), Ok(TcpAccess::Allowed)),
            ReadPhase6::FinWait1 | ReadPhase6::FinWait2 => matches!(
                pool.ingress_read_peer6(&self.network, d.channel, phase),
                Ok(peer) if peer == ingress.peer() && d.policy.allows_endpoint6(peer)
            ),
        };
        if d.references == 0
            || !d.read
            || d.policy.protocol != Protocol::Tcp6
            || !matches!(d.access, TcpAccess::Allowed)
            || !d.policy.allows_endpoint6(ingress.peer())
            || !(d.policy.local[0]..=d.policy.local[1]).contains(&ingress.local().port)
            || !peer_allowed
        {
            return fallback(TcpRxControl::IneligibleDescription);
        }
        let wire::Creator::Process(creator) = d.creator else {
            return fallback(TcpRxControl::Unreferenced);
        };
        let (owner, inherited) =
            match runtime.socket_read_io_owner(&self.key, d.id, SocketIoKind::Stream, creator) {
                Ok(SocketIoOwner::Creator(owner)) => (owner, false),
                Ok(SocketIoOwner::Inherited(owner)) => (owner, true),
                Ok(SocketIoOwner::Unreferenced) | Err(_) => {
                    return fallback(TcpRxControl::Unreferenced)
                }
            };
        RxAttribution::Stream6 {
            object: d.id,
            channel,
            local: ingress.local(),
            peer: ingress.peer(),
            owner,
            inherited,
        }
    }
}
