//! Wire bytes of one established TCP4 connection; not TCP CPU/data-benefit cost.
use super::*;
use crate::network::{ingress::Tcp4Ingress, tcp::channels::IngressBinding};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpRxControl {
    Transport,
    Ambiguous,
    MissingDescription,
    IneligibleDescription,
    Unreferenced,
}
impl Service<'_> {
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
            || d.policy.protocol != Protocol::Tcp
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
}
