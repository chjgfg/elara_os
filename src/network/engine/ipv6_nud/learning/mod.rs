//! Passive source observations on the original cache (RFC 4861 §§6.3.4, 7.2.3).
use super::*;

pub(in crate::network::engine) enum Observation6 {
    Router(Option<Mac>),
    Solicitation(Mac),
}

enum Learning6 {
    Unchanged,
    RouterOnly(usize),
    Full,
    Install(usize, Neighbor),
}

impl Network {
    fn plan_learning6(&self, at: usize, source: Ipv6, observation: Observation6) -> Learning6 {
        let i = self.interface(at);
        if !matches!(i.neighbor_detection6, Mode::Detect(_)) {
            return Learning6::Unchanged;
        }
        let (option, from_router) = match observation {
            Observation6::Router(mac) => (mac, true),
            Observation6::Solicitation(mac) => (Some(mac), false),
        };
        let existing = i
            .neighbors
            .iter()
            .position(|n| n.is_some_and(|n| n.address == source));
        let Some(mac) = option else {
            return existing.map_or(Learning6::Unchanged, Learning6::RouterOnly);
        };
        // Passive traffic cannot evict a neighbor of either family. A later
        // outbound lookup can reclaim a hint until its first successful send.
        let Some(slot) = existing.or_else(|| i.neighbors.iter().position(Option::is_none)) else {
            return Learning6::Full;
        };
        let (router, usage) = match i.neighbors[slot].map(|n| n.state) {
            None => (false, NeighborUse6::Passive),
            Some(NeighborState::Incomplete6 { router, .. }) => (router, NeighborUse6::Demand),
            Some(NeighborState::Nud6 {
                reachable,
                router,
                usage,
            }) => {
                if reachable.mac() == mac {
                    return if from_router {
                        Learning6::RouterOnly(slot)
                    } else {
                        Learning6::Unchanged
                    };
                }
                (router, usage)
            }
            _ => unreachable!("Detect mode forbids legacy IPv6 entries"),
        };
        Learning6::Install(
            slot,
            Neighbor {
                address: source.into(),
                published: false,
                queued: false,
                state: NeighborState::Nud6 {
                    reachable: Reachability::stale(mac).expect("validated unicast source option"),
                    router: from_router || router,
                    usage,
                },
            },
        )
    }

    pub(in crate::network::engine) fn observe_neighbor6(
        &mut self,
        at: usize,
        source: Ipv6,
        observation: Observation6,
    ) -> Result<(), Error> {
        match self.plan_learning6(at, source, observation) {
            Learning6::Unchanged => {}
            Learning6::Full => {
                let stats = &mut self.interface_mut(at).stats;
                stats.nd_learning_full = stats.nd_learning_full.saturating_add(1);
            }
            Learning6::RouterOnly(slot) => {
                let n = self.interface_mut(at).neighbors[slot]
                    .as_mut()
                    .expect("same live slot");
                match &mut n.state {
                    NeighborState::Incomplete6 { router, .. }
                    | NeighborState::Nud6 { router, .. } => *router = true,
                    _ => unreachable!("Detect mode forbids legacy IPv6 entries"),
                }
            }
            Learning6::Install(slot, entry) => {
                // Run discard callbacks while the original Queued state is live.
                self.purge_neighbor_probes6(at, source);
                self.interface_mut(at).neighbors[slot] = Some(entry);
                self.purge_nud_transmit(at)?;
            }
        }
        Ok(())
    }
}
