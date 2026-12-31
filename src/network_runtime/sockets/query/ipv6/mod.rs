//! One read of the original tables under an exact extended query grant.
use super::*;
use crate::network::{
    ipv6::{
        addressing::{SlaacRetirement6, SlaacState6},
        nud::{Mode, ProbePhase, ResolutionStatus, State},
        ra::{Lifetime6, RouterDiscovery6, RA_PREFIXES, RA_ROUTERS},
        rs::RouterSolicitation6,
    },
    NeighborSnapshot6, NEIGHBORS,
};
const ADDRESSES: usize = 96;
const ROUTERS: usize = ADDRESSES + 64 * crate::network::ipv6::addressing::IPV6_ADDRESSES;
const PREFIXES: usize = ROUTERS + 32 * RA_ROUTERS;
const NEIGHBOR_ROWS: usize = PREFIXES + 32 * RA_PREFIXES;
const _: () = assert!(NEIGHBOR_ROWS + 48 * NEIGHBORS <= QUERY_BYTES && INTERFACES <= 8);

impl Service<'_> {
    /// Privileged opt-in. A slot bit only has meaning after full ID validation.
    pub fn authorize_ipv6_query<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        pid: Pid,
        id: InterfaceId,
    ) -> Result<(), Errno> {
        runtime.io_owner(pid).map_err(|_| Errno::Permission)?;
        self.network.config(id).map_err(errno)?;
        let grant = self
            .domains
            .iter_mut()
            .flatten()
            .find(|d| d.pid == pid)
            .and_then(|d| d.query.as_mut())
            .ok_or(Errno::Permission)?;
        if !grant.interfaces.contains(&Some(id)) {
            return Err(Errno::Permission);
        }
        let bit = 1 << id.slot;
        if grant.ipv6_details & bit != 0 {
            return Err(Errno::Busy);
        }
        runtime.bind_socket_service(pid, &self.key)?;
        grant.ipv6_details |= bit;
        Ok(())
    }

    pub(in crate::network_runtime::sockets) fn query_ipv6_snapshot(
        &self,
        caller: Pid,
        index: u64,
        output: &mut [u8; QUERY_BYTES],
    ) -> Result<(), Errno> {
        let (id, grant) = self.query_target(caller, index)?;
        if grant.ipv6_details & (1 << id.slot) == 0 {
            return Err(Errno::Permission);
        }
        let net = &self.network;
        let interface = net.interface_snapshot(id).map_err(errno)?;
        let mut b = [0; QUERY_BYTES];
        put(&mut b, 0, 1);
        put(&mut b, 8, QUERY_BYTES as u64);
        put(&mut b, 16, index);
        put(&mut b, 24, net.observation_time_ms());
        b[32] = u8::from(interface.up);
        if let Some((config, _)) = interface.ipv6 {
            b[42] = config.prefix();
            if let Some(gateway) = config.gateway() {
                b[43] = 1;
                b[80..96].copy_from_slice(&gateway.0);
            }
            let rs = net.ipv6_router_solicitation(id).map_err(errno)?;
            b[38] = rs.accepted();
            b[37] = match rs {
                RouterSolicitation6::Disabled => 0,
                RouterSolicitation6::AwaitingAddress => 1,
                RouterSolicitation6::StaticGateway => 2,
                RouterSolicitation6::Ready { .. } => 3,
                RouterSolicitation6::Queued { .. } => 4,
                RouterSolicitation6::Submitted { .. } => 5,
                RouterSolicitation6::Waiting { retry_at, .. } => {
                    put(&mut b, 48, retry_at);
                    6
                }
                RouterSolicitation6::Exhausted { .. } => 7,
                RouterSolicitation6::RouterReceived { .. } => 8,
                RouterSolicitation6::ClockExhausted { .. } => 9,
            };
        } else if interface.config.link() == Link::Loopback {
            b[42] = 128;
        }
        b[35] = match net.ipv6_slaac(id).map_err(errno)?.state {
            SlaacState6::Disabled => 0,
            SlaacState6::AwaitingRouterDiscovery => 1,
            SlaacState6::AwaitingControlAddress => 2,
            SlaacState6::AwaitingPrefix => 3,
            SlaacState6::Tentative { .. } => 4,
            SlaacState6::CandidatePreferred(_) => 5,
            SlaacState6::CandidateDeprecated(_) => 6,
            SlaacState6::Duplicate(_) => 7,
            SlaacState6::ClockExhausted(_) => 8,
            SlaacState6::Retired { id, reason } => {
                b[36] = match reason {
                    SlaacRetirement6::ValidLifetimeExpired => 1,
                    SlaacRetirement6::AdvertisedWithdrawal => 2,
                    SlaacRetirement6::PolicyChanged => 3,
                    SlaacRetirement6::RouterDiscoveryDisabled => 4,
                    SlaacRetirement6::LinkCycle => 5,
                };
                put(&mut b, 56, id.generation());
                b[64..80].copy_from_slice(&id.address().0);
                9
            }
        };
        for (slot, entry) in net
            .ipv6_address_table(id)
            .map_err(errno)?
            .into_iter()
            .enumerate()
        {
            let Some(address) = entry else { continue };
            let start = ADDRESSES + slot * 64;
            let row = &mut b[start..start + 64];
            row[..16].copy_from_slice(&address.id.address().0);
            put(row, 16, address.id.generation());
            let (dad, deadline) = match address.dad {
                AddressState6::ProbeNeeded { not_before } => (1, not_before),
                AddressState6::ProbeQueued => (2, 0),
                AddressState6::ProbeSubmitted => (3, 0),
                AddressState6::Waiting { until } => (4, until),
                AddressState6::Preferred => (5, 0),
                AddressState6::Duplicate => (6, 0),
                AddressState6::ClockExhausted => (7, 0),
            };
            put(row, 24, deadline);
            row[48] = dad;
            row[49] = u8::from(address.active);
            lifetime(row, 32, 50, address.preferred);
            lifetime(row, 40, 51, address.valid);
        }
        if let RouterDiscovery6::Enabled { routers, prefixes } =
            net.ipv6_router_discovery(id).map_err(errno)?
        {
            b[33] = 1;
            for router in routers.into_iter().flatten() {
                let pos = ROUTERS + usize::from(b[39]) * 32;
                let row = &mut b[pos..pos + 32];
                row[..16].copy_from_slice(&router.address.0);
                lifetime(row, 16, 24, router.lifetime);
                b[39] += 1;
            }
            for prefix in prefixes.into_iter().flatten() {
                let pos = PREFIXES + usize::from(b[40]) * 32;
                let row = &mut b[pos..pos + 32];
                row[..16].copy_from_slice(&prefix.network.0);
                lifetime(row, 16, 24, prefix.lifetime);
                row[25] = prefix.length;
                b[40] += 1;
            }
        }
        if let Mode::Detect(_) = net.ipv6_neighbor_timers(id).map_err(errno)? {
            b[34] = 1;
            for target in net.ipv6_neighbor_targets(id).map_err(errno)? {
                let pos = NEIGHBOR_ROWS + usize::from(b[41]) * 48;
                let row = &mut b[pos..pos + 48];
                row[..16].copy_from_slice(&target.0);
                neighbor(row, net.ipv6_neighbor(id, target).map_err(errno)?)?;
                b[41] += 1;
            }
        }
        *output = b;
        Ok(())
    }
}

fn lifetime(row: &mut [u8], at: usize, kind: usize, value: Lifetime6) {
    match value {
        Lifetime6::Until(until) => {
            row[kind] = 1;
            put(row, at, until);
        }
        Lifetime6::Infinite => row[kind] = 2,
    }
}

fn neighbor(row: &mut [u8], entry: NeighborSnapshot6) -> Result<(), Errno> {
    let (state, phase, accepted, deadline) = match entry {
        NeighborSnapshot6::ResolutionOnly | NeighborSnapshot6::Absent => {
            return Err(Errno::Invalid)
        }
        NeighborSnapshot6::Incomplete(status) => match status {
            ResolutionStatus::Ready { accepted } => (1, 1, accepted, 0),
            ResolutionStatus::Queued { accepted } => (1, 2, accepted, 0),
            ResolutionStatus::Submitted { accepted } => (1, 3, accepted, 0),
            ResolutionStatus::Waiting { accepted, retry_at } => (1, 4, accepted, retry_at),
            ResolutionStatus::Failed => (6, 0, 0, 0),
        },
        NeighborSnapshot6::Cached { mac, state, router } => {
            row[17] = u8::from(router);
            row[32..38].copy_from_slice(&mac.0);
            match state {
                State::Reachable { until } => (2, 0, 0, until),
                State::Stale => (3, 0, 0, 0),
                State::Delay { until } => (4, 0, 0, until),
                State::Probe { accepted, phase } => match phase {
                    ProbePhase::Ready => (5, 1, accepted, 0),
                    ProbePhase::Queued => (5, 2, accepted, 0),
                    ProbePhase::Submitted => (5, 3, accepted, 0),
                    ProbePhase::Waiting { retry_at } => (5, 4, accepted, retry_at),
                },
                State::Failed => (6, 0, 0, 0),
            }
        }
    };
    row[16] = state;
    row[18] = phase;
    row[19] = accepted;
    put(row, 24, deadline);
    Ok(())
}
