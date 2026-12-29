//! Authorized projection of the original applied DHCP or manual DNS publication.
use super::*;
use crate::network::dhcp::{Failure, Loss, Phase};
use crate::user_runtime::sockets::{DnsExpectation, DnsQuery, DnsQueryState, DNS_CONFIG_BYTES};

impl Service<'_> {
    pub(super) fn dns_query_snapshot(
        &mut self,
        caller: Pid,
        query: DnsQuery,
        output: &mut [u8; DNS_CONFIG_BYTES],
    ) -> Result<(), Errno> {
        // Resolve display index exclusively through this caller's original grant.
        let interface = self.query_interface(caller, query.interface_index)?;
        let mut bytes = [0; DNS_CONFIG_BYTES];
        put(&mut bytes, 0, 1);
        put(&mut bytes, 8, DNS_CONFIG_BYTES as u64);
        put(&mut bytes, 16, query.interface_index);
        put(&mut bytes, 72, self.now_ms);
        let expected = match query.expected {
            DnsExpectation::Any => None,
            DnsExpectation::Exact(identity) => Some((identity.interface_index(), identity.words())),
        };
        let (state, detail) =
            if expected.is_some_and(|(_, id)| id[0] != self.dns_publications.identity()) {
                (DnsQueryState::ForeignService, 0)
            } else if expected.is_some_and(|(index, id)| {
                index != query.interface_index
                    || id[1] != interface.instance
                    || id[2] != interface.generation
            }) {
                (DnsQueryState::Stale, 0)
            } else {
                match self.dns_snapshot(interface) {
                    DnsSnapshot::Ready {
                        publication,
                        update,
                    } => {
                        if expected.is_some_and(|(_, id)| id[3] != publication.generation()) {
                            (DnsQueryState::Stale, 0)
                        } else {
                            for (at, value) in [
                                self.dns_publications.identity(),
                                interface.instance,
                                interface.generation,
                                publication.generation(),
                            ]
                            .into_iter()
                            .enumerate()
                            {
                                put(&mut bytes, 24 + at * 8, value);
                            }
                            let source = publication.source();
                            for (at, server) in source.dns().into_iter().enumerate() {
                                if let Some(server) = server {
                                    bytes[80 + at * 4..84 + at * 4].copy_from_slice(&server.0);
                                    bytes[93] |= 1 << at;
                                }
                            }
                            bytes[88..92].copy_from_slice(&source.address().0);
                            bytes[92] = source.prefix();
                            match source {
                                DnsSource::Dhcp(lease) => {
                                    for (at, value) in [
                                        lease.obtained_at,
                                        lease.renew_at,
                                        lease.rebind_at,
                                        lease.expires_at,
                                    ]
                                    .into_iter()
                                    .enumerate()
                                    {
                                        put(&mut bytes, 96 + at * 8, value);
                                    }
                                }
                                // Byte 94 is an explicit source discriminant.
                                // Manual configuration carries no lease timestamps.
                                DnsSource::Manual { .. } => bytes[94] = 1,
                            }
                            (
                                DnsQueryState::Ready,
                                match update {
                                    DnsUpdate::Stable => 0,
                                    DnsUpdate::Renewing => 1,
                                    DnsUpdate::Rebinding => 2,
                                    DnsUpdate::CandidateBlocked => 3,
                                },
                            )
                        }
                    }
                    DnsSnapshot::Unavailable(reason) => {
                        (DnsQueryState::Unavailable, unavailable(reason))
                    }
                    DnsSnapshot::Blocked(reason) => (
                        DnsQueryState::Blocked,
                        match reason {
                            DnsBlocked::Interface(_) => 1,
                            DnsBlocked::LinkDown => 2,
                            DnsBlocked::CandidateNotApplied => 3,
                            DnsBlocked::AddressMismatch => 4,
                            DnsBlocked::LeaseExpired => 5,
                            DnsBlocked::ClockBeforeLease => 6,
                            DnsBlocked::GenerationExhausted => 7,
                        },
                    ),
                }
            };
        put(&mut bytes, 56, state as u64);
        put(&mut bytes, 64, detail);
        output.copy_from_slice(&bytes);
        Ok(())
    }
}
fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
pub(super) fn unavailable(reason: DnsUnavailable) -> u64 {
    match reason {
        DnsUnavailable::Disabled => 1,
        DnsUnavailable::NoServers => 2,
        DnsUnavailable::Pending { phase } => {
            0x100
                + match phase {
                    Phase::Selecting => 1,
                    Phase::Requesting => 2,
                    Phase::Probing => 3,
                    Phase::Bound => 4,
                    Phase::Renewing => 5,
                    Phase::Rebinding => 6,
                    Phase::Declining => 7,
                    Phase::Backoff => 8,
                    Phase::ApplyBlocked => 9,
                    Phase::Failed => 10,
                }
        }
        DnsUnavailable::Lost(loss) => {
            0x200
                + match loss {
                    Loss::Expired => 1,
                    Loss::NegativeAcknowledgement => 2,
                    Loss::AddressConflict => 3,
                    Loss::Stopped => 4,
                    Loss::LinkDown => 5,
                }
        }
        DnsUnavailable::Failed(failure) => {
            0x300
                + match failure {
                    Failure::AttemptsExhausted => 1,
                    Failure::IdentityExhausted => 2,
                    Failure::ClockExhausted => 3,
                }
        }
    }
}
pub(super) fn blocked(reason: super::DnsBlocked) -> u64 {
    match reason {
        super::DnsBlocked::Interface(_) => 1,
        super::DnsBlocked::LinkDown => 2,
        super::DnsBlocked::CandidateNotApplied => 3,
        super::DnsBlocked::AddressMismatch => 4,
        super::DnsBlocked::LeaseExpired => 5,
        super::DnsBlocked::ClockBeforeLease => 6,
        super::DnsBlocked::GenerationExhausted => 7,
    }
}
#[cfg(test)]
mod tests;
