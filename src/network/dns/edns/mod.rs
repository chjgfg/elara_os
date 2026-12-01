//! Explicit EDNS(0) advertisement and bounded, non-cached OPT metadata.
//! DO requests DNSSEC records; it is never evidence of signature validation.
use super::{wire, Failure, Name, Pending, RecordType, Resolution, Resolver, MESSAGE_BYTES};
use crate::network::{InterfaceId, Network, UDP_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdnsFallback {
    AcceptLegacy,
    RequireEdns,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdnsConfig {
    payload: u16,
    dnssec_records: bool,
    fallback: EdnsFallback,
}
impl EdnsConfig {
    pub fn new(
        payload: u16,
        dnssec_records: bool,
        fallback: EdnsFallback,
    ) -> Result<Self, Failure> {
        if !(512..=UDP_BYTES).contains(&(payload as usize)) {
            return Err(Failure::InvalidConfig);
        }
        Ok(Self {
            payload,
            dnssec_records,
            fallback,
        })
    }
    pub fn udp_payload_size(self) -> u16 {
        self.payload
    }
    pub fn fallback(self) -> EdnsFallback {
        self.fallback
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdnsMetadata {
    /// Server receive capacity, not permission to exceed our advertised size.
    pub udp_payload_size: u16,
    pub version: u8,
    /// Untrusted peer DO bit; never an authenticated-data verdict.
    pub dnssec_records: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdnsStatus {
    NotRequested,
    AwaitingResponse,
    LegacyResponse,
    Negotiated(EdnsMetadata),
}
pub(super) struct Opt {
    pub metadata: EdnsMetadata,
    pub extended_rcode: u8,
}
impl Resolver {
    pub fn open_with_edns(
        network: &mut Network,
        interface: InterfaceId,
        config: super::Config,
        edns: EdnsConfig,
    ) -> Result<Self, Failure> {
        let mut resolver = Self::open(network, interface, config)?;
        resolver.edns = Some(edns);
        Ok(resolver)
    }
    /// Capability metadata of the accepted response; it is not cached with A/AAAA.
    pub fn edns_status(&self, id: super::QueryId) -> Result<EdnsStatus, Failure> {
        Ok(self.pending[self.slot(id)?]
            .expect("validated query")
            .edns_status)
    }
    pub(super) fn encode_query(
        &self,
        nonce: u16,
        name: Name,
        kind: RecordType,
        out: &mut [u8; MESSAGE_BYTES],
    ) -> usize {
        let at = wire::query(nonce, name, kind, out);
        let Some(config) = self.edns else {
            return at;
        };
        out[11] = 1;
        out[at] = 0;
        out[at + 1..at + 3].copy_from_slice(&41u16.to_be_bytes());
        out[at + 3..at + 5].copy_from_slice(&config.payload.to_be_bytes());
        // EDNS version 0, zero extended request RCODE and reserved flags.
        out[at + 5..at + 11].fill(0);
        if config.dnssec_records {
            out[at + 7] = 0x80;
        }
        at + 11
    }
    pub(super) fn parse_response(
        &mut self,
        slot: usize,
        bytes: &[u8],
        tcp: bool,
    ) -> Result<(Resolution, u32), Failure> {
        let Pending {
            nonce, name, kind, ..
        } = self.pending[slot].expect("matched query");
        let Some(config) = self.edns else {
            return if tcp {
                wire::tcp_response(bytes, nonce, name, kind)
            } else {
                wire::response(bytes, nonce, name, kind)
            };
        };
        let (answer, status) = wire::edns_response(bytes, nonce, name, kind, config, tcp)?;
        self.pending[slot]
            .as_mut()
            .expect("matched query")
            .edns_status = status;
        Ok(answer)
    }
}
pub(super) fn read_opt(bytes: &[u8], cursor: &mut usize) -> Result<Opt, Failure> {
    let at = *cursor;
    let header = bytes.get(at..at + 11).ok_or(Failure::Malformed)?;
    if header[..3] != [0, 0, 41] {
        return Err(Failure::Malformed);
    }
    let mut next = at + 11;
    let end = next + u16::from_be_bytes([header[9], header[10]]) as usize;
    if end > bytes.len() {
        return Err(Failure::Malformed);
    }
    let mut count = 0;
    while next < end {
        if count == 32 {
            return Err(Failure::Capacity);
        }
        let option = bytes
            .get(next..next + 4)
            .filter(|_| next + 4 <= end)
            .ok_or(Failure::Malformed)?;
        next += 4 + u16::from_be_bytes([option[2], option[3]]) as usize;
        if next > end {
            return Err(Failure::Malformed);
        }
        count += 1;
    }
    *cursor = end;
    Ok(Opt {
        metadata: EdnsMetadata {
            udp_payload_size: u16::from_be_bytes([header[3], header[4]]).max(512),
            version: header[6],
            dnssec_records: header[7] & 0x80 != 0,
        },
        extended_rcode: header[5],
    })
}

#[cfg(test)]
mod tests;
