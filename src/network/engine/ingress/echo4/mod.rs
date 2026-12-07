//! Stateless Echo4 ownership observations through the original IPv4 gates.
use super::*;
use crate::network::ingress::{Echo4Ingress, Echo4Preview, Echo4Skip};

impl Network {
    /// Observe a valid local Echo reply without polling, consuming queues,
    /// changing counters, advancing time, or spending any caller's budget.
    /// Other transports retain their original path even when malformed.
    /// The serialized caller must still authorize and charge actual ingest.
    pub fn preview_echo4_ingress(
        &self,
        interface: InterfaceId,
        bytes: &[u8],
    ) -> Result<Echo4Preview, Error> {
        let at = self.interface_index(interface)?;
        // Classification only: these bytes cannot make a candidate until the
        // shared validating path below repeats the original IPv4 gates.
        let ip_bytes = match self.interface(at).config.link {
            Link::Loopback => bytes,
            Link::Ethernet(_) => {
                if bytes.get(12..14) != Some(&[0x08, 0x00]) {
                    return Ok(Echo4Preview::Worker(Echo4Skip::NotEcho));
                }
                &bytes[14..]
            }
        };
        if ip_bytes.first().is_none_or(|first| first >> 4 != 4) || ip_bytes.get(9) != Some(&1) {
            return Ok(Echo4Preview::Worker(Echo4Skip::NotEcho));
        }
        let ip = match self.preview_local_ipv4_ingress_typed(interface, bytes)? {
            LocalIpv4Ingress::Candidate(ip) => ip,
            LocalIpv4Ingress::Worker(reason) => return Ok(Echo4Preview::Worker(reason)),
        };
        if ip.data.len() < 8 {
            return Ok(Echo4Preview::Worker(Echo4Skip::Truncated));
        }
        if wire::checksum(ip.data) != 0 {
            return Ok(Echo4Preview::Worker(Echo4Skip::Checksum));
        }
        if ip.data[0] != 0 {
            return Ok(Echo4Preview::Worker(Echo4Skip::NotReply));
        }
        if ip.data[1] != 0 {
            return Ok(Echo4Preview::Worker(Echo4Skip::InvalidCode));
        }
        Ok(Echo4Preview::Candidate(Echo4Ingress {
            interface,
            local: ip.destination,
            peer: ip.source,
            identifier: wire::word(ip.data, 4),
            sequence: wire::word(ip.data, 6),
        }))
    }
}

#[cfg(test)]
mod tests;
