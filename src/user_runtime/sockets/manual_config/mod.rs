//! Fixed manual IPv4 configuration wire format; no Network dependency.
use super::Errno;
pub const MANUAL_CONFIG_BYTES: usize = 160;
pub const MANUAL_CONTROL_BYTES: usize = 256;
pub const MANUAL_ROUTES: usize = 8;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualIpv4Route {
    pub network: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
    pub metric: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualIpv4Config {
    pub address: [u8; 4],
    pub prefix: u8,
    pub dns: [Option<[u8; 4]>; 2],
    pub routes: [Option<ManualIpv4Route>; MANUAL_ROUTES],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualConfigAction {
    Read,
    Apply(ManualIpv4Config),
    Clear,
}
impl ManualIpv4Config {
    pub fn encode(self) -> [u8; MANUAL_CONFIG_BYTES] {
        let mut bytes = [0; MANUAL_CONFIG_BYTES];
        bytes[..8].copy_from_slice(&1u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&(MANUAL_CONFIG_BYTES as u64).to_le_bytes());
        bytes[16..20].copy_from_slice(&self.address);
        bytes[20] = self.prefix;
        for (i, dns) in self.dns.into_iter().enumerate() {
            if let Some(dns) = dns {
                bytes[21] |= 1 << i;
                bytes[24 + i * 4..28 + i * 4].copy_from_slice(&dns);
            }
        }
        for (i, route) in self.routes.into_iter().enumerate() {
            if let Some(route) = route {
                let at = 32 + i * 16;
                bytes[at..at + 4].copy_from_slice(&route.network);
                bytes[at + 4] = route.prefix;
                bytes[at + 5] = 1;
                bytes[at + 6..at + 8].copy_from_slice(&route.metric.to_le_bytes());
                if let Some(gateway) = route.gateway {
                    bytes[at + 5] |= 2;
                    bytes[at + 8..at + 12].copy_from_slice(&gateway);
                }
            }
        }
        bytes
    }
    pub(crate) fn decode(bytes: &[u8; MANUAL_CONFIG_BYTES]) -> Result<Self, Errno> {
        if bytes[..8] != 1u64.to_le_bytes()
            || bytes[8..16] != (MANUAL_CONFIG_BYTES as u64).to_le_bytes()
            || bytes[20] > 32
            || bytes[21] > 3
            || bytes[22..24] != [0; 2]
        {
            return Err(Errno::Invalid);
        }
        let mut config = Self {
            address: bytes[16..20].try_into().expect("IPv4 bytes"),
            prefix: bytes[20],
            dns: [None; 2],
            routes: [None; MANUAL_ROUTES],
        };
        for (i, slot) in config.dns.iter_mut().enumerate() {
            let dns: [u8; 4] = bytes[24 + i * 4..28 + i * 4]
                .try_into()
                .expect("DNS IPv4 bytes");
            if bytes[21] & (1 << i) != 0 {
                *slot = Some(dns);
            } else if dns != [0; 4] {
                return Err(Errno::Invalid);
            }
        }
        for (i, slot) in config.routes.iter_mut().enumerate() {
            let at = 32 + i * 16;
            if bytes[at + 5] == 0 {
                if bytes[at..at + 16] != [0; 16] {
                    return Err(Errno::Invalid);
                }
                continue;
            }
            if bytes[at + 5] != 1 && bytes[at + 5] != 3
                || bytes[at + 4] > 32
                || bytes[at + 12..at + 16] != [0; 4]
            {
                return Err(Errno::Invalid);
            }
            let gateway = if bytes[at + 5] & 2 != 0 {
                Some(bytes[at + 8..at + 12].try_into().expect("gateway bytes"))
            } else {
                if bytes[at + 8..at + 12] != [0; 4] {
                    return Err(Errno::Invalid);
                }
                None
            };
            *slot = Some(ManualIpv4Route {
                network: bytes[at..at + 4].try_into().expect("route IPv4 bytes"),
                prefix: bytes[at + 4],
                gateway,
                metric: u16::from_le_bytes(bytes[at + 6..at + 8].try_into().expect("metric bytes")),
            });
        }
        Ok(config)
    }
}
