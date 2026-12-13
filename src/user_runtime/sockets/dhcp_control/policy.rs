//! Bounded configurable DHCP policy; no interface identity or clock input.
use crate::user_runtime::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpPolicy {
    pub initial_delay_ms: u16,
    pub retry_ms: u32,
    pub max_attempts: u8,
    pub probe_wait_ms: u32,
    pub decline_wait_ms: u32,
    pub route_metric: u16,
}
impl Default for DhcpPolicy {
    fn default() -> Self {
        Self {
            initial_delay_ms: 0,
            retry_ms: 4000,
            max_attempts: 4,
            probe_wait_ms: 1000,
            decline_wait_ms: 10000,
            route_metric: 100,
        }
    }
}
impl DhcpPolicy {
    pub fn validate(self) -> Result<Self, Errno> {
        if self.initial_delay_ms > 1000
            || !(1000..=60000).contains(&self.retry_ms)
            || !(1..=8).contains(&self.max_attempts)
            || !(1000..=60000).contains(&self.probe_wait_ms)
            || !(10000..=600000).contains(&self.decline_wait_ms)
        {
            return Err(Errno::Invalid);
        }
        Ok(self)
    }
    pub(crate) fn decode(words: [u64; 4]) -> Result<Self, Errno> {
        if words[0] > u16::MAX as u64
            || words[1] > u32::MAX as u64
            || words[2] > u32::MAX as u64
            || words[3] >> 56 != 0
        {
            return Err(Errno::Invalid);
        }
        Self {
            initial_delay_ms: words[0] as u16,
            retry_ms: words[1] as u32,
            probe_wait_ms: words[2] as u32,
            decline_wait_ms: words[3] as u32,
            route_metric: (words[3] >> 32) as u16,
            max_attempts: (words[3] >> 48) as u8,
        }
        .validate()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpPolicyAction {
    Read,
    /// Equal policy is idempotent. Different policy requires Disabled.
    Apply(DhcpPolicy),
}
