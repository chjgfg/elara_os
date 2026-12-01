//! One explicit grant per transport; combining grants never combines bounds.
use super::{Errno, Policy, Protocol};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicySet {
    policies: [Option<Policy>; 3],
}
impl PolicySet {
    pub fn single(policy: Policy) -> Self {
        let mut policies = [None; 3];
        policies[Self::index(policy.protocol)] = Some(policy);
        Self { policies }
    }
    /// Exactly two different transports. No duplicate, implicit, or merged grant.
    pub fn pair(first: Policy, second: Policy) -> Result<Self, Errno> {
        if first.protocol == second.protocol {
            return Err(Errno::Invalid);
        }
        let mut result = Self::single(first);
        result.policies[Self::index(second.protocol)] = Some(second);
        Ok(result)
    }
    /// Three distinct transport/address-family grants; bounds never merge.
    pub fn triple(first: Policy, second: Policy, third: Policy) -> Result<Self, Errno> {
        let mut result = Self::pair(first, second)?;
        if third.protocol == first.protocol || third.protocol == second.protocol {
            return Err(Errno::Invalid);
        }
        result.policies[Self::index(third.protocol)] = Some(third);
        Ok(result)
    }
    fn index(protocol: Protocol) -> usize {
        match protocol {
            Protocol::Udp => 0,
            Protocol::Tcp => 1,
            Protocol::Udp6 => 2,
        }
    }
    pub(super) fn get(self, protocol: Protocol) -> Result<Policy, Errno> {
        self.policies[Self::index(protocol)].ok_or(Errno::Permission)
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = Policy> + '_ {
        self.policies.iter().flatten().copied()
    }
}
