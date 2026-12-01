//! One explicit grant per transport; combining grants never combines bounds.
use super::{Errno, Policy, Protocol};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicySet {
    policies: [Option<Policy>; 2],
}
impl PolicySet {
    pub fn single(policy: Policy) -> Self {
        let mut policies = [None; 2];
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
    fn index(protocol: Protocol) -> usize {
        match protocol {
            Protocol::Udp => 0,
            Protocol::Tcp => 1,
        }
    }
    pub(super) fn get(self, protocol: Protocol) -> Result<Policy, Errno> {
        self.policies[Self::index(protocol)].ok_or(Errno::Permission)
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = Policy> + '_ {
        self.policies.iter().flatten().copied()
    }
}
