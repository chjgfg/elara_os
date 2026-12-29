//! Trusted configuration wiring; never an implicit process configuration grant.
use super::*;
use crate::network::{ManualConfigProgress, ManualNetworkConfig};
mod control;
mod supervised;

impl Service<'_> {
    pub fn apply_manual_config(
        &mut self,
        interface: InterfaceId,
        config: ManualNetworkConfig,
        now: u64,
    ) -> Result<ManualConfigProgress, Error> {
        if now < self.now_ms {
            return Err(Error::ClockReversed);
        }
        // Core preflight must precede advance: an invalid request must not
        // expire the currently applied lease, publications or descriptions.
        let progress = self.network.apply_manual_config(interface, config, now)?;
        self.advance(now)?;
        Ok(progress)
    }

    pub fn clear_manual_config(
        &mut self,
        interface: InterfaceId,
        now: u64,
    ) -> Result<ManualConfigProgress, Error> {
        if now < self.now_ms {
            return Err(Error::ClockReversed);
        }
        let progress = self.network.clear_manual_config(interface, now)?;
        self.advance(now)?;
        Ok(progress)
    }
}
