//! Boot policy, not observed traffic, determines whether silence is legal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WireExpectation {
    NoWireControl,
    NetworkProbe,
    OfflineConsole,
}
impl WireExpectation {
    pub(super) const fn for_profile(no_wire_control: bool, default_boot: bool) -> Self {
        if no_wire_control {
            Self::NoWireControl
        } else if default_boot {
            Self::OfflineConsole
        } else {
            Self::NetworkProbe
        }
    }

    pub(super) const fn requires_irq(self, tx: u64, rx: u64) -> bool {
        match self {
            Self::NoWireControl => false,
            Self::NetworkProbe => true,
            Self::OfflineConsole => tx != 0 || rx != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WireExpectation;
    use core::{assert, assert_eq};

    #[test]
    fn default_console_may_exit_without_a_successful_network() {
        let profile = WireExpectation::for_profile(false, true);
        assert_eq!(
            profile,
            WireExpectation::OfflineConsole,
            "default console must permit offline teardown"
        );
        assert!(!profile.requires_irq(0, 0));
        assert!(profile.requires_irq(1, 0));
        assert!(profile.requires_irq(0, 1));
        assert!(profile.requires_irq(241, 241));
    }

    #[test]
    fn network_probe_cannot_infer_permission_from_silence() {
        let profile = WireExpectation::for_profile(false, false);
        assert_eq!(profile, WireExpectation::NetworkProbe);
        assert!(profile.requires_irq(0, 0));
        assert!(profile.requires_irq(1, 0));
        assert!(profile.requires_irq(0, 1));
        assert!(profile.requires_irq(241, 241));
    }

    #[test]
    fn no_wire_control_precedes_the_default_console() {
        for default_boot in [false, true] {
            let profile = WireExpectation::for_profile(true, default_boot);
            assert_eq!(profile, WireExpectation::NoWireControl);
            assert!(!profile.requires_irq(0, 0));
            // The caller still asserts exact zero TX/RX/dropped for controls.
            assert!(!profile.requires_irq(1, 1));
        }
    }
}
