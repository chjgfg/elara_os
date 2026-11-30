//! SPI mode and clock admission shared by hardware probes and host checks.
use super::Error;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Mode0,
    Mode1,
    Mode2,
    Mode3,
}
impl Mode {
    pub const fn bits(self) -> u32 {
        match self {
            Self::Mode0 => 0,
            Self::Mode1 => 128,
            Self::Mode2 => 64,
            Self::Mode3 => 192,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wiring {
    External,
    ControllerLoopback,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub prescale: u8,
    pub serial: u8,
    pub hz: u32,
}
impl Clock {
    pub fn admit(input_hz: u32, maximum_hz: u32) -> Result<Self, Error> {
        if input_hz == 0 || maximum_hz == 0 {
            return Err(Error::Invalid);
        }
        let mut best: Option<Self> = None;
        for prescale in (2..=254u32).step_by(2) {
            for divider in 1..=256u32 {
                let denominator = prescale * divider;
                if input_hz as u64 > maximum_hz as u64 * denominator as u64 {
                    continue;
                }
                let hz = input_hz / denominator;
                if hz != 0 && best.is_none_or(|b| hz > b.hz) {
                    best = Some(Self {
                        prescale: prescale as u8,
                        serial: (divider - 1) as u8,
                        hz,
                    });
                }
            }
        }
        best.ok_or(Error::Unsupported)
    }
}
