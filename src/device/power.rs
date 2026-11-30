//! PCI PM capability parsing and ordered D0/D3hot transitions.
use super::{
    pci::{Config, Function},
    Error,
};
#[derive(Clone, Copy)]
pub struct SavedConfig {
    function: Function,
    bars: [u32; 6],
    command: u32,
    line: u8,
}
impl SavedConfig {
    pub fn save(c: &mut impl Config, function: Function) -> Result<Self, Error> {
        let command = c.read32(function.address, 4)? & 0xffff;
        if command & 4 != 0 || function.header & 0x7f != 0 {
            return Err(Error::Busy);
        }
        let mut bars = [0; 6];
        for (i, bar) in bars.iter_mut().enumerate() {
            *bar = c.read32(function.address, 16 + i as u16 * 4)?;
        }
        Ok(Self {
            function,
            bars,
            command,
            line: c.read32(function.address, 60)? as u8,
        })
    }
    /// Restore address decoding only after every BAR has been read back. DMA
    /// stays disabled until the controller has rebuilt its queues.
    pub fn restore(self, c: &mut impl Config) -> Result<(), Error> {
        let f = self.function;
        if c.read32(f.address, 0)? != f.vendor as u32 | (f.device as u32) << 16 {
            return Err(Error::Absent);
        }
        c.write32(f.address, 4, 1 << 10)?;
        if c.read32(f.address, 4)? & 7 != 0 {
            return Err(Error::Io);
        }
        for (i, &bar) in self.bars.iter().enumerate() {
            c.write32(f.address, 16 + i as u16 * 4, bar)?;
        }
        for (i, &bar) in self.bars.iter().enumerate() {
            if c.read32(f.address, 16 + i as u16 * 4)? != bar {
                return Err(Error::Io);
            }
        }
        let line = c.read32(f.address, 60)?;
        c.write32(f.address, 60, (line & !255) | self.line as u32)?;
        super::pci::mask_message_interrupts(c, f)?;
        c.write32(f.address, 4, (self.command & !4) | (1 << 10))?;
        if c.read32(f.address, 4)? & 7 != self.command & 3 {
            return Err(Error::Io);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerState {
    D0,
    D3hot,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Power {
    offset: u16,
    function: Function,
}
impl Power {
    pub fn find(c: &mut impl Config, f: Function) -> Result<Self, Error> {
        if c.read32(f.address, 4)? & (1 << 20) == 0 {
            return Err(Error::Absent);
        }
        let mut at = (c.read32(f.address, 52)? & 255) as u16;
        let mut seen = [false; 64];
        let mut found = None;
        while at != 0 {
            if !(64..=252).contains(&at) || !at.is_multiple_of(4) || seen[at as usize / 4] {
                return Err(Error::Protocol);
            }
            seen[at as usize / 4] = true;
            let h = c.read32(f.address, at)?;
            if h as u8 == 1 {
                if at > 248 || found.is_some() || !(1..=3).contains(&((h >> 16) & 7)) {
                    return Err(Error::Protocol);
                }
                found = Some(Self {
                    offset: at,
                    function: f,
                });
            }
            at = ((h >> 8) & 255) as u16;
        }
        found.ok_or(Error::Absent)
    }
    pub fn state(self, c: &mut impl Config, f: Function) -> Result<PowerState, Error> {
        if f != self.function {
            return Err(Error::Stale);
        }
        match c.read32(f.address, self.offset + 4)? & 3 {
            0 => Ok(PowerState::D0),
            3 => Ok(PowerState::D3hot),
            _ => Err(Error::Unsupported),
        }
    }
    /// Caller proves device quiescence before D3hot. Bus mastering must already
    /// be disabled. D0 requires at least 10 ms settling before MMIO or DMA use.
    pub fn transition(
        self,
        c: &mut impl Config,
        f: Function,
        state: PowerState,
        mut delay_ms: impl FnMut(u64),
    ) -> Result<(), Error> {
        if f != self.function {
            return Err(Error::Stale);
        }
        let identity = f.vendor as u32 | (f.device as u32) << 16;
        if c.read32(f.address, 0)? != identity {
            return Err(Error::Absent);
        }
        if c.read32(f.address, 4)? & 4 != 0 {
            return Err(Error::Busy);
        }
        let word = c.read32(f.address, self.offset + 4)?;
        let value = if state == PowerState::D0 { 0 } else { 3 };
        // PME_Status is W1C: preserve the pending indication by writing zero.
        c.write32(f.address, self.offset + 4, (word & !0x8003) | value)?;
        delay_ms(10);
        if self.state(c, f)? != state {
            return Err(Error::Io);
        }
        Ok(())
    }
}
