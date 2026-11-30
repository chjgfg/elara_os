//! ARM PrimeCell PL022 FIFO SPI controller; concrete volatile MMIO backend.
//! The caller owns the mapped controller and an original admitted I/O permit.
use crate::device::{
    spi::{Clock, Mode, Wiring},
    Error,
};
use core::sync::atomic::{fence, Ordering};
pub struct Pl022 {
    base: usize,
    active: bool,
    clock: Option<Clock>,
}
impl Pl022 {
    pub fn new(base: usize) -> Result<Self, Error> {
        if !base.is_multiple_of(4096) || base.checked_add(4096).is_none() {
            return Err(Error::Invalid);
        }
        let host = Self {
            base,
            active: false,
            clock: None,
        };
        if host.read(0xfe0) & 255 != 0x22 || host.read(0xfe4) & 15 != 0 {
            return Err(Error::Unsupported);
        }
        for (i, value) in [0x0d, 0xf0, 0x05, 0xb1].into_iter().enumerate() {
            if host.read(0xff0 + i * 4) & 255 != value {
                return Err(Error::Unsupported);
            }
        }
        Ok(host)
    }
    fn read(&self, offset: usize) -> u32 {
        unsafe { ((self.base + offset) as *const u32).read_volatile() }
    }
    fn write(&self, offset: usize, value: u32) {
        unsafe {
            ((self.base + offset) as *mut u32).write_volatile(value);
        }
    }
    pub fn configure(
        &mut self,
        input: u32,
        maximum: u32,
        mode: Mode,
        wiring: Wiring,
    ) -> Result<Clock, Error> {
        let clock = Clock::admit(input, maximum)?;
        if self.read(12) & 16 != 0 {
            return Err(Error::Busy);
        }
        self.write(4, 0);
        self.active = false;
        self.write(20, 0);
        self.write(36, 0);
        self.write(32, 3);
        // Drain the bounded eight-entry RX FIFO before changing frame format.
        for _ in 0..8 {
            if self.read(12) & 4 != 0 {
                self.read(8);
            }
        }
        if self.read(12) & 4 != 0 {
            return Err(Error::Protocol);
        }
        self.write(0, 7 | mode.bits() | (clock.serial as u32) << 8);
        self.write(16, clock.prescale as u32);
        fence(Ordering::SeqCst);
        self.write(
            4,
            2 | if wiring == Wiring::ControllerLoopback {
                1
            } else {
                0
            },
        );
        if self.read(16) != clock.prescale as u32
            || self.read(0) != (7 | mode.bits() | (clock.serial as u32) << 8)
        {
            return Err(Error::Io);
        }
        self.active = true;
        self.clock = Some(clock);
        Ok(clock)
    }
    pub fn transfer(
        &mut self,
        tx: &[u8],
        rx: &mut [u8],
        mut now_us: impl FnMut() -> u64,
    ) -> Result<(), Error> {
        if !self.active {
            return Err(Error::NotRunning);
        }
        if tx.is_empty() || tx.len() != rx.len() || tx.len() > 256 {
            return Err(Error::Invalid);
        }
        let end = now_us().checked_add(10000).ok_or(Error::Invalid)?;
        let mut sent = 0;
        let mut received = 0;
        loop {
            while sent < tx.len() && self.read(12) & 2 != 0 {
                self.write(8, tx[sent] as u32);
                sent += 1;
            }
            while self.read(12) & 4 != 0 {
                if received >= rx.len() {
                    self.active = false;
                    self.write(4, 0);
                    return Err(Error::Protocol);
                }
                rx[received] = self.read(8) as u8;
                received += 1;
            }
            if self.read(24) & 1 != 0 {
                self.active = false;
                self.write(4, 0);
                return Err(Error::Io);
            }
            if received == tx.len() && self.read(12) & 16 == 0 {
                fence(Ordering::Acquire);
                return Ok(());
            }
            if now_us() >= end {
                self.active = false;
                self.write(4, 0);
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
    }
    pub fn stop(&mut self) -> Result<(), Error> {
        if self.read(12) & 16 != 0 {
            return Err(Error::Busy);
        }
        self.write(4, 0);
        self.active = false;
        Ok(())
    }
}
