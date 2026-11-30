//! Intel ICH9 SMBus byte-data transactions over the actual I2C bus.
use super::io;
use crate::{
    device::{
        pci::{self, Config},
        Control, Driver, Error, Quiescence, Registry, Resource, ResourceKind,
    },
    memory::PhysicalMemory,
    runtime_policy::{Bandwidth, IoAdmission, IoShaper, Scheduler},
};
use core::format_args;
pub struct Smbus {
    function: pci::Function,
    base: u16,
    active: bool,
}
impl Smbus {
    pub fn new(function: pci::Function, base: u16) -> Result<Self, Error> {
        if !Driver::Ich9Smbus.matches(&function) || base == 0 || !base.is_multiple_of(64) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            function,
            base,
            active: false,
        })
    }
    pub fn configure(&mut self) -> Result<(), Error> {
        io::calibrate()?;
        let command = io::Pci.read32(self.function.address, 4)? & 0xffff;
        io::Pci.write32(self.function.address, 4, (command | 1) & !4)?;
        let host = io::Pci.read32(self.function.address, 0x40)?;
        // Byte-data SMBus host mode; disable SMI and optional I2C block mode.
        io::Pci.write32(self.function.address, 0x40, (host | 1) & !6)?;
        if io::Pci.read32(self.function.address, 0x40)? & 7 != 1 {
            return Err(Error::Io);
        }
        io::out8(self.base + 2, 2);
        io::out8(self.base + 2, 0);
        io::out8(self.base, 0xfe);
        self.active = true;
        Ok(())
    }
    /// Trusted transport below the caller's original I/O permit. NACK and
    /// timeout never silently retry a potentially side-effecting transaction.
    pub fn byte_data(&mut self, address: u8, command: u8, write: Option<u8>) -> Result<u8, Error> {
        if !self.active {
            return Err(Error::NotRunning);
        }
        if !(8..=119).contains(&address) {
            return Err(Error::Invalid);
        }
        if io::in8(self.base) & 1 != 0 {
            return Err(Error::Busy);
        }
        io::out8(self.base, 0xfe);
        io::out8(self.base + 3, command);
        io::out8(self.base + 4, (address << 1) | write.is_none() as u8);
        if let Some(value) = write {
            io::out8(self.base + 5, value);
        }
        io::out8(self.base + 2, (2 << 2) | (1 << 6));
        let start = io::now();
        loop {
            let status = io::in8(self.base);
            if status & 0x1c != 0 {
                io::out8(self.base, status & 0xfe);
                return Err(Error::Io);
            }
            if status & 3 == 2 {
                let value = io::in8(self.base + 5);
                io::out8(self.base, status & 0xfe);
                return Ok(value);
            }
            if io::now().saturating_sub(start) >= 1000 {
                io::out8(self.base + 2, 2);
                io::out8(self.base + 2, 0);
                self.active = false;
                return Err(Error::Timeout);
            }
            core::hint::spin_loop();
        }
    }
}
impl Control for Smbus {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        io::out8(self.base + 2, 2);
        io::out8(self.base + 2, 0);
        if io::in8(self.base) & 1 != 0 {
            return Err(Error::Busy);
        }
        super::disable_master(self.function)?;
        self.active = false;
        Ok(Quiescence::Complete)
    }
}
pub fn run(pool: &mut PhysicalMemory<32768>) -> ! {
    let before = pool.stats();
    let f = pci::enumerate::<64>(&mut io::Pci)
        .unwrap()
        .into_iter()
        .flatten()
        .find(|f| Driver::Ich9Smbus.matches(f))
        .unwrap();
    super::disable_master(f).unwrap();
    let bar = pci::probe(&mut io::Pci, f).unwrap()[4].unwrap();
    assert_eq!(bar.kind, pci::BarKind::Port);
    assert_eq!(bar.bytes, 64);
    let mut registry: Registry = Registry::new();
    let id = registry.discover(f).unwrap();
    registry
        .bind(
            id,
            Driver::Ich9Smbus,
            &[Resource {
                kind: ResourceKind::Port,
                start: bar.base,
                length: bar.bytes,
            }],
        )
        .unwrap();
    let mut host = Smbus::new(f, bar.base as u16).unwrap();
    host.configure().unwrap();
    registry.start(id).unwrap();
    let mut scheduler = Scheduler::new();
    let owner = scheduler.spawn(1, None, None).unwrap();
    let budget = Bandwidth {
        bytes: 1024,
        period: 1000,
        burst: 1024,
    };
    let mut shaper = IoShaper::new(budget).unwrap();
    shaper.register(owner, budget).unwrap();
    let mut edid = [0u8; 128];
    for (i, value) in edid.iter_mut().enumerate() {
        let p = match shaper.admit(owner, 1, 0) {
            IoAdmission::Permit(p) => p,
            _ => panic!("I2C budget"),
        };
        *value = host.byte_data(0x60, i as u8, None).unwrap();
        shaper.complete(p, 1).unwrap();
    }
    assert_eq!(&edid[..8], &[0, 255, 255, 255, 255, 255, 255, 0]);
    assert_eq!(edid.iter().fold(0u8, |s, v| s.wrapping_add(*v)), 0);
    for (address, expected) in [(0x61, Err(Error::Io)), (0x60, Ok(0))] {
        let p = match shaper.admit(owner, 1, 0) {
            IoAdmission::Permit(p) => p,
            _ => panic!("I2C budget"),
        };
        let result = host.byte_data(address, 0, None);
        shaper
            .complete(p, if result.is_ok() { 1 } else { 0 })
            .unwrap();
        assert_eq!(result, expected);
    }
    assert_eq!(host.byte_data(0x80, 0, None), Err(Error::Invalid));
    assert_eq!(shaper.totals(), (130, 129));
    registry.stop(id, &mut host).unwrap();
    assert_eq!(host.byte_data(0x60, 0, None), Err(Error::NotRunning));
    registry.remove(id).unwrap();
    assert_eq!(pool.stats(), before);
    crate::machine::print(format_args!(
        "PASS ich9_smbus_i2c_real_ddc_edid_checksum_nack_and_shared_budget\n"
    ));
    crate::machine::exit(true)
}
