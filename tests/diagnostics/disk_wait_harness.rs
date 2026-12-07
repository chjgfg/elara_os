//! Host harness for the production ATA polling budget; never touches I/O ports.
#![allow(dead_code)]
mod memory {
    #[derive(Debug)]
    pub enum BackendError {
        Unsupported,
        Io,
        Capacity,
    }
    pub trait SectorDevice {
        fn sectors(&self) -> u64;
        fn read_sector(&mut self, sector: u64, data: &mut [u8; 512]) -> Result<(), BackendError>;
        fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), BackendError>;
        fn flush(&mut self) -> Result<(), BackendError>;
        fn flush_normal(&mut self) -> Result<(), BackendError>;
        fn flush_emergency(&mut self) -> Result<(), BackendError>;
    }
}
mod machine {
    pub fn out8(_: u16, _: u8) {}
    pub fn print(_: core::fmt::Arguments<'_>) {}
}
#[path = "../../src/memory/baremetal/disk.rs"]
mod disk;
