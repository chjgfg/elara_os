//! Physical ACPI access is bounded to the boot identity window.
use super::io;
use core::sync::atomic::{AtomicU64, Ordering};
static RSDT: AtomicU64 = AtomicU64::new(0);
use crate::device::{
    firmware::{self, EcamRegion},
    pci::{Address, Config},
    Error,
};
pub(super) fn bytes(address: u64, length: usize) -> Result<&'static [u8], Error> {
    if address < 0x100
        || address
            .checked_add(length as u64)
            .is_none_or(|e| e > 1 << 30)
    {
        return Err(Error::Unsupported);
    }
    Ok(unsafe { core::slice::from_raw_parts(address as *const u8, length) })
}
fn rsdp() -> Result<&'static [u8], Error> {
    let ebda = u16::from_le_bytes(bytes(0x40e, 2)?.try_into().unwrap()) as u64 * 16;
    for (start, len) in [(ebda, 1024), (0xe0000, 0x20000)] {
        if start < 0x100 {
            continue;
        }
        for at in (start..start + len).step_by(16) {
            let b = bytes(at, 20)?;
            if &b[..8] == b"RSD PTR " && b.iter().fold(0u8, |a, v| a.wrapping_add(*v)) == 0 {
                return Ok(b);
            }
        }
    }
    Err(Error::Absent)
}
pub(super) fn table(address: u64) -> Result<&'static [u8], Error> {
    let h = bytes(address, 36)?;
    let length = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
    if !(36..=65536).contains(&length) {
        return Err(Error::Invalid);
    }
    let signature = h[..4].try_into().unwrap();
    firmware::acpi(bytes(address, length)?, signature, 36)
}
/// Capture the validated firmware root before the paging backend withdraws
/// BIOS data page zero. Firmware table pages remain reserved by the boot pool.
pub fn prepare() -> Result<(), Error> {
    if RSDT.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    let rsdp = rsdp()?;
    let address = u32::from_le_bytes(rsdp[16..20].try_into().unwrap()) as u64;
    let root = table(address)?;
    if &root[..4] != b"RSDT" || !(root.len() - 36).is_multiple_of(4) {
        return Err(Error::Protocol);
    }
    RSDT.store(address, Ordering::Release);
    Ok(())
}
pub fn find(signature: &[u8; 4]) -> Result<&'static [u8], Error> {
    prepare()?;
    let root = table(RSDT.load(Ordering::Acquire))?;
    for entry in root[36..].chunks_exact(4) {
        let t = table(u32::from_le_bytes(entry.try_into().unwrap()) as u64)?;
        if &t[..4] == signature {
            return Ok(t);
        }
    }
    Err(Error::Absent)
}
pub fn boot_fdt(information: u32) -> Result<crate::device::devicetree::Fdt<'static>, Error> {
    let h = bytes(information as u64, 28)?;
    if u32::from_le_bytes(h[..4].try_into().unwrap()) & 8 == 0
        || u32::from_le_bytes(h[20..24].try_into().unwrap()) != 1
    {
        return Err(Error::Absent);
    }
    let at = u32::from_le_bytes(h[24..28].try_into().unwrap()) as u64;
    let module = bytes(at, 16)?;
    let start = u32::from_le_bytes(module[..4].try_into().unwrap()) as u64;
    let end = u32::from_le_bytes(module[4..8].try_into().unwrap()) as u64;
    let length = end
        .checked_sub(start)
        .filter(|n| (40..=1024 * 1024).contains(n))
        .ok_or(Error::Invalid)?;
    crate::device::devicetree::Fdt::parse(bytes(start, length as usize)?)
}
pub fn fdt_probe(information: u32) -> ! {
    let tree = boot_fdt(information).unwrap();
    let mut count = 0;
    tree.visit(|node| {
        if node.enabled && node.compatible("pci-host-ecam-generic") {
            let (base, span) = node.register(0)?;
            let acpi =
                crate::device::firmware::mcfg::<8>(find(b"MCFG")?)?[0].ok_or(Error::Absent)?;
            assert_eq!((base, span), acpi.span()?);
            let mut ecam = Ecam::new(acpi)?;
            for device in 0..32 {
                let a = Address::new(0, device, 0)?;
                assert_eq!(ecam.read32(a, 0), io::Pci.read32(a, 0));
            }
            count += 1;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 1);
    crate::machine::print(core::format_args!(
        "PASS boot_module_fdt_ecam_discovery_hardware_parity\n"
    ));
    crate::machine::exit(true)
}
/// A transport is bound to one segment; a BDF from another bus is rejected.
pub struct Ecam {
    region: EcamRegion,
}
impl Ecam {
    pub fn new(region: EcamRegion) -> Result<Self, Error> {
        let (start, bytes) = region.span()?;
        io::map_mmio(start, bytes)?;
        Ok(Self { region })
    }
}
impl Config for Ecam {
    fn read32(&mut self, a: Address, offset: u16) -> Result<u32, Error> {
        Ok(io::read32(self.region.address(
            self.region.segment,
            a,
            offset,
        )?))
    }
    fn write32(&mut self, a: Address, offset: u16, value: u32) -> Result<(), Error> {
        io::write32(self.region.address(self.region.segment, a, offset)?, value);
        Ok(())
    }
}
