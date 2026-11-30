//! Checked PCI message-interrupt capabilities. Enabling belongs to the driver.
use super::pci::{Bar, BarKind, Config, Function, Window};
use super::Error;
#[path = "interrupt/routes.rs"]
pub mod routes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Intx,
    Msi,
    Msix,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msi {
    pub offset: u16,
    pub address64: bool,
    pub masking: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msix {
    pub offset: u16,
    pub entries: u16,
    pub table: Window,
    pub pending: Window,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub msi: Option<Msi>,
    pub msix: Option<Msix>,
}
fn window(raw: u32, length: u32, bars: &[Option<Bar>; 6]) -> Result<Window, Error> {
    let bar = (raw & 7) as usize;
    let b = bars.get(bar).copied().flatten().ok_or(Error::Invalid)?;
    let offset = (raw & !7) as u64;
    if b.kind == BarKind::Port
        || offset
            .checked_add(length as u64)
            .is_none_or(|end| end > b.bytes)
    {
        return Err(Error::Invalid);
    }
    Ok(Window {
        bar: bar as u8,
        address: b.base.checked_add(offset).ok_or(Error::Invalid)?,
        length,
    })
}
pub fn capabilities(
    c: &mut impl Config,
    f: Function,
    bars: &[Option<Bar>; 6],
) -> Result<Capabilities, Error> {
    let mut result = Capabilities::default();
    if c.read32(f.address, 4)? & (1 << 20) == 0 {
        return Ok(result);
    }
    let mut at = (c.read32(f.address, 52)? & 255) as u16;
    let mut seen = [false; 64];
    while at != 0 {
        if !(64..=252).contains(&at) || !at.is_multiple_of(4) || seen[at as usize / 4] {
            return Err(Error::Protocol);
        }
        seen[at as usize / 4] = true;
        let word = c.read32(f.address, at)?;
        let control = (word >> 16) as u16;
        match word as u8 {
            5 => {
                let address64 = control & 128 != 0;
                let masking = control & 256 != 0;
                let length = 10 + if address64 { 4 } else { 0 } + if masking { 10 } else { 0 };
                if result.msi.is_some() || at + length > 256 {
                    return Err(Error::Protocol);
                }
                result.msi = Some(Msi {
                    offset: at,
                    address64,
                    masking,
                });
            }
            17 => {
                if result.msix.is_some() || at + 12 > 256 {
                    return Err(Error::Protocol);
                }
                let entries = (control & 2047) + 1;
                let table = window(c.read32(f.address, at + 4)?, entries as u32 * 16, bars)?;
                let pending = window(
                    c.read32(f.address, at + 8)?,
                    (entries as u32).div_ceil(64) * 8,
                    bars,
                )?;
                if table.bar == pending.bar
                    && table.address < pending.address + pending.length as u64
                    && pending.address < table.address + table.length as u64
                {
                    return Err(Error::Conflict);
                }
                result.msix = Some(Msix {
                    offset: at,
                    entries,
                    table,
                    pending,
                });
            }
            _ => {}
        }
        at = ((word >> 8) & 255) as u16;
    }
    Ok(result)
}
/// Program a single fixed, physical-destination message while still masked.
/// The caller installs the owned IDT gate before invoking this operation.
pub fn enable_msi(
    c: &mut impl Config,
    f: Function,
    cap: Msi,
    apic: u8,
    vector: u8,
) -> Result<(), Error> {
    if !(48..=239).contains(&vector) {
        return Err(Error::Invalid);
    }
    let head = c.read32(f.address, cap.offset)?;
    if head as u8 != 5 {
        return Err(Error::Stale);
    }
    c.write32(f.address, cap.offset, head & !((1 << 16) | (7 << 20)))?;
    c.write32(f.address, cap.offset + 4, 0xfee00000 | (apic as u32) << 12)?;
    let data = cap.offset + if cap.address64 { 12 } else { 8 };
    if cap.address64 {
        c.write32(f.address, cap.offset + 8, 0)?;
    }
    let old = c.read32(f.address, data)?;
    c.write32(f.address, data, (old & 0xffff0000) | vector as u32)?;
    if cap.masking {
        c.write32(f.address, data + 4, 0)?;
    }
    let command = c.read32(f.address, 4)? & 0xffff;
    c.write32(f.address, 4, command | (1 << 10))?;
    c.write32(f.address, cap.offset, (head & !(7 << 20)) | (1 << 16))?;
    if c.read32(f.address, cap.offset)? & (1 << 16) == 0 {
        return Err(Error::Io);
    }
    Ok(())
}
