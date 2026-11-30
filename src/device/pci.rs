//! PCI configuration mechanism independent of port I/O or ECAM.
use super::Error;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub bus: u8,
    device: u8,
    function: u8,
}
impl Address {
    pub fn new(bus: u8, device: u8, function: u8) -> Result<Self, Error> {
        if device >= 32 || function >= 8 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            bus,
            device,
            function,
        })
    }
    pub const fn device(self) -> u8 {
        self.device
    }
    pub const fn function(self) -> u8 {
        self.function
    }
    pub fn config_address(self, offset: u16) -> Result<u32, Error> {
        if offset >= 256 || !offset.is_multiple_of(4) {
            return Err(Error::Invalid);
        }
        Ok(0x8000_0000
            | (self.bus as u32) << 16
            | (self.device as u32) << 11
            | (self.function as u32) << 8
            | offset as u32)
    }
}
/// Serialized trusted transport. Implementations must serialize the entire
/// address/data pair and restore local interrupt state even on failure.
pub trait Config {
    fn read32(&mut self, address: Address, offset: u16) -> Result<u32, Error>;
    fn write32(&mut self, address: Address, offset: u16, value: u32) -> Result<(), Error>;
}
/// Endpoint domains require distinct requester IDs. Conventional PCI bridges
/// and PCI/PCIe conversion bridges may alias downstream requesters; reject
/// that topology instead of promising isolation that hardware cannot enforce.
pub fn independent_requester(
    c: &mut impl Config,
    functions: &[Option<Function>],
    target: Address,
) -> Result<(), Error> {
    for f in functions
        .iter()
        .flatten()
        .filter(|f| f.class == 6 && f.subclass == 4)
    {
        if f.header & 0x7f != 1 {
            return Err(Error::Protocol);
        }
        let buses = c.read32(f.address, 24)?;
        let secondary = (buses >> 8) as u8;
        let subordinate = (buses >> 16) as u8;
        if secondary == 0 || !(secondary..=subordinate).contains(&target.bus) {
            continue;
        }
        if buses as u8 != f.address.bus || secondary <= f.address.bus {
            return Err(Error::Protocol);
        }
        let mut at = if c.read32(f.address, 4)? & (1 << 20) != 0 {
            (c.read32(f.address, 52)? & 255) as u16
        } else {
            0
        };
        let mut seen = [false; 64];
        let mut pcie = None;
        while at != 0 {
            if !(64..=252).contains(&at) || !at.is_multiple_of(4) || seen[at as usize / 4] {
                return Err(Error::Protocol);
            }
            seen[at as usize / 4] = true;
            let word = c.read32(f.address, at)?;
            if word as u8 == 0x10 {
                if pcie.is_some() {
                    return Err(Error::Conflict);
                }
                pcie = Some((word >> 20) & 15);
            }
            at = ((word >> 8) & 255) as u16;
        }
        if !core::matches!(pcie, Some(4..=6)) {
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}
/// Boot-time handoff to the supported INTx/polling modes. Do not leave a
/// firmware-enabled MSI/MSI-X route pointing at an unowned interrupt vector.
pub fn mask_message_interrupts(c: &mut impl Config, f: Function) -> Result<(), Error> {
    if c.read32(f.address, 4)? & (1 << 20) == 0 {
        return Ok(());
    }
    let mut at = (c.read32(f.address, 52)? & 255) as u16;
    let mut seen = [false; 64];
    while at != 0 {
        if !(64..=252).contains(&at) || !at.is_multiple_of(4) || seen[at as usize / 4] {
            return Err(Error::Protocol);
        }
        seen[at as usize / 4] = true;
        let word = c.read32(f.address, at)?;
        let masked = match word as u8 {
            5 => word & !(1 << 16),
            17 => (word & !(1 << 31)) | (1 << 30),
            _ => word,
        };
        if masked != word {
            c.write32(f.address, at, masked)?;
            let mask = if word as u8 == 5 { 1 << 16 } else { 1 << 31 };
            if c.read32(f.address, at)? & mask != 0 {
                return Err(Error::Io);
            }
        }
        at = ((word >> 8) & 255) as u16;
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub address: Address,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub interface: u8,
    pub header: u8,
    pub irq: u8,
}
impl Function {
    pub fn read(c: &mut impl Config, address: Address) -> Result<Option<Self>, Error> {
        let id = c.read32(address, 0)?;
        if id as u16 == 0xffff || id as u16 == 0 {
            return Ok(None);
        }
        let class = c.read32(address, 8)?;
        let header = (c.read32(address, 12)? >> 16) as u8;
        Ok(Some(Self {
            address,
            vendor: id as u16,
            device: (id >> 16) as u16,
            class: (class >> 24) as u8,
            subclass: (class >> 16) as u8,
            interface: (class >> 8) as u8,
            header,
            irq: c.read32(address, 60)? as u8,
        }))
    }
}
/// Bounded output, all conventional PCI buses including multifunction devices.
/// A full table is an explicit error, never silently truncated discovery.
pub fn enumerate<const N: usize>(c: &mut impl Config) -> Result<[Option<Function>; N], Error> {
    let mut found = [None; N];
    let mut next = 0;
    for bus in 0..=255 {
        for device in 0..32 {
            let Some(first) = Function::read(c, Address::new(bus, device, 0)?)? else {
                continue;
            };
            let count = if first.header & 0x80 != 0 { 8 } else { 1 };
            for function in 0..count {
                let f = if function == 0 {
                    Some(first)
                } else {
                    Function::read(c, Address::new(bus, device, function)?)?
                };
                if let Some(f) = f {
                    if next == N {
                        return Err(Error::Capacity);
                    }
                    found[next] = Some(f);
                    next += 1;
                }
            }
        }
    }
    Ok(found)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarKind {
    Port,
    Memory32,
    Memory64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub index: u8,
    pub kind: BarKind,
    pub base: u64,
    pub bytes: u64,
}
/// Probe only an unbound, quiescent function. Bus master and decoding are off
/// throughout sizing. Original BARs and the command word are always restored.
pub fn probe(c: &mut impl Config, f: Function) -> Result<[Option<Bar>; 6], Error> {
    if f.header & 0x7f != 0 {
        return Err(Error::Unsupported);
    }
    let a = f.address;
    let command = c.read32(a, 4)? & 0xffff;
    let mut original = [0u32; 6];
    for (i, v) in original.iter_mut().enumerate() {
        *v = c.read32(a, 16 + i as u16 * 4)?;
    }
    c.write32(a, 4, command & !7)?;
    let result = (|| {
        let mut bars = [None; 6];
        let mut i = 0;
        while i < 6 {
            let raw = original[i];
            let port = raw & 1 != 0;
            let wide = !port && raw & 6 == 4;
            if !port && raw & 6 != 0 && !wide {
                return Err(Error::Unsupported);
            }
            if wide && i == 5 {
                return Err(Error::Protocol);
            }
            c.write32(a, 16 + i as u16 * 4, u32::MAX)?;
            if wide {
                c.write32(a, 20 + i as u16 * 4, u32::MAX)?;
            }
            let low = c.read32(a, 16 + i as u16 * 4)?;
            let high = if wide {
                c.read32(a, 20 + i as u16 * 4)?
            } else {
                0
            };
            let mask = if port { 0xffff_fffc } else { 0xffff_fff0 };
            let size_mask = (low & mask) as u64 | (high as u64) << 32;
            if size_mask != 0 {
                let bits = if wide { u64::MAX } else { u32::MAX as u64 };
                let bytes = (!size_mask & bits).checked_add(1).ok_or(Error::Invalid)?;
                let base = (raw & mask) as u64
                    | if wide {
                        (original[i + 1] as u64) << 32
                    } else {
                        0
                    };
                if base == 0
                    || !bytes.is_power_of_two()
                    || !base.is_multiple_of(bytes)
                    || base.checked_add(bytes).is_none()
                    || (port && base + bytes > 65536)
                {
                    return Err(Error::Invalid);
                }
                bars[i] = Some(Bar {
                    index: i as u8,
                    kind: if port {
                        BarKind::Port
                    } else if wide {
                        BarKind::Memory64
                    } else {
                        BarKind::Memory32
                    },
                    base,
                    bytes,
                });
            }
            // Restore this pair before probing the next BAR.
            c.write32(a, 16 + i as u16 * 4, raw)?;
            if wide {
                c.write32(a, 20 + i as u16 * 4, original[i + 1])?;
            }
            i += if wide { 2 } else { 1 };
        }
        Ok(bars)
    })();
    let mut restored = true;
    for (i, &v) in original.iter().enumerate() {
        if c.write32(a, 16 + i as u16 * 4, v).is_err() {
            restored = false;
        }
    }
    if restored {
        c.write32(a, 4, command)?;
    }
    if !restored {
        return Err(Error::Io);
    }
    result
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub bar: u8,
    pub address: u64,
    pub length: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioCaps {
    pub common: Window,
    pub notify: Window,
    pub isr: Window,
    pub device: Window,
    pub notify_multiplier: u32,
}
pub fn virtio_caps(
    c: &mut impl Config,
    f: Function,
    bars: &[Option<Bar>; 6],
) -> Result<VirtioCaps, Error> {
    if c.read32(f.address, 4)? & (1 << 20) == 0 {
        return Err(Error::Unsupported);
    }
    let mut at = (c.read32(f.address, 52)? & 255) as u16;
    let mut seen = [false; 64];
    let mut caps = [None; 4];
    let mut multiplier = 0;
    while at != 0 {
        if !(64..=252).contains(&at) || !at.is_multiple_of(4) || seen[at as usize / 4] {
            return Err(Error::Protocol);
        }
        seen[at as usize / 4] = true;
        let h = c.read32(f.address, at)?;
        let next = ((h >> 8) & 255) as u16;
        if h as u8 == 9 {
            let length = ((h >> 16) & 255) as u16;
            let kind = (h >> 24) as usize;
            if (1..=4).contains(&kind) {
                let required = if kind == 2 { 20 } else { 16 };
                if length < required || at + length > 256 || caps[kind - 1].is_some() {
                    return Err(Error::Protocol);
                }
                let bar = (c.read32(f.address, at + 4)? & 255) as usize;
                let b = bars.get(bar).copied().flatten().ok_or(Error::Invalid)?;
                if b.kind == BarKind::Port {
                    return Err(Error::Unsupported);
                }
                let offset = c.read32(f.address, at + 8)? as u64;
                let bytes = c.read32(f.address, at + 12)?;
                let min = match kind {
                    1 => 56,
                    2 => 2,
                    3 => 1,
                    _ => 8,
                };
                if bytes < min
                    || offset
                        .checked_add(bytes as u64)
                        .is_none_or(|end| end > b.bytes)
                {
                    return Err(Error::Invalid);
                }
                let address = b.base.checked_add(offset).ok_or(Error::Invalid)?;
                if ((kind == 1 || kind == 4) && !address.is_multiple_of(4))
                    || (kind == 2 && !address.is_multiple_of(2))
                {
                    return Err(Error::Invalid);
                }
                caps[kind - 1] = Some(Window {
                    bar: bar as u8,
                    address,
                    length: bytes,
                });
                if kind == 2 {
                    multiplier = c.read32(f.address, at + 16)?;
                    if multiplier != 0 && (!multiplier.is_power_of_two() || multiplier < 2) {
                        return Err(Error::Invalid);
                    }
                }
            }
        }
        at = next;
    }
    let [Some(common), Some(notify), Some(isr), Some(device)] = caps else {
        return Err(Error::Unsupported);
    };
    Ok(VirtioCaps {
        common,
        notify,
        isr,
        device,
        notify_multiplier: multiplier,
    })
}
