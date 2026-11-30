//! BSP S3 round trip on the bounded ACPI literal-package PC platform.
use super::{firmware, io};
use crate::device::Error;
use core::{arch::global_asm, ptr::addr_of};
global_asm!(include_str!("suspend.S"));
extern "C" {
    fn s3_enter(port: u16, value: u16);
    static s3_begin: u8;
    static s3_end: u8;
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn sleep_type(dsdt: &[u8]) -> Result<u16, Error> {
    let mut found = None;
    for i in 37..dsdt.len().saturating_sub(8) {
        if &dsdt[i..i + 4] != b"_S3_"
            || !(dsdt[i - 1] == 8 || i >= 2 && dsdt[i - 1] == 92 && dsdt[i - 2] == 8)
        {
            continue;
        }
        let at = i + 4;
        if dsdt[at] != 0x12 {
            return Err(Error::Unsupported);
        }
        let length = dsdt[at + 1];
        if length >> 6 != 0 || length < 4 {
            return Err(Error::Unsupported);
        }
        let end = at + 1 + length as usize;
        if end > dsdt.len() || dsdt[at + 2] < 2 {
            return Err(Error::Protocol);
        }
        let mut p = at + 3;
        let mut read = || -> Result<u8, Error> {
            if p >= end {
                return Err(Error::Protocol);
            }
            let v = dsdt[p];
            p += 1;
            match v {
                0 | 1 => Ok(v),
                0x0a if p < end => {
                    let v = dsdt[p];
                    p += 1;
                    Ok(v)
                }
                _ => Err(Error::Unsupported),
            }
        };
        let a = read()?;
        let b = read()?;
        if a > 7 || b > 7 || a != b || found.is_some() {
            return Err(Error::Unsupported);
        }
        found = Some(a as u16);
    }
    found.ok_or(Error::Absent)
}
/// All active devices and APs must be suspended by the caller before entry.
/// This acceptance kernel has one BSP and exactly one owned NVMe controller.
pub fn enter() -> Result<(), Error> {
    let fadt = firmware::find(b"FACP")?;
    if fadt.len() < 116 || fadt[89] != 2 || le32(fadt, 68) != 0 {
        return Err(Error::Unsupported);
    }
    let port = le32(fadt, 64);
    if port == 0 || port > 65534 {
        return Err(Error::Unsupported);
    }
    let facs = le32(fadt, 36) as u64;
    let h = firmware::bytes(facs, 64)?;
    if &h[..4] != b"FACS" || le32(h, 4) < 64 {
        return Err(Error::Protocol);
    }
    let dsdt = firmware::table(le32(fadt, 40) as u64)?;
    if &dsdt[..4] != b"DSDT" {
        return Err(Error::Protocol);
    }
    let kind = sleep_type(dsdt)?;
    let size = addr_of!(s3_end) as usize - addr_of!(s3_begin) as usize;
    if size > 4096 {
        return Err(Error::Capacity);
    }
    let old_vector = io::read32(facs + 12);
    let old_xvector = io::read32(facs + 24) as u64 | (io::read32(facs + 28) as u64) << 32;
    let mut backup = [0u8; 4096];
    unsafe {
        core::ptr::copy_nonoverlapping(0x7000 as *const u8, backup.as_mut_ptr(), 4096);
        core::ptr::copy_nonoverlapping(addr_of!(s3_begin), 0x7000 as *mut u8, size);
    }
    io::write32(facs + 12, 0x7000);
    io::write64(facs + 24, 0);
    let value = (io::in16(port as u16) & !0x3c00) | kind << 10 | (1 << 13);
    unsafe {
        s3_enter(port as u16, value);
    }
    io::write32(facs + 12, old_vector);
    io::write64(facs + 24, old_xvector);
    unsafe {
        core::ptr::copy_nonoverlapping(backup.as_ptr(), 0x7000 as *mut u8, 4096);
    }
    Ok(())
}
