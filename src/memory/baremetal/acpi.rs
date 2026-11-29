//! Bounded firmware table discovery. SRAT and SLIT are parsed by shared policy.
use crate::memory::Topology;
fn bytes(address: usize, length: usize) -> &'static [u8] {
    assert!(address >= 0x100 && address.checked_add(length).is_some_and(|e| e < 1 << 30));
    unsafe { core::slice::from_raw_parts(address as *const u8, length) }
}
fn dword(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}
fn checksum(data: &[u8]) -> bool {
    data.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == 0
}
fn rsdp() -> usize {
    let bda = bytes(0x40e, 2);
    let ebda = u16::from_le_bytes(bda.try_into().unwrap()) as usize * 16;
    for (start, len) in [(ebda, 1024), (0xe0000, 0x20000)] {
        if start < 0x100 {
            continue;
        }
        for at in (start..start + len).step_by(16) {
            let b = bytes(at, 20);
            if &b[..8] == b"RSD PTR " && checksum(b) {
                return at;
            }
        }
    }
    panic!("ACPI RSDP missing")
}
fn table(address: usize) -> &'static [u8] {
    let h = bytes(address, 36);
    let len = dword(h, 4) as usize;
    assert!((36..=65536).contains(&len));
    let t = bytes(address, len);
    assert!(checksum(t), "ACPI checksum");
    t
}
fn find(signature: &[u8; 4]) -> Option<&'static [u8]> {
    let root = table(dword(bytes(rsdp(), 20), 16) as usize);
    assert_eq!(&root[..4], b"RSDT");
    assert!((root.len() - 36).is_multiple_of(4));
    for offset in (36..root.len()).step_by(4) {
        let t = table(dword(root, offset) as usize);
        if &t[..4] == signature {
            return Some(t);
        }
    }
    None
}
pub fn topology() -> Topology {
    let mut t =
        Topology::from_srat(find(b"SRAT").expect("NUMA requires SRAT")).expect("valid SRAT");
    t.apply_slit(find(b"SLIT").expect("NUMA requires SLIT"))
        .expect("valid SLIT");
    crate::machine::print(format_args!(
        "ACPI_NUMA mask={} cpus={} affinities={} distance01={}\n",
        t.mask(),
        t.cpu_affinities().count(),
        t.memory_affinities().count(),
        t.distance(0, 1)
    ));
    t
}
