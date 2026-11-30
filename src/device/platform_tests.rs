use super::tests::{bound, function, resource, Stop};
use super::{
    firmware, interrupt,
    pci::{Address, Bar, BarKind, Config},
    *,
};
use std::{vec, vec::Vec};
fn checksum(b: &mut [u8]) {
    b[9] = 0;
    b[9] = 0u8.wrapping_sub(b.iter().fold(0u8, |a, v| a.wrapping_add(*v)));
}
fn table(signature: &[u8; 4], bytes: usize) -> Vec<u8> {
    let mut b = vec![0; bytes];
    b[..4].copy_from_slice(signature);
    b[4..8].copy_from_slice(&(bytes as u32).to_le_bytes());
    b
}
fn mcfg() -> Vec<u8> {
    let mut b = table(b"MCFG", 60);
    b[44..52].copy_from_slice(&0xe0000000u64.to_le_bytes());
    b[54] = 32;
    b[55] = 63;
    checksum(&mut b);
    b
}
#[test]
fn ecam_bus_zero_base_segment_and_extended_space_are_not_aliased() {
    let regions = firmware::mcfg::<4>(&mcfg()).unwrap();
    let r = regions[0].unwrap();
    assert_eq!(r.span(), Ok((0xe2000000, 32 << 20)));
    assert_eq!(
        r.address(0, Address::new(32, 3, 2).unwrap(), 4092),
        Ok(0xe201affc)
    );
    assert_eq!(
        r.address(1, Address::new(32, 0, 0).unwrap(), 0),
        Err(Error::Absent)
    );
    assert_eq!(
        r.address(0, Address::new(31, 0, 0).unwrap(), 0),
        Err(Error::Absent)
    );
    assert_eq!(
        r.address(0, Address::new(64, 0, 0).unwrap(), 0),
        Err(Error::Absent)
    );
    assert_eq!(
        r.address(0, Address::new(32, 0, 0).unwrap(), 4096),
        Err(Error::Invalid)
    );
    assert_eq!(
        r.address(0, Address::new(32, 0, 0).unwrap(), 1),
        Err(Error::Invalid)
    );
}
#[test]
fn mcfg_checksum_truncation_reserved_bytes_and_capacity_are_checked() {
    let original = mcfg();
    for len in 0..original.len() {
        assert!(firmware::mcfg::<4>(&original[..len]).is_err());
    }
    let mut b = original.clone();
    b[59] = 1;
    assert!(firmware::mcfg::<4>(&b).is_err());
    checksum(&mut b);
    assert!(firmware::mcfg::<4>(&b).is_err());
    assert_eq!(firmware::mcfg::<0>(&original), Err(Error::Capacity));
    let mut b = original;
    b[55] = 31;
    checksum(&mut b);
    assert!(firmware::mcfg::<4>(&b).is_err());
}
#[test]
fn acpi_checksum_only_corruption_cannot_be_accepted_as_valid_firmware() {
    let mut b = mcfg();
    b[9] = b[9].wrapping_add(1);
    assert_eq!(
        firmware::mcfg::<4>(&b),
        Err(Error::Protocol),
        "checksum-only firmware corruption accepted"
    );
    b[9] = b[9].wrapping_sub(1);
    assert!(firmware::mcfg::<4>(&b).is_ok());
}
#[test]
fn mcfg_duplicate_domains_and_physical_overlaps_are_rejected() {
    let mut b = mcfg();
    let entry = b[44..].to_vec();
    b.extend(entry);
    b[4..8].copy_from_slice(&76u32.to_le_bytes());
    checksum(&mut b);
    assert_eq!(firmware::mcfg::<4>(&b), Err(Error::Conflict));
    b[68] = 1;
    checksum(&mut b);
    assert_eq!(firmware::mcfg::<4>(&b), Err(Error::Conflict));
}
#[test]
fn dmar_checked_unit_and_reserved_region_are_not_identity_permission() {
    let mut b = table(b"DMAR", 88);
    b[36] = 47;
    b[48..52].copy_from_slice(&[0, 0, 16, 0]);
    b[52] = 1;
    b[56..64].copy_from_slice(&0xfed90000u64.to_le_bytes());
    b[64..68].copy_from_slice(&[1, 0, 24, 0]);
    b[72..80].copy_from_slice(&0x1000u64.to_le_bytes());
    b[80..88].copy_from_slice(&0x1fffu64.to_le_bytes());
    checksum(&mut b);
    let d = firmware::dmar::<4>(&b).unwrap();
    assert_eq!(d.units[0].unwrap().register_base, 0xfed90000);
    assert_eq!(d.reserved_regions, 1);
    for len in 0..b.len() {
        assert!(firmware::dmar::<4>(&b[..len]).is_err());
    }
    b[50] = 0;
    checksum(&mut b);
    assert!(firmware::dmar::<4>(&b).is_err());
}
#[test]
fn shared_irq_requires_both_owners_to_opt_in_and_keeps_mmio_exclusive() {
    let (mut r, a) = bound();
    let b = r.discover(function(2)).unwrap();
    let shared = Resource {
        kind: ResourceKind::SharedIrq,
        start: 11,
        length: 1,
    };
    r.bind(b, Driver::VirtioBlock, &[resource(0xf1000000), shared])
        .unwrap();
    let c = r.discover(function(3)).unwrap();
    r.bind(c, Driver::VirtioBlock, &[resource(0xf2000000), shared])
        .unwrap();
    let d = r.discover(function(4)).unwrap();
    let exclusive = Resource {
        kind: ResourceKind::Irq,
        ..shared
    };
    assert_eq!(
        r.bind(d, Driver::VirtioBlock, &[exclusive]),
        Err(Error::Conflict)
    );
    assert_eq!(
        r.bind(d, Driver::VirtioBlock, &[resource(0xf1000000)]),
        Err(Error::Conflict)
    );
    r.stop(b, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    r.remove(b).unwrap();
    r.authorize(c, ResourceKind::SharedIrq, 11, 1).unwrap();
    assert_eq!(r.info(a).unwrap().state, State::Bound);
}
struct ConfigSpace {
    words: [u32; 64],
}
impl Config for ConfigSpace {
    fn read32(&mut self, _: Address, o: u16) -> Result<u32, Error> {
        self.words
            .get(o as usize / 4)
            .copied()
            .ok_or(Error::Invalid)
    }
    fn write32(&mut self, _: Address, o: u16, v: u32) -> Result<(), Error> {
        *self.words.get_mut(o as usize / 4).ok_or(Error::Invalid)? = v;
        Ok(())
    }
}
fn caps() -> (ConfigSpace, [Option<Bar>; 6]) {
    let mut c = ConfigSpace { words: [0; 64] };
    c.words[1] = 1 << 20;
    c.words[13] = 64;
    c.words[16] = 17 | (3 << 16);
    c.words[17] = 0;
    c.words[18] = 2048;
    let mut bars = [None; 6];
    bars[0] = Some(Bar {
        index: 0,
        kind: BarKind::Memory32,
        base: 0xf0000000,
        bytes: 4096,
    });
    (c, bars)
}
#[test]
fn msix_table_and_pending_bits_are_bounded_and_disjoint() {
    let (mut c, bars) = caps();
    let cap = interrupt::capabilities(&mut c, function(1), &bars)
        .unwrap()
        .msix
        .unwrap();
    assert_eq!(cap.entries, 4);
    assert_eq!(cap.table.length, 64);
    assert_eq!(cap.pending.length, 8);
    c.words[17] = 4096;
    assert_eq!(
        interrupt::capabilities(&mut c, function(1), &bars),
        Err(Error::Invalid)
    );
    c.words[17] = 0;
    c.words[18] = 0;
    assert_eq!(
        interrupt::capabilities(&mut c, function(1), &bars),
        Err(Error::Conflict)
    );
    c.words[18] = 2048;
    c.words[16] |= 64 << 8;
    assert_eq!(
        interrupt::capabilities(&mut c, function(1), &bars),
        Err(Error::Protocol)
    );
}
#[test]
fn msi_programming_owns_one_vector_and_disables_legacy_route() {
    let (mut c, bars) = caps();
    c.words[16] = 5 | (0x1f1 << 16);
    let cap = interrupt::capabilities(&mut c, function(1), &bars)
        .unwrap()
        .msi
        .unwrap();
    interrupt::enable_msi(&mut c, function(1), cap, 3, 0x66).unwrap();
    assert_eq!(c.words[17], 0xfee03000);
    assert_eq!(c.words[18], 0);
    assert_eq!(c.words[19] & 65535, 0x66);
    assert_eq!(c.words[16] & (7 << 20), 0);
    assert_ne!(c.words[16] & (1 << 16), 0);
    assert_ne!(c.words[1] & (1 << 10), 0);
    assert_eq!(
        interrupt::enable_msi(&mut c, function(1), cap, 0, 32),
        Err(Error::Invalid)
    );
}

#[test]
fn pci_d3_requires_master_disabled_and_d0_observes_settling() {
    use super::power::{Power, PowerState};
    let (mut c, _) = caps();
    let f = function(1);
    c.words[0] = f.vendor as u32 | (f.device as u32) << 16;
    c.words[16] = 1 | (3 << 16);
    c.words[17] = 0x8000;
    let p = Power::find(&mut c, f).unwrap();
    c.words[1] |= 4;
    assert_eq!(
        p.transition(&mut c, f, PowerState::D3hot, |_| panic!(
            "must reject before delay"
        )),
        Err(Error::Busy)
    );
    c.words[1] &= !4;
    let mut elapsed = 0;
    p.transition(&mut c, f, PowerState::D3hot, |ms| elapsed += ms)
        .unwrap();
    assert_eq!(elapsed, 10);
    assert_eq!(p.state(&mut c, f), Ok(PowerState::D3hot));
    assert_eq!(c.words[17] & 0x8000, 0);
    p.transition(&mut c, f, PowerState::D0, |ms| elapsed += ms)
        .unwrap();
    assert_eq!(elapsed, 20);
    assert_eq!(p.state(&mut c, function(2)), Err(Error::Stale));
    c.words[0] = u32::MAX;
    assert_eq!(
        p.transition(&mut c, f, PowerState::D3hot, |_| {}),
        Err(Error::Absent)
    );
}

#[test]
fn pci_power_capability_cycle_duplicate_and_truncation_are_rejected() {
    use super::power::Power;
    let (mut c, _) = caps();
    let f = function(1);
    c.words[16] = 1 | (3 << 16) | (64 << 8);
    assert_eq!(Power::find(&mut c, f), Err(Error::Protocol));
    c.words[16] = 1 | (3 << 16) | (72 << 8);
    c.words[18] = 1 | (3 << 16);
    assert_eq!(Power::find(&mut c, f), Err(Error::Protocol));
    c.words[13] = 252;
    c.words[63] = 1 | (3 << 16);
    assert_eq!(Power::find(&mut c, f), Err(Error::Protocol));
}

struct PowerDriver {
    stop: Result<Quiescence, Error>,
    sleep: Result<(), Error>,
    wake: Result<(), Error>,
    calls: [u8; 3],
}
impl Control for PowerDriver {
    fn quiesce(&mut self) -> Result<Quiescence, Error> {
        self.calls[0] += 1;
        self.stop
    }
}
impl PowerControl for PowerDriver {
    fn suspend(&mut self) -> Result<(), Error> {
        self.calls[1] += 1;
        self.sleep
    }
    fn resume(&mut self) -> Result<(), Error> {
        self.calls[2] += 1;
        self.wake
    }
}
#[test]
fn suspended_device_keeps_dma_and_failed_resume_never_admits_io() {
    let (mut r, id) = bound();
    r.start(id).unwrap();
    r.retain_dma(id).unwrap();
    let mut d = PowerDriver {
        stop: Ok(Quiescence::Pending),
        sleep: Ok(()),
        wake: Err(Error::Io),
        calls: [0; 3],
    };
    assert_eq!(r.suspend(id, &mut d), Ok(Quiescence::Pending));
    assert_eq!(d.calls, [1, 0, 0]);
    assert_eq!(r.info(id).unwrap().state, State::Draining);
    d.stop = Ok(Quiescence::Complete);
    r.suspend(id, &mut d).unwrap();
    assert_eq!(r.info(id).unwrap().state, State::Suspended);
    assert_eq!(r.running(id), Err(Error::NotRunning));
    assert_eq!(r.remove(id), Err(Error::Busy));
    assert_eq!(r.stop(id, &mut d), Err(Error::Busy));
    assert_eq!(r.resume(id, &mut d), Err(Error::Io));
    assert_eq!(r.info(id).unwrap().state, State::Suspended);
    d.wake = Ok(());
    r.resume(id, &mut d).unwrap();
    r.running(id).unwrap();
    r.stop(id, &mut d).unwrap();
    assert_eq!(r.remove(id), Err(Error::Busy));
    r.release_dma(id).unwrap();
    r.remove(id).unwrap();
}
#[test]
fn power_proof_owner_is_checked_before_resume_and_already_suspended_fast_path() {
    struct BoundPower {
        owner: DeviceId,
        calls: usize,
    }
    impl Control for BoundPower {
        fn owner(&self) -> Option<DeviceId> {
            Some(self.owner)
        }
        fn quiesce(&mut self) -> Result<Quiescence, Error> {
            self.calls += 1;
            Ok(Quiescence::Complete)
        }
    }
    impl PowerControl for BoundPower {
        fn suspend(&mut self) -> Result<(), Error> {
            self.calls += 1;
            Ok(())
        }
        fn resume(&mut self) -> Result<(), Error> {
            self.calls += 1;
            Ok(())
        }
    }
    let (mut registry, first) = bound();
    let second = registry.discover(function(2)).unwrap();
    registry
        .bind(second, Driver::VirtioBlock, &[resource(0xf1000000)])
        .unwrap();
    let mut correct = BoundPower {
        owner: second,
        calls: 0,
    };
    registry.suspend(second, &mut correct).unwrap();
    let mut foreign = BoundPower {
        owner: first,
        calls: 0,
    };
    assert_eq!(
        registry.resume(second, &mut foreign),
        Err(Error::Stale),
        "foreign resume proof accepted"
    );
    assert_eq!(registry.info(second).unwrap().state, State::Suspended);
    assert_eq!(foreign.calls, 0);
    assert_eq!(
        registry.suspend(second, &mut foreign),
        Err(Error::Stale),
        "foreign suspended proof accepted"
    );
    assert_eq!(foreign.calls, 0);
    registry.resume(second, &mut correct).unwrap();
    assert_eq!(correct.calls, 3);
    registry.running(second).unwrap();
}

#[test]
fn rebalance_is_atomic_requires_no_dma_and_rotates_identity() {
    let (mut r, a) = bound();
    let b = r.discover(function(2)).unwrap();
    r.bind(b, Driver::VirtioBlock, &[resource(0xf1000000)])
        .unwrap();
    assert_eq!(r.rebalance(a, &[resource(0xf2000000)]), Err(Error::Busy));
    r.stop(a, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    r.retain_dma(a).expect_err("stopped forbids new DMA");
    assert_eq!(
        r.rebalance(a, &[resource(0xf1000000)]),
        Err(Error::Conflict)
    );
    assert_eq!(r.info(a).unwrap().state, State::Stopped);
    let next = r.rebalance(a, &[resource(0xf2000000)]).unwrap();
    assert_ne!(next, a);
    assert_eq!(r.info(a).unwrap_err(), Error::Stale);
    r.authorize(next, ResourceKind::Mmio, 0xf2000000, 1)
        .unwrap();
    assert_eq!(
        r.authorize(next, ResourceKind::Mmio, 0xf0000000, 1),
        Err(Error::Invalid)
    );
    r.start(next).unwrap();
    r.retain_dma(next).unwrap();
    r.stop(next, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    assert_eq!(r.rebalance(next, &[resource(0xf3000000)]), Err(Error::Busy));
}
fn dtb(identity: bool, disabled: bool) -> Vec<u8> {
    fn put(b: &mut Vec<u8>, v: u32) {
        b.extend(v.to_be_bytes());
    }
    fn begin(b: &mut Vec<u8>, name: &[u8]) {
        put(b, 1);
        b.extend(name);
        b.push(0);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
    }
    fn property(b: &mut Vec<u8>, strings: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        put(b, 3);
        put(b, value.len() as u32);
        put(b, strings.len() as u32);
        strings.extend(name);
        strings.push(0);
        b.extend(value);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
    }
    let mut s = vec![];
    let mut names = vec![];
    begin(&mut s, b"");
    property(&mut s, &mut names, b"#address-cells", &2u32.to_be_bytes());
    property(&mut s, &mut names, b"#size-cells", &2u32.to_be_bytes());
    begin(&mut s, b"soc");
    property(&mut s, &mut names, b"#address-cells", &2u32.to_be_bytes());
    property(&mut s, &mut names, b"#size-cells", &2u32.to_be_bytes());
    if identity {
        property(&mut s, &mut names, b"ranges", &[]);
    }
    if disabled {
        property(&mut s, &mut names, b"status", b"disabled\0");
    }
    begin(&mut s, b"pci@b0000000");
    property(
        &mut s,
        &mut names,
        b"compatible",
        b"pci-host-ecam-generic\0vendor,pci\0",
    );
    let mut reg = vec![];
    reg.extend(0xb0000000u64.to_be_bytes());
    reg.extend(0x10000000u64.to_be_bytes());
    property(&mut s, &mut names, b"reg", &reg);
    put(&mut s, 2);
    put(&mut s, 2);
    put(&mut s, 2);
    put(&mut s, 9);
    let mut b = vec![];
    for v in [
        0xd00dfeed,
        (56 + s.len() + names.len()) as u32,
        56,
        (56 + s.len()) as u32,
        40,
        17,
        16,
        0,
        names.len() as u32,
        s.len() as u32,
    ] {
        put(&mut b, v);
    }
    b.extend([0; 16]);
    b.extend(s);
    b.extend(names);
    b
}
#[test]
fn fdt_validates_structure_and_discovers_enabled_identity_mapped_devices() {
    let b = dtb(true, false);
    let f = super::devicetree::Fdt::parse(&b).unwrap();
    assert_eq!(f.bytes(), b);
    let mut found = 0;
    f.visit(|n| {
        if n.compatible("pci-host-ecam-generic") {
            assert_eq!(n.name, "pci@b0000000");
            assert_eq!(n.register(0), Ok((0xb0000000, 0x10000000)));
            assert_eq!(n.register(1), Err(Error::Absent));
            found += 1;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(found, 1);
    let b = dtb(false, false);
    let f = super::devicetree::Fdt::parse(&b).unwrap();
    f.visit(|n| {
        if n.compatible("vendor,pci") {
            assert_eq!(n.register(0), Err(Error::Unsupported));
        }
        Ok(())
    })
    .unwrap();
    let b = dtb(true, true);
    let f = super::devicetree::Fdt::parse(&b).unwrap();
    f.visit(|n| {
        if n.compatible("vendor,pci") {
            assert_eq!(n.register(0), Err(Error::Absent));
        }
        Ok(())
    })
    .unwrap();
}
#[test]
fn fdt_truncation_aliases_and_unbalanced_nodes_are_rejected() {
    let original = dtb(true, false);
    for end in 0..original.len() {
        assert!(
            super::devicetree::Fdt::parse(&original[..end]).is_err(),
            "truncated {end}"
        );
    }
    let mut b = original.clone();
    b[12..16].copy_from_slice(&56u32.to_be_bytes());
    assert!(super::devicetree::Fdt::parse(&b).is_err());
    let mut b = original.clone();
    b[16..20].copy_from_slice(&56u32.to_be_bytes());
    assert!(super::devicetree::Fdt::parse(&b).is_err());
    let mut b = original.clone();
    b[56..60].copy_from_slice(&2u32.to_be_bytes());
    assert!(super::devicetree::Fdt::parse(&b).is_err());
    let mut b = original;
    b[36..40].copy_from_slice(&0u32.to_be_bytes());
    assert!(super::devicetree::Fdt::parse(&b).is_err());
}

#[test]
fn spi_clock_admission_never_exceeds_limit_and_modes_are_exact() {
    use super::spi::{Clock, Mode};
    assert_eq!(
        [
            Mode::Mode0.bits(),
            Mode::Mode1.bits(),
            Mode::Mode2.bits(),
            Mode::Mode3.bits()
        ],
        [0, 128, 64, 192]
    );
    assert_eq!(Clock::admit(0, 1), Err(Error::Invalid));
    assert_eq!(Clock::admit(1, 0), Err(Error::Invalid));
    assert_eq!(Clock::admit(50_000_000, 1).unwrap_err(), Error::Unsupported);
    // Minimum physical clock is 50 MHz/(254*256), strictly above 768 Hz.
    assert_eq!(Clock::admit(50_000_000, 768), Err(Error::Unsupported));
    for maximum in [769, 1000, 999_999, 1_000_000, 12_000_000, u32::MAX] {
        let clock = Clock::admit(50_000_000, maximum).unwrap();
        let denominator = clock.prescale as u64 * (clock.serial as u64 + 1);
        assert!(clock.prescale >= 2 && clock.prescale.is_multiple_of(2));
        assert!(50_000_000 <= maximum as u64 * denominator);
        assert_eq!(clock.hz, 50_000_000 / denominator as u32);
        for p in (2..=254u32).step_by(2) {
            for d in 1..=256u32 {
                if 50_000_000 <= maximum as u64 * (p * d) as u64 {
                    assert!(50_000_000 / (p * d) <= clock.hz);
                }
            }
        }
    }
}

struct Topology {
    bridge: Address,
    buses: u32,
}
impl Config for Topology {
    fn read32(&mut self, a: Address, o: u16) -> Result<u32, Error> {
        Ok(if a == self.bridge {
            match o {
                0 => 0x12348086,
                8 => 0x06040000,
                12 => 0x10000,
                24 => self.buses,
                _ => 0,
            }
        } else {
            u32::MAX
        })
    }
    fn write32(&mut self, _: Address, _: u16, _: u32) -> Result<(), Error> {
        panic!("scope discovery must not mutate hardware")
    }
}
fn drhd(b: &mut Vec<u8>, base: u64, all: bool, kind: u8, path: &[(u8, u8)]) {
    let n = 16
        + if path.is_empty() {
            0
        } else {
            6 + path.len() * 2
        };
    b.extend([0, 0]);
    b.extend((n as u16).to_le_bytes());
    b.extend([u8::from(all), 0, 0, 0]);
    b.extend(base.to_le_bytes());
    if !path.is_empty() {
        b.extend([kind, (6 + path.len() * 2) as u8, 0, 0, 0, 0]);
        for &(d, f) in path {
            b.extend([d, f]);
        }
    }
    let len = b.len() as u32;
    b[4..8].copy_from_slice(&len.to_le_bytes());
    checksum(b);
}
#[test]
fn dmar_multihop_explicit_scope_overrides_fallback_and_checks_bridges() {
    let mut b = table(b"DMAR", 48);
    b[36] = 47;
    drhd(&mut b, 0xfed90000, true, 0, &[]);
    drhd(&mut b, 0xfed91000, false, 1, &[(1, 0), (3, 2)]);
    let d = firmware::dmar::<4>(&b).unwrap();
    let mut c = Topology {
        bridge: Address::new(0, 1, 0).unwrap(),
        buses: 0x090500,
    };
    let endpoint = Address::new(5, 3, 2).unwrap();
    assert_eq!(
        d.unit_for(&mut c, 0, endpoint).unwrap().register_base,
        0xfed91000
    );
    assert_eq!(
        d.unit_for(&mut c, 0, Address::new(5, 3, 1).unwrap())
            .unwrap()
            .register_base,
        0xfed90000
    );
    assert_eq!(d.unit_for(&mut c, 1, endpoint), Err(Error::Absent));
    c.buses = 0x000000;
    assert_eq!(d.unit_for(&mut c, 0, endpoint), Err(Error::Protocol));
    drhd(&mut b, 0xfed92000, false, 1, &[(1, 0), (3, 2)]);
    let d = firmware::dmar::<4>(&b).unwrap();
    c.buses = 0x090500;
    assert_eq!(d.unit_for(&mut c, 0, endpoint), Err(Error::Conflict));
}
#[test]
fn dmar_subtree_scope_is_bounded_and_malformed_paths_are_denied() {
    let mut b = table(b"DMAR", 48);
    b[36] = 47;
    drhd(&mut b, 0xfed90000, false, 2, &[(1, 0)]);
    let d = firmware::dmar::<4>(&b).unwrap();
    let mut c = Topology {
        bridge: Address::new(0, 1, 0).unwrap(),
        buses: 0x090500,
    };
    assert!(d
        .unit_for(&mut c, 0, Address::new(9, 31, 7).unwrap())
        .is_ok());
    assert_eq!(
        d.unit_for(&mut c, 0, Address::new(10, 0, 0).unwrap()),
        Err(Error::Absent)
    );
    b[70] = 32;
    checksum(&mut b);
    assert_eq!(firmware::dmar::<4>(&b), Err(Error::Invalid));
}

#[test]
fn owner_bound_stop_proof_cannot_stop_a_different_device_or_generation() {
    struct Proof(DeviceId);
    impl Control for Proof {
        fn owner(&self) -> Option<DeviceId> {
            Some(self.0)
        }
        fn quiesce(&mut self) -> Result<Quiescence, Error> {
            panic!("foreign proof invoked")
        }
    }
    let (mut r, a) = bound();
    let b = r.discover(function(2)).unwrap();
    r.bind(b, Driver::VirtioBlock, &[resource(0xf1000000)])
        .unwrap();
    r.start(b).unwrap();
    assert_eq!(r.stop(b, &mut Proof(a)), Err(Error::Stale));
    r.running(b).unwrap();
    r.stop(a, &mut Stop(Ok(Quiescence::Complete))).unwrap();
    r.remove(a).unwrap();
    let next = r.discover(function(1)).unwrap();
    assert_eq!(r.stop(next, &mut Proof(a)), Err(Error::Stale));
}

struct RestoreConfig {
    words: [u32; 64],
    writes: Vec<(u16, u32)>,
    reject_bar: bool,
}
impl Config for RestoreConfig {
    fn read32(&mut self, _: Address, o: u16) -> Result<u32, Error> {
        Ok(self.words[o as usize / 4])
    }
    fn write32(&mut self, _: Address, o: u16, v: u32) -> Result<(), Error> {
        self.writes.push((o, v));
        if !(self.reject_bar && o == 16) {
            self.words[o as usize / 4] = v;
        }
        Ok(())
    }
}
#[test]
fn resume_restores_all_bars_before_decode_and_never_enables_master() {
    use super::power::SavedConfig;
    let f = function(1);
    let mut c = RestoreConfig {
        words: [0; 64],
        writes: vec![],
        reject_bar: false,
    };
    c.words[0] = f.vendor as u32 | (f.device as u32) << 16;
    c.words[1] = 2;
    c.words[4] = 0xd0000000;
    c.words[5] = 4;
    c.words[15] = 11;
    let saved = SavedConfig::save(&mut c, f).unwrap();
    c.words[4..10].fill(0);
    c.words[1] = 7;
    c.words[15] = 0;
    saved.restore(&mut c).unwrap();
    assert_eq!(c.words[4..10], [0xd0000000, 4, 0, 0, 0, 0]);
    assert_eq!(c.words[15] & 255, 11);
    assert_eq!(c.writes.first(), Some(&(4, 1 << 10)));
    assert_eq!(c.writes.last(), Some(&(4, 2 | 1 << 10)));
    assert!(c.writes.iter().all(|&(o, v)| o != 4 || v & 4 == 0));
    c.words[4] = 0;
    c.reject_bar = true;
    c.writes.clear();
    assert_eq!(saved.restore(&mut c), Err(Error::Io));
    assert_eq!(c.words[1] & 7, 0);
    c.words[0] = u32::MAX;
    c.writes.clear();
    assert_eq!(saved.restore(&mut c), Err(Error::Absent));
    assert!(c.writes.is_empty());
}

fn translated_dtb(windows: &[(u64, u64, u64)], address: u64, size: u64) -> Vec<u8> {
    let original = dtb(true, false);
    let names = u32::from_be_bytes(original[12..16].try_into().unwrap()) as usize;
    let offset = original[names..]
        .windows(7)
        .position(|s| s == b"ranges\0")
        .unwrap();
    let mut needle = vec![];
    for v in [3u32, 0, offset as u32] {
        needle.extend(v.to_be_bytes());
    }
    let at = original[56..names]
        .windows(12)
        .position(|s| s == needle)
        .unwrap()
        + 56;
    let mut ranges = vec![];
    for &(child, parent, bytes) in windows {
        ranges.extend(child.to_be_bytes());
        ranges.extend(parent.to_be_bytes());
        ranges.extend(bytes.to_be_bytes());
    }
    let mut b = original[..at + 12].to_vec();
    b[at + 4..at + 8].copy_from_slice(&(ranges.len() as u32).to_be_bytes());
    b.extend(&ranges);
    b.extend(&original[at + 12..]);
    let old = [0xb0000000u64.to_be_bytes(), 0x10000000u64.to_be_bytes()].concat();
    let reg = b.windows(16).position(|s| s == old).unwrap();
    b[reg..reg + 8].copy_from_slice(&address.to_be_bytes());
    b[reg + 8..reg + 16].copy_from_slice(&size.to_be_bytes());
    for at in [4usize, 12, 36] {
        let old = u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
        b[at..at + 4].copy_from_slice(&(old + ranges.len() as u32).to_be_bytes());
    }
    b
}
fn translated_register(b: &[u8]) -> Result<(u64, u64), Error> {
    let tree = super::devicetree::Fdt::parse(b)?;
    let mut result = Err(Error::Absent);
    tree.visit(|n| {
        if n.compatible("pci-host-ecam-generic") {
            result = n.register(0);
        }
        Ok(())
    })?;
    result
}
#[test]
fn fdt_ranges_translate_full_spans_and_reject_aliases_overflow_and_gaps() {
    let windows = [(0x1000, 0xb0000000, 0x1000)];
    assert_eq!(
        translated_register(&translated_dtb(&windows, 0x1100, 0x100)),
        Ok((0xb0000100, 0x100))
    );
    assert_eq!(
        translated_register(&translated_dtb(&windows, 0x1f00, 0x101)),
        Err(Error::Absent)
    );
    assert_eq!(
        translated_register(&translated_dtb(&windows, 0, 0x100)),
        Err(Error::Absent)
    );
    let overlap = [windows[0], (0x1100, 0xc0000000, 0x100)];
    assert_eq!(
        translated_register(&translated_dtb(&overlap, 0x1100, 0x100)),
        Err(Error::Conflict)
    );
    assert_eq!(
        translated_register(&translated_dtb(&[(0, u64::MAX - 255, 512)], 0, 128)),
        Err(Error::Invalid)
    );
    assert_eq!(
        translated_register(&translated_dtb(&[(u64::MAX - 255, 0, 512)], 0, 128)),
        Err(Error::Invalid)
    );
}
#[test]
fn pci_conventional_or_conversion_bridge_cannot_claim_independent_dma_domain() {
    let (mut c, _) = caps();
    let mut bridge = function(1);
    bridge.header = 1;
    bridge.class = 6;
    bridge.subclass = 4;
    c.words[6] = 0x090500;
    let target = Address::new(5, 0, 0).unwrap();
    let functions = [Some(bridge)];
    assert_eq!(
        pci::independent_requester(&mut c, &functions, target),
        Err(Error::Unsupported)
    );
    for port in [4u32, 5, 6] {
        c.words[16] = 0x10 | port << 20;
        assert_eq!(
            pci::independent_requester(&mut c, &functions, target),
            Ok(())
        );
    }
    for port in [7u32, 8] {
        c.words[16] = 0x10 | port << 20;
        assert_eq!(
            pci::independent_requester(&mut c, &functions, target),
            Err(Error::Unsupported)
        );
    }
    c.words[16] = 0x10 | 4 << 20 | 64 << 8;
    assert_eq!(
        pci::independent_requester(&mut c, &functions, target),
        Err(Error::Protocol)
    );
    assert_eq!(
        pci::independent_requester(&mut c, &functions, Address::new(0, 2, 0).unwrap()),
        Ok(())
    );
}
