//! Executable hardware acceptance, in addition to the original fifteen cases.
use crate::{active, create, expected, machine, pass, read, retire, smp, with, write};
use crate::{
    memory::*,
    paging::BASE,
    runtime_policy::{Scheduler, StopReason},
};
use core::{arch::asm, matches, ptr::addr_of};
extern "C" {
    static boot_pml4: u64;
}
pub fn heap_churn() -> u64 {
    let mut checksum = 0;
    for round in 0..256 {
        let mut values = alloc::vec::Vec::with_capacity(16);
        for i in 0..16 {
            values.push(round ^ i);
        }
        checksum += values.iter().sum::<u64>();
    }
    checksum
}
fn ap_root(root: u64) {
    smp::remote(1, root, 0);
}
pub fn execute(s: &mut Scheduler) {
    let bytes = crate::ALLOCATOR.allocated();
    smp::start_remote(4, 0, 0);
    let local = heap_churn();
    let remote = smp::finish_remote();
    assert_eq!(local, remote);
    assert_eq!(crate::ALLOCATOR.allocated(), bytes);
    pass("smp_heap");
    let (t, id) = create(s, 8);
    with(|m| {
        m.set_placement(id, Placement::Bind(0)).unwrap();
        m.map(id, BASE, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap();
    });
    active(Some(id));
    write(BASE, 0x1234);
    with(|m| ap_root(m.backend().inner().root_for(id)));
    assert_eq!(smp::remote(2, BASE, 0), 0x1234);
    let prior = with(|m| m.physical_address(id, BASE).unwrap());
    with(|m| m.migrate(id, BASE, 1).unwrap());
    let after = with(|m| m.physical_address(id, BASE).unwrap());
    assert!(prior < 32 * 1024 * 1024 && (32 * 1024 * 1024..64 * 1024 * 1024).contains(&after));
    write(BASE, 0x5678);
    assert_eq!(smp::remote(2, BASE, 0), 0x5678);
    pass("smp_tlb_migration");
    with(|m| m.protect(id, BASE, Permissions::READ).unwrap());
    smp::expect_write_fault(BASE, 3);
    with(|m| m.protect(id, BASE, Permissions::WRITE).unwrap());
    smp::remote(3, BASE, 0xabcd);
    assert_eq!(read(BASE), 0xabcd);
    active(None);
    s.stop(t, StopReason::Exited).unwrap();
    assert_eq!(
        with(|m| m.destroy(s.stopped(t).unwrap())),
        Err(VmError::Active)
    );
    with(|_| ap_root(addr_of!(boot_pml4) as u64));
    assert_eq!(with(|m| m.destroy(s.stopped(t).unwrap())), Ok(1));
    s.reap(t).unwrap();
    pass("smp_active_reclaim");
    let (t, id) = create(s, 4);
    with(|m| {
        m.set_placement(id, Placement::Interleave(3)).unwrap();
        m.map(id, BASE, 4, Permissions::WRITE, Source::Anonymous)
            .unwrap();
    });
    active(Some(id));
    for i in 0..4 {
        write(BASE + i * PAGE_SIZE, 0x80 + i);
        let physical = with(|m| m.physical_address(id, BASE + i * PAGE_SIZE).unwrap());
        assert_eq!(physical >= 32 * 1024 * 1024, i % 2 == 1);
    }
    retire(s, t);
    pass("numa_interleave");
    huge(s);
    swap(s);
    hotplug(s);
}
fn huge(s: &mut Scheduler) {
    let (t, id) = create(s, 512);
    let base = BASE + 0x200000;
    with(|m| {
        m.map(id, base, 512, Permissions::WRITE, Source::Anonymous)
            .unwrap();
        m.populate_huge(id, base).unwrap();
        assert!(m.backend().inner().huge(id, base));
    });
    active(Some(id));
    write(base, 0x111);
    write(base + 0x1ff000, 0x999);
    with(|m| ap_root(m.backend().inner().root_for(id)));
    assert_eq!(smp::remote(2, base + PAGE_SIZE, 0), 0);
    with(|m| {
        m.split_region(id, base + PAGE_SIZE).unwrap();
        m.split_region(id, base + 2 * PAGE_SIZE).unwrap();
        m.protect(id, base + PAGE_SIZE, Permissions::READ).unwrap();
        assert!(!m.backend().inner().huge(id, base));
    });
    expected(base + PAGE_SIZE, 3, || write(base + PAGE_SIZE, 1));
    smp::expect_write_fault(base + PAGE_SIZE, 3);
    write(base + 2 * PAGE_SIZE, 0x222);
    assert_eq!(read(base), 0x111);
    assert_eq!(read(base + 0x1ff000), 0x999);
    with(|_| ap_root(addr_of!(boot_pml4) as u64));
    retire(s, t);
    pass("huge_2m_split_wp");
}
fn swap(s: &mut Scheduler) {
    let (t, id) = create(s, 1);
    with(|m| {
        m.map(id, BASE, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap()
    });
    active(Some(id));
    for i in 0..512 {
        write(
            BASE + i * 8,
            i.wrapping_mul(0x123456789).wrapping_add(0x987654321),
        );
    }
    let before = with(|m| m.backend().swap_stats());
    assert!(matches!(with(|m| m.reclaim_one()), Reclaim::Blocked { .. }));
    assert_eq!(with(|m| m.backend().swap_stats()), before);
    pass("compression_before_swap");
    assert!(matches!(
        with(|m| m.swap_one()),
        Reclaim::Swapped {
            written_bytes: 5120,
            flushes: 3
        }
    ));
    assert_eq!(with(|m| m.usage(id).unwrap().swapped), 1);
    let before = crate::FAULTS.load(core::sync::atomic::Ordering::Relaxed);
    for i in 0..512 {
        assert_eq!(
            read(BASE + i * 8),
            i.wrapping_mul(0x123456789).wrapping_add(0x987654321)
        );
    }
    assert_eq!(
        crate::FAULTS.load(core::sync::atomic::Ordering::Relaxed),
        before + 1
    );
    let stats = with(|m| m.backend().swap_stats());
    assert_eq!(stats.live, 0);
    assert_eq!(stats.io.read_bytes, 4608);
    retire(s, t);
    pass("ata_swap_fault_restore");
}
fn out32(port: u16, v: u32) {
    unsafe {
        asm!("out dx, eax",in("dx")port,in("eax")v,options(nomem,nostack,preserves_flags));
    }
}
fn in32(port: u16) -> u32 {
    let v;
    unsafe {
        asm!("in eax, dx",in("dx")port,out("eax")v,options(nomem,nostack,preserves_flags));
    }
    v
}
fn in8(port: u16) -> u8 {
    let v;
    unsafe {
        asm!("in al, dx",in("dx")port,out("al")v,options(nomem,nostack,preserves_flags));
    }
    v
}
fn flags() -> u8 {
    out32(0xa00, 0);
    in8(0xa14)
}
fn wait_flag(mask: u8) {
    for _ in 0..50_000_000 {
        if flags() & mask == mask {
            return;
        }
        smp::service_wait();
    }
    panic!("QMP hotplug event timeout");
}
fn hotplug(s: &mut Scheduler) {
    assert_eq!(flags() & 1, 0);
    machine::print(format_args!("READY_HOTADD\n"));
    wait_flag(3);
    let start = in32(0xa00) as u64 | ((in32(0xa04) as u64) << 32);
    let bytes = in32(0xa08) as u64 | ((in32(0xa0c) as u64) << 32);
    assert_eq!(start, 1 << 32);
    assert_eq!(bytes, 16 * 1024 * 1024);
    assert_eq!(in32(0xa10), 1);
    let r = Span { start, bytes };
    let original = with(|m| m.stats().physical.free);
    with(|m| m.add_memory(r, 1).unwrap());
    assert_eq!(with(|m| m.stats().physical.free), original + 4096);
    machine::out8(0xa14, 2);
    // Drain the firmware-reported original node-1 RAM so Bind(1) must use DIMM.
    let (t, id) = create(s, 1);
    let old_node = with(|m| m.begin_offline(machine::initial_node1_span()).unwrap());
    with(|m| {
        m.set_placement(id, Placement::Bind(1)).unwrap();
        m.map(id, BASE, 1, Permissions::WRITE, Source::Anonymous)
            .unwrap();
    });
    active(Some(id));
    write(BASE, 0xaabbccdd);
    assert!((start..start + bytes).contains(&with(|m| m.physical_address(id, BASE).unwrap())));
    with(|m| m.online(old_node).unwrap());
    pass("dimm_hot_add");
    machine::print(format_args!("READY_HOTREMOVE\n"));
    wait_flag(5);
    let offline = with(|m| m.begin_offline(r).unwrap());
    with(|m| m.pin(id, BASE).unwrap());
    assert_eq!(with(|m| m.drain_one(&offline, 0)), Err(VmError::Pinned));
    assert_ne!(flags() & 1, 0, "DIMM must remain while pinned");
    with(|m| m.unpin(id, BASE).unwrap());
    assert_eq!(with(|m| m.drain_one(&offline, 0)), Ok(true));
    assert_eq!(with(|m| m.drain_one(&offline, 0)), Ok(false));
    assert_eq!(read(BASE), 0xaabbccdd);
    assert!(with(|m| m.physical_address(id, BASE).unwrap()) < 32 * 1024 * 1024);
    with(|m| m.finish_offline(&offline).unwrap());
    machine::out8(0xa14, 4);
    machine::out8(0xa14, 8);
    assert_eq!(flags() & 1, 0);
    machine::print(format_args!("READY_HOTEJECT_ACK\n"));
    // The runner checks QEMU's device ledger and DEVICE_DELETED before letting
    // the guest exit; clearing guest flags alone is not device removal proof.
    let mut acknowledged = false;
    for _ in 0..50_000_000 {
        if in8(0x3fd) & 1 != 0 {
            assert_eq!(in8(0x3f8), b'o');
            acknowledged = true;
            break;
        }
        smp::service_wait();
    }
    assert!(acknowledged, "host did not confirm DIMM deletion");
    retire(s, t);
    pass("dimm_drain_eject");
}
