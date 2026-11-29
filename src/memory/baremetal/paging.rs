use crate::{
    memory::{Backend, BackendError, Permissions, SpaceId, Span, PAGE_BYTES, PAGE_SIZE},
    smp,
};
use core::{
    arch::asm,
    ptr::{addr_of, addr_of_mut},
};
pub const BASE: u64 = 0x4000_0000;
const NX: u64 = 1 << 63;
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Table([u64; 512]);
#[repr(C)]
#[derive(Clone, Copy)]
struct Tables {
    root: Table,
    pdpt: Table,
    pd: Table,
    pt: [Table; 4],
}
const EMPTY: Table = Table([0; 512]);
static mut TABLES: [Tables; 16] = [Tables {
    root: EMPTY,
    pdpt: EMPTY,
    pd: EMPTY,
    pt: [EMPTY; 4],
}; 16];
static mut LOW: [Table; 16] = [EMPTY; 16];
static mut MMIO: Table = EMPTY;
static mut HIGH: Table = EMPTY;
pub fn trampoline(executable: bool) {
    unsafe {
        (*addr_of_mut!(LOW)).get_unchecked_mut(0).0[8] =
            0x8000 | if executable { 1 } else { 3 | NX };
    }
    smp::invalidate(addr_of_mut!(boot_pml4) as u64);
}
extern "C" {
    static mut boot_pml4: u64;
    static mut boot_pd: u64;
    static mut boot_pdpt: u64;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
}
pub struct Paging {
    spaces: [Option<SpaceId>; 16],
    max: u64,
    minimum: u64,
    hotplug: Option<Span>,
}
impl Paging {
    pub fn new(max: u64) -> Self {
        let minimum = addr_of!(super::machine::__bss_end) as u64;
        unsafe {
            let pd = addr_of_mut!(boot_pd);
            // Never make a live kernel-code PDE NX while constructing its
            // replacement. Build each fine table first, then publish it.
            for i in 16..512 {
                pd.add(i).write((i as u64 * 0x20_0000) | 0x83 | NX);
            }
            // Fine-grained identity permissions for the loaded kernel. Rest of
            // RAM is supervisor RW+NX; users can never reach the identity alias.
            assert!(minimum < 0x2000000);
            let text = (addr_of!(__text_start) as u64, addr_of!(__text_end) as u64);
            let ro = (
                addr_of!(__rodata_start) as u64,
                addr_of!(__rodata_end) as u64,
            );
            for i in 0..16 {
                let table = addr_of_mut!(LOW).cast::<Table>().add(i);
                for j in 0..512 {
                    let address = (i * 512 + j) as u64 * PAGE_SIZE;
                    let flags = if address >= text.0 && address < text.1 {
                        1
                    } else if address >= ro.0 && address < ro.1 {
                        1 | NX
                    } else {
                        3 | NX
                    };
                    (*table).0[j] = if address == 0 { 0 } else { address | flags };
                }
                pd.add(i).write(table as u64 | 3);
            }
            // APIC MMIO is supervisor-only, uncached and NX. Hotplug RAM has a
            // separate 4 GiB identity window; page() still requires admission.
            (*addr_of_mut!(MMIO)).0[(0xfee00000usize >> 21) & 511] = 0xfee00000 | 0x9b | NX;
            for i in 0..512 {
                (*addr_of_mut!(HIGH)).0[i] = (0x1_0000_0000 + i as u64 * 0x200000) | 0x83 | NX;
            }
            addr_of_mut!(boot_pdpt)
                .add(3)
                .write(addr_of_mut!(MMIO) as u64 | 3);
            addr_of_mut!(boot_pdpt)
                .add(4)
                .write(addr_of_mut!(HIGH) as u64 | 3);
            let root = addr_of_mut!(boot_pml4) as u64;
            asm!("mov cr3, {}",in(reg)root,options(nostack));
        }
        Self {
            spaces: [None; 16],
            max,
            minimum,
            hotplug: None,
        }
    }
    fn tables(slot: usize) -> *mut Tables {
        assert!(slot < 16);
        unsafe { addr_of_mut!(TABLES).cast::<Tables>().add(slot) }
    }
    fn live(&self, id: SpaceId) {
        assert_eq!(self.spaces[id.slot()], Some(id));
    }
    fn page(&self, address: u64) {
        assert!(
            address >= self.minimum
                && address
                    .checked_add(PAGE_SIZE)
                    .is_some_and(|end| end <= self.max
                        || self
                            .hotplug
                            .is_some_and(|r| address >= r.start && end <= r.start + r.bytes))
                && address.is_multiple_of(PAGE_SIZE)
        );
    }
    fn index(address: u64) -> usize {
        assert!((BASE..BASE + 0x80_0000).contains(&address) && address.is_multiple_of(PAGE_SIZE));
        ((address - BASE) / PAGE_SIZE) as usize
    }
    fn invalidate(&self, id: SpaceId, address: u64) {
        let _ = address;
        smp::invalidate(Self::tables(id.slot()) as u64);
    }
    pub fn cr3(&self) -> u64 {
        let value;
        unsafe {
            asm!("mov {}, cr3",out(reg)value,options(nostack));
        }
        value
    }
    pub fn root_for(&self, id: SpaceId) -> u64 {
        self.live(id);
        Self::tables(id.slot()) as u64
    }
    pub fn current_space(&self) -> Option<SpaceId> {
        let root = smp::root();
        self.spaces
            .iter()
            .flatten()
            .copied()
            .find(|id| Self::tables(id.slot()) as u64 == root)
    }
    pub fn allow_hotplug(&mut self, r: Span) {
        assert!(
            r.start >= 0x1_0000_0000
                && r.start
                    .checked_add(r.bytes)
                    .is_some_and(|e| e <= 0x1_4000_0000)
        );
        self.hotplug = Some(r);
    }
    pub fn huge(&self, id: SpaceId, address: u64) -> bool {
        self.live(id);
        unsafe { (*Self::tables(id.slot())).pd.0[Self::index(address) / 512] & 0x80 != 0 }
    }
    fn demote(&self, id: SpaceId, index: usize) {
        unsafe {
            let t = Self::tables(id.slot());
            let entry = (*t).pd.0[index];
            if entry & 0x80 != 0 {
                let base = entry & 0x000f_ffff_ffe0_0000;
                let flags = entry & !0x000f_ffff_ffff_f080;
                for j in 0..512 {
                    (*t).pt[index].0[j] = (base + j as u64 * PAGE_SIZE) | flags;
                }
                (*t).pd.0[index] = addr_of_mut!((*t).pt[index]) as u64 | 7;
                self.invalidate(id, BASE + index as u64 * 0x200000);
            }
        }
    }
}
impl Backend for Paging {
    fn create(&mut self, id: SpaceId) -> Result<(), BackendError> {
        if id.slot() >= 16 || self.spaces[id.slot()].is_some() {
            return Err(BackendError::Capacity);
        }
        unsafe {
            let t = Self::tables(id.slot());
            t.write(Tables {
                root: EMPTY,
                pdpt: EMPTY,
                pd: EMPTY,
                pt: [EMPTY; 4],
            });
            (*t).root.0[0] = addr_of_mut!((*t).pdpt) as u64 | 7;
            (*t).pdpt.0[0] = addr_of_mut!(boot_pd) as u64 | 3;
            (*t).pdpt.0[1] = addr_of_mut!((*t).pd) as u64 | 7;
            (*t).pdpt.0[3] = addr_of_mut!(MMIO) as u64 | 3;
            (*t).pdpt.0[4] = addr_of_mut!(HIGH) as u64 | 3;
            for i in 0..4 {
                (*t).pd.0[i] = addr_of_mut!((*t).pt[i]) as u64 | 7;
            }
        }
        self.spaces[id.slot()] = Some(id);
        Ok(())
    }
    fn destroy(&mut self, id: SpaceId) {
        self.live(id);
        assert!(!self.is_active(id));
        self.spaces[id.slot()] = None;
        unsafe {
            Self::tables(id.slot()).write(Tables {
                root: EMPTY,
                pdpt: EMPTY,
                pd: EMPTY,
                pt: [EMPTY; 4],
            });
        }
    }
    fn activate(&mut self, id: Option<SpaceId>) {
        if let Some(id) = id {
            self.live(id);
        }
        let root = id.map_or(addr_of_mut!(boot_pml4) as u64, |id| {
            Self::tables(id.slot()) as u64
        });
        smp::local_activate(root);
    }
    fn is_active(&self, id: SpaceId) -> bool {
        self.live(id);
        smp::active(Self::tables(id.slot()) as u64)
    }
    fn prepare(&mut self, id: SpaceId, address: u64) -> Result<(), BackendError> {
        self.live(id);
        if !(BASE..BASE + 0x80_0000).contains(&address) || !address.is_multiple_of(PAGE_SIZE) {
            return Err(BackendError::Capacity);
        }
        Ok(())
    }
    fn install(&mut self, id: SpaceId, address: u64, physical: u64, p: Permissions) {
        self.live(id);
        self.page(physical);
        assert!(p.read && !(p.write && p.execute));
        let index = Self::index(address);
        self.demote(id, index / 512);
        unsafe {
            (*Self::tables(id.slot())).pt[index / 512].0[index % 512] =
                physical | 5 | if p.write { 2 } else { 0 } | if p.execute { 0 } else { NX };
        }
        self.invalidate(id, address);
    }
    fn remove(&mut self, id: SpaceId, address: u64) {
        self.live(id);
        let index = Self::index(address);
        self.demote(id, index / 512);
        unsafe {
            (*Self::tables(id.slot())).pt[index / 512].0[index % 512] = 0;
        }
        self.invalidate(id, address);
    }
    fn prepare_huge(&mut self, id: SpaceId, address: u64) -> Result<(), BackendError> {
        self.prepare(id, address)?;
        if !address.is_multiple_of(0x200000) {
            return Err(BackendError::Capacity);
        }
        let index = Self::index(address) / 512;
        if unsafe {
            (*Self::tables(id.slot())).pt[index]
                .0
                .iter()
                .any(|v| *v != 0)
        } || self.huge(id, address)
        {
            return Err(BackendError::Capacity);
        }
        Ok(())
    }
    fn install_huge(&mut self, id: SpaceId, address: u64, physical: u64, p: Permissions) {
        self.live(id);
        self.page(physical);
        self.page(physical + 0x1ff000);
        assert!(physical.is_multiple_of(0x200000) && address.is_multiple_of(0x200000));
        assert!(p.read && !(p.write && p.execute));
        unsafe {
            (*Self::tables(id.slot())).pd.0[Self::index(address) / 512] =
                physical | 0x85 | if p.write { 2 } else { 0 } | if p.execute { 0 } else { NX };
        }
        self.invalidate(id, address);
    }
    fn read(&self, physical: u64, data: &mut [u8; PAGE_BYTES]) {
        self.page(physical);
        unsafe {
            core::ptr::copy_nonoverlapping(physical as *const u8, data.as_mut_ptr(), PAGE_BYTES);
        }
    }
    fn write(&mut self, physical: u64, data: &[u8; PAGE_BYTES]) {
        self.page(physical);
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), physical as *mut u8, PAGE_BYTES);
        }
    }
}
