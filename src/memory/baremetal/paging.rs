use crate::memory::{Backend, BackendError, Permissions, SpaceId, PAGE_BYTES, PAGE_SIZE};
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
    pt: Table,
}
const EMPTY: Table = Table([0; 512]);
static mut TABLES: [Tables; 16] = [Tables {
    root: EMPTY,
    pdpt: EMPTY,
    pd: EMPTY,
    pt: EMPTY,
}; 16];
static mut LOW: [Table; 4] = [EMPTY; 4];
extern "C" {
    static mut boot_pml4: u64;
    static mut boot_pd: u64;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
}
pub struct Paging {
    spaces: [Option<SpaceId>; 16],
    active: Option<SpaceId>,
    max: u64,
    minimum: u64,
}
impl Paging {
    pub fn new(max: u64) -> Self {
        let minimum = addr_of!(super::machine::__bss_end) as u64;
        unsafe {
            let pd = addr_of_mut!(boot_pd);
            for i in 0..512 {
                pd.add(i).write((i as u64 * 0x20_0000) | 0x83 | NX);
            }
            // Fine-grained identity permissions for the loaded kernel. Rest of
            // RAM is supervisor RW+NX; users can never reach the identity alias.
            assert!(minimum < 0x800000);
            let text = (addr_of!(__text_start) as u64, addr_of!(__text_end) as u64);
            let ro = (
                addr_of!(__rodata_start) as u64,
                addr_of!(__rodata_end) as u64,
            );
            for i in 0..4 {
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
            let root = addr_of_mut!(boot_pml4) as u64;
            asm!("mov cr3, {}",in(reg)root,options(nostack));
        }
        Self {
            spaces: [None; 16],
            active: None,
            max,
            minimum,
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
                    .is_some_and(|end| end <= self.max)
                && address.is_multiple_of(PAGE_SIZE)
        );
    }
    fn index(address: u64) -> usize {
        assert!((BASE..BASE + 0x20_0000).contains(&address) && address.is_multiple_of(PAGE_SIZE));
        ((address - BASE) / PAGE_SIZE) as usize
    }
    fn invalidate(&self, id: SpaceId, address: u64) {
        if self.active == Some(id) {
            unsafe {
                asm!("invlpg [{}]",in(reg)address,options(nostack));
            }
        }
    }
    pub fn cr3(&self) -> u64 {
        let value;
        unsafe {
            asm!("mov {}, cr3",out(reg)value,options(nostack));
        }
        value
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
                pt: EMPTY,
            });
            (*t).root.0[0] = addr_of_mut!((*t).pdpt) as u64 | 7;
            (*t).pdpt.0[0] = addr_of_mut!(boot_pd) as u64 | 3;
            (*t).pdpt.0[1] = addr_of_mut!((*t).pd) as u64 | 7;
            (*t).pd.0[0] = addr_of_mut!((*t).pt) as u64 | 7;
        }
        self.spaces[id.slot()] = Some(id);
        Ok(())
    }
    fn destroy(&mut self, id: SpaceId) {
        self.live(id);
        assert_ne!(self.active, Some(id));
        self.spaces[id.slot()] = None;
        unsafe {
            Self::tables(id.slot()).write(Tables {
                root: EMPTY,
                pdpt: EMPTY,
                pd: EMPTY,
                pt: EMPTY,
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
        unsafe {
            asm!("mov cr3, {}",in(reg)root,options(nostack));
        }
        self.active = id;
    }
    fn prepare(&mut self, id: SpaceId, address: u64) -> Result<(), BackendError> {
        self.live(id);
        if !(BASE..BASE + 0x20_0000).contains(&address) || !address.is_multiple_of(PAGE_SIZE) {
            return Err(BackendError::Capacity);
        }
        Ok(())
    }
    fn install(&mut self, id: SpaceId, address: u64, physical: u64, p: Permissions) {
        self.live(id);
        self.page(physical);
        assert!(p.read && !(p.write && p.execute));
        unsafe {
            (*Self::tables(id.slot())).pt.0[Self::index(address)] =
                physical | 5 | if p.write { 2 } else { 0 } | if p.execute { 0 } else { NX };
        }
        self.invalidate(id, address);
    }
    fn remove(&mut self, id: SpaceId, address: u64) {
        self.live(id);
        unsafe {
            (*Self::tables(id.slot())).pt.0[Self::index(address)] = 0;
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
