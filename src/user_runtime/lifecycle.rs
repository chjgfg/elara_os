//! Kernel-owned callback cursor. User code always executes after returning to Ring3.
use super::{ElfError, Errno, Pid, Runtime, Tid};
use crate::memory::{Access, Backend, Permissions};

#[derive(Clone, Copy)]
pub(super) struct Fixup {
    pub resolver: u64,
    pub target: u64,
    pub addend: i64,
}
impl Fixup {
    const EMPTY: Self = Self {
        resolver: 0,
        target: 0,
        addend: 0,
    };
}
#[derive(Clone, Copy)]
pub(super) enum Hook {
    Direct(u64),
    Array {
        address: u64,
        count: usize,
        reverse: bool,
    },
}
#[derive(Clone, Copy)]
struct HookRecord {
    address: u32,
    count: u8,
    reverse: bool,
}
impl HookRecord {
    const EMPTY: Self = Self {
        address: 0,
        count: 0,
        reverse: false,
    };
}
#[derive(Clone, Copy)]
pub(super) struct Loader {
    fixups: [Fixup; 16],
    hooks: [[HookRecord; 16]; 2],
    pub relro: [Option<(u64, u64)>; 6],
    pub sealed: bool,
    pub tls_used: u64,
    owner: Option<Tid>,
    fix: usize,
    hook: [usize; 2],
    element: [usize; 2],
    waiting: bool,
    done: [bool; 2],
}
impl Loader {
    pub const EMPTY: Self = Self {
        fixups: [Fixup::EMPTY; 16],
        hooks: [[HookRecord::EMPTY; 16]; 2],
        relro: [None; 6],
        sealed: true,
        tls_used: 0,
        owner: None,
        fix: 0,
        hook: [0; 2],
        element: [0; 2],
        waiting: false,
        done: [false; 2],
    };
    pub fn fixup(&mut self, fix: Fixup) -> Result<(), ElfError> {
        let slot = self
            .fixups
            .iter_mut()
            .find(|s| s.resolver == 0)
            .ok_or(ElfError::Capacity)?;
        *slot = fix;
        Ok(())
    }
    pub fn hook(&mut self, fini: bool, hook: Hook) -> Result<(), ElfError> {
        let slot = self.hooks[usize::from(fini)]
            .iter_mut()
            .find(|s| s.address == 0)
            .ok_or(ElfError::Capacity)?;
        let (address, count, reverse) = match hook {
            Hook::Direct(a) => (a, 0, false),
            Hook::Array {
                address,
                count,
                reverse,
            } => (address, count, reverse),
        };
        *slot = HookRecord {
            address: u32::try_from(address).map_err(|_| ElfError::Bounds)?,
            count: count as u8,
            reverse,
        };
        Ok(())
    }
    pub fn after_fork(mut self) -> Self {
        self.owner = None;
        self
    }
    pub fn done(&self, phase: usize) -> bool {
        self.done[phase]
    }
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// mode 0: resolve and initialize; mode 1: finalize once. result acknowledges
    /// the last callback. Targets and cursors are never taken from user memory.
    pub fn loader_step(&mut self, pid: Pid, mode: u64, result: u64) -> Result<u64, Errno> {
        if mode > 1 {
            return Err(Errno::Invalid);
        }
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let tid = self.current_tid().ok_or(Errno::Permission)?;
        if self.current() != Some(pid) {
            return Err(Errno::Permission);
        }
        let mut l = self.loaders[p.task.slot()];
        let phase = mode as usize;
        if l.owner.is_some_and(|owner| owner != tid) {
            return Err(Errno::Busy);
        }
        if l.done[phase] {
            return Ok(0);
        }
        if phase == 1 && !l.done[0] {
            return Err(Errno::Busy);
        }
        l.owner = Some(tid);
        if phase == 0 {
            if l.waiting {
                if let Some(fix) = l.fixups.get(l.fix).copied().filter(|s| s.resolver != 0) {
                    self.memory
                        .check_access(p.space, result, 1, Access::Execute)
                        .map_err(|_| Errno::Permission)?;
                    let value = u64::try_from(result as i128 + fix.addend as i128)
                        .map_err(|_| Errno::Invalid)?;
                    self.memory
                        .write(p.space, fix.target, &value.to_le_bytes())
                        .map_err(|_| Errno::Fault)?;
                    l.fix += 1;
                }
                l.waiting = false;
            }
            if let Some(fix) = l.fixups.get(l.fix).copied().filter(|s| s.resolver != 0) {
                l.waiting = true;
                self.loaders[p.task.slot()] = l;
                return Ok(fix.resolver);
            }
            if !l.sealed {
                for (start, end) in l.relro.into_iter().flatten() {
                    if end <= start {
                        continue;
                    }
                    self.memory
                        .protect(p.space, start, Permissions::READ)
                        .map_err(|_| Errno::Fault)?;
                }
                l.sealed = true;
            }
        }
        loop {
            let Some(hook) = l.hooks[phase]
                .get(l.hook[phase])
                .copied()
                .filter(|s| s.address != 0)
            else {
                l.done[phase] = true;
                l.owner = None;
                self.loaders[p.task.slot()] = l;
                return Ok(0);
            };
            let address = if hook.count == 0 {
                l.hook[phase] += 1;
                hook.address as u64
            } else {
                let address = hook.address as u64;
                let count = hook.count as usize;
                let reverse = hook.reverse;
                let at = l.element[phase];
                if at == count {
                    l.hook[phase] += 1;
                    l.element[phase] = 0;
                    continue;
                }
                let offset = if reverse { count - 1 - at } else { at };
                let mut bytes = [0; 8];
                self.memory
                    .read(p.space, address + offset as u64 * 8, &mut bytes)
                    .map_err(|_| Errno::Fault)?;
                l.element[phase] += 1;
                u64::from_le_bytes(bytes)
            };
            if address == 0 || address == u64::MAX {
                continue;
            }
            self.memory
                .check_access(p.space, address, 1, Access::Execute)
                .map_err(|_| Errno::Permission)?;
            self.loaders[p.task.slot()] = l;
            return Ok(address);
        }
    }
}
