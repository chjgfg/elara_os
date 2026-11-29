//! Bounded RTLD_NOW|RTLD_LOCAL groups in the existing address space and budget.
use super::{Call, DeviceIo, Errno, Pid, Runtime, SysResult, PATH_BYTES};
use crate::memory::{Access, Backend, Permissions, Source};
use crate::task_runtime::policy::IoAdmission;
use core::sync::atomic::{AtomicU64, Ordering};
pub(super) const DSO_BASE: u64 = super::USER_BASE + 0x620000;
pub(super) const DSO_END: u64 = super::USER_BASE + 0x720000;
static IDS: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy)]
pub(super) struct Module {
    pub bias: u64,
    pub symbols: Option<(u64, usize)>,
    pub strings: Option<(u64, usize)>,
    pub versions: Option<u64>,
    pub tls: Option<(u64, u64)>,
}
#[derive(Clone, Copy)]
pub(super) struct Dso {
    pub id: u64,
    path: [u8; PATH_BYTES],
    len: usize,
    refs: u64,
    closing: bool,
    pending_symbol: Option<super::Tid>,
    pub loader: super::lifecycle::Loader,
    modules: [Option<Module>; 5],
    mappings: [Option<u64>; 32],
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub fn dlopen(&mut self, pid: Pid, path: &str, io: &mut impl DeviceIo) -> Result<u64, Errno> {
        self.flush_io(io)?;
        super::services::validate_path(path.as_bytes())?;
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if self.current() != Some(pid)
            || self.thread_count(pid).map_err(super::program::as_errno)? != 1
            || !self.loaders[p.task.slot()].done(0)
        {
            return Err(Errno::Busy);
        }
        if p.tls != 0 && p.tls != super::linker::TLS_POINTER {
            return Err(Errno::Busy);
        }
        if let Some(mut dso) = self.dsos[p.task.slot()] {
            if dso.closing || &dso.path[..dso.len] != path.as_bytes() || !dso.loader.done(0) {
                return Err(Errno::Busy);
            }
            dso.refs = dso.refs.checked_add(1).ok_or(Errno::Again)?;
            self.dsos[p.task.slot()] = Some(dso);
            return Ok(dso.id);
        }
        // The window is a preferred address, not a second VM allocator. Never
        // roll back a pre-existing anonymous mapping after a failed dlopen.
        for address in (DSO_BASE..DSO_END).step_by(crate::memory::PAGE_SIZE as usize) {
            if self.memory.check_access(p.space, address, 1, Access::Read)
                != Err(crate::memory::VmError::Missing)
            {
                return Err(Errno::Busy);
            }
        }
        let id = IDS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < i64::MAX as u64).then_some(n + 1)
            })
            .map_err(|_| Errno::Again)?;
        let files = io.files().ok_or(Errno::NotImplemented)?;
        let permit = match self
            .io
            .admit(p.task, super::EXEC_SET_BYTES as u64, self.now())
        {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Invalid),
        };
        let set = files.executable_set(pid, path, super::EXEC_SET_BYTES);
        let bytes = set.as_ref().map_or(0, |s| s.bytes());
        assert!(
            bytes <= super::EXEC_SET_BYTES,
            "dlopen service exceeded reservation"
        );
        self.io
            .complete(permit, bytes as u64)
            .expect("dlopen permit");
        let set = set?;
        if set.interpreter.is_some() {
            return Err(Errno::Invalid);
        }
        let plan = super::linker::LinkPlan::at(
            &set,
            DSO_BASE,
            0x20000,
            6,
            self.loaders[p.task.slot()].tls_used,
        )
        .map_err(|_| Errno::Invalid)?;
        let mut dso = Dso {
            id,
            path: [0; PATH_BYTES],
            len: path.len(),
            refs: 1,
            closing: false,
            pending_symbol: None,
            loader: plan.lifecycle().map_err(|_| Errno::Invalid)?,
            modules: plan.modules(),
            mappings: plan.mappings().map_err(|_| Errno::Invalid)?,
        };
        dso.path[..path.len()].copy_from_slice(path.as_bytes());
        let new_tls = p.tls == 0 && plan.tls() != 0;
        if new_tls {
            self.memory
                .map(
                    p.space,
                    super::linker::TLS_BASE,
                    2,
                    Permissions::WRITE,
                    Source::Anonymous,
                )
                .map_err(|_| Errno::NoMemory)?;
        }
        if let Err(e) = plan.load(&mut self.memory, p.space) {
            for address in dso.mappings.into_iter().flatten() {
                let _ = self.memory.unmap(p.space, address);
            }
            if new_tls {
                self.memory
                    .unmap(p.space, super::linker::TLS_BASE)
                    .expect("new TLS rollback");
            } else if p.tls != 0 {
                for i in 7u64..=11 {
                    self.memory
                        .write(p.space, super::linker::TLS_POINTER + 48 + i * 16, &[0; 16])
                        .expect("TLS rollback");
                }
            }
            return Err(super::program::as_errno(e));
        }
        if new_tls {
            self.set_tls(pid, super::linker::TLS_POINTER)?;
            self.processes[p.task.slot()]
                .as_mut()
                .expect("process")
                .heap_base = super::linker::TLS_POINTER + crate::memory::PAGE_SIZE;
        }
        self.dsos[p.task.slot()] = Some(dso);
        Ok(id)
    }
    pub fn dlstep(&mut self, pid: Pid, id: u64, phase: u64, result: u64) -> Result<u64, Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let mut dso = self.dsos[p.task.slot()]
            .filter(|d| d.id == id)
            .ok_or(Errno::BadHandle)?;
        if phase == 2 {
            if dso.pending_symbol != self.current_tid() || dso.pending_symbol.is_none() {
                return Err(Errno::Permission);
            }
            self.memory
                .check_access(p.space, result, 1, Access::Execute)
                .map_err(|_| Errno::Permission)?;
            dso.pending_symbol = None;
            self.dsos[p.task.slot()] = Some(dso);
            return Ok(result);
        }
        if phase > 1 || (phase == 1 && !dso.closing) {
            return Err(Errno::Invalid);
        }
        let original = self.loaders[p.task.slot()];
        // One Runtime lock, no user callback inside this temporary cursor swap.
        self.loaders[p.task.slot()] = dso.loader;
        let step = self.loader_step(pid, phase, result);
        dso.loader = self.loaders[p.task.slot()];
        self.loaders[p.task.slot()] = original;
        self.dsos[p.task.slot()] = Some(dso);
        step
    }
    pub fn dlsym(&mut self, pid: Pid, id: u64, name: &[u8]) -> Result<u64, Errno> {
        if name.is_empty() || name.len() > 255 || name.contains(&0) {
            return Err(Errno::Invalid);
        }
        let p = self.process(pid).map_err(super::program::as_errno)?;
        let dso = self.dsos[p.task.slot()]
            .filter(|d| d.id == id && !d.closing && d.loader.done(0))
            .ok_or(Errno::BadHandle)?;
        let mut weak = None;
        for module in dso.modules.into_iter().flatten() {
            let (Some((symbols, count)), Some((strings, size))) = (module.symbols, module.strings)
            else {
                continue;
            };
            for i in 1..count {
                let mut s = [0; 24];
                self.memory
                    .read(p.space, symbols + i as u64 * 24, &mut s)
                    .map_err(|_| Errno::Fault)?;
                let binding = s[4] >> 4;
                let kind = s[4] & 15;
                if binding == 0
                    || binding > 2
                    || s[5] & 3 == 1
                    || s[5] & 3 == 2
                    || u16::from_le_bytes([s[6], s[7]]) == 0
                {
                    continue;
                }
                if let Some(versions) = module.versions {
                    let mut v = [0; 2];
                    self.memory
                        .read(p.space, versions + i as u64 * 2, &mut v)
                        .map_err(|_| Errno::Fault)?;
                    if u16::from_le_bytes(v) & 0x8000 != 0 || u16::from_le_bytes(v) == 0 {
                        continue;
                    }
                }
                let offset = u32::from_le_bytes(s[..4].try_into().expect("symbol")) as usize;
                if offset
                    .checked_add(name.len() + 1)
                    .is_none_or(|end| end > size)
                {
                    continue;
                }
                let mut bytes = [0; 256];
                self.memory
                    .read(
                        p.space,
                        strings + offset as u64,
                        &mut bytes[..name.len() + 1],
                    )
                    .map_err(|_| Errno::Fault)?;
                if &bytes[..name.len()] != name || bytes[name.len()] != 0 {
                    continue;
                }
                let value = u64::from_le_bytes(s[8..16].try_into().expect("symbol"));
                if kind == 6 {
                    let (base, size) = module.tls.ok_or(Errno::Invalid)?;
                    if value >= size {
                        return Err(Errno::Invalid);
                    }
                    let tp = self.tls(pid).map_err(super::program::as_errno)?;
                    let address = tp
                        .checked_sub(super::linker::TLS_POINTER - base)
                        .and_then(|base| base.checked_add(value))
                        .ok_or(Errno::Invalid)?;
                    self.memory
                        .check_access(p.space, address, 1, Access::Read)
                        .map_err(|_| Errno::Fault)?;
                    return Ok(address);
                }
                let address = if u16::from_le_bytes([s[6], s[7]]) == 0xfff1 {
                    value
                } else {
                    module.bias.checked_add(value).ok_or(Errno::Invalid)?
                };
                self.memory
                    .check_access(
                        p.space,
                        address,
                        1,
                        if kind == 2 || kind == 10 {
                            Access::Execute
                        } else {
                            Access::Read
                        },
                    )
                    .map_err(|_| Errno::Permission)?;
                let result = address | if kind == 10 { 1 << 62 } else { 0 };
                if binding == 1 {
                    if kind == 10 {
                        self.dsos[p.task.slot()]
                            .as_mut()
                            .expect("DSO")
                            .pending_symbol = self.current_tid();
                    }
                    return Ok(result);
                }
                if weak.is_none() {
                    weak = Some(result);
                }
            }
        }
        if weak.is_some_and(|v| v & (1 << 62) != 0) {
            self.dsos[p.task.slot()]
                .as_mut()
                .expect("DSO")
                .pending_symbol = self.current_tid();
        }
        weak.ok_or(Errno::NotFound)
    }
    /// First call drops a reference or starts callbacks; commit follows fini.
    pub fn dlclose(&mut self, pid: Pid, id: u64, commit: bool) -> Result<u64, Errno> {
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if self.thread_count(pid).map_err(super::program::as_errno)? != 1 {
            return Err(Errno::Busy);
        }
        let mut d = self.dsos[p.task.slot()]
            .filter(|d| d.id == id)
            .ok_or(Errno::BadHandle)?;
        if !commit {
            if d.closing {
                // SDK retries start with this request again. Completed fini
                // may resume commit; recursive closes during fini stay Busy.
                return if d.loader.done(1) {
                    Ok(1)
                } else {
                    Err(Errno::Busy)
                };
            }
            if !d.loader.done(0) {
                return Err(Errno::Busy);
            }
            if d.refs > 1 {
                d.refs -= 1;
                self.dsos[p.task.slot()] = Some(d);
                return Ok(0);
            }
            d.closing = true;
            self.dsos[p.task.slot()] = Some(d);
            return Ok(1);
        }
        if !d.closing || !d.loader.done(1) {
            return Err(Errno::Busy);
        }
        for slot in 0..d.mappings.len() {
            let Some(address) = d.mappings[slot] else {
                continue;
            };
            self.memory
                .unmap(p.space, address)
                .map_err(|_| Errno::Busy)?;
            d.mappings[slot] = None;
            self.dsos[p.task.slot()] = Some(d);
        }
        if p.tls != 0 {
            for i in 7u64..=11 {
                self.memory
                    .write(p.space, super::linker::TLS_POINTER + 48 + i * 16, &[0; 16])
                    .map_err(|_| Errno::Fault)?;
            }
        }
        self.dsos[p.task.slot()] = None;
        Ok(0)
    }
}
pub(super) fn execute<
    B: Backend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    let [a, b, c] = call.args;
    let result = (|| match call.number {
        34 if c == 0 => {
            let mut path = [0; PATH_BYTES];
            if b == 0 || b >= PATH_BYTES as u64 {
                return Err(Errno::Invalid);
            }
            r.copy_from(pid, a, &mut path[..b as usize])?;
            let path = super::services::validate_path(&path[..b as usize])?;
            r.dlopen(pid, path, io)
        }
        35 => {
            let mut name = [0; 256];
            if c == 0 || c > 255 {
                return Err(Errno::Invalid);
            }
            r.copy_from(pid, b, &mut name[..c as usize])?;
            r.dlsym(pid, a, &name[..c as usize])
        }
        36 if b <= 1 && c == 0 => r.dlclose(pid, a, b == 1),
        36 if b == 2 && c == 0 => {
            let p = r.process(pid).map_err(super::program::as_errno)?;
            let mut d = r.dsos[p.task.slot()]
                .filter(|d| d.id == a)
                .ok_or(Errno::BadHandle)?;
            d.refs = 1;
            r.dsos[p.task.slot()] = Some(d);
            Ok(0)
        }
        37 => r.dlstep(pid, a, b, c),
        _ => Err(Errno::Invalid),
    })();
    match result {
        Ok(n) => SysResult::Return(n as i64),
        Err(e) => SysResult::Error(e),
    }
}
