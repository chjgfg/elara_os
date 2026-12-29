//! Compiled as a child of user_runtime: the only private-runtime bridge.
use super::{DeviceIo, Errno, Exit, Pid, ProcessState, Runtime};
use crate::task_runtime::policy::{IoAdmission, TaskKey};
use crate::{
    memory::{Access, Backend as MemoryBackend},
    service_manager::{Backend, Collection, Definition, Domain, Instance},
};
use core::matches;
use core::sync::atomic::{AtomicU64, Ordering};
static ID_CEILING: AtomicU64 = AtomicU64::new(i64::MAX as u64);
pub(super) fn next_pid(n: u64) -> Option<u64> {
    n.checked_add(1)
        .filter(|v| *v <= ID_CEILING.load(Ordering::Relaxed))
}
pub fn validate_service_path(path: &str) -> Result<(), Errno> {
    super::services::validate_path(path.as_bytes()).map(|_| ())
}
pub struct ServiceAdapter<
    'a,
    B: MemoryBackend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
    I: DeviceIo,
> {
    pub runtime: &'a mut Runtime<B, F, V, M, C>,
    pub io: &'a mut I,
}
impl<
        B: MemoryBackend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
        I: DeviceIo,
    > Backend for ServiceAdapter<'_, B, F, V, M, C, I>
{
    fn now(&self) -> u64 {
        self.runtime.now()
    }
    fn identity(&self, pid: u64) -> Result<TaskKey, Errno> {
        let r = &self.runtime;
        let p = r
            .process(r.lookup(pid).map_err(|_| Errno::Permission)?)
            .map_err(|_| Errno::Permission)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Errno::Permission);
        }
        Ok(p.task)
    }
    fn launch(
        &mut self,
        owner: Instance,
        domain: Domain,
        d: &Definition,
    ) -> Result<Instance, Errno> {
        if self.identity(owner.pid) != Ok(owner.task) || domain.manager != owner.task {
            return Err(Errno::Permission);
        }
        let parent = self
            .runtime
            .lookup(owner.pid)
            .map_err(super::program::as_errno)?;
        self.runtime.flush_io(self.io)?;
        let cwd = super::environment::Path::resolve(
            super::environment::Path::ROOT,
            d.cwd.text().as_bytes(),
        )?;
        // Directory lookup goes through the same file identity and original I/O bucket.
        let files = self.io.files().ok_or(Errno::NotImplemented)?;
        let cost = files.reservation(101, None).max(1);
        let permit = match self.runtime.io.admit(owner.task, cost, self.runtime.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        self.runtime
            .io
            .complete(permit, 0)
            .expect("directory admission");
        files.directory(parent, cwd.text())?;
        let mut args = [&[][..]; 4];
        let mut env = [&[][..]; 4];
        for (out, text) in args.iter_mut().zip(d.args.iter()) {
            *out = text.text().as_bytes();
        }
        for (out, text) in env.iter_mut().zip(d.env.iter()) {
            *out = text.text().as_bytes();
        }
        let boot = self.runtime.spawn_path_limited(
            parent,
            d.path.text(),
            &args[..d.argc],
            &env[..d.envc],
            &[],
            self.io,
            Some(d.limits),
        )?;
        let p = self.runtime.processes[boot.task.slot()]
            .as_mut()
            .expect("published process");
        p.service_domain = Some(domain);
        self.runtime.cwd[boot.task.slot()] = cwd;
        Ok(Instance {
            pid: boot.pid.raw(),
            task: boot.task,
            domain,
        })
    }
    fn signal(&mut self, owner: Instance, instance: Instance, force: bool) -> Result<(), Errno> {
        if instance.domain.manager != owner.task {
            return Err(Errno::Permission);
        }
        let r = &mut self.runtime;
        let root = r
            .process(r.lookup(instance.pid).map_err(super::program::as_errno)?)
            .map_err(super::program::as_errno)?;
        if root.task != instance.task || root.service_domain != Some(instance.domain) {
            return Err(Errno::Permission);
        }
        let caller = r
            .lookup(owner.pid)
            .ok()
            .filter(|p| r.task(*p) == Ok(owner.task));
        let mut targets = [None; 16];
        let mut n = 0;
        for p in r.processes.iter().flatten() {
            if p.service_domain == Some(instance.domain)
                && !matches!(p.state, ProcessState::Zombie { .. })
            {
                targets[n] = Some(p.pid);
                n += 1;
            }
        }
        for pid in targets.into_iter().flatten() {
            if let Some(caller) = caller {
                r.signal(caller, pid.raw(), if force { 9 } else { 15 }, false)?;
            } else if force {
                r.exit(pid, Exit::Signal(9))
                    .map_err(super::program::as_errno)?;
            } else {
                return Err(Errno::Permission);
            }
        }
        Ok(())
    }
    fn collect(&mut self, instance: Instance) -> Result<Collection, Errno> {
        let r = &mut self.runtime;
        r.flush_io(self.io)?;
        let root = r
            .process(r.lookup(instance.pid).map_err(super::program::as_errno)?)
            .map_err(super::program::as_errno)?;
        if root.task != instance.task || root.service_domain != Some(instance.domain) {
            return Err(Errno::Permission);
        }
        let exit = match root.state {
            ProcessState::Zombie { exit, .. } => exit,
            _ => return Ok(Collection::Live),
        };
        // Do not consume a parent-owned child status while its main service is alive.
        // Whole-domain release needs every original off-CPU/CR3/device drain gate.
        if r.processes.iter().flatten().any(|p| {
            p.service_domain == Some(instance.domain)
                && !matches!(p.state, ProcessState::Zombie { released: true, .. })
        }) || r.pending_device_io() != 0
        {
            return Ok(Collection::Exiting(exit));
        }
        let mut members = [None; 16];
        let mut n = 0;
        for p in r.processes.iter().flatten() {
            if p.service_domain == Some(instance.domain) {
                members[n] = Some((p.pid, p.task));
                n += 1;
            }
        }
        for (_pid, task) in members.into_iter().flatten() {
            r.scheduler.reap(task).map_err(|_| Errno::Busy)?;
            r.processes[task.slot()] = None;
            r.threads[task.slot()] = None;
        }
        Ok(Collection::Released(exit))
    }
}
pub fn service_copy_in<
    B: MemoryBackend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    address: u64,
    out: &mut [u8],
) -> Result<(), Errno> {
    r.copy_from(pid, address, out)
}
pub fn service_copy_out<
    B: MemoryBackend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    address: u64,
    bytes: &[u8],
) -> Result<(), Errno> {
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(Errno::Invalid);
    }
    let p = r.process(pid).map_err(super::program::as_errno)?;
    if address < super::USER_BASE
        || address
            .checked_add(bytes.len() as u64)
            .is_none_or(|n| n > super::USER_END)
    {
        return Err(Errno::Fault);
    }
    r.memory
        .check_access(p.space, address, bytes.len(), Access::Write)
        .map_err(|_| Errno::Fault)?;
    let first = address & !4095;
    let last = (address + bytes.len() as u64 - 1) & !4095;
    r.memory
        .pin_access(p.space, first, Access::Write)
        .map_err(|_| Errno::Fault)?;
    if last != first && r.memory.pin_access(p.space, last, Access::Write).is_err() {
        r.memory.unpin(p.space, first).expect("copyout pin");
        return Err(Errno::Fault);
    }
    let result = r
        .memory
        .write(p.space, address, bytes)
        .map(|_| ())
        .map_err(|_| Errno::Fault);
    if last != first {
        r.memory.unpin(p.space, last).expect("copyout pin");
    }
    r.memory.unpin(p.space, first).expect("copyout pin");
    result
}
impl<B: MemoryBackend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// Read-only trusted wiring gate. A Manager row or program name alone is
    /// not proof of a live root service in this Runtime and service generation.
    pub fn supervised_process(
        &self,
        manager: &crate::service_manager::Manager,
        index: usize,
    ) -> Result<Pid, Errno> {
        use crate::service_manager::Phase;
        manager
            .config
            .definition(index)
            .map_err(|_| Errno::Permission)?;
        let owner = self
            .lookup(manager.owner.pid)
            .map_err(|_| Errno::Permission)?;
        let controller = self.process(owner).map_err(|_| Errno::Permission)?;
        if controller.task != manager.owner.task
            || matches!(controller.state, ProcessState::Zombie { .. })
        {
            return Err(Errno::Permission);
        }
        let row = manager.records.get(index).ok_or(Errno::Permission)?;
        let instance = row.instance.ok_or(Errno::Permission)?;
        if !matches!(row.phase, Phase::Starting | Phase::Ready)
            || row.generation == 0
            || instance.domain.manager != manager.owner.task
            || instance.domain.service as usize != index
            || instance.domain.generation != row.generation
        {
            return Err(Errno::Permission);
        }
        let pid = self.lookup(instance.pid).map_err(|_| Errno::Permission)?;
        let process = self.process(pid).map_err(|_| Errno::Permission)?;
        if process.task != instance.task
            || process.parent != Some(owner)
            || process.service_domain != Some(instance.domain)
            || matches!(process.state, ProcessState::Zombie { .. })
        {
            return Err(Errno::Permission);
        }
        self.io_owner(pid).map_err(|_| Errno::Permission)?;
        Ok(pid)
    }
    /// A controller-owned interactive domain keeps explicitly passed capabilities
    /// and normal child policy. Collection still uses the service drain gates.
    #[inline(never)]
    pub(crate) fn service_console_launch(
        &mut self,
        parent: Pid,
        address: u64,
        domain: Domain,
        io: &mut impl DeviceIo,
    ) -> Result<Instance, Errno> {
        let owner = self.process(parent).map_err(super::program::as_errno)?;
        if owner.task != domain.manager || owner.service_domain.is_some() {
            return Err(Errno::Permission);
        }
        let request = self.request(parent, address)?;
        let (args, env) = request.arguments();
        let (argc, envc) = request.counts();
        let boot = self.spawn_path(
            parent,
            request.path(),
            &args[..argc],
            &env[..envc],
            &request.handles[..request.handle_count],
            io,
        )?;
        self.processes[boot.task.slot()]
            .as_mut()
            .expect("published console")
            .service_domain = Some(domain);
        Ok(Instance {
            pid: boot.pid.raw(),
            task: boot.task,
            domain,
        })
    }
    pub(crate) fn service_pid_epoch(&mut self, epoch: u64) -> Result<(), Errno> {
        if epoch == 0 || epoch > 0x7fff_fffe {
            return Err(Errno::Invalid);
        }
        let end = (epoch + 1) << 32;
        if super::process::IDS.load(Ordering::Relaxed) >= end {
            return Err(Errno::Again);
        }
        super::process::IDS.fetch_max(epoch << 32, Ordering::Relaxed);
        ID_CEILING.store(end, Ordering::Relaxed);
        Ok(())
    }
    pub fn service_resources(&self) -> [u64; 8] {
        [
            self.processes.iter().flatten().count() as u64,
            self.threads.iter().flatten().count() as u64,
            self.stats().physical.free as u64,
            self.processes
                .iter()
                .flatten()
                .flat_map(|p| p.handles.iter().flatten())
                .count() as u64,
            self.streams.iter().flatten().count() as u64,
            self.pending_device_io() as u64,
            self.closed.iter().flatten().count() as u64,
            self.forgotten.iter().flatten().count() as u64,
        ]
    }
    pub fn service_io_owners(&self) -> usize {
        self.io.registered_tasks()
    }
}
