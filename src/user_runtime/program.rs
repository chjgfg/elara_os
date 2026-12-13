//! Path-based loading and owned descriptor lifecycle. No side runtime or page pool.
use super::{
    Boot, DeviceIo, Errno, Error, Exit, OpenOptions, Pid, ProcessState, Runtime, Spawn,
    EXEC_SET_BYTES, PATH_BYTES,
};
use crate::memory::{Access, Backend};
use crate::task_runtime::policy::IoAdmission;
use core::matches;

/// ABI request: eight LE u64 words: path ptr/len, argv ptr/count, env ptr/count,
/// inherited capability array ptr/count. String vectors contain (ptr,len) pairs.
#[derive(Clone, Copy)]
pub(super) struct Retired {
    kind: super::ipc::Kind,
    object: u64,
}

pub(super) struct Request {
    path: [u8; PATH_BYTES],
    path_len: usize,
    bytes: [u8; 3072],
    strings: [(usize, usize); 32],
    argc: usize,
    envc: usize,
    pub handles: [u64; 8],
    pub handle_count: usize,
}
impl Request {
    pub fn path(&self) -> &str {
        core::str::from_utf8(&self.path[..self.path_len]).expect("validated path")
    }
    pub fn arguments(&self) -> ([&[u8]; 32], [&[u8]; 32]) {
        let mut args = [&[][..]; 32];
        let mut env = [&[][..]; 32];
        for (i, (at, n)) in self.strings[..self.argc + self.envc]
            .iter()
            .copied()
            .enumerate()
        {
            if i < self.argc {
                args[i] = &self.bytes[at..at + n];
            } else {
                env[i - self.argc] = &self.bytes[at..at + n];
            }
        }
        (args, env)
    }
    pub fn counts(&self) -> (usize, usize) {
        (self.argc, self.envc)
    }
}
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("word"))
}
pub(super) fn as_errno(e: Error) -> Errno {
    match e {
        Error::Memory(
            crate::memory::VmError::Quota
            | crate::memory::VmError::MetadataFull
            | crate::memory::VmError::Physical(_),
        ) => Errno::NoMemory,
        Error::Exhausted | Error::Scheduler => Errno::Again,
        Error::Copy(_) => Errno::Fault,
        _ => Errno::Invalid,
    }
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub(super) fn retire_handle(&mut self, handle: super::syscall::Handle) {
        let at = self
            .closed
            .iter()
            .position(Option::is_none)
            .expect("bounded owned references");
        self.closed[at] = Some(Retired {
            kind: handle.kind,
            object: handle.object,
        });
    }
    /// Must also be called after privileged exits/faults before admitting new I/O.
    /// A read/write-only device cannot consume owned filesystem references.
    pub fn flush_io(&mut self, io: &mut impl DeviceIo) -> Result<(), Errno> {
        // Validate BOTH identities before consuming any queued reference.
        let file_key = io.files().map(|s| s.key().raw());
        let network_key = io.sockets().map(|s| s.key().raw());
        if self.service.is_some_and(|key| Some(key) != file_key)
            || self
                .network_service
                .is_some_and(|key| Some(key) != network_key)
        {
            return Err(Errno::Permission);
        }
        self.service = file_key;
        self.network_service = network_key;
        for slot in &mut self.closed {
            if let Some(reference) = slot.take() {
                close_retired(io, reference);
            }
        }
        for slot in &mut self.forgotten {
            if let Some(pid) = slot.take() {
                forget_services(io, pid);
            }
        }
        Ok(())
    }
    pub(super) fn handle_capacity(&self, pid: Pid) -> Result<(), Errno> {
        let p = self.process(pid).map_err(as_errno)?;
        if matches!(p.state, ProcessState::Zombie { .. }) {
            return Err(Errno::Permission);
        }
        if p.handles.iter().all(Option::is_some) {
            return Err(Errno::TooManyFiles);
        }
        let live = self
            .processes
            .iter()
            .flatten()
            .flat_map(|p| p.handles.iter().flatten())
            .filter(|h| h.owned)
            .count();
        if live + self.closed.iter().flatten().count() >= self.closed.len() {
            return Err(Errno::TooManyFiles);
        }
        Ok(())
    }
    pub(super) fn owned_handle(
        &mut self,
        pid: Pid,
        object: u64,
        options: OpenOptions,
    ) -> Result<u64, Errno> {
        self.handle_capacity(pid)?;
        let token = self
            .grant(pid, object, options.read(), options.write())
            .map_err(as_errno)?;
        let p = self.process(pid).map_err(as_errno)?;
        let h = self.processes[p.task.slot()]
            .as_mut()
            .expect("process")
            .handles
            .iter_mut()
            .flatten()
            .find(|h| h.token == token)
            .expect("new handle");
        h.owned = true;
        h.cloexec = options.cloexec();
        Ok(token)
    }
    pub(super) fn copy_from(
        &mut self,
        pid: Pid,
        address: u64,
        out: &mut [u8],
    ) -> Result<(), Errno> {
        if address < super::USER_BASE
            || address
                .checked_add(out.len() as u64)
                .is_none_or(|e| e > super::USER_END)
        {
            return Err(Errno::Fault);
        }
        let p = self.process(pid).map_err(as_errno)?;
        self.memory
            .check_access(p.space, address, out.len(), Access::Read)
            .map_err(|_| Errno::Fault)?;
        self.memory
            .read(p.space, address, out)
            .map_err(|_| Errno::Fault)?;
        Ok(())
    }
    pub(super) fn request(&mut self, pid: Pid, address: u64) -> Result<Request, Errno> {
        let mut header = [0; 64];
        self.copy_from(pid, address, &mut header)?;
        let mut r = Request {
            path: [0; PATH_BYTES],
            path_len: 0,
            bytes: [0; 3072],
            strings: [(0, 0); 32],
            argc: 0,
            envc: 0,
            handles: [0; 8],
            handle_count: 0,
        };
        let length = word(&header, 8);
        if length == 0 || length >= PATH_BYTES as u64 {
            return Err(Errno::Invalid);
        }
        r.path_len = length as usize;
        self.copy_from(pid, word(&header, 0), &mut r.path[..r.path_len])?;
        super::services::validate_path(&r.path[..r.path_len])?;
        let argc = word(&header, 24);
        let envc = word(&header, 40);
        let handles = word(&header, 56);
        if argc > 32 || envc > 32 - argc || handles > 8 {
            return Err(Errno::TooBig);
        }
        r.argc = argc as usize;
        r.envc = envc as usize;
        r.handle_count = handles as usize;
        let mut cursor: usize = 0;
        let mut index = 0;
        for (ptr, count) in [(word(&header, 16), r.argc), (word(&header, 32), r.envc)] {
            for i in 0..count {
                let mut pair = [0; 16];
                self.copy_from(
                    pid,
                    ptr.checked_add(i as u64 * 16).ok_or(Errno::Fault)?,
                    &mut pair,
                )?;
                let len = usize::try_from(word(&pair, 8)).map_err(|_| Errno::TooBig)?;
                let end = cursor
                    .checked_add(len)
                    .filter(|n| *n <= r.bytes.len())
                    .ok_or(Errno::TooBig)?;
                self.copy_from(pid, word(&pair, 0), &mut r.bytes[cursor..end])?;
                if r.bytes[cursor..end].contains(&0) {
                    return Err(Errno::Invalid);
                }
                r.strings[index] = (cursor, len);
                cursor = end;
                index += 1;
            }
        }
        let mut handles = [0; 64];
        if r.handle_count > 0 {
            self.copy_from(pid, word(&header, 48), &mut handles[..r.handle_count * 8])?;
        }
        for i in 0..r.handle_count {
            r.handles[i] = word(&handles, i * 8);
            if r.handles[..i].contains(&r.handles[i]) {
                return Err(Errno::Invalid);
            }
        }
        Ok(r)
    }
    /// Execute-authorized snapshot charged before any service reads the file.
    /// Child priority/page limit/bandwidth cannot exceed the caller's configuration.
    pub fn spawn_path(
        &mut self,
        parent: Pid,
        path: &str,
        args: &[&[u8]],
        env: &[&[u8]],
        inherited: &[u64],
        io: &mut impl DeviceIo,
    ) -> Result<Boot, Errno> {
        self.spawn_path_limited(parent, path, args, env, inherited, io, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_path_limited(
        &mut self,
        parent: Pid,
        path: &str,
        args: &[&[u8]],
        env: &[&[u8]],
        inherited: &[u64],
        io: &mut impl DeviceIo,
        limits: Option<crate::service_manager::Limits>,
    ) -> Result<Boot, Errno> {
        self.flush_io(io)?;
        super::services::validate_path(path.as_bytes())?;
        let p = self.process(parent).map_err(as_errno)?;
        let restricted = limits.is_some();
        let limits = limits.unwrap_or(crate::service_manager::Limits {
            pages: p.limit,
            priority: p.priority,
            io_bytes: p.bandwidth.bytes,
        });
        if restricted
            && (limits.pages > p.limit
                || limits.priority < p.priority
                || limits.io_bytes > p.bandwidth.bytes
                || limits.io_bytes > p.bandwidth.burst
                || p.bandwidth.period != 1)
        {
            return Err(Errno::Permission);
        }
        if matches!(p.state, ProcessState::Zombie { .. }) || inherited.len() > 8 {
            return Err(Errno::Invalid);
        }
        let mut handles = [None; 8];
        for (i, token) in inherited.iter().copied().enumerate() {
            if inherited[..i].contains(&token) {
                return Err(Errno::Invalid);
            }
            handles[i] = Some(
                *p.handles
                    .iter()
                    .flatten()
                    .find(|h| h.token == token)
                    .ok_or(Errno::BadHandle)?,
            );
        }
        let files = io.files().ok_or(Errno::NotImplemented)?;
        self.processes[p.task.slot()]
            .as_mut()
            .expect("caller")
            .managed = true;
        let boot = if restricted {
            let permit = match self.io.admit(p.task, EXEC_SET_BYTES as u64, self.now()) {
                IoAdmission::Permit(p) => p,
                IoAdmission::Wait { .. } => return Err(Errno::Again),
                _ => return Err(Errno::Invalid),
            };
            let loaded = files.executable_set(parent, path, EXEC_SET_BYTES);
            let transferred = loaded.as_ref().map_or(0, |b| b.bytes());
            assert!(
                transferred <= EXEC_SET_BYTES,
                "service exceeded executable reservation"
            );
            self.io
                .complete(permit, transferred as u64)
                .expect("image permit");
            self.spawn_set(
                &loaded?,
                Spawn {
                    parent: Some(parent),
                    priority: limits.priority,
                    pages: limits.pages,
                    bandwidth: if limits.io_bytes == p.bandwidth.bytes {
                        p.bandwidth
                    } else {
                        crate::task_runtime::policy::Bandwidth {
                            bytes: limits.io_bytes,
                            period: 1,
                            burst: limits.io_bytes,
                        }
                    },
                    args,
                    env,
                    realtime: None,
                },
            )
            .map_err(as_errno)?
        } else {
            self.load_authorized_path(parent, path, args, env, files)?
        };
        let install = (|| {
            if restricted {
                self.processes[boot.task.slot()]
                    .as_mut()
                    .expect("child")
                    .diagnostics = 0;
                // A managed service starts with its own empty network domain.
                // The trusted service binding may grant that exact instance
                // authority after launch; manager grants are not ambient rights.
                io.files()
                    .ok_or(Errno::NotImplemented)?
                    .inherit(parent, boot.pid)?;
            } else {
                inherit_services(io, parent, boot.pid)?;
            }
            self.processes[boot.task.slot()]
                .as_mut()
                .expect("child")
                .managed = true;
            for h in handles.into_iter().flatten() {
                if h.owned {
                    retain_reference(io, h)?;
                }
                // Inherited capability values stay valid only in this explicit child.
                // A fresh token would require a separate, fallible copyout ABI.
                let at = self.processes[boot.task.slot()]
                    .as_ref()
                    .expect("child")
                    .handles
                    .iter()
                    .position(Option::is_none)
                    .expect("bounded handles");
                if h.owned {
                    let live = self
                        .processes
                        .iter()
                        .flatten()
                        .flat_map(|p| p.handles.iter().flatten())
                        .filter(|h| h.owned)
                        .count();
                    if live + self.closed.iter().flatten().count() >= 128 {
                        close_reference(io, h);
                        return Err(Errno::TooManyFiles);
                    }
                }
                self.processes[boot.task.slot()]
                    .as_mut()
                    .expect("child")
                    .handles[at] = Some(h);
            }
            Ok(())
        })();
        if let Err(e) = install {
            self.exit(boot.pid, Exit::Code(127)).expect("new child");
            self.memory
                .destroy(self.scheduler.stopped(boot.task).expect("never dispatched"))
                .expect("inactive child");
            self.scheduler.reap(boot.task).expect("rollback child");
            self.processes[boot.task.slot()] = None;
            self.threads[boot.task.slot()] = None;
            forget_services(io, boot.pid);
            self.flush_io(io)?;
            return Err(e);
        }
        Ok(boot)
    }
    fn load_authorized_path(
        &mut self,
        parent: Pid,
        path: &str,
        args: &[&[u8]],
        env: &[&[u8]],
        files: &mut dyn super::FileServices,
    ) -> Result<Boot, Errno> {
        self.process(parent).map_err(as_errno)?;
        #[cfg(feature = "large-exec")]
        match files.large_executable_info(parent, path)? {
            super::large_exec::ExecutableKind::Small => {}
            super::large_exec::ExecutableKind::Large(info) => {
                return self.load_large_authorized(parent, path, args, env, files, info);
            }
        }
        self.load_small_authorized(parent, args, env, files, path)
    }
    // Keep the small linker plan out of the large-image dispatch frame. Both
    // alternatives run on the same bounded kernel trap stack.
    #[inline(never)]
    fn load_small_authorized(
        &mut self,
        parent: Pid,
        args: &[&[u8]],
        env: &[&[u8]],
        files: &mut dyn super::FileServices,
        path: &str,
    ) -> Result<Boot, Errno> {
        let p = self.process(parent).map_err(as_errno)?;
        let permit = match self.io.admit(p.task, EXEC_SET_BYTES as u64, self.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Invalid),
        };
        let loaded = files.executable_set(parent, path, EXEC_SET_BYTES);
        let transferred = loaded.as_ref().map_or(0, |b| b.bytes());
        assert!(
            transferred <= EXEC_SET_BYTES,
            "service exceeded executable reservation"
        );
        self.io
            .complete(permit, transferred as u64)
            .expect("image permit");
        let boot = self
            .spawn_set(
                &loaded?,
                Spawn {
                    parent: Some(parent),
                    priority: p.priority,
                    pages: p.limit,
                    bandwidth: p.bandwidth,
                    args,
                    env,
                    realtime: None,
                },
            )
            .map_err(as_errno)?;
        Ok(boot)
    }
}

pub(super) fn retain_reference(
    io: &mut impl DeviceIo,
    handle: super::syscall::Handle,
) -> Result<(), Errno> {
    if !handle.owned {
        return Ok(());
    }
    if matches!(
        handle.kind,
        super::ipc::Kind::Network
            | super::ipc::Kind::NetworkEcho
            | super::ipc::Kind::NetworkStream
            | super::ipc::Kind::NetworkListener
    ) {
        io.sockets().ok_or(Errno::Permission)?.retain(handle.object)
    } else {
        io.files().ok_or(Errno::Permission)?.retain(handle.object)
    }
}
fn close_retired(io: &mut impl DeviceIo, reference: Retired) {
    if matches!(
        reference.kind,
        super::ipc::Kind::Network
            | super::ipc::Kind::NetworkEcho
            | super::ipc::Kind::NetworkStream
            | super::ipc::Kind::NetworkListener
    ) {
        io.sockets()
            .expect("bound socket service")
            .close(reference.object);
    } else {
        io.files()
            .expect("bound file service")
            .close(reference.object);
    }
}
pub(super) fn close_reference(io: &mut impl DeviceIo, handle: super::syscall::Handle) {
    if handle.owned {
        close_retired(
            io,
            Retired {
                kind: handle.kind,
                object: handle.object,
            },
        );
    }
}
pub(super) fn forget_services(io: &mut impl DeviceIo, pid: Pid) {
    if let Some(files) = io.files() {
        files.forget(pid);
    }
    if let Some(sockets) = io.sockets() {
        sockets.forget(pid);
    }
}
pub(super) fn inherit_services(
    io: &mut impl DeviceIo,
    parent: Pid,
    child: Pid,
) -> Result<bool, Errno> {
    let mut managed = false;
    if let Some(files) = io.files() {
        files.inherit(parent, child)?;
        managed = true;
    }
    if let Some(sockets) = io.sockets() {
        if let Err(error) = sockets.inherit(parent, child) {
            if managed {
                io.files().expect("inherited files").forget(child);
            }
            return Err(error);
        }
        managed = true;
    }
    Ok(managed)
}
