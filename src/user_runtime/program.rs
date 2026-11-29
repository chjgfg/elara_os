//! Path-based loading and owned descriptor lifecycle. No side runtime or page pool.
use super::{
    Boot, DeviceIo, Errno, Error, Exit, OpenOptions, Pid, ProcessState, Runtime, Spawn,
    EXEC_SET_BYTES, PATH_BYTES,
};
use crate::memory::{Access, Backend};
use crate::task_runtime::policy::IoAdmission;

/// ABI request: eight LE u64 words: path ptr/len, argv ptr/count, env ptr/count,
/// inherited capability array ptr/count. String vectors contain (ptr,len) pairs.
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
    pub(super) fn retire_handle(&mut self, object: u64) {
        let at = self
            .closed
            .iter()
            .position(Option::is_none)
            .expect("bounded owned references");
        self.closed[at] = Some(object);
    }
    /// Must also be called after privileged exits/faults before admitting new I/O.
    /// A read/write-only device cannot consume owned filesystem references.
    pub fn flush_io(&mut self, io: &mut impl DeviceIo) -> Result<(), Errno> {
        if let Some(files) = io.files() {
            let key = files.key().raw();
            if self.service.is_some_and(|prior| prior != key) {
                return Err(Errno::Permission);
            }
            self.service = Some(key);
            for slot in &mut self.closed {
                if let Some(id) = slot.take() {
                    files.close(id);
                }
            }
            for slot in &mut self.forgotten {
                if let Some(id) = slot.take() {
                    files.forget(id);
                }
            }
        } else if self.service.is_some() {
            return Err(Errno::Permission);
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
        self.flush_io(io)?;
        super::services::validate_path(path.as_bytes())?;
        let p = self.process(parent).map_err(as_errno)?;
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
        let install = (|| {
            files.inherit(parent, boot.pid)?;
            self.processes[boot.task.slot()]
                .as_mut()
                .expect("child")
                .managed = true;
            for h in handles.into_iter().flatten() {
                if h.owned {
                    files.retain(h.object)?;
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
                        files.close(h.object);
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
            files.forget(boot.pid);
            self.flush_io(io)?;
            return Err(e);
        }
        Ok(boot)
    }
    /// Transactional exec: preserve PID/task/budgets/parent/ordinary descriptors.
    /// The old image remains runnable until a fully loaded replacement exists.
    pub fn exec_path(
        &mut self,
        pid: Pid,
        path: &str,
        args: &[&[u8]],
        env: &[&[u8]],
        io: &mut impl DeviceIo,
    ) -> Result<Boot, Errno> {
        let p = self.process(pid).map_err(as_errno)?;
        if matches!(p.state, ProcessState::Zombie { .. })
            || self.execution(pid).map_err(as_errno)?.state != ProcessState::Live
        {
            return Err(Errno::Permission);
        }
        if self.thread_count(pid).map_err(as_errno)? != 1
            || self.execution(pid).map_err(as_errno)?.task != p.task
        {
            return Err(Errno::Busy);
        }
        let staged = self.spawn_path(pid, path, args, env, &[], io)?;
        self.scheduler
            .stop(
                staged.task,
                crate::task_runtime::policy::StopReason::Cancelled,
            )
            .expect("staged task");
        let proof = self.scheduler.stopped(staged.task).expect("never selected");
        self.memory.activate(None).expect("kernel CR3");
        let space = match self.memory.replace_image(p.space, &proof) {
            Ok(space) => space,
            Err(e) => {
                self.memory.destroy(proof).expect("staged rollback");
                self.scheduler.reap(staged.task).expect("staged rollback");
                self.io.retire(staged.task).expect("staged bandwidth");
                self.processes[staged.task.slot()] = None;
                self.threads[staged.task.slot()] = None;
                io.files().expect("file service").forget(staged.pid);
                if self.current() == Some(pid) {
                    self.memory.activate(Some(p.space)).expect("old image");
                }
                return Err(as_errno(Error::Memory(e)));
            }
        };
        self.memory
            .destroy(proof)
            .expect("old image owned by stopped staging task");
        self.scheduler.reap(staged.task).expect("staging task");
        self.io.retire(staged.task).expect("staging bandwidth");
        self.processes[staged.task.slot()] = None;
        self.threads[staged.task.slot()] = None;
        io.files().expect("file service").forget(staged.pid);
        let heap_base = if staged.tls == 0 {
            super::IMAGE_END
        } else {
            super::linker::TLS_POINTER + crate::memory::PAGE_SIZE
        };
        let row = self.processes[p.task.slot()]
            .as_mut()
            .expect("exec process");
        row.space = space;
        row.entry = staged.entry;
        row.stack = staged.stack;
        row.tls = staged.tls;
        row.heap_base = heap_base;
        let mut closing = [None; 8];
        for (i, h) in row.handles.iter_mut().enumerate() {
            if h.is_some_and(|h| h.cloexec) {
                closing[i] = h.take();
            }
        }
        for h in closing.into_iter().flatten().filter(|h| h.owned) {
            self.retire_handle(h.object);
        }
        self.flush_io(io)?;
        if self.current() == Some(pid) {
            self.memory.activate(Some(space)).expect("new image");
        }
        let boot = Boot {
            pid,
            task: p.task,
            space,
            entry: staged.entry,
            stack: staged.stack,
            resume: None,
            tls: staged.tls,
            argument: 0,
        };
        let tid = self.threads[p.task.slot()].expect("exec leader").tid;
        self.threads[p.task.slot()] = Some(super::threads::UserThread::new(boot, tid));
        Ok(boot)
    }
}
