//! Public Elara management ABI. The kernel binds the initial controller explicitly.
use super::{Backend, Config, Manager, Operation, Outcome, CONFIG_BYTES};
use crate::{
    memory::Backend as MemoryBackend,
    user_runtime::{
        service_copy_in, service_copy_out, Call, DeviceIo, Errno, Runtime, ServiceAdapter,
        SysResult,
    },
};
pub const ABI: u64 = 63;
pub const STATUS_BYTES: usize = 128;
pub struct Control {
    pub manager: Option<Manager>,
    pub pid: u64,
    pub task: crate::task_runtime::policy::TaskKey,
    epoch: u64,
}
impl Control {
    pub fn bind(pid: u64, task: crate::task_runtime::policy::TaskKey) -> Self {
        Self {
            manager: None,
            pid,
            task,
            epoch: 0,
        }
    }
    pub fn poll<
        B: MemoryBackend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        r: &mut Runtime<B, F, V, M, C>,
        io: &mut impl DeviceIo,
    ) -> Outcome {
        match self.manager.as_mut() {
            Some(m) => m.poll(&mut ServiceAdapter { runtime: r, io }),
            None => Outcome::Unchanged,
        }
    }
}
fn status(outcome: Outcome) -> Result<i64, Errno> {
    match outcome {
        Outcome::Accepted => Ok(1),
        Outcome::Unchanged => Ok(0),
        Outcome::Pending => Ok(2),
        Outcome::Complete => Ok(3),
        Outcome::Rejected(e) => Err(e),
    }
}
// Configuration temporaries must not occupy every service operation's trap stack.
#[inline(never)]
fn configure<B: MemoryBackend, const F: usize, const V: usize, const M: usize, const C: usize>(
    control: &mut Control,
    r: &mut Runtime<B, F, V, M, C>,
    call: Call,
) -> Result<i64, Errno> {
    let pid = r.current().ok_or(Errno::Permission)?;
    let raw = pid.raw();
    if raw != control.pid || r.task(pid) != Ok(control.task) {
        return Err(Errno::Permission);
    }
    if control.manager.is_some() {
        return Err(Errno::Busy);
    }
    let n = usize::try_from(call.args[2]).map_err(|_| Errno::TooBig)?;
    if n == 0 || n > CONFIG_BYTES {
        return Err(Errno::TooBig);
    }
    let mut bytes = [0; CONFIG_BYTES];
    service_copy_in(r, pid, call.args[1], &mut bytes[..n])?;
    let config = Config::parse(&bytes[..n]).map_err(|_| Errno::Invalid)?;
    if control.epoch == 0 {
        return Err(Errno::Invalid);
    }
    let mut manager = Manager::new(config, raw, control.task);
    for record in &mut manager.records {
        record.generation = control.epoch << 32;
    }
    control.manager = Some(manager);
    Ok(0)
}

#[inline(never)]
pub fn dispatch<
    B: MemoryBackend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    control: &mut Control,
    r: &mut Runtime<B, F, V, M, C>,
    io: &mut impl DeviceIo,
    call: Call,
) -> SysResult {
    let result = (|| -> Result<i64, Errno> {
        let pid = r.current().ok_or(Errno::Permission)?;
        let raw = pid.raw();
        if call.number != ABI {
            return Err(Errno::NotImplemented);
        }
        let op = call.args[0];
        if op == 14 {
            if raw != control.pid || r.task(pid) != Ok(control.task) {
                return Err(Errno::Permission);
            }
            if control.epoch != 0 || control.manager.is_some() || call.args[2] != 0 {
                return Err(Errno::Busy);
            }
            let epoch = call.args[1];
            if epoch == 0 || epoch > 0x7fff_fffe {
                return Err(Errno::Invalid);
            }
            r.service_pid_epoch(epoch)?;
            control.epoch = epoch;
            return Ok(0);
        }
        if op == 0 {
            return configure(control, r, call);
        }
        let m = control.manager.as_mut().ok_or(Errno::NotFound)?;
        if op == 12 {
            let n = call.args[2] as usize;
            if n == 0 || n > 32 {
                return Err(Errno::Invalid);
            }
            let mut bytes = [0; 32];
            service_copy_in(r, pid, call.args[1], &mut bytes[..n])?;
            let name = core::str::from_utf8(&bytes[..n]).map_err(|_| Errno::Invalid)?;
            return m
                .config
                .index(name)
                .map(|i| i as i64)
                .map_err(|_| Errno::NotFound);
        }
        if op == 4 || op == 9 {
            if call.args[2] != STATUS_BYTES as u64 {
                return Err(Errno::Invalid);
            }
            let mut bytes = [0; STATUS_BYTES];
            let mut words = [0u64; 16];
            if op == 4 {
                service_copy_in(r, pid, call.args[1], &mut bytes[..8])?;
                let i = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
                if i >= m.config.len {
                    return Err(Errno::NotFound);
                }
                let row = m.records[i];
                words[0] = row.phase as u64;
                words[1] = row.generation;
                words[2] = row.instance.map_or(0, |p| p.pid);
                words[3] = row.instance.map_or(u64::MAX, |p| p.task.slot() as u64);
                words[4] = row.restarts;
                words[5] = row.deadline;
                words[6] = row.last_exit.map_or(u64::MAX, |e| e.status() as u64);
                words[7] = row.forced as u64;
                words[8] = row.desired as u64;
                words[9] = m.timers() as u64;
                words[10] = m.owner.pid;
                words[11] = m.owner.task.slot() as u64;
                words[12] = row.failure.code();
                words[13] = row.stop as u64;
                words[14] = row.instance.map_or(0, |p| p.task.generation() as u64);
                words[15] = row.instance.map_or(0, |p| p.task.namespace());
            } else {
                words[..8].copy_from_slice(&r.service_resources());
                words[8] = m.timers() as u64;
                words[9] = m.idle() as u64;
                let (a, b) = r.io_totals();
                words[10] = a;
                words[11] = b;
                words[12] = r.service_io_owners() as u64;
            }
            for (i, w) in words.iter().enumerate() {
                bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
            }
            service_copy_out(r, pid, call.args[1], &bytes)?;
            return Ok(0);
        }
        if call.args[2] != 0 {
            return Err(Errno::Invalid);
        }
        let mut backend = ServiceAdapter { runtime: r, io };
        match op {
            1 => status(m.operate(raw, Operation::Start(call.args[1] as usize), &mut backend)),
            2 => status(m.operate(raw, Operation::Stop(call.args[1] as usize), &mut backend)),
            3 => status(m.operate(raw, Operation::Restart(call.args[1] as usize), &mut backend)),
            5 => status(m.operate(raw, Operation::StopAll, &mut backend)),
            6 => status(m.operate(raw, Operation::StartAll, &mut backend)),
            7 => status(m.notify(raw, call.args[1], &backend)),
            8 => {
                let task = backend.identity(raw)?;
                m.records[..m.config.len]
                    .iter()
                    .filter_map(|r| r.instance)
                    .find(|i| i.pid == raw && i.task == task)
                    .map(|i| i.domain.generation as i64)
                    .ok_or(Errno::Permission)
            }
            _ => Err(Errno::Invalid),
        }
    })();
    match result {
        Ok(n) => SysResult::Return(n),
        Err(e) => SysResult::Error(e),
    }
}
impl super::Failure {
    pub fn code(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Launch(e) => 100 + e as u64,
            Self::StartTimeout => 1,
            Self::Dependency => 2,
            Self::Storm => 3,
            Self::Clock => 4,
            Self::Timer => 5,
            Self::Backend(e) => 200 + e as u64,
            Self::Cancelled => 6,
        }
    }
}
