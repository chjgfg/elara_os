use super::{Call, DeviceIo, Errno, OpenOptions, Pid, Runtime, SysResult, PATH_BYTES};
use crate::memory::Backend;
use crate::task_runtime::policy::IoAdmission;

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
    if call.number == 17 || call.number == 18 {
        if b != 64 || c != 0 {
            return SysResult::Error(Errno::Invalid);
        }
        let req = match r.request(pid, a) {
            Ok(q) => q,
            Err(e) => return SysResult::Error(e),
        };
        let (args, env) = req.arguments();
        let (argc, envc) = req.counts();
        if call.number == 18 {
            if req.handle_count != 0 {
                return SysResult::Error(Errno::Invalid);
            }
            return match r.exec_path(pid, req.path(), &args[..argc], &env[..envc], io) {
                Ok(super::ExecOutcome::Replaced(boot)) => SysResult::Replaced(boot),
                Ok(super::ExecOutcome::Pending) => SysResult::Switch,
                Err(e) => SysResult::Error(e),
            };
        }
        return match r.spawn_path(
            pid,
            req.path(),
            &args[..argc],
            &env[..envc],
            &req.handles[..req.handle_count],
            io,
        ) {
            Ok(boot) => SysResult::Return(boot.pid.raw() as i64),
            Err(e) => SysResult::Error(e),
        };
    }
    let result = (|| -> Result<i64, Errno> {
        let p = r.process(pid).map_err(super::program::as_errno)?;
        let mut path = [0; PATH_BYTES];
        let options = if call.number == 11 {
            r.handle_capacity(pid)?;
            if b == 0 || b >= PATH_BYTES as u64 {
                return Err(Errno::Invalid);
            }
            r.copy_from(pid, a, &mut path[..b as usize])?;
            super::services::validate_path(&path[..b as usize])?;
            Some(OpenOptions::new(c)?)
        } else {
            None
        };
        let handle = if options.is_none() {
            Some(
                *p.handles
                    .iter()
                    .flatten()
                    .find(|h| h.token == a)
                    .ok_or(Errno::BadHandle)?,
            )
        } else {
            None
        };
        if call.number == 16 {
            r.handle_capacity(pid)?;
            if b > 1 || c != 0 {
                return Err(Errno::Invalid);
            }
        }
        if call.number == 14 && !handle.expect("handle").write {
            return Err(Errno::Permission);
        }
        if let Some(mut h) = handle.filter(|h| h.kind != super::ipc::Kind::External) {
            if call.number != 16 {
                return Err(Errno::Invalid);
            }
            let permit = match r.io.admit(p.task, 1, r.now()) {
                IoAdmission::Permit(p) => p,
                IoAdmission::Wait { .. } => return Err(Errno::Again),
                _ => return Err(Errno::Invalid),
            };
            r.io.complete(permit, 0).expect("stream metadata");
            super::program::retain_reference(io, h)?;
            let token = match r.grant(pid, h.object, h.read, h.write) {
                Ok(token) => token,
                Err(error) => {
                    super::program::close_reference(io, h);
                    return Err(super::program::as_errno(error));
                }
            };
            let row = r.processes[p.task.slot()].as_mut().expect("process");
            let slot = row
                .handles
                .iter_mut()
                .find(|slot| slot.is_some_and(|h| h.token == token))
                .expect("new stream handle");
            h.token = token;
            h.cloexec = b == 1;
            *slot = Some(h);
            return Ok(token as i64);
        }
        let files = io.files().ok_or(Errno::NotImplemented)?;
        // Namespace/descriptor operations also consume the caller's existing bucket.
        let cost = files
            .reservation(call.number, handle.map(|h| h.object))
            .max(1);
        let permit = match r.io.admit(p.task, cost, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Invalid),
        };
        r.io.complete(permit, 0).expect("metadata permit");
        let value = match call.number {
            11 => {
                let options = options.expect("open options");
                let path = core::str::from_utf8(&path[..b as usize]).expect("validated path");
                let object = files.open(pid, path, options)?;
                match r.owned_handle(pid, object, options) {
                    Ok(token) => token,
                    Err(e) => {
                        files.close(object);
                        return Err(e);
                    }
                }
            }
            12 => files.seek(handle.expect("handle").object, b as i64, c)?,
            13 => files.length(handle.expect("handle").object)?,
            14 => {
                files.truncate(handle.expect("handle").object, b)?;
                0
            }
            15 => {
                files.sync(handle.expect("handle").object)?;
                0
            }
            16 => {
                let mut h = handle.expect("handle");
                if h.owned {
                    files.retain(h.object)?;
                }
                let token = match r.grant(pid, h.object, h.read, h.write) {
                    Ok(t) => t,
                    Err(e) => {
                        if h.owned {
                            files.close(h.object);
                        }
                        return Err(super::program::as_errno(e));
                    }
                };
                let at = r.processes[p.task.slot()]
                    .as_ref()
                    .expect("process")
                    .handles
                    .iter()
                    .position(|x| x.is_some_and(|x| x.token == token))
                    .expect("new handle");
                h.token = token;
                h.cloexec = b == 1;
                r.processes[p.task.slot()]
                    .as_mut()
                    .expect("process")
                    .handles[at] = Some(h);
                token
            }
            _ => return Err(Errno::NotImplemented),
        };
        i64::try_from(value).map_err(|_| Errno::Invalid)
    })();
    match result {
        Ok(n) => SysResult::Return(n),
        Err(e) => SysResult::Error(e),
    }
}
