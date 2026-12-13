//! Fixed-width time reads retain the original handle, page and I/O gates.
pub const PACKET_BYTES: usize = 160;

use super::{Call, DeviceIo, Errno, Pid, Runtime, SysResult};
use crate::memory::{Access, Backend, PAGE_SIZE};
use crate::task_runtime::policy::IoAdmission;
pub const REQUEST_BYTES: usize = 1024;
pub const RESPONSE_BYTES: usize = 1472;
pub const AUTHENTICATED_COST: u64 = 65536;

/// A privileged exchange, separate from read-only ETM1. Generic I/O, a valid
/// packet, a network grant or a clock read handle cannot confer this authority.
pub(super) fn authenticated<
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
    let [token, address, length] = call.args;
    let Ok(process) = r.process(pid) else {
        return SysResult::Error(Errno::BadHandle);
    };
    let Some(handle) = process.handles.iter().flatten().find(|h| h.token == token) else {
        return SysResult::Error(Errno::BadHandle);
    };
    if handle.kind != super::ipc::Kind::External || !handle.read || !handle.write {
        return SysResult::Error(Errno::Permission);
    }
    let object = handle.object;
    let output = call.number == 53;
    if (output && length != REQUEST_BYTES as u64)
        || (!output && (length == 0 || length > RESPONSE_BYTES as u64))
    {
        return SysResult::Error(Errno::Invalid);
    }
    let length = length as usize;
    let access = if output { Access::Write } else { Access::Read };
    let (space, task) = (process.space, process.task);
    if address < super::USER_BASE
        || address
            .checked_add(length as u64)
            .is_none_or(|end| end > super::USER_END)
        || r.memory
            .check_access(space, address, length, access)
            .is_err()
    {
        return SysResult::Error(Errno::Fault);
    }
    let pages = [
        address & !(PAGE_SIZE - 1),
        (address + length as u64 - 1) & !(PAGE_SIZE - 1),
    ];
    let mut pinned = 0;
    for page in pages
        .into_iter()
        .take(if pages[0] == pages[1] { 1 } else { 2 })
    {
        if r.memory.pin_access(space, page, access).is_err() {
            for old in pages.into_iter().take(pinned) {
                r.memory.unpin(space, old).expect("time pin");
            }
            return SysResult::Error(Errno::Fault);
        }
        pinned += 1;
    }
    let result = (|| {
        let mut bytes = [0; RESPONSE_BYTES];
        if !output {
            r.memory
                .read(space, address, &mut bytes[..length])
                .map_err(|_| Errno::Fault)?;
        }
        let permit = match r.io.admit(task, AUTHENTICATED_COST, r.now()) {
            IoAdmission::Permit(permit) => permit,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let result = if output {
            io.begin_authenticated_time(object, r.now(), &mut bytes[..length])
        } else {
            io.complete_authenticated_time(object, r.now(), &bytes[..length])
        };
        // Failed signature attempts consume the same bounded computation budget.
        r.io.complete(permit, AUTHENTICATED_COST)
            .expect("time admission");
        result?;
        if output {
            r.memory
                .write(space, address, &bytes[..length])
                .map_err(|_| Errno::Fault)?;
        }
        Ok(if output { length as i64 } else { 0 })
    })();
    for page in pages.into_iter().take(pinned) {
        r.memory.unpin(space, page).expect("time pin");
    }
    result.map_or_else(SysResult::Error, SysResult::Return)
}
