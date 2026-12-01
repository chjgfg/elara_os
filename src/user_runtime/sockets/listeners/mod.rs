//! Accept admission and user-copy rules on the original process and I/O budget.
use super::*;

pub(super) fn accept<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
) -> SysResult {
    if !(1..=3).contains(&word(header, 2))
        || word(header, 3) > 1
        || word(header, 4) > 1
        || word(header, 5) != 0
    {
        return SysResult::Error(Errno::Invalid);
    }
    let p = match r.process(pid) {
        Ok(p) => p,
        Err(e) => return SysResult::Error(super::super::program::as_errno(e)),
    };
    let Some(handle) = p
        .handles
        .iter()
        .flatten()
        .find(|h| h.token == word(header, 0))
    else {
        return SysResult::Error(Errno::BadHandle);
    };
    if handle.kind != super::super::ipc::Kind::NetworkListener {
        return SysResult::Error(Errno::BadHandle);
    }
    let (read, write) = (word(header, 2) & 1 != 0, word(header, 2) & 2 != 0);
    if (read && !handle.read) || (write && !handle.write) {
        return SysResult::Error(Errno::Permission);
    }
    let (object, task, space) = (handle.object, p.task, p.space);
    if let Err(e) = r.handle_capacity(pid) {
        return SysResult::Error(e);
    }
    let address = word(header, 1);
    let mut pages = [0; 2];
    let mut pinned = 0;
    if address != 0 {
        if address < super::super::USER_BASE
            || address
                .checked_add(8)
                .is_none_or(|end| end > super::super::USER_END)
            || r.memory
                .check_access(space, address, 8, Access::Write)
                .is_err()
        {
            return SysResult::Error(Errno::Fault);
        }
        pages = [address & !(PAGE_SIZE - 1), (address + 7) & !(PAGE_SIZE - 1)];
        for page in pages
            .into_iter()
            .take(if pages[0] == pages[1] { 1 } else { 2 })
        {
            if r.memory.pin_access(space, page, Access::Write).is_err() {
                for old in pages.into_iter().take(pinned) {
                    r.memory.unpin(space, old).expect("accept pin");
                }
                return SysResult::Error(Errno::Fault);
            }
            pinned += 1;
        }
    }
    let result = (|| {
        let sockets = io.sockets().ok_or(Errno::NotImplemented)?;
        let permit = match r.io.admit(task, 1, r.now()) {
            IoAdmission::Permit(permit) => permit,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let accepted = sockets.accept(object, read, write);
        r.io.complete(permit, 0)
            .expect("original accept metadata budget");
        let accepted = accepted?;
        if address != 0 {
            let mut peer = [0; 8];
            peer[..4].copy_from_slice(&accepted.peer.ipv4);
            peer[4..6].copy_from_slice(&accepted.peer.port.to_le_bytes());
            if r.memory.write(space, address, &peer).is_err() {
                sockets.close(accepted.object);
                return Err(Errno::Fault);
            }
        }
        let options = super::super::OpenOptions::new(
            word(header, 2)
                | if word(header, 3) != 0 {
                    super::super::OPEN_CLOEXEC
                } else {
                    0
                },
        )?;
        let token = match r.owned_handle(pid, accepted.object, options) {
            Ok(token) => token,
            Err(e) => {
                sockets.close(accepted.object);
                return Err(e);
            }
        };
        r.processes[task.slot()]
            .as_mut()
            .expect("process")
            .handles
            .iter_mut()
            .flatten()
            .find(|h| h.token == token)
            .expect("accepted handle")
            .kind = super::super::ipc::Kind::NetworkStream;
        Ok(token as i64)
    })();
    for page in pages.into_iter().take(pinned) {
        r.memory.unpin(space, page).expect("accept pin");
    }
    result.map_or_else(SysResult::Error, SysResult::Return)
}
