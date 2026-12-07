//! Accept admission and user-copy rules on the original process and I/O budget.
use super::*;

pub(super) enum PeerFormat {
    V4,
    V6,
}

pub(super) fn accept<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
    format: PeerFormat,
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
    let length = match format {
        PeerFormat::V4 => 8,
        PeerFormat::V6 => 20,
    };
    let mut pages = [0; 2];
    let mut pinned = 0;
    if address != 0 {
        if address < super::super::USER_BASE
            || address
                .checked_add(length)
                .is_none_or(|end| end > super::super::USER_END)
            || r.memory
                .check_access(space, address, length as usize, Access::Write)
                .is_err()
        {
            return SysResult::Error(Errno::Fault);
        }
        pages = [
            address & !(PAGE_SIZE - 1),
            (address + length - 1) & !(PAGE_SIZE - 1),
        ];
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
        let mut peer = [0; 20];
        let accepted = match format {
            PeerFormat::V4 => sockets
                .accept_for(pid, object, read, write)
                .map(|accepted| {
                    peer[..4].copy_from_slice(&accepted.peer.ipv4);
                    peer[4..6].copy_from_slice(&accepted.peer.port.to_le_bytes());
                    accepted.object
                }),
            PeerFormat::V6 => sockets
                .accept6_for(pid, object, read, write)
                .map(|accepted| {
                    peer[..16].copy_from_slice(&accepted.peer.ipv6);
                    peer[16..18].copy_from_slice(&accepted.peer.port.to_le_bytes());
                    accepted.object
                }),
        };
        r.io.complete(permit, 0)
            .expect("original accept metadata budget");
        let accepted = accepted?;
        if address != 0
            && r.memory
                .write(space, address, &peer[..length as usize])
                .is_err()
        {
            sockets.close(accepted);
            return Err(Errno::Fault);
        }
        let options = super::super::OpenOptions::new(
            word(header, 2)
                | if word(header, 3) != 0 {
                    super::super::OPEN_CLOEXEC
                } else {
                    0
                },
        )?;
        let token = match r.owned_handle(pid, accepted, options) {
            Ok(token) => token,
            Err(e) => {
                sockets.close(accepted);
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
