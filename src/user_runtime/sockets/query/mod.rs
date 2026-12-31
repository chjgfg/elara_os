//! Read-only syscall49 op7 and op16: same process, pins, provider and I/O bucket.
use super::*;

pub(super) enum View {
    Static,
    Ipv6,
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
    header: &[u8; 64],
    io: &mut impl DeviceIo,
    view: View,
) -> SysResult {
    // op16 v1: [1, output_ptr, 1024, display_index, 0, 0, 0, 0].
    let index = word(header, 3);
    if word(header, 0) != 1
        || word(header, 2) != QUERY_BYTES as u64
        || header[32..].iter().any(|b| *b != 0)
        || match view {
            View::Static => index != 0,
            View::Ipv6 => !(1..=4).contains(&index),
        }
    {
        return SysResult::Error(Errno::Invalid);
    }
    let p = match r.process(pid) {
        Ok(p) => p,
        Err(e) => return SysResult::Error(super::super::program::as_errno(e)),
    };
    let (space, task, address) = (p.space, p.task, word(header, 1));
    if address < super::super::USER_BASE
        || address
            .checked_add(QUERY_BYTES as u64)
            .is_none_or(|end| end > super::super::USER_END)
        || r.memory
            .check_access(space, address, QUERY_BYTES, Access::Write)
            .is_err()
    {
        return SysResult::Error(Errno::Fault);
    }
    let pages = [
        address & !(PAGE_SIZE - 1),
        (address + QUERY_BYTES as u64 - 1) & !(PAGE_SIZE - 1),
    ];
    let mut pinned = 0;
    for page in pages
        .into_iter()
        .take(if pages[0] == pages[1] { 1 } else { 2 })
    {
        if r.memory.pin_access(space, page, Access::Write).is_err() {
            for old in pages.into_iter().take(pinned) {
                r.memory.unpin(space, old).expect("query pin");
            }
            return SysResult::Error(Errno::Fault);
        }
        pinned += 1;
    }
    let result = (|| {
        let sockets = io.sockets().ok_or(Errno::NotImplemented)?;
        if r.network_service != Some(sockets.key().raw()) {
            return Err(Errno::Permission);
        }
        let permit = match r.io.admit(task, QUERY_BYTES as u64, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let mut bytes = [0; QUERY_BYTES];
        let queried = match view {
            View::Static => sockets.query_network(pid, &mut bytes),
            View::Ipv6 => sockets.query_ipv6(pid, index, &mut bytes),
        };
        r.io.complete(
            permit,
            if queried.is_ok() {
                QUERY_BYTES as u64
            } else {
                0
            },
        )
        .expect("original query bucket");
        queried?;
        r.memory
            .write(space, address, &bytes)
            .map_err(|_| Errno::Fault)?;
        Ok(QUERY_BYTES as i64)
    })();
    for page in pages.into_iter().take(pinned) {
        r.memory.unpin(space, page).expect("query pin");
    }
    result.map_or_else(SysResult::Error, SysResult::Return)
}
