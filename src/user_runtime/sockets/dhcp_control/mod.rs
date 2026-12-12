//! Configuration effects follow complete output validation, pinning and charge.
use super::*;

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
) -> SysResult {
    if word(header, 0) != 1
        || word(header, 1) > 4
        || word(header, 3) != DHCP_CONTROL_BYTES as u64
        || header[40..].iter().any(|b| *b != 0)
        || (word(header, 1) != 4 && word(header, 4) != 0)
        || (word(header, 1) == 4 && word(header, 4) > u32::MAX as u64)
    {
        return SysResult::Error(Errno::Invalid);
    }
    let action = match word(header, 1) {
        0 => DhcpAction::Status,
        1 => DhcpAction::Start,
        2 => DhcpAction::Stop,
        3 => DhcpAction::Poll,
        4 => DhcpAction::StartPreferred((word(header, 4) as u32).to_be_bytes()),
        _ => unreachable!("DHCP action validated"),
    };
    let p = match r.process(pid) {
        Ok(p) => p,
        Err(e) => return SysResult::Error(super::super::program::as_errno(e)),
    };
    let (space, task, address) = (p.space, p.task, word(header, 2));
    if address < super::super::USER_BASE
        || address
            .checked_add(DHCP_CONTROL_BYTES as u64)
            .is_none_or(|end| end > super::super::USER_END)
        || r.memory
            .check_access(space, address, DHCP_CONTROL_BYTES, Access::Write)
            .is_err()
    {
        return SysResult::Error(Errno::Fault);
    }
    let pages = [
        address & !(PAGE_SIZE - 1),
        (address + DHCP_CONTROL_BYTES as u64 - 1) & !(PAGE_SIZE - 1),
    ];
    let mut pinned = 0;
    for page in pages
        .into_iter()
        .take(if pages[0] == pages[1] { 1 } else { 2 })
    {
        if r.memory.pin_access(space, page, Access::Write).is_err() {
            for old in pages.into_iter().take(pinned) {
                r.memory.unpin(space, old).expect("DHCP control pin");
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
        let permit = match r.io.admit(task, DHCP_CONTROL_BYTES as u64, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let mut bytes = [0; DHCP_CONTROL_BYTES];
        let controlled = sockets.control_dhcp(pid, action, &mut bytes);
        r.io.complete(
            permit,
            if controlled.is_ok() {
                DHCP_CONTROL_BYTES as u64
            } else {
                0
            },
        )
        .expect("original DHCP control bucket");
        controlled?;
        r.memory
            .write(space, address, &bytes)
            .map_err(|_| Errno::Fault)?;
        Ok(DHCP_CONTROL_BYTES as i64)
    })();
    for page in pages.into_iter().take(pinned) {
        r.memory.unpin(space, page).expect("DHCP control pin");
    }
    result.map_or_else(SysResult::Error, SysResult::Return)
}
