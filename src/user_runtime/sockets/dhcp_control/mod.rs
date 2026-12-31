//! Configuration effects follow complete output validation, pinning and charge.
use super::*;
mod policy;
pub use policy::{DhcpPolicy, DhcpPolicyAction};
enum Request {
    Lease(DhcpAction),
    Policy(DhcpPolicyAction),
    Manual(ManualConfigAction),
    ManagedIpv6(ManagedIpv6Action),
}

/// op17: [1,status0/start1/stop2,out,256,0,0,0,0]. No user-selected
/// interface, IID, entropy, timers, activation target or worker identity.
pub(super) fn execute_managed_ipv6<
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
        || word(header, 3) != DHCP_CONTROL_BYTES as u64
        || header[32..] != [0; 32]
    {
        return SysResult::Error(Errno::Invalid);
    }
    let action = match word(header, 1) {
        0 => ManagedIpv6Action::Status,
        1 => ManagedIpv6Action::Start,
        2 => ManagedIpv6Action::Stop,
        _ => return SysResult::Error(Errno::Invalid),
    };
    execute_request(r, pid, header, io, Request::ManagedIpv6(action))
}

/// op15: [1,read0/apply1/clear2,out,256,input160,input_bytes,0,0].
/// Input is copied before admission; the original complete output pin and
/// 256-byte Runtime charge below precede every provider side effect.
pub(super) fn execute_manual<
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
        || word(header, 1) > 2
        || word(header, 3) != MANUAL_CONTROL_BYTES as u64
        || header[48..] != [0; 16]
    {
        return SysResult::Error(Errno::Invalid);
    }
    let action = match word(header, 1) {
        1 => {
            if word(header, 5) != MANUAL_CONFIG_BYTES as u64 {
                return SysResult::Error(Errno::Invalid);
            }
            let mut bytes = [0; MANUAL_CONFIG_BYTES];
            if let Err(error) = r.copy_from(pid, word(header, 4), &mut bytes) {
                return SysResult::Error(error);
            }
            match ManualIpv4Config::decode(&bytes) {
                Ok(config) => ManualConfigAction::Apply(config),
                Err(error) => return SysResult::Error(error),
            }
        }
        action => {
            if header[32..48] != [0; 16] {
                return SysResult::Error(Errno::Invalid);
            }
            if action == 0 {
                ManualConfigAction::Read
            } else {
                ManualConfigAction::Clear
            }
        }
    };
    execute_request(r, pid, header, io, Request::Manual(action))
}
const _: () = core::assert!(MANUAL_CONTROL_BYTES == DHCP_CONTROL_BYTES);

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
    execute_request(r, pid, header, io, Request::Lease(action))
}
pub(super) fn execute_policy<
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
    if word(header, 0) != 1 || word(header, 1) > 1 || word(header, 3) != DHCP_CONTROL_BYTES as u64 {
        return SysResult::Error(Errno::Invalid);
    }
    let action = if word(header, 1) == 0 {
        if header[32..].iter().any(|b| *b != 0) {
            return SysResult::Error(Errno::Invalid);
        }
        DhcpPolicyAction::Read
    } else {
        match DhcpPolicy::decode([
            word(header, 4),
            word(header, 5),
            word(header, 6),
            word(header, 7),
        ]) {
            Ok(value) => DhcpPolicyAction::Apply(value),
            Err(error) => return SysResult::Error(error),
        }
    };
    execute_request(r, pid, header, io, Request::Policy(action))
}
fn execute_request<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
    request: Request,
) -> SysResult {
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
        let controlled = match request {
            Request::Lease(action) => sockets.control_dhcp(pid, action, &mut bytes),
            Request::Policy(action) => sockets.control_dhcp_policy(pid, action, &mut bytes),
            Request::Manual(action) => sockets.control_manual_config(pid, action, &mut bytes),
            Request::ManagedIpv6(action) => sockets.control_managed_ipv6(pid, action, &mut bytes),
        };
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
