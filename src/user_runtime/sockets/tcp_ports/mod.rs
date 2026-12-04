//! Explicit bounded TCP4 connect; no output copy can fail after port occupation.
use super::{word, DeviceIo, Errno, Pid, Runtime, SocketAddress, SysResult};
use crate::memory::Backend;
use crate::task_runtime::policy::IoAdmission;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpPorts {
    first: u16,
    last: u16,
}
impl TcpPorts {
    pub fn new(first: u16, last: u16) -> Result<Self, Errno> {
        if first == 0 || first > last || last - first >= 32 {
            return Err(Errno::Invalid);
        }
        Ok(Self { first, last })
    }
    pub const fn bounds(self) -> [u16; 2] {
        [self.first, self.last]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpBoundedOpen {
    pub ports: TcpPorts,
    pub peer: SocketAddress,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpBoundedError {
    Exhausted,
    Errno(Errno),
}
impl TcpBoundedError {
    fn errno(self) -> Errno {
        match self {
            Self::Exhausted => Errno::AddressNotAvailable,
            Self::Errno(error) => error,
        }
    }
}

/// syscall49 op12: [1, first|(last<<16), IPv4, peer_port, rights, cloexec,0,0].
/// At most 32 explicit candidates, all within one already granted policy.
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
    let result = (|| {
        let packed = word(header, 1);
        if word(header, 0) != 1
            || packed > u32::MAX as u64
            || word(header, 2) > u32::MAX as u64
            || !(1..=65535).contains(&word(header, 3))
            || !(1..=3).contains(&word(header, 4))
            || word(header, 5) > 1
            || word(header, 6) != 0
            || word(header, 7) != 0
        {
            return Err(Errno::Invalid);
        }
        let request = TcpBoundedOpen {
            ports: TcpPorts::new(packed as u16, (packed >> 16) as u16)?,
            peer: SocketAddress {
                ipv4: (word(header, 2) as u32).to_be_bytes(),
                port: word(header, 3) as u16,
            },
            read: word(header, 4) & 1 != 0,
            write: word(header, 4) & 2 != 0,
        };
        r.handle_capacity(pid)?;
        let task = r
            .process(pid)
            .map_err(super::super::program::as_errno)?
            .task;
        let sockets = io.sockets().ok_or(Errno::NotImplemented)?;
        if r.network_service != Some(sockets.key().raw()) {
            return Err(Errno::Permission);
        }
        sockets
            .preflight_tcp_bounded(pid, request)
            .map_err(TcpBoundedError::errno)?;
        if r.network_service != Some(sockets.key().raw()) {
            return Err(Errno::Permission);
        }
        let options = super::super::OpenOptions::new(
            word(header, 4)
                | if word(header, 5) != 0 {
                    super::super::OPEN_CLOEXEC
                } else {
                    0
                },
        )?;
        // Reserve the process handle before occupying any network port. This
        // placeholder is never published to users or sent to provider.close().
        let token = r.owned_handle(pid, 0, options)?;
        let opened = (|| {
            let permit = match r.io.admit(task, 1, r.now()) {
                IoAdmission::Permit(permit) => permit,
                IoAdmission::Wait { .. } => return Err(Errno::Again),
                _ => return Err(Errno::Permission),
            };
            let opened = sockets.open_tcp_bounded(pid, request);
            // Original admission retains its cost if final revalidation fails.
            r.io.complete(permit, 0).expect("bounded TCP metadata");
            opened.map_err(TcpBoundedError::errno)
        })();
        let row = r.processes[task.slot()]
            .as_mut()
            .expect("same live process");
        let slot = row
            .handles
            .iter_mut()
            .find(|h| h.is_some_and(|h| h.token == token))
            .expect("reserved bounded TCP handle");
        match opened {
            Ok(object) => {
                let handle = slot.as_mut().expect("reserved handle");
                handle.object = object;
                handle.kind = super::super::ipc::Kind::NetworkStream;
                Ok(token as i64)
            }
            Err(error) => {
                *slot = None;
                Err(error)
            }
        }
    })();
    result.map_or_else(SysResult::Error, SysResult::Return)
}
