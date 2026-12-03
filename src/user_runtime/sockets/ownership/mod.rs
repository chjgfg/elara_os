//! Privileged attribution from current owned network references. No worker fallback.
use crate::memory::Backend;
use crate::user_runtime::{ipc::Kind, IoOwner, Pid, Runtime, ServiceKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketIoKind {
    Datagram,
    Echo,
    Stream,
    Listener,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketIoOwner {
    Creator(IoOwner),
    Inherited(IoOwner),
    /// No live process owns this exact description. Control traffic and pending
    /// listener children need a separately defined cost policy, never a guess.
    Unreferenced,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOwnerError {
    ForeignService,
}

impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// The caller supplies a description identity validated by the exact provider,
    /// never a userspace descriptor token or an IP port. Selection is read-only.
    /// Retain the creator while it owns a valid reference; otherwise select the
    /// smallest live Pid deterministically, independent of reused task slots.
    /// Recompute under the Runtime lock at each handoff and use service_io for
    /// the original task/global buckets. This does not itself authorize TX.
    pub fn socket_io_owner(
        &self,
        key: &ServiceKey,
        object: u64,
        kind: SocketIoKind,
        creator: Pid,
    ) -> Result<SocketIoOwner, SocketOwnerError> {
        self.socket_io_owner_for_access(key, object, kind, creator, false)
    }
    /// Select an owner only from a live, owned read reference. RX attribution
    /// must not inherit a write-only handle merely because it names the same
    /// object.
    pub fn socket_read_io_owner(
        &self,
        key: &ServiceKey,
        object: u64,
        kind: SocketIoKind,
        creator: Pid,
    ) -> Result<SocketIoOwner, SocketOwnerError> {
        self.socket_io_owner_for_access(key, object, kind, creator, true)
    }
    fn socket_io_owner_for_access(
        &self,
        key: &ServiceKey,
        object: u64,
        kind: SocketIoKind,
        creator: Pid,
        read_only: bool,
    ) -> Result<SocketIoOwner, SocketOwnerError> {
        if self.network_service != Some(key.raw()) {
            return Err(SocketOwnerError::ForeignService);
        }
        let expected = match kind {
            SocketIoKind::Datagram => Kind::Network,
            SocketIoKind::Echo => Kind::NetworkEcho,
            SocketIoKind::Stream => Kind::NetworkStream,
            SocketIoKind::Listener => Kind::NetworkListener,
        };
        let mut inherited: Option<(Pid, IoOwner)> = None;
        for process in self.processes.iter().flatten() {
            if !process.handles.iter().flatten().any(|handle| {
                handle.owned
                    && if read_only {
                        handle.read
                    } else {
                        handle.read || handle.write
                    }
                    && handle.kind == expected
                    && handle.object == object
            }) {
                continue;
            }
            let Ok(owner) = self.io_owner(process.pid) else {
                continue;
            };
            if process.pid == creator {
                return Ok(SocketIoOwner::Creator(owner));
            }
            if inherited.is_none_or(|(pid, _)| process.pid.raw() < pid.raw()) {
                inherited = Some((process.pid, owner));
            }
        }
        Ok(match inherited {
            Some((_, owner)) => SocketIoOwner::Inherited(owner),
            None => SocketIoOwner::Unreferenced,
        })
    }
}
