//! Explicit ownership on TCP pool attachment failure; no transport mutation.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpAttachError {
    Interface(Error),
    Pool(TcpFailure),
    InterfaceMismatch {
        requested: InterfaceId,
        actual: InterfaceId,
    },
    AlreadyAttached {
        interface: InterfaceId,
    },
    NoMemory,
}
impl TcpAttachError {
    /// Preserve the original attach_tcp_pool error mapping and check order.
    pub fn errno(self) -> Errno {
        match self {
            Self::Interface(error) => errno(error),
            Self::Pool(error) => tcp_errno(error),
            Self::InterfaceMismatch { .. } | Self::AlreadyAttached { .. } => Errno::Invalid,
            Self::NoMemory => Errno::NoMemory,
        }
    }
}

// The rejected borrowed pool must stay owned by the caller, without a heap box.
#[allow(clippy::large_enum_variant)]
#[must_use = "handle rejection to retain or explicitly release the original TCP pool"]
pub enum TcpAttachment<'a> {
    Attached,
    Rejected {
        pool: Pool<'a>,
        reason: TcpAttachError,
    },
}

impl<'a> Service<'a> {
    fn tcp_attachment_slot(
        &self,
        id: InterfaceId,
        pool: &Pool<'a>,
    ) -> Result<usize, TcpAttachError> {
        self.network.config(id).map_err(TcpAttachError::Interface)?;
        let actual = pool
            .interface_identity(&self.network)
            .map_err(TcpAttachError::Pool)?
            .0;
        if actual != id {
            return Err(TcpAttachError::InterfaceMismatch {
                requested: id,
                actual,
            });
        }
        if self.tcp_pools.iter().flatten().any(|(old, _)| *old == id) {
            return Err(TcpAttachError::AlreadyAttached { interface: id });
        }
        self.tcp_pools
            .iter()
            .position(Option::is_none)
            .ok_or(TcpAttachError::NoMemory)
    }

    /// Trusted storage wiring only. Does not grant user access or poll/close TCP.
    /// Every rejection returns the same pool after read-only preflight, including
    /// foreign, closed and stale pools. The caller chooses recovery or shutdown.
    pub fn try_attach_tcp_pool(&mut self, id: InterfaceId, pool: Pool<'a>) -> TcpAttachment<'a> {
        match self.tcp_attachment_slot(id, &pool) {
            Ok(at) => {
                self.tcp_pools[at] = Some((id, pool));
                TcpAttachment::Attached
            }
            Err(reason) => TcpAttachment::Rejected { pool, reason },
        }
    }
}

#[cfg(test)]
mod tests;
