//! Read-only applied-DHCP DNS query, using the original syscall49 copy gate.
use super::*;

pub const DNS_CONFIG_BYTES: usize = 128;
pub const DNS_BINDING_STATUS_BYTES: usize = 128;
/// A publication identity is a comparison token, never socket authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsIdentity {
    interface_index: u64,
    words: [u64; 4],
}
impl DnsIdentity {
    pub fn new(interface_index: u64, words: [u64; 4]) -> Result<Self, Errno> {
        if !(1..=4).contains(&interface_index) || words.contains(&0) {
            return Err(Errno::Invalid);
        }
        Ok(Self {
            interface_index,
            words,
        })
    }
    pub fn interface_index(self) -> u64 {
        self.interface_index
    }
    /// Publisher, Network instance, interface generation, publication generation.
    pub fn words(self) -> [u64; 4] {
        self.words
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsExpectation {
    Any,
    Exact(DnsIdentity),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub interface_index: u64,
    pub expected: DnsExpectation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum DnsQueryState {
    Ready = 1,
    Unavailable = 2,
    Blocked = 3,
    Stale = 4,
    ForeignService = 5,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsBoundOpen {
    pub interface_index: u64,
    pub expected: DnsIdentity,
    pub dns_slot: u64,
    pub local_port: u16,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsBindingReason {
    Ready,
    Unavailable(u64),
    Blocked(u64),
    Stale,
    ForeignService,
    InterfaceMismatch,
    NoServer,
    /// The open reached the provider but failed with an errno.
    OpenFailed(Errno),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsBindingRetirement {
    NotOpened,
    Active,
    Pending,
    Closed,
    Failed(Errno),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsBindingStatus {
    pub interface_index: u64,
    pub identity: DnsIdentity,
    pub dns_slot: u64,
    pub server: [u8; 4],
    pub reason: DnsBindingReason,
    pub retirement: DnsBindingRetirement,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsBindingOpenError {
    Errno(Errno),
    State(DnsBindingReason),
}

fn put_word(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn reason_words(reason: DnsBindingReason) -> (u64, u64) {
    match reason {
        DnsBindingReason::Ready => (1, 0),
        DnsBindingReason::Unavailable(detail) => (2, detail),
        DnsBindingReason::Blocked(detail) => (3, detail),
        DnsBindingReason::Stale => (4, 0),
        DnsBindingReason::ForeignService => (5, 0),
        DnsBindingReason::InterfaceMismatch => (6, 0),
        DnsBindingReason::NoServer => (7, 0),
        DnsBindingReason::OpenFailed(error) => (8, error as i64 as u64),
    }
}

fn retirement_word(retirement: DnsBindingRetirement) -> (u64, u64) {
    match retirement {
        DnsBindingRetirement::NotOpened => (0, 0),
        DnsBindingRetirement::Active => (1, 0),
        DnsBindingRetirement::Pending => (2, 0),
        DnsBindingRetirement::Closed => (3, 0),
        DnsBindingRetirement::Failed(error) => (4, error as i64 as u64),
    }
}

fn encode_status(status: DnsBindingStatus, out: &mut [u8; DNS_BINDING_STATUS_BYTES]) {
    *out = [0; DNS_BINDING_STATUS_BYTES];
    put_word(out, 0, 1);
    put_word(out, 8, DNS_BINDING_STATUS_BYTES as u64);
    put_word(out, 16, status.interface_index);
    for (i, word) in status.identity.words().into_iter().enumerate() {
        put_word(out, 24 + i * 8, word);
    }
    let (state, detail) = reason_words(status.reason);
    put_word(out, 56, state);
    put_word(out, 64, detail);
    let (retirement, error) = retirement_word(status.retirement);
    put_word(out, 72, retirement);
    put_word(out, 80, error);
    put_word(out, 88, status.dns_slot);
    out[96..100].copy_from_slice(&status.server);
}

pub(super) fn open<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
) -> SysResult {
    let packed = word(header, 1);
    let allowed = 0xff | (1 << 8) | (3 << 16) | (1 << 18) | (0xffff << 32);
    let interface_index = packed & 0xff;
    let dns_slot = (packed >> 8) & 1;
    let rights = (packed >> 16) & 3;
    let cloexec = (packed >> 18) & 1;
    let local_port = (packed >> 32) & 0xffff;
    if word(header, 0) != 1
        || packed & !allowed != 0
        || !(1..=4).contains(&interface_index)
        || rights == 0
        || local_port == 0
        || word(header, 6) != 0
        || word(header, 7) != 0
    {
        return SysResult::Error(Errno::Invalid);
    }
    let expected = match DnsIdentity::new(
        interface_index,
        core::array::from_fn(|i| word(header, i + 2)),
    ) {
        Ok(identity) => identity,
        Err(error) => return SysResult::Error(error),
    };
    let result = (|| {
        r.handle_capacity(pid)?;
        let p = r.process(pid).map_err(super::super::program::as_errno)?;
        let sockets = io.sockets().ok_or(Errno::NotImplemented)?;
        if r.network_service != Some(sockets.key().raw()) {
            return Err(Errno::Permission);
        }
        let permit = match r.io.admit(p.task, 1, r.now()) {
            IoAdmission::Permit(permit) => permit,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let request = DnsBoundOpen {
            interface_index,
            expected,
            dns_slot,
            local_port: local_port as u16,
            read: rights & 1 != 0,
            write: rights & 2 != 0,
        };
        let opened = sockets.open_udp_dns(pid, request);
        r.io.complete(permit, 0).expect("DNS binding metadata");
        let object = match opened {
            Ok(object) => object,
            Err(DnsBindingOpenError::Errno(error)) => return Err(error),
            Err(DnsBindingOpenError::State(reason)) => {
                return Err(match reason {
                    DnsBindingReason::Stale | DnsBindingReason::ForeignService => Errno::Stale,
                    DnsBindingReason::Unavailable(_) | DnsBindingReason::Blocked(_) => Errno::Again,
                    DnsBindingReason::InterfaceMismatch => Errno::Permission,
                    DnsBindingReason::NoServer => Errno::NotFound,
                    DnsBindingReason::Ready | DnsBindingReason::OpenFailed(_) => Errno::Invalid,
                })
            }
        };
        let options = match super::super::OpenOptions::new(
            rights
                | if cloexec != 0 {
                    super::super::OPEN_CLOEXEC
                } else {
                    0
                },
        ) {
            Ok(options) => options,
            Err(error) => {
                sockets.close(object);
                return Err(error);
            }
        };
        let token = match r.owned_handle(pid, object, options) {
            Ok(token) => token,
            Err(error) => {
                sockets.close(object);
                return Err(error);
            }
        };
        let row = r.processes[p.task.slot()].as_mut().expect("process");
        row.handles
            .iter_mut()
            .flatten()
            .find(|handle| handle.token == token)
            .expect("new DNS binding handle")
            .kind = super::super::ipc::Kind::Network;
        Ok(token as i64)
    })();
    result.map_or_else(SysResult::Error, SysResult::Return)
}

pub(super) fn status<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
) -> SysResult {
    if word(header, 0) != 1
        || word(header, 3) != DNS_BINDING_STATUS_BYTES as u64
        || header[32..].iter().any(|byte| *byte != 0)
    {
        return SysResult::Error(Errno::Invalid);
    }
    let p = match r.process(pid) {
        Ok(process) => process,
        Err(error) => return SysResult::Error(super::super::program::as_errno(error)),
    };
    let Some(handle) = p
        .handles
        .iter()
        .flatten()
        .find(|handle| handle.token == word(header, 1))
    else {
        return SysResult::Error(Errno::BadHandle);
    };
    if handle.kind != super::super::ipc::Kind::Network {
        return SysResult::Error(Errno::BadHandle);
    }
    if !handle.read {
        return SysResult::Error(Errno::Permission);
    }
    let (space, task, object, address) = (p.space, p.task, handle.object, word(header, 2));
    if address < super::super::USER_BASE
        || address
            .checked_add(DNS_BINDING_STATUS_BYTES as u64)
            .is_none_or(|end| end > super::super::USER_END)
        || r.memory
            .check_access(space, address, DNS_BINDING_STATUS_BYTES, Access::Write)
            .is_err()
    {
        return SysResult::Error(Errno::Fault);
    }
    let pages = [
        address & !(PAGE_SIZE - 1),
        (address + DNS_BINDING_STATUS_BYTES as u64 - 1) & !(PAGE_SIZE - 1),
    ];
    let page_count = if pages[0] == pages[1] { 1 } else { 2 };
    let mut pinned = 0;
    for page in pages.into_iter().take(page_count) {
        if r.memory.pin_access(space, page, Access::Write).is_err() {
            for old in pages.into_iter().take(pinned) {
                r.memory.unpin(space, old).expect("DNS binding status pin");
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
        let permit = match r.io.admit(task, DNS_BINDING_STATUS_BYTES as u64, r.now()) {
            IoAdmission::Permit(permit) => permit,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let status = sockets.dns_binding_status(pid, object);
        r.io.complete(
            permit,
            if status.is_ok() {
                DNS_BINDING_STATUS_BYTES as u64
            } else {
                0
            },
        )
        .expect("DNS binding status bucket");
        let status = status?;
        let mut bytes = [0; DNS_BINDING_STATUS_BYTES];
        encode_status(status, &mut bytes);
        r.memory
            .write(space, address, &bytes)
            .map_err(|_| Errno::Fault)?;
        Ok(DNS_BINDING_STATUS_BYTES as i64)
    })();
    for page in pages.into_iter().take(pinned) {
        r.memory.unpin(space, page).expect("DNS binding status pin");
    }
    result.map_or_else(SysResult::Error, SysResult::Return)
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
) -> SysResult {
    let interface_index = word(header, 1) & u32::MAX as u64;
    let expected_index = word(header, 1) >> 32;
    if word(header, 0) != 1
        || !(1..=4).contains(&interface_index)
        || word(header, 7) != DNS_CONFIG_BYTES as u64
    {
        return SysResult::Error(Errno::Invalid);
    }
    let identity = core::array::from_fn(|i| word(header, i + 2));
    let expected = if identity == [0; 4] && expected_index == 0 {
        DnsExpectation::Any
    } else {
        match DnsIdentity::new(expected_index, identity) {
            Ok(value) => DnsExpectation::Exact(value),
            Err(error) => return SysResult::Error(error),
        }
    };
    let p = match r.process(pid) {
        Ok(p) => p,
        Err(e) => return SysResult::Error(super::super::program::as_errno(e)),
    };
    let (space, task, address) = (p.space, p.task, word(header, 6));
    if address < super::super::USER_BASE
        || address
            .checked_add(DNS_CONFIG_BYTES as u64)
            .is_none_or(|end| end > super::super::USER_END)
        || r.memory
            .check_access(space, address, DNS_CONFIG_BYTES, Access::Write)
            .is_err()
    {
        return SysResult::Error(Errno::Fault);
    }
    let pages = [
        address & !(PAGE_SIZE - 1),
        (address + DNS_CONFIG_BYTES as u64 - 1) & !(PAGE_SIZE - 1),
    ];
    let mut pinned = 0;
    for page in pages
        .into_iter()
        .take(if pages[0] == pages[1] { 1 } else { 2 })
    {
        if r.memory.pin_access(space, page, Access::Write).is_err() {
            for old in pages.into_iter().take(pinned) {
                r.memory.unpin(space, old).expect("DNS query pin");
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
        let permit = match r.io.admit(task, DNS_CONFIG_BYTES as u64, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let mut bytes = [0; DNS_CONFIG_BYTES];
        let queried = sockets.query_dns(
            pid,
            DnsQuery {
                interface_index,
                expected,
            },
            &mut bytes,
        );
        r.io.complete(
            permit,
            if queried.is_ok() {
                DNS_CONFIG_BYTES as u64
            } else {
                0
            },
        )
        .expect("original DNS query bucket");
        queried?;
        r.memory
            .write(space, address, &bytes)
            .map_err(|_| Errno::Fault)?;
        Ok(DNS_CONFIG_BYTES as i64)
    })();
    for page in pages.into_iter().take(pinned) {
        r.memory.unpin(space, page).expect("DNS query pin");
    }
    result.map_or_else(SysResult::Error, SysResult::Return)
}
