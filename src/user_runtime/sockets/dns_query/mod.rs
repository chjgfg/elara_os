//! Read-only applied-DHCP DNS query, using the original syscall49 copy gate.
use super::*;

pub const DNS_CONFIG_BYTES: usize = 128;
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
