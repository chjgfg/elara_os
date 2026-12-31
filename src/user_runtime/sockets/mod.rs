//! Explicit network services behind Runtime's existing capability and I/O gates.
use super::{Call, DeviceIo, Errno, Pid, Runtime, ServiceKey, SysResult};
use crate::memory::{Access, Backend, PAGE_SIZE};
use crate::task_runtime::policy::IoAdmission;
use core::matches;
mod dhcp_control;
mod manual_config;
pub use dhcp_control::{DhcpPolicy, DhcpPolicyAction};
pub use manual_config::{
    ManualConfigAction, ManualIpv4Config, ManualIpv4Route, MANUAL_CONFIG_BYTES,
    MANUAL_CONTROL_BYTES, MANUAL_ROUTES,
};
mod diagnostic;
mod dns_query;
mod echo6;
mod listeners;
mod ownership;
mod query;
mod tcp6;
mod tcp_ports;
mod udp6;
pub use diagnostic::{DIAGNOSTIC_BYTES, DIAGNOSTIC_RECORDS, DIAGNOSTIC_RECORD_BYTES};
pub use dns_query::{
    DnsBindingOpenError, DnsBindingReason, DnsBindingRetirement, DnsBindingStatus, DnsBoundOpen,
    DnsExpectation, DnsIdentity, DnsQuery, DnsQueryState, DNS_BINDING_STATUS_BYTES,
    DNS_CONFIG_BYTES,
};
pub use echo6::Echo6Open;
pub use ownership::{SocketIoKind, SocketIoOwner, SocketOwnerError};
pub use tcp6::Tcp6Open;
pub use tcp_ports::{TcpBoundedError, TcpBoundedOpen, TcpPorts};
pub use udp6::{SocketAddress6, Udp6Open};

pub const DATAGRAM_BYTES: usize = 1472;
pub const QUERY_BYTES: usize = 1024;
pub const DHCP_CONTROL_BYTES: usize = 256;
/// op17 controls autonomous IPv6 only, never the static control address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedIpv6Action {
    Status,
    Start,
    Stop,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpAction {
    Status,
    Start,
    Stop,
    Poll,
    /// A saved address is only a fresh DISCOVER hint, never an active lease.
    StartPreferred([u8; 4]),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketAddress {
    pub ipv4: [u8; 4],
    pub port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpOpen {
    pub local_port: u16,
    pub peer: SocketAddress,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoOpen {
    pub peer: SocketAddress,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpOpen {
    pub local_port: u16,
    /// None creates one passive connection slot; Some connects to one peer.
    pub peer: Option<SocketAddress>,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpListen {
    pub local_port: u16,
    pub backlog: usize,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpAccepted {
    pub object: u64,
    pub peer: SocketAddress,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpAccepted6 {
    pub object: u64,
    pub peer: SocketAddress6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpQuiescence {
    Pending,
    FinAcknowledged,
    ClosedUnconfirmed,
}
/// The kernel supplies one exact service instance. Raw user numbers never name
/// backend sockets. Successful open/retain owns one reference; close consumes it.
/// Failed receive MUST preserve the authorized datagram, including short buffers.
pub trait SocketServices {
    fn key(&self) -> &ServiceKey;
    fn control_managed_ipv6(
        &mut self,
        _caller: Pid,
        _action: ManagedIpv6Action,
        _output: &mut [u8; DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Independent exact-process configuration authority; query/DHCP is insufficient.
    fn control_manual_config(
        &mut self,
        _caller: Pid,
        _action: ManualConfigAction,
        _output: &mut [u8; MANUAL_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Existing query grant only. Identity revalidation grants no socket rights.
    fn query_dns(
        &mut self,
        _caller: Pid,
        _query: DnsQuery,
        _output: &mut [u8; DNS_CONFIG_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Independently authorized UDP plus exact applied-DNS publication. A
    /// ticket constrains this descriptor; it never grants UDP rights.
    fn open_udp_dns(
        &mut self,
        _caller: Pid,
        _request: DnsBoundOpen,
    ) -> Result<u64, DnsBindingOpenError> {
        Err(DnsBindingOpenError::Errno(Errno::NotImplemented))
    }
    fn dns_binding_status(
        &mut self,
        _caller: Pid,
        _object: u64,
    ) -> Result<DnsBindingStatus, Errno> {
        Err(Errno::NotImplemented)
    }
    /// Independent privileged DHCP grant. Read-only query/socket authority
    /// never implies control; providers without this facility fail closed.
    fn control_dhcp(
        &mut self,
        _caller: Pid,
        _action: DhcpAction,
        _output: &mut [u8; DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Separate exact-process policy grant; lease control alone is insufficient.
    fn control_dhcp_policy(
        &mut self,
        _caller: Pid,
        _action: DhcpPolicyAction,
        _output: &mut [u8; DHCP_CONTROL_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Optional read-only configuration provider. It confers no socket or
    /// configuration authority; the provider requires its own explicit grant.
    fn query_network(
        &mut self,
        _caller: Pid,
        _output: &mut [u8; QUERY_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Extended IPv6 status requires an explicit grant for this interface.
    fn query_ipv6(
        &mut self,
        _caller: Pid,
        _index: u64,
        _output: &mut [u8; QUERY_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    /// Independent privileged interface-scoped diagnostics. Query/socket grants
    /// confer no authority; implementations must only observe original state.
    fn diagnostic_sockets(
        &mut self,
        _caller: Pid,
        _output: &mut [u8; DIAGNOSTIC_BYTES],
    ) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn open_udp(&mut self, caller: Pid, request: UdpOpen) -> Result<u64, Errno>;
    fn open_echo(&mut self, _caller: Pid, _request: EchoOpen) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    /// Opt-in independent Echo6 capability; default does not create a socket.
    fn open_echo6(&mut self, _caller: Pid, _request: Echo6Open) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn open_udp6(&mut self, _caller: Pid, _request: Udp6Open) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn open_tcp(&mut self, _caller: Pid, _request: TcpOpen) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    /// Bounded selection has a separate opt-in API. Pure preflight must not
    /// consume a port or descriptor; the final call revalidates the same grant.
    fn preflight_tcp_bounded(
        &mut self,
        _caller: Pid,
        _request: TcpBoundedOpen,
    ) -> Result<(), TcpBoundedError> {
        Err(TcpBoundedError::Errno(Errno::NotImplemented))
    }
    fn open_tcp_bounded(
        &mut self,
        _caller: Pid,
        _request: TcpBoundedOpen,
    ) -> Result<u64, TcpBoundedError> {
        Err(TcpBoundedError::Errno(Errno::NotImplemented))
    }
    fn open_tcp6(&mut self, _caller: Pid, _request: Tcp6Open) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn open_listener(&mut self, _caller: Pid, _request: TcpListen) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn open_listener6(&mut self, _caller: Pid, _request: TcpListen) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn accept(&mut self, _listener: u64, _read: bool, _write: bool) -> Result<TcpAccepted, Errno> {
        Err(Errno::NotImplemented)
    }
    fn accept6(
        &mut self,
        _listener: u64,
        _read: bool,
        _write: bool,
    ) -> Result<TcpAccepted6, Errno> {
        Err(Errno::NotImplemented)
    }
    /// Preserve the real accepting process without changing the user ABI.
    /// Providers that do not account wire ownership retain their original API.
    fn accept_for(
        &mut self,
        _caller: Pid,
        listener: u64,
        read: bool,
        write: bool,
    ) -> Result<TcpAccepted, Errno> {
        self.accept(listener, read, write)
    }
    fn accept6_for(
        &mut self,
        _caller: Pid,
        listener: u64,
        read: bool,
        write: bool,
    ) -> Result<TcpAccepted6, Errno> {
        self.accept6(listener, read, write)
    }
    fn close_write(&mut self, _object: u64) -> Result<(), Errno> {
        Err(Errno::NotImplemented)
    }
    fn quiescence(&mut self, _object: u64) -> Result<TcpQuiescence, Errno> {
        Err(Errno::NotImplemented)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno>;
    fn close(&mut self, object: u64);
    fn send(&mut self, object: u64, bytes: &[u8]) -> Result<usize, Errno>;
    fn receive(&mut self, object: u64, bytes: &mut [u8]) -> Result<usize, Errno>;
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno>;
    fn forget(&mut self, pid: Pid);
}

fn word(bytes: &[u8; 64], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().expect("word"))
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    /// Bind an explicitly authorized root process to this exact provider and
    /// register its exit cleanup, even when it never opens a descriptor.
    pub fn bind_socket_service(&mut self, pid: Pid, key: &super::ServiceKey) -> Result<(), Errno> {
        self.io_owner(pid).map_err(|_| Errno::Permission)?;
        let identity = key.raw();
        if self.network_service.is_some_and(|old| old != identity) {
            return Err(Errno::Permission);
        }
        let p = self.process(pid).map_err(|_| Errno::Permission)?;
        self.network_service = Some(identity);
        self.processes[p.task.slot()]
            .as_mut()
            .expect("live process")
            .managed = true;
        Ok(())
    }
}
/// Elara syscall 49: op in rdi, 64-byte request at rsi, rdx=64.
/// open(0): [UDP4=1/TCP4-connect=2/TCP4-listen=3, local_port, IPv4 big-endian
/// integer, peer_port, rights, cloexec, 0, 0]. TCP listen uses a zero peer.
/// TCP4-backlog=4 uses [4,local_port,0,0,rights,cloexec,backlog,0], backlog 1..=4.
/// UDP6=5 uses [5,local_port,IPv6 high64 big-endian integer,low64 integer,
/// rights,cloexec,peer_port,0]; same connected datagram handles and lifecycle.
/// TCP6-connect=6 has the same address words as UDP6; TCP6-passive=7 uses
/// [7,local_port,0,0,rights,cloexec,0,0]. Passive is one stream, not a backlog.
/// TCP6-backlog=8 uses [8,local_port,0,0,rights,cloexec,backlog,0].
/// ICMP4 Echo=9 uses [9,0,IPv4 big-endian,0,rights,cloexec,0,0]; the
/// transfer prefix is LE u16 zero/sequence on send and kernel id/sequence on receive.
/// send(1)/receive(2): [handle, ptr, len, blocking,0,0,0,0].
/// shutdown-write(3): [handle,0,0,0,0,0,0,0]. Datagram handles keep message
/// boundaries; TCP handles provide bounded byte-stream operations.
/// accept(4): [listener, optional_peer_ptr, rights, cloexec, blocking,0,0,0].
/// The optional 8-byte peer is IPv4 octets, little-endian u16 port, zero u16.
/// accept6(6) uses the same request, with a 20-byte peer: IPv6 octets, LE u16
/// port, zero u16. A wrong-family accept cannot consume a pending connection.
/// quiescence(5): [stream,0,0,0,0,0,0,0], write authority and one metadata unit.
/// Returns 0=Pending, 1=FinAcknowledged, 2=ClosedUnconfirmed; never DMA/peer proof.
/// query(7): [version=1,output_ptr,output_len=1024,0,0,0,0,0]. Requires a
/// separate explicit read-only grant; returns a coherent 1024-byte snapshot.
/// Layout and native user decoder: sdk/net/config/config.h. No configuration
/// mutations or socket rights are implied. Failed admitted calls retain cost.
/// DHCP control(8): [version=1,action=status0/start1/stop2/poll3,output_ptr,
/// output_len=256,0,0,0,0]. Requires a separate DHCP grant for one exact
/// interface and trusted configuration. Output is pinned before any effect.
/// Time comes only from the original provider's monotonic Service clock.
/// Layout and native decoder: sdk/net/dhcp/dhcp.h.
/// DNS query(9): [version=1,index_pair,publisher,instance,interface_generation,
/// publication_generation,output_ptr,output_len=128]. Expected identity is
/// either four zero words (initial read) or four nonzero words (exact check).
/// index_pair low32 selects display index; high32 is expected ticket index
/// (zero for initial read). Both present indexes are 1..4.
/// Reuses query grant, process memory/pins and original I/O budget; no socket
/// rights or implicit replacement configuration. sdk/net/dns_config documents
/// Ready/Unavailable/Blocked/Stale/ForeignService and remaining TOCTOU limits.
/// DNS-bound UDP open(10): [version=1,packed,index_identity0..3,0,0]. packed:
/// interface index bits0..7, DNS slot bit8, read/write bits16..17, cloexec bit18,
/// local port bits32..47; every other bit is reserved. Requires the independent
/// query grant, UDP Policy and exact applied publication on one full interface.
/// DNS-bound status(11): [version=1,handle,output_ptr,128,0,0,0,0]. Requires
/// read rights on that bound handle and returns the original ticket plus latched
/// publication/retirement state. Both calls use the original Runtime I/O bucket.
/// Bounded TCP4 connect(12): [1,first|(last<<16),IPv4,peer_port,rights,cloexec,0,0].
/// One existing complete TCP grant must cover all 1..=32 explicit candidates.
/// Returns an owned stream handle, or AddressNotAvailable for port exhaustion.
/// Preflight, admission and final occupation use the same Service; no reuse or
/// fallback grant is implicit. Admitted final failures retain metadata cost.
/// Managed IPv6(17): [1,status0/start1/stop2,output_ptr,256,0,0,0,0].
/// Explicit supervised root only. Status observes; Start requests worker
/// maintenance; Stop and exit withdraw autonomous bindings and RA/RS.
pub(super) fn execute<
    B: Backend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    perform(r, pid, call, io, true)
}
pub(super) fn retry<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    perform(r, pid, call, io, false)
}
fn perform<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
    block: bool,
) -> SysResult {
    let mut header = [0; 64];
    if call.args[0] > 17 || call.args[2] != 64 {
        return SysResult::Error(Errno::Invalid);
    }
    if let Err(error) = r.copy_from(pid, call.args[1], &mut header) {
        return SysResult::Error(error);
    }
    if call.args[0] != 9
        && call.args[0] != 14
        && ((word(&header, 6) != 0
            && !(call.args[0] == 0 && matches!(word(&header, 0), 4..=6 | 8)))
            || word(&header, 7) != 0)
    {
        return SysResult::Error(Errno::Invalid);
    }
    let result = match call.args[0] {
        0 => open(r, pid, &header, io),
        1 | 2 => transfer(r, pid, call.args[0] == 2, &header, io),
        3 => shutdown_write(r, pid, &header, io, false),
        4 => listeners::accept(r, pid, &header, io, listeners::PeerFormat::V4),
        5 => shutdown_write(r, pid, &header, io, true),
        6 => listeners::accept(r, pid, &header, io, listeners::PeerFormat::V6),
        7 => query::execute(r, pid, &header, io, query::View::Static),
        16 => query::execute(r, pid, &header, io, query::View::Ipv6),
        17 => dhcp_control::execute_managed_ipv6(r, pid, &header, io),
        8 => dhcp_control::execute(r, pid, &header, io),
        14 => dhcp_control::execute_policy(r, pid, &header, io),
        15 => dhcp_control::execute_manual(r, pid, &header, io),
        9 => dns_query::execute(r, pid, &header, io),
        10 => dns_query::open(r, pid, &header, io),
        11 => dns_query::status(r, pid, &header, io),
        12 => tcp_ports::execute(r, pid, &header, io),
        13 => diagnostic::execute(r, pid, &header, io),
        _ => unreachable!("operation range checked"),
    };
    if block
        && match call.args[0] {
            1 | 2 => word(&header, 3) == 1,
            4 | 6 => word(&header, 4) == 1,
            _ => false,
        }
        && matches!(result, SysResult::Error(Errno::Again))
    {
        r.block(pid, super::blocking::Pending::Network(call))
    } else {
        result
    }
}

fn handle_kind(protocol: u64) -> super::ipc::Kind {
    if matches!(protocol, 9 | 10) {
        super::ipc::Kind::NetworkEcho
    } else if matches!(protocol, 1 | 5) {
        super::ipc::Kind::Network
    } else if matches!(protocol, 4 | 8) {
        super::ipc::Kind::NetworkListener
    } else {
        super::ipc::Kind::NetworkStream
    }
}

fn open<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
) -> SysResult {
    let result = (|| {
        let protocol = word(header, 0);
        if !(1..=10).contains(&protocol)
            || (!matches!(protocol, 9 | 10) && !(1..=65535).contains(&word(header, 1)))
            || !(1..=3).contains(&word(header, 4))
            || word(header, 5) > 1
            || (matches!(protocol, 4 | 8) && !(1..=4).contains(&word(header, 6)))
        {
            return Err(Errno::Invalid);
        }
        let peer = match protocol {
            1 | 2
                if word(header, 2) <= u32::MAX as u64 && (1..=65535).contains(&word(header, 3)) =>
            {
                Some(SocketAddress {
                    ipv4: (word(header, 2) as u32).to_be_bytes(),
                    port: word(header, 3) as u16,
                })
            }
            3 | 4 | 8 if word(header, 2) == 0 && word(header, 3) == 0 => None,
            5 if (1..=65535).contains(&word(header, 6)) => None,
            6 if (1..=65535).contains(&word(header, 6)) => None,
            7 if word(header, 2) == 0 && word(header, 3) == 0 => None,
            9 if word(header, 1) == 0
                && word(header, 2) <= u32::MAX as u64
                && word(header, 3) == 0
                && word(header, 6) == 0
                && word(header, 7) == 0 =>
            {
                Some(SocketAddress {
                    ipv4: (word(header, 2) as u32).to_be_bytes(),
                    port: 0,
                })
            }
            10 if word(header, 1) == 0 && word(header, 6) == 0 && word(header, 7) == 0 => None,
            _ => return Err(Errno::Invalid),
        };
        r.handle_capacity(pid)?;
        let p = r.process(pid).map_err(super::program::as_errno)?;
        let sockets = io.sockets().ok_or(Errno::NotImplemented)?;
        let permit = match r.io.admit(p.task, 1, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return Err(Errno::Again),
            _ => return Err(Errno::Permission),
        };
        let opened = match protocol {
            1 => sockets.open_udp(
                pid,
                UdpOpen {
                    local_port: word(header, 1) as u16,
                    peer: peer.expect("UDP peer validated"),
                    read: word(header, 4) & 1 != 0,
                    write: word(header, 4) & 2 != 0,
                },
            ),
            5 => sockets.open_udp6(pid, udp6::request(header)),
            10 => sockets.open_echo6(pid, echo6::request(header)),
            9 => sockets.open_echo(
                pid,
                EchoOpen {
                    peer: peer.expect("Echo peer validated"),
                    read: word(header, 4) & 1 != 0,
                    write: word(header, 4) & 2 != 0,
                },
            ),
            6 | 7 => sockets.open_tcp6(pid, tcp6::request(header)),
            2 | 3 => sockets.open_tcp(
                pid,
                TcpOpen {
                    local_port: word(header, 1) as u16,
                    peer,
                    read: word(header, 4) & 1 != 0,
                    write: word(header, 4) & 2 != 0,
                },
            ),
            4 => sockets.open_listener(
                pid,
                TcpListen {
                    local_port: word(header, 1) as u16,
                    backlog: word(header, 6) as usize,
                    read: word(header, 4) & 1 != 0,
                    write: word(header, 4) & 2 != 0,
                },
            ),
            8 => sockets.open_listener6(
                pid,
                TcpListen {
                    local_port: word(header, 1) as u16,
                    backlog: word(header, 6) as usize,
                    read: word(header, 4) & 1 != 0,
                    write: word(header, 4) & 2 != 0,
                },
            ),
            _ => unreachable!("protocol range checked"),
        };
        r.io.complete(permit, 0).expect("socket metadata");
        let object = opened?;
        let options = super::OpenOptions::new(
            word(header, 4)
                | if word(header, 5) != 0 {
                    super::OPEN_CLOEXEC
                } else {
                    0
                },
        )?;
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
            .find(|h| h.token == token)
            .expect("new handle")
            .kind = handle_kind(protocol);
        Ok(token as i64)
    })();
    match result {
        Ok(value) => SysResult::Return(value),
        Err(error) => SysResult::Error(error),
    }
}

fn transfer<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    input: bool,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
) -> SysResult {
    if word(header, 3) > 1
        || word(header, 4) != 0
        || word(header, 5) != 0
        || word(header, 2) > DATAGRAM_BYTES as u64
    {
        return SysResult::Error(Errno::Invalid);
    }
    let p = r.process(pid).expect("validated caller");
    let Some(h) = p
        .handles
        .iter()
        .flatten()
        .find(|h| h.token == word(header, 0))
    else {
        return SysResult::Error(Errno::BadHandle);
    };
    if !matches!(
        h.kind,
        super::ipc::Kind::Network | super::ipc::Kind::NetworkEcho | super::ipc::Kind::NetworkStream
    ) {
        return SysResult::Error(Errno::BadHandle);
    }
    if if input { !h.read } else { !h.write } {
        return SysResult::Error(Errno::Permission);
    }
    let (address, count) = (word(header, 1), word(header, 2) as usize);
    if address < super::USER_BASE
        || address
            .checked_add(count as u64)
            .is_none_or(|end| end > super::USER_END)
    {
        return SysResult::Error(Errno::Fault);
    }
    let access = if input { Access::Write } else { Access::Read };
    if r.memory
        .check_access(p.space, address, count, access)
        .is_err()
    {
        return SysResult::Error(Errno::Fault);
    }
    let first = address & !(PAGE_SIZE - 1);
    let last = (address + count.saturating_sub(1) as u64) & !(PAGE_SIZE - 1);
    let pages = if count == 0 {
        0
    } else if first == last {
        1
    } else {
        2
    };
    let mut pinned = 0;
    for page in [first, last].into_iter().take(pages) {
        if r.memory.pin_access(p.space, page, access).is_err() {
            for old in [first, last].into_iter().take(pinned) {
                r.memory.unpin(p.space, old).expect("user socket pin");
            }
            return SysResult::Error(Errno::Fault);
        }
        pinned += 1;
    }
    let result = (|| {
        let mut buffer = [0; DATAGRAM_BYTES];
        if !input
            && r.memory
                .read(p.space, address, &mut buffer[..count])
                .is_err()
        {
            return SysResult::Error(Errno::Fault);
        }
        let Some(sockets) = io.sockets() else {
            return SysResult::Error(Errno::NotImplemented);
        };
        let permit = match r.io.admit(p.task, count.max(1) as u64, r.now()) {
            IoAdmission::Permit(p) => p,
            IoAdmission::Wait { .. } => return SysResult::Error(Errno::Again),
            _ => return SysResult::Error(Errno::Permission),
        };
        let progress = if input {
            sockets.receive(h.object, &mut buffer[..count])
        } else {
            sockets.send(h.object, &buffer[..count])
        };
        let completed = progress.as_ref().copied().unwrap_or(0);
        assert!(completed <= count, "socket exceeded authorized buffer");
        assert!(
            input
                || h.kind == super::ipc::Kind::NetworkStream
                || progress.is_err()
                || completed == count,
            "partial datagram send"
        );
        r.io.complete(permit, completed as u64)
            .expect("original socket bucket");
        match progress {
            Ok(n) if input => match r.memory.write(p.space, address, &buffer[..n]) {
                Ok(_) => SysResult::Return(n as i64),
                Err(error) => SysResult::Partial {
                    completed: error.completed,
                    external: n,
                    error: Errno::Fault,
                },
            },
            Ok(n) => SysResult::Return(n as i64),
            Err(error) => SysResult::Error(error),
        }
    })();
    for page in [first, last].into_iter().take(pinned) {
        r.memory.unpin(p.space, page).expect("user socket pin");
    }
    result
}

fn shutdown_write<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    header: &[u8; 64],
    io: &mut impl DeviceIo,
    query: bool,
) -> SysResult {
    if word(header, 0) == 0 || header[8..].iter().any(|byte| *byte != 0) {
        return SysResult::Error(Errno::Invalid);
    }
    let p = match r.process(pid) {
        Ok(p) => p,
        Err(error) => return SysResult::Error(super::program::as_errno(error)),
    };
    let Some(handle) = p
        .handles
        .iter()
        .flatten()
        .find(|h| h.token == word(header, 0))
    else {
        return SysResult::Error(Errno::BadHandle);
    };
    if handle.kind != super::ipc::Kind::NetworkStream {
        return SysResult::Error(Errno::BadHandle);
    }
    if !handle.write {
        return SysResult::Error(Errno::Permission);
    }
    let (object, task) = (handle.object, p.task);
    let permit = match r.io.admit(task, 1, r.now()) {
        IoAdmission::Permit(permit) => permit,
        IoAdmission::Wait { .. } => return SysResult::Error(Errno::Again),
        _ => return SysResult::Error(Errno::Permission),
    };
    let Some(sockets) = io.sockets() else {
        return SysResult::Error(Errno::NotImplemented);
    };
    let result = if query {
        sockets.quiescence(object).map(|state| match state {
            TcpQuiescence::Pending => 0,
            TcpQuiescence::FinAcknowledged => 1,
            TcpQuiescence::ClosedUnconfirmed => 2,
        })
    } else {
        sockets.close_write(object).map(|()| 0)
    };
    r.io.complete(permit, 0).expect("original socket bucket");
    result.map_or_else(SysResult::Error, SysResult::Return)
}
