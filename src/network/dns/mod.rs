//! Caller-owned DNS over this module's UDP; never host name resolution.
//! Authorized server, ephemeral port, unpredictable IDs and time are supplied
//! by the caller. No resolver, worker, entropy source or fallback is invented.
mod edns;
mod pipeline;
mod stream;
mod wire;
use super::{Endpoint, Error, InterfaceId, Ipv4, Network, SendOutcome, SocketId, UDP_BYTES};
use core::{
    matches,
    sync::atomic::{AtomicU64, Ordering},
};
pub use edns::{EdnsConfig, EdnsFallback, EdnsMetadata, EdnsStatus};
pub use pipeline::{
    PipelineCancel, PipelineConfig, PipelineConnection, PipelineReport, PipelineRetirement,
    TcpPipeline,
};
pub use stream::{CombinedReport, PortCredit, TcpChannel, TcpPhase, TcpReport};
pub const MESSAGE_BYTES: usize = 512;
pub const QUERIES: usize = 4;
pub const CACHE_ENTRIES: usize = 8;
pub const ADDRESSES: usize = 8;
static INSTANCES: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidName,
    InvalidConfig,
    Capacity,
    Malformed,
    Mismatched,
    TcpRequired,
    IncompleteAlias,
    Server(u8),
    ExtendedServer(u16),
    EdnsRequired,
    Timeout,
    NonceReused,
    StaleQuery,
    Closed,
    ClockReversed,
    TimeOverflow,
    Network(Error),
    Transport(super::tcp::Failure),
    TransportClosed,
    UnexpectedEof,
    TcpChannelRequired,
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Network(error)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; 255],
    len: u8,
}
impl Name {
    pub fn new(text: &str) -> Result<Self, Failure> {
        let text = text.strip_suffix('.').unwrap_or(text);
        let mut out = Self {
            bytes: [0; 255],
            len: 0,
        };
        let mut at = 0;
        if text.is_empty() {
            return Err(Failure::InvalidName);
        }
        for label in text.as_bytes().split(|b| *b == b'.') {
            if label.is_empty()
                || label.len() > 63
                || at + 1 + label.len() >= 255
                || label
                    .iter()
                    .any(|b| !b.is_ascii_alphanumeric() && *b != b'-' && *b != b'_')
            {
                return Err(Failure::InvalidName);
            }
            out.bytes[at] = label.len() as u8;
            for (i, b) in label.iter().enumerate() {
                out.bytes[at + 1 + i] = b.to_ascii_lowercase();
            }
            at += label.len() + 1;
        }
        out.len = (at + 1) as u8;
        Ok(out)
    }
    pub fn as_wire(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    fn is_suffix_of(self, other: Self) -> bool {
        let mut at = 0;
        loop {
            if other.as_wire()[at..] == *self.as_wire() {
                return true;
            }
            let length = other.bytes[at] as usize;
            if length == 0 {
                return false;
            }
            at += length + 1;
        }
    }
}
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordType {
    A = 1,
    Aaaa = 28,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    V4(Ipv4),
    V6([u8; 16]),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "bounded caller-owned inline answer; heap allocation is forbidden"
)]
pub enum Resolution {
    Addresses {
        canonical: Name,
        addresses: [Option<Address>; ADDRESSES],
    },
    NameError,
    NoData,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub resolution: Resolution,
    pub valid_until_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryId {
    instance: u64,
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "return the bounded cached answer without allocation or hidden lifetime"
)]
pub enum Lookup {
    Cached(Answer),
    Pending(QueryId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "terminal answer moves out of fixed storage without allocation"
)]
pub enum Progress {
    Pending,
    Ready(Result<Answer, Failure>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    Closed,
    AlreadyRemoved,
}
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub server: Endpoint,
    pub source_port: u16,
    pub timeout_ms: u64,
    pub retry_ms: u64,
    pub attempts: u8,
    pub max_ttl_seconds: u32,
}
impl Config {
    fn valid(self) -> bool {
        self.server.address.unicast()
            && self.server.port != 0
            && self.source_port >= 1024
            && self.timeout_ms != 0
            && self.retry_ms != 0
            && self.retry_ms <= self.timeout_ms
            && (1..=8).contains(&self.attempts)
            && self.max_ttl_seconds <= 604_800
    }
}
#[derive(Clone, Copy)]
struct Pending {
    edns_status: EdnsStatus,
    name: Name,
    kind: RecordType,
    nonce: u16,
    generation: u64,
    deadline: u64,
    next_send: u64,
    sent: u8,
    result: Option<Result<Answer, Failure>>,
    transport: Transport,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    WaitingTcp,
    Tcp(super::tcp::Id),
    Done,
}
#[derive(Clone, Copy)]
struct CacheEntry {
    name: Name,
    kind: RecordType,
    answer: Answer,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollReport {
    pub received: usize,
    pub queued: usize,
    pub ignored: usize,
    pub expired: usize,
    pub deferred: usize,
}
/// Four requests, eight cache entries and a 65536-bit no-reuse map.
/// IDs and ports MUST be drawn from trusted entropy by the eventual runtime.
/// The map prevents ID reuse within this resolver, not across new UDP epochs.
pub struct Resolver {
    tcp_attached: bool,
    tcp_epoch: u64,
    instance: u64,
    socket: SocketId,
    interface: InterfaceId,
    config: Config,
    edns: Option<EdnsConfig>,
    pending: [Option<Pending>; QUERIES],
    generations: [u64; QUERIES],
    cache: [Option<CacheEntry>; CACHE_ENTRIES],
    used: [u64; 1024],
    now: u64,
    closed: bool,
}
impl Resolver {
    pub fn open(
        network: &mut Network,
        interface: InterfaceId,
        config: Config,
    ) -> Result<Self, Failure> {
        if !config.valid() {
            return Err(Failure::InvalidConfig);
        }
        let instance = INSTANCES
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Failure::Capacity)?;
        let socket = network.bind_udp(interface, config.source_port)?;
        Ok(Self {
            tcp_attached: false,
            tcp_epoch: 0,
            instance,
            socket,
            interface,
            config,
            edns: None,
            pending: [None; QUERIES],
            generations: [0; QUERIES],
            cache: [None; CACHE_ENTRIES],
            used: [0; 1024],
            now: 0,
            closed: false,
        })
    }
    fn validate(&mut self, network: &Network, now: u64) -> Result<(), Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        network.config(self.interface)?;
        network.udp_endpoint(self.socket)?;
        if now < self.now {
            return Err(Failure::ClockReversed);
        }
        self.now = now;
        Ok(())
    }
    pub fn begin(
        &mut self,
        network: &mut Network,
        name: Name,
        kind: RecordType,
        nonce: u16,
        now: u64,
    ) -> Result<Lookup, Failure> {
        self.validate(network, now)?;
        if let Some(entry) = self
            .cache
            .iter()
            .flatten()
            .find(|e| e.name == name && e.kind == kind && now < e.answer.valid_until_ms)
        {
            return Ok(Lookup::Cached(entry.answer));
        }
        let slot = self
            .pending
            .iter()
            .position(Option::is_none)
            .ok_or(Failure::Capacity)?;
        let generation = self.generations[slot]
            .checked_add(1)
            .ok_or(Failure::Capacity)?;
        let deadline = now
            .checked_add(self.config.timeout_ms)
            .ok_or(Failure::TimeOverflow)?;
        let next_send = now
            .checked_add(self.config.retry_ms)
            .ok_or(Failure::TimeOverflow)?;
        let word = nonce as usize / 64;
        let bit = 1u64 << (nonce % 64);
        if self.used[word] & bit != 0 {
            return Err(Failure::NonceReused);
        }
        self.used[word] |= bit;
        let mut bytes = [0; MESSAGE_BYTES];
        let length = self.encode_query(nonce, name, kind, &mut bytes);
        let sent = match network.send_udp(self.socket, self.config.server, &bytes[..length], now)? {
            SendOutcome::Queued { .. } => 1,
            SendOutcome::Resolving { .. } => 0,
        };
        self.generations[slot] = generation;
        self.pending[slot] = Some(Pending {
            edns_status: if self.edns.is_some() {
                EdnsStatus::AwaitingResponse
            } else {
                EdnsStatus::NotRequested
            },
            name,
            kind,
            nonce,
            generation,
            deadline,
            next_send,
            sent,
            result: None,
            transport: Transport::Udp,
        });
        Ok(Lookup::Pending(QueryId {
            instance: self.instance,
            slot,
            generation,
        }))
    }
    fn slot(&self, id: QueryId) -> Result<usize, Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        if id.instance != self.instance
            || self
                .pending
                .get(id.slot)
                .and_then(Option::as_ref)
                .is_none_or(|p| p.generation != id.generation)
        {
            return Err(Failure::StaleQuery);
        }
        Ok(id.slot)
    }
    pub fn progress(&self, id: QueryId) -> Result<Progress, Failure> {
        Ok(
            match self.pending[self.slot(id)?]
                .expect("validated query")
                .result
            {
                Some(result) => Progress::Ready(result),
                None => Progress::Pending,
            },
        )
    }
    pub fn take(&mut self, id: QueryId) -> Result<Progress, Failure> {
        let slot = self.slot(id)?;
        let progress = self.progress(id)?;
        if matches!(progress, Progress::Ready(_)) {
            if matches!(
                self.pending[slot].expect("live query").transport,
                Transport::Tcp(_)
            ) {
                return Err(Failure::TcpChannelRequired);
            }
            self.pending[slot] = None;
        }
        Ok(progress)
    }
    fn purge(&self, network: &mut Network, nonce: u16) -> Result<(), Failure> {
        network.purge_udp_transmit(self.socket, |bytes| {
            bytes.get(..2) == Some(&nonce.to_be_bytes())
        })?;
        Ok(())
    }
    pub fn cancel(&mut self, network: &mut Network, id: QueryId) -> Result<(), Failure> {
        let slot = self.slot(id)?;
        if matches!(
            self.pending[slot].expect("live query").transport,
            Transport::Tcp(_)
        ) {
            return Err(Failure::TcpChannelRequired);
        }
        self.purge(network, self.pending[slot].expect("validated query").nonce)?;
        self.pending[slot] = None;
        Ok(())
    }
    pub fn clear_cache(&mut self) {
        self.cache.fill(None);
    }
    fn cache(&mut self, name: Name, kind: RecordType, answer: Answer, now: u64) {
        if answer.valid_until_ms <= now {
            return;
        }
        let slot = self
            .cache
            .iter()
            .position(|e| e.is_some_and(|v| v.name == name && v.kind == kind))
            .or_else(|| {
                self.cache
                    .iter()
                    .position(|e| e.is_none_or(|v| v.answer.valid_until_ms <= now))
            })
            .unwrap_or_else(|| {
                self.cache
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.expect("full cache").answer.valid_until_ms)
                    .expect("nonzero capacity")
                    .0
            });
        self.cache[slot] = Some(CacheEntry { name, kind, answer });
    }
    /// At most work_limit datagrams/sends plus a bounded four-slot deadline
    /// scan. Actual ingress/egress still uses Network's frame credit gates.
    pub fn poll(
        &mut self,
        network: &mut Network,
        now: u64,
        work_limit: usize,
    ) -> Result<PollReport, Failure> {
        self.validate(network, now)?;
        let mut report = PollReport::default();
        for slot in 0..QUERIES {
            if let Some(p) = self.pending[slot] {
                if p.result.is_none() && now >= p.deadline {
                    self.purge(network, p.nonce)?;
                    self.pending[slot].as_mut().expect("live query").result =
                        Some(Err(Failure::Timeout));
                    report.expired += 1;
                }
            }
        }
        let mut work = 0;
        let mut bytes = [0; UDP_BYTES];
        while work < work_limit {
            let info = match network.receive_udp(self.socket, &mut bytes) {
                Ok(info) => info,
                Err(Error::WouldBlock) => break,
                Err(error) => return Err(error.into()),
            };
            work += 1;
            report.received += 1;
            if info.source != self.config.server || info.bytes < 2 {
                report.ignored += 1;
                continue;
            }
            let nonce = u16::from_be_bytes([bytes[0], bytes[1]]);
            let Some(slot) = self.pending.iter().position(|p| {
                p.is_some_and(|p| {
                    p.nonce == nonce
                        && p.sent != 0
                        && p.result.is_none()
                        && p.transport == Transport::Udp
                })
            }) else {
                report.ignored += 1;
                continue;
            };
            let p = self.pending[slot].expect("matched pending query");
            let result = match self.parse_response(slot, &bytes[..info.bytes], false) {
                Ok((resolution, ttl)) => {
                    let duration = u64::from(ttl.min(self.config.max_ttl_seconds)) * 1000;
                    match now.checked_add(duration) {
                        Some(valid_until_ms) => Ok(Answer {
                            resolution,
                            valid_until_ms,
                        }),
                        None => Err(Failure::TimeOverflow),
                    }
                }
                Err(
                    error @ (Failure::TcpRequired
                    | Failure::Server(_)
                    | Failure::ExtendedServer(_)
                    | Failure::EdnsRequired
                    | Failure::IncompleteAlias),
                ) => Err(error),
                Err(_) => {
                    report.ignored += 1;
                    continue;
                }
            };
            self.purge(network, nonce)?;
            if let Ok(answer) = result {
                self.cache(p.name, p.kind, answer, now);
            }
            self.pending[slot].as_mut().expect("live query").result = Some(result);
        }
        for slot in 0..QUERIES {
            let Some(mut p) = self.pending[slot] else {
                continue;
            };
            if p.transport != Transport::Udp
                || p.result.is_some()
                || now < p.next_send
                || p.sent >= self.config.attempts
            {
                continue;
            }
            if work == work_limit {
                report.deferred += 1;
                continue;
            }
            let next_send = now
                .checked_add(self.config.retry_ms)
                .ok_or(Failure::TimeOverflow)?;
            let mut query = [0; MESSAGE_BYTES];
            let length = self.encode_query(p.nonce, p.name, p.kind, &mut query);
            work += 1;
            match network.send_udp(self.socket, self.config.server, &query[..length], now) {
                Ok(SendOutcome::Queued { .. }) => {
                    p.sent += 1;
                    report.queued += 1;
                }
                Ok(SendOutcome::Resolving { .. }) | Err(Error::TransmitFull) => {
                    report.deferred += 1;
                }
                Err(error) => {
                    self.purge(network, p.nonce)?;
                    p.result = Some(Err(error.into()));
                }
            }
            p.next_send = next_send;
            self.pending[slot] = Some(p);
        }
        Ok(report)
    }
    pub fn close(&mut self, network: &mut Network) -> Result<Retirement, Failure> {
        if self.closed {
            return Err(Failure::Closed);
        }
        if self.tcp_attached {
            return Err(Failure::TcpChannelRequired);
        }
        if self.socket.instance != network.instance_id() {
            return Err(Error::StaleSocket.into());
        }
        let result = match network.close_udp(self.socket) {
            Ok(()) => Retirement::Closed,
            Err(Error::StaleSocket) => Retirement::AlreadyRemoved,
            Err(error) => return Err(error.into()),
        };
        self.pending.fill(None);
        self.cache.fill(None);
        self.closed = true;
        Ok(result)
    }
}
#[cfg(test)]
mod tests;
