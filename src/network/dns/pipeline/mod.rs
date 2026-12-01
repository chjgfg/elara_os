//! Bounded persistent DNS TCP on the caller's original service and query slots.
//! RFC 7766 sections 6-8: reuse, pipelining, reordered replies and split framing.
use super::{
    wire, Answer, Failure, PortCredit, QueryId, Resolver, Retirement, Transport, MESSAGE_BYTES,
    QUERIES,
};
use crate::network::{tcp, Network, QUEUE_DEPTH};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    pub idle_timeout_ms: u64,
    /// Hard connection budget; reconnect requires a fresh caller-supplied port.
    pub max_queries: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineRetirement {
    Idle,
    QueryLimit,
    PeerClosed,
    DemandGone,
    Failed(Failure),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineConnection {
    Reserved,
    WaitingPort,
    Connecting,
    Open,
    Retired(PipelineRetirement),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineCancel {
    BeforeWrite,
    ConnectionAborted { other_failed: usize },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineReport {
    pub connection: PipelineConnection,
    pub accepted_bytes: usize,
    pub received_bytes: usize,
    pub completed: usize,
    pub ignored: usize,
    pub failed: usize,
    pub in_flight: usize,
}
#[derive(Clone, Copy)]
struct Flight {
    id: QueryId,
    written: bool,
}
pub struct TcpPipeline<'b> {
    resolver: u64,
    epoch: u64,
    socket: tcp::Id,
    config: PipelineConfig,
    flights: [Option<Flight>; QUERIES],
    writing: Option<QueryId>,
    query: [u8; MESSAGE_BYTES + 2],
    query_len: usize,
    sent: usize,
    prefix: [u8; 2],
    prefix_len: usize,
    expected: usize,
    received: usize,
    response: &'b mut [u8],
    connected: bool,
    closed: bool,
    issued: u32,
    last_used: u64,
    cursor: usize,
    write_turn: bool,
}
impl Resolver {
    pub fn attach_tcp_pipeline<'a, 'b>(
        &mut self,
        network: &Network,
        service: &mut tcp::Service<'a>,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
        response: &'b mut [u8],
        config: PipelineConfig,
    ) -> Result<TcpPipeline<'b>, Failure> {
        if self.closed
            || self.tcp_attached
            || !(12..=65_535).contains(&response.len())
            || config.idle_timeout_ms == 0
            || !(1..=65_536).contains(&config.max_queries)
        {
            return Err(Failure::InvalidConfig);
        }
        network.udp_endpoint(self.socket)?;
        if service.interface_id(network).map_err(Failure::Transport)? != self.interface {
            return Err(Failure::InvalidConfig);
        }
        let epoch = self.tcp_epoch.checked_add(1).ok_or(Failure::Capacity)?;
        let socket = service
            .reserve(network, rx, tx)
            .map_err(Failure::Transport)?;
        self.tcp_epoch = epoch;
        self.tcp_attached = true;
        Ok(TcpPipeline {
            resolver: self.instance,
            epoch,
            socket,
            config,
            flights: [None; QUERIES],
            writing: None,
            query: [0; MESSAGE_BYTES + 2],
            query_len: 0,
            sent: 0,
            prefix: [0; 2],
            prefix_len: 0,
            expected: 0,
            received: 0,
            response,
            connected: false,
            closed: false,
            issued: 0,
            last_used: 0,
            cursor: 0,
            write_turn: true,
        })
    }
    /// A service poll and at most min(work_limit, QUEUE_DEPTH) stream operations.
    /// UDP TC fallback and all absolute query deadlines remain authoritative.
    pub fn poll_with_tcp_pipeline(
        &mut self,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        pipeline: &mut TcpPipeline<'_>,
        now: u64,
        work_limit: usize,
        port: PortCredit,
    ) -> Result<PipelineReport, Failure> {
        pipeline.validate(self, network, service)?;
        self.validate(network, now)?;
        self.request_tcp();
        let limit = work_limit.min(QUEUE_DEPTH);
        self.poll(network, now, limit)?;
        self.request_tcp();
        service
            .poll(network, now, limit)
            .map_err(Failure::Transport)?;
        pipeline.advance(self, network, service, now, limit, port)
    }
}
impl TcpPipeline<'_> {
    fn validate_owner(&self, resolver: &Resolver) -> Result<(), Failure> {
        if self.closed {
            return Err(Failure::TransportClosed);
        }
        if self.resolver != resolver.instance
            || self.epoch != resolver.tcp_epoch
            || !resolver.tcp_attached
        {
            return Err(Failure::StaleQuery);
        }
        Ok(())
    }
    fn validate(
        &self,
        resolver: &Resolver,
        network: &Network,
        service: &tcp::Service<'_>,
    ) -> Result<(), Failure> {
        self.validate_owner(resolver)?;
        service
            .state(network, self.socket)
            .map_err(Failure::Transport)?;
        Ok(())
    }
    fn in_flight(&self) -> usize {
        self.flights.iter().flatten().count()
    }
    fn clear_write(&mut self) {
        self.query[..self.query_len].fill(0);
        self.writing = None;
        self.query_len = 0;
        self.sent = 0;
    }
    fn clear_read(&mut self) {
        self.response[..self.received].fill(0);
        self.prefix.fill(0);
        self.prefix_len = 0;
        self.expected = 0;
        self.received = 0;
    }
    fn retire(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        failure: Failure,
    ) -> Result<usize, Failure> {
        service
            .retire(network, self.socket, tcp::Remove::AbortUnconfirmed)
            .map_err(Failure::Transport)?;
        let mut failed = 0;
        for flight in self.flights.iter().flatten() {
            let slot = resolver.slot(flight.id)?;
            let p = resolver.pending[slot].as_mut().expect("validated flight");
            if p.result.is_none() {
                p.result = Some(Err(failure));
                failed += 1;
            }
            p.transport = Transport::Done;
        }
        self.flights.fill(None);
        self.clear_write();
        self.clear_read();
        self.connected = false;
        self.issued = 0;
        self.write_turn = true;
        Ok(failed)
    }
    fn waiting(resolver: &Resolver) -> bool {
        resolver
            .pending
            .iter()
            .flatten()
            .any(|p| p.transport == Transport::WaitingTcp && p.result.is_none())
    }
    fn prepare(&mut self, resolver: &mut Resolver) {
        if self.writing.is_some() || self.issued >= self.config.max_queries {
            return;
        }
        for offset in 0..QUERIES {
            let slot = (self.cursor + offset) % QUERIES;
            let Some(p) = resolver.pending[slot] else {
                continue;
            };
            if p.transport != Transport::WaitingTcp
                || p.result.is_some()
                || self.flights[slot].is_some()
            {
                continue;
            }
            let id = QueryId {
                instance: resolver.instance,
                slot,
                generation: p.generation,
            };
            let mut query = [0; MESSAGE_BYTES];
            let length = wire::query(p.nonce, p.name, p.kind, &mut query);
            self.query[..2].copy_from_slice(&(length as u16).to_be_bytes());
            self.query[2..length + 2].copy_from_slice(&query[..length]);
            self.query_len = length + 2;
            self.sent = 0;
            self.writing = Some(id);
            self.flights[slot] = Some(Flight { id, written: false });
            resolver.pending[slot]
                .as_mut()
                .expect("waiting flight")
                .transport = Transport::Tcp(self.socket);
            self.issued += 1;
            self.cursor = (slot + 1) % QUERIES;
            return;
        }
    }
    fn read(
        &mut self,
        resolver: &mut Resolver,
        network: &Network,
        service: &mut tcp::Service<'_>,
        now: u64,
        report: &mut PipelineReport,
    ) -> Result<(), Failure> {
        let bytes = if self.prefix_len < 2 {
            &mut self.prefix[self.prefix_len..]
        } else {
            &mut self.response[self.received..self.expected]
        };
        match service
            .receive(network, self.socket, bytes)
            .map_err(Failure::Transport)?
        {
            tcp::Read::WouldBlock => return Ok(()),
            tcp::Read::EndOfStream => return Err(Failure::UnexpectedEof),
            tcp::Read::Bytes(count) => {
                report.received_bytes += count;
                if self.prefix_len < 2 {
                    self.prefix_len += count;
                    if self.prefix_len == 2 {
                        self.expected = u16::from_be_bytes(self.prefix) as usize;
                        if self.expected < 12 {
                            return Err(Failure::Malformed);
                        }
                        if self.expected > self.response.len() {
                            return Err(Failure::Capacity);
                        }
                    }
                } else {
                    self.received += count;
                }
            }
        }
        if self.prefix_len != 2 || self.received != self.expected {
            return Ok(());
        }
        let nonce = u16::from_be_bytes([self.response[0], self.response[1]]);
        let candidate = self.flights.iter().flatten().find_map(|flight| {
            let p = resolver.pending[flight.id.slot]?;
            (flight.written
                && p.generation == flight.id.generation
                && p.nonce == nonce
                && p.result.is_none())
            .then_some(flight.id)
        });
        if let Some(id) = candidate {
            let slot = resolver.slot(id)?;
            let p = resolver.pending[slot].expect("matched live flight");
            let result =
                wire::tcp_response(&self.response[..self.expected], p.nonce, p.name, p.kind);
            if result == Err(Failure::Mismatched) {
                report.ignored += 1;
            } else {
                let result = result.and_then(|(resolution, ttl)| {
                    now.checked_add(u64::from(ttl.min(resolver.config.max_ttl_seconds)) * 1000)
                        .map(|valid_until_ms| Answer {
                            resolution,
                            valid_until_ms,
                        })
                        .ok_or(Failure::TimeOverflow)
                });
                if let Ok(answer) = result {
                    resolver.cache(p.name, p.kind, answer, now);
                }
                let pending = resolver.pending[slot]
                    .as_mut()
                    .expect("matched live flight");
                pending.result = Some(result);
                pending.transport = Transport::Done;
                self.flights[slot] = None;
                report.completed += 1;
                self.last_used = now;
            }
        } else {
            report.ignored += 1;
        }
        self.clear_read();
        Ok(())
    }
    fn advance(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        now: u64,
        limit: usize,
        port: PortCredit,
    ) -> Result<PipelineReport, Failure> {
        let mut report = PipelineReport {
            connection: PipelineConnection::Reserved,
            accepted_bytes: 0,
            received_bytes: 0,
            completed: 0,
            ignored: 0,
            failed: 0,
            in_flight: self.in_flight(),
        };
        if self
            .flights
            .iter()
            .flatten()
            .any(|f| resolver.pending[f.id.slot].is_some_and(|p| p.result.is_some()))
        {
            report.failed = self.retire(resolver, network, service, Failure::TransportClosed)?;
            report.connection =
                PipelineConnection::Retired(PipelineRetirement::Failed(Failure::Timeout));
            report.in_flight = 0;
            return Ok(report);
        }
        let waiting = Self::waiting(resolver);
        if self.connected && self.in_flight() == 0 {
            let reason = if self.issued >= self.config.max_queries {
                Some(PipelineRetirement::QueryLimit)
            } else if !waiting && now - self.last_used >= self.config.idle_timeout_ms {
                Some(PipelineRetirement::Idle)
            } else {
                None
            };
            if let Some(reason) = reason {
                self.retire(resolver, network, service, Failure::TransportClosed)?;
                report.connection = PipelineConnection::Retired(reason);
                return Ok(report);
            }
        }
        if !self.connected {
            if !waiting {
                return Ok(report);
            }
            report.connection = PipelineConnection::WaitingPort;
            if limit == 0 {
                return Ok(report);
            }
            let PortCredit::Ready(port) = port else {
                return Ok(report);
            };
            if port < 1024 {
                return Err(Failure::InvalidConfig);
            }
            self.socket = service
                .reconnect(network, self.socket, port, resolver.config.server)
                .map_err(Failure::Transport)?;
            self.connected = true;
            self.last_used = now;
        }
        let state = service
            .state(network, self.socket)
            .map_err(Failure::Transport)?;
        if !matches!(
            state,
            tcp::State::Established | tcp::State::CloseWait | tcp::State::Closed
        ) {
            if !waiting && self.in_flight() == 0 {
                self.retire(resolver, network, service, Failure::TransportClosed)?;
                report.connection = PipelineConnection::Retired(PipelineRetirement::DemandGone);
            } else {
                report.connection = PipelineConnection::Connecting;
            }
            return Ok(report);
        }
        report.connection = PipelineConnection::Open;
        for _ in 0..limit {
            if state == tcp::State::Established {
                self.prepare(resolver);
            }
            let result = if self.writing.is_some() && self.write_turn {
                self.write_turn = false;
                match service.send(network, self.socket, &self.query[self.sent..self.query_len]) {
                    Ok(count) => {
                        self.sent += count;
                        report.accepted_bytes += count;
                        self.last_used = now;
                        if self.sent == self.query_len {
                            let id = self.writing.expect("writing flight");
                            self.flights[id.slot]
                                .as_mut()
                                .expect("writing flight")
                                .written = true;
                            self.clear_write();
                        }
                        Ok(())
                    }
                    Err(tcp::Failure::WouldBlock) => Ok(()),
                    Err(error) => Err(Failure::Transport(error)),
                }
            } else {
                self.write_turn = true;
                self.read(resolver, network, service, now, &mut report)
            };
            if let Err(error) = result {
                report.failed += self.retire(resolver, network, service, error)?;
                report.connection =
                    PipelineConnection::Retired(if error == Failure::UnexpectedEof {
                        PipelineRetirement::PeerClosed
                    } else {
                        PipelineRetirement::Failed(error)
                    });
                break;
            }
        }
        report.in_flight = self.in_flight();
        Ok(report)
    }
    /// Once any bytes of a cancelled message entered TCP, abort the connection
    /// and explicitly fail other in-flight queries; never splice framed bytes.
    pub fn cancel(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        id: QueryId,
    ) -> Result<PipelineCancel, Failure> {
        self.validate(resolver, network, service)?;
        let slot = resolver.slot(id)?;
        let outcome = if self.flights[slot].is_none() {
            PipelineCancel::BeforeWrite
        } else if self.writing == Some(id) && self.sent == 0 {
            self.clear_write();
            self.flights[slot] = None;
            resolver.pending[slot]
                .as_mut()
                .expect("cancelled flight")
                .transport = Transport::Done;
            PipelineCancel::BeforeWrite
        } else {
            let target_failed = usize::from(
                resolver.pending[slot]
                    .expect("cancelled flight")
                    .result
                    .is_none(),
            );
            let failed = self.retire(resolver, network, service, Failure::TransportClosed)?;
            PipelineCancel::ConnectionAborted {
                other_failed: failed - target_failed,
            }
        };
        resolver.cancel(network, id)?;
        Ok(outcome)
    }
    pub fn close(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
    ) -> Result<Retirement, Failure> {
        self.validate_owner(resolver)?;
        let result = service
            .remove_channel(network, self.socket)
            .map_err(Failure::Transport)?;
        for p in resolver.pending.iter_mut().flatten() {
            if p.transport != Transport::Udp {
                if p.result.is_none() {
                    p.result = Some(Err(Failure::TransportClosed));
                }
                p.transport = Transport::Done;
            }
        }
        self.flights.fill(None);
        self.clear_write();
        self.clear_read();
        self.closed = true;
        self.connected = false;
        resolver.tcp_attached = false;
        Ok(match result {
            tcp::Retirement::Closed => Retirement::Closed,
            tcp::Retirement::AlreadyRemoved => Retirement::AlreadyRemoved,
        })
    }
}

#[cfg(test)]
mod tests;
