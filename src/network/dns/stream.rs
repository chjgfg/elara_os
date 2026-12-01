//! Optional automatic UDP-TC fallback on the caller's existing TCP service.
//! One bounded exchange at a time; no host resolver, extra stack or Runtime.
use super::{
    wire, Answer, Failure, PollReport, QueryId, Resolver, Retirement, Transport, MESSAGE_BYTES,
};
use crate::network::{tcp, Network, QUEUE_DEPTH};
use core::matches;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortCredit {
    Ready(u16),
    Backpressured,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpPhase {
    Idle,
    WaitingPort,
    Connecting,
    Writing,
    Reading,
    Completed(QueryId),
    Cancelled(QueryId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpReport {
    pub phase: TcpPhase,
    pub accepted_bytes: usize,
    pub received_bytes: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CombinedReport {
    pub udp: PollReport,
    pub transport: tcp::PollReport,
    pub stream: TcpReport,
}
struct Step {
    now: u64,
    limit: usize,
    port: PortCredit,
}
pub struct TcpChannel<'b> {
    resolver: u64,
    epoch: u64,
    socket: tcp::Id,
    active: Option<QueryId>,
    query: [u8; MESSAGE_BYTES + 2],
    query_len: usize,
    sent: usize,
    prefix: [u8; 2],
    prefix_len: usize,
    expected: usize,
    received: usize,
    response: &'b mut [u8],
    closed: bool,
}
impl Resolver {
    pub fn attach_tcp<'a, 'b>(
        &mut self,
        network: &Network,
        service: &mut tcp::Service<'a>,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
        response: &'b mut [u8],
    ) -> Result<TcpChannel<'b>, Failure> {
        if self.closed || self.tcp_attached || !(12..=65_535).contains(&response.len()) {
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
        self.tcp_attached = true;
        self.tcp_epoch = epoch;
        Ok(TcpChannel {
            resolver: self.instance,
            epoch,
            socket,
            active: None,
            query: [0; MESSAGE_BYTES + 2],
            query_len: 0,
            sent: 0,
            prefix: [0; 2],
            prefix_len: 0,
            expected: 0,
            received: 0,
            response,
            closed: false,
        })
    }
    pub(super) fn request_tcp(&mut self) {
        for p in self.pending.iter_mut().flatten() {
            if p.transport == Transport::Udp && p.result == Some(Err(Failure::TcpRequired)) {
                p.transport = Transport::WaitingTcp;
                p.result = None;
            }
        }
    }
    /// One TCP service poll and at most min(work_limit, QUEUE_DEPTH) stream
    /// operations. The original query deadline also includes waiting for a port.
    pub fn poll_with_tcp(
        &mut self,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        channel: &mut TcpChannel<'_>,
        now: u64,
        work_limit: usize,
        port: PortCredit,
    ) -> Result<CombinedReport, Failure> {
        channel.validate(self, network, service)?;
        self.validate(network, now)?;
        self.request_tcp();
        let limit = work_limit.min(QUEUE_DEPTH);
        let udp = self.poll(network, now, limit)?;
        self.request_tcp();
        let transport = service
            .poll(network, now, limit)
            .map_err(Failure::Transport)?;
        let stream = channel.advance(self, network, service, Step { now, limit, port })?;
        Ok(CombinedReport {
            udp,
            transport,
            stream,
        })
    }
}
impl TcpChannel<'_> {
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
    fn clear(&mut self) {
        self.query[..self.query_len].fill(0);
        self.response[..self.received].fill(0);
        self.prefix.fill(0);
        self.query_len = 0;
        self.sent = 0;
        self.prefix_len = 0;
        self.expected = 0;
        self.received = 0;
        self.active = None;
    }
    fn release(
        &mut self,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
    ) -> Result<(), Failure> {
        // A complete DNS message is an application result, not confirmation of
        // a TCP close. Explicit local abort preserves buffers for the next port.
        service
            .retire(network, self.socket, tcp::Remove::AbortUnconfirmed)
            .map_err(Failure::Transport)?;
        self.clear();
        Ok(())
    }
    fn finish(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        id: QueryId,
        result: Result<Answer, Failure>,
        now: u64,
    ) -> Result<(), Failure> {
        let slot = resolver.slot(id)?;
        let p = resolver.pending[slot].expect("live exchange");
        self.release(network, service)?;
        if let Ok(answer) = result {
            resolver.cache(p.name, p.kind, answer, now);
        }
        resolver.pending[slot]
            .as_mut()
            .expect("live exchange")
            .result = Some(result);
        resolver.pending[slot]
            .as_mut()
            .expect("live exchange")
            .transport = Transport::Done;
        Ok(())
    }
    fn advance(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        step: Step,
    ) -> Result<TcpReport, Failure> {
        let Step { now, limit, port } = step;
        let mut report = TcpReport {
            phase: TcpPhase::Idle,
            accepted_bytes: 0,
            received_bytes: 0,
        };
        if let Some(id) = self.active {
            let slot = match resolver.slot(id) {
                Ok(slot) => slot,
                Err(Failure::StaleQuery) => {
                    self.release(network, service)?;
                    report.phase = TcpPhase::Cancelled(id);
                    return Ok(report);
                }
                Err(error) => return Err(error),
            };
            let p = resolver.pending[slot].expect("active query");
            if p.result.is_some() {
                self.release(network, service)?;
                resolver.pending[slot]
                    .as_mut()
                    .expect("live query")
                    .transport = Transport::Done;
                report.phase = TcpPhase::Completed(id);
                return Ok(report);
            }
        } else {
            let Some(slot) = resolver.pending.iter().position(|p| {
                p.is_some_and(|p| p.transport == Transport::WaitingTcp && p.result.is_none())
            }) else {
                return Ok(report);
            };
            if limit == 0 {
                report.phase = TcpPhase::WaitingPort;
                return Ok(report);
            }
            let PortCredit::Ready(port) = port else {
                report.phase = TcpPhase::WaitingPort;
                return Ok(report);
            };
            if port < 1024 {
                return Err(Failure::InvalidConfig);
            }
            let p = resolver.pending[slot].expect("waiting query");
            let socket = service
                .reconnect(network, self.socket, port, resolver.config.server)
                .map_err(Failure::Transport)?;
            self.socket = socket;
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
            self.active = Some(id);
            resolver.pending[slot]
                .as_mut()
                .expect("waiting query")
                .transport = Transport::Tcp(socket);
        }
        let id = self.active.expect("active exchange");
        let state = service
            .state(network, self.socket)
            .map_err(Failure::Transport)?;
        if state == tcp::State::Closed {
            self.finish(
                resolver,
                network,
                service,
                id,
                Err(Failure::Transport(tcp::Failure::ConnectionClosed)),
                now,
            )?;
            report.phase = TcpPhase::Completed(id);
            return Ok(report);
        }
        if !matches!(state, tcp::State::Established | tcp::State::CloseWait) {
            report.phase = TcpPhase::Connecting;
            return Ok(report);
        }
        match self.io(service, network, resolver, now, limit, &mut report) {
            Ok(Some(answer)) => {
                self.finish(resolver, network, service, id, Ok(answer), now)?;
                report.phase = TcpPhase::Completed(id);
            }
            Ok(None) => {}
            Err(error) => {
                self.finish(resolver, network, service, id, Err(error), now)?;
                report.phase = TcpPhase::Completed(id);
            }
        }
        Ok(report)
    }
    fn io(
        &mut self,
        service: &mut tcp::Service<'_>,
        network: &Network,
        resolver: &Resolver,
        now: u64,
        limit: usize,
        report: &mut TcpReport,
    ) -> Result<Option<Answer>, Failure> {
        let p = resolver.pending[resolver.slot(self.active.expect("active exchange"))?]
            .expect("active query");
        for _ in 0..limit {
            if self.sent < self.query_len {
                report.phase = TcpPhase::Writing;
                match service.send(network, self.socket, &self.query[self.sent..self.query_len]) {
                    Ok(count) => {
                        self.sent += count;
                        report.accepted_bytes += count;
                    }
                    Err(tcp::Failure::WouldBlock) => return Ok(None),
                    Err(error) => return Err(Failure::Transport(error)),
                }
                continue;
            }
            report.phase = TcpPhase::Reading;
            let bytes = if self.prefix_len < 2 {
                &mut self.prefix[self.prefix_len..]
            } else {
                &mut self.response[self.received..self.expected]
            };
            match service
                .receive(network, self.socket, bytes)
                .map_err(Failure::Transport)?
            {
                tcp::Read::WouldBlock => return Ok(None),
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
            if self.prefix_len == 2 && self.received == self.expected {
                let (resolution, ttl) =
                    wire::tcp_response(&self.response[..self.expected], p.nonce, p.name, p.kind)?;
                let valid_until_ms = now
                    .checked_add(u64::from(ttl.min(resolver.config.max_ttl_seconds)) * 1000)
                    .ok_or(Failure::TimeOverflow)?;
                return Ok(Some(Answer {
                    resolution,
                    valid_until_ms,
                }));
            }
        }
        Ok(None)
    }
    /// Cancel atomically with respect to the serialized core: TCP copies must
    /// retire before the DNS QueryId can be released or reused.
    pub fn cancel(
        &mut self,
        resolver: &mut Resolver,
        network: &mut Network,
        service: &mut tcp::Service<'_>,
        id: QueryId,
    ) -> Result<(), Failure> {
        self.validate(resolver, network, service)?;
        let slot = resolver.slot(id)?;
        if self.active == Some(id) {
            self.release(network, service)?;
            resolver.pending[slot]
                .as_mut()
                .expect("live query")
                .transport = Transport::Done;
        }
        resolver.cancel(network, id)
    }
    /// Explicitly remove this channel before Resolver::close, retiring copies.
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
        self.clear();
        resolver.tcp_attached = false;
        self.closed = true;
        Ok(match result {
            tcp::Retirement::Closed => Retirement::Closed,
            tcp::Retirement::AlreadyRemoved => Retirement::AlreadyRemoved,
        })
    }
}
