//! Runtime-local bounded byte streams. Endpoint identity is never a service ID.
use super::{Call, DeviceIo, Errno, IoResult, Pid, Runtime, SysResult};
use crate::memory::{Access, Backend};
use core::sync::atomic::{AtomicU64, Ordering};
static IDS: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    External,
    Network,
    NetworkEcho,
    NetworkStream,
    NetworkListener,
    PipeRead,
    PipeWrite,
    SocketA,
    SocketB,
}
impl Kind {
    pub(super) fn is_stream(self) -> bool {
        !core::matches!(
            self,
            Self::External
                | Self::Network
                | Self::NetworkEcho
                | Self::NetworkStream
                | Self::NetworkListener
        )
    }
}
#[derive(Clone, Copy)]
pub(super) struct Stream {
    id: u64,
    data: [[u8; 512]; 2],
    head: [usize; 2],
    len: [usize; 2],
}
impl<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>
    Runtime<B, F, V, M, C>
{
    pub(super) fn diagnostic_streams(&self) -> (u64, u64) {
        (
            self.streams.iter().flatten().count() as u64,
            self.streams
                .iter()
                .flatten()
                .map(|s| (s.len[0] + s.len[1]) as u64)
                .sum(),
        )
    }
    pub(super) fn collect_streams(&mut self) {
        for i in 0..self.streams.len() {
            let Some(stream) = self.streams[i] else {
                continue;
            };
            if !self
                .processes
                .iter()
                .flatten()
                .flat_map(|p| p.handles.iter().flatten())
                .any(|h| h.kind.is_stream() && h.object == stream.id)
            {
                self.streams[i] = None;
            }
        }
    }
    pub fn pipe(&mut self, pid: Pid, duplex: bool) -> Result<[u64; 2], Errno> {
        self.collect_streams();
        let p = self.process(pid).map_err(super::program::as_errno)?;
        if p.handles.iter().filter(|h| h.is_none()).count() < 2 {
            return Err(Errno::TooManyFiles);
        }
        let at = self
            .streams
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Again)?;
        let id = IDS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < i64::MAX as u64).then_some(n + 1)
            })
            .map_err(|_| Errno::Again)?;
        let first = self
            .grant(pid, id, true, duplex)
            .map_err(super::program::as_errno)?;
        let second = match self.grant(pid, id, duplex, true) {
            Ok(h) => h,
            Err(e) => {
                self.close_stream_handle(pid, first);
                return Err(super::program::as_errno(e));
            }
        };
        for h in self.processes[p.task.slot()]
            .as_mut()
            .expect("process")
            .handles
            .iter_mut()
            .flatten()
        {
            if h.token == first {
                h.kind = if duplex {
                    Kind::SocketA
                } else {
                    Kind::PipeRead
                };
            }
            if h.token == second {
                h.kind = if duplex {
                    Kind::SocketB
                } else {
                    Kind::PipeWrite
                };
            }
        }
        self.streams[at] = Some(Stream {
            id,
            data: [[0; 512]; 2],
            head: [0; 2],
            len: [0; 2],
        });
        Ok([first, second])
    }
    fn close_stream_handle(&mut self, pid: Pid, token: u64) {
        let p = self.process(pid).expect("process");
        for slot in &mut self.processes[p.task.slot()]
            .as_mut()
            .expect("process")
            .handles
        {
            if slot.is_some_and(|h| h.token == token) {
                *slot = None;
            }
        }
    }
    pub(super) fn stream_transfer(
        &mut self,
        handle: super::syscall::Handle,
        input: bool,
        buffer: &mut [u8],
    ) -> IoResult {
        let fail = |error| IoResult::Failed {
            completed: 0,
            error,
        };
        let Some(index) = self
            .streams
            .iter()
            .position(|s| s.is_some_and(|s| s.id == handle.object))
        else {
            return fail(Errno::BadHandle);
        };
        let channel = match handle.kind {
            Kind::SocketA => usize::from(input),
            Kind::SocketB => usize::from(!input),
            _ => 0,
        };
        let peer = self
            .processes
            .iter()
            .flatten()
            .flat_map(|p| p.handles.iter().flatten())
            .any(|h| {
                h.object == handle.object
                    && match handle.kind {
                        Kind::PipeRead => h.kind == Kind::PipeWrite,
                        Kind::PipeWrite => h.kind == Kind::PipeRead,
                        Kind::SocketA => h.kind == Kind::SocketB,
                        Kind::SocketB => h.kind == Kind::SocketA,
                        Kind::External
                        | Kind::Network
                        | Kind::NetworkEcho
                        | Kind::NetworkStream
                        | Kind::NetworkListener => false,
                    }
            });
        let stream = self.streams[index].as_mut().expect("stream");
        if input {
            if stream.len[channel] == 0 {
                return if peer {
                    fail(Errno::Again)
                } else {
                    IoResult::Complete(0)
                };
            }
            let n = buffer.len().min(stream.len[channel]);
            for (i, b) in buffer[..n].iter_mut().enumerate() {
                *b = stream.data[channel][(stream.head[channel] + i) % 512];
            }
            stream.head[channel] = (stream.head[channel] + n) % 512;
            stream.len[channel] -= n;
            IoResult::Complete(n)
        } else {
            if !peer {
                return fail(Errno::BrokenPipe);
            }
            if buffer.len() > 512 - stream.len[channel] {
                return fail(Errno::Again);
            }
            for (i, b) in buffer.iter().copied().enumerate() {
                stream.data[channel][(stream.head[channel] + stream.len[channel] + i) % 512] = b;
            }
            stream.len[channel] += buffer.len();
            IoResult::Complete(buffer.len())
        }
    }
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
    call: Call,
    _io: &mut impl DeviceIo,
) -> SysResult {
    let [address, flags, reserved] = call.args;
    if flags != 0 || reserved != 0 {
        return SysResult::Error(Errno::Invalid);
    }
    let result = (|| {
        let p = r.process(pid).map_err(super::program::as_errno)?;
        r.memory
            .check_access(p.space, address, 16, Access::Write)
            .map_err(|_| Errno::Fault)?;
        let first = address & !4095;
        let last = (address + 15) & !4095;
        r.memory
            .pin_access(p.space, first, Access::Write)
            .map_err(|_| Errno::Fault)?;
        if last != first && r.memory.pin_access(p.space, last, Access::Write).is_err() {
            r.memory.unpin(p.space, first).expect("pin");
            return Err(Errno::Fault);
        }
        let creation = r.pipe(pid, call.number == 39);
        let result = match creation {
            Ok(pair) => {
                let mut bytes = [0; 16];
                bytes[..8].copy_from_slice(&pair[0].to_le_bytes());
                bytes[8..].copy_from_slice(&pair[1].to_le_bytes());
                match r.memory.write(p.space, address, &bytes) {
                    Ok(_) => Ok(0),
                    Err(_) => {
                        r.close_stream_handle(pid, pair[0]);
                        r.close_stream_handle(pid, pair[1]);
                        r.collect_streams();
                        Err(Errno::Fault)
                    }
                }
            }
            Err(e) => Err(e),
        };
        r.memory.unpin(p.space, first).expect("pin");
        if first != last {
            r.memory.unpin(p.space, last).expect("pin");
        }
        result
    })();
    match result {
        Ok(n) => SysResult::Return(n),
        Err(e) => SysResult::Error(e),
    }
}
