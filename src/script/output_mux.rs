//! Bounded, cancellable delivery of both pipeline output channels to one caller.
use super::control::Worker;
use super::pipe::Stats;
use std::io::{self, Write};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Clone, Copy)]
pub(super) enum Channel {
    Stdout,
    Stderr,
}
pub(super) struct Event {
    pub channel: Channel,
    pub bytes: Vec<u8>,
}
struct State {
    stats: Stats,
    queued: usize,
}
#[derive(Clone)]
pub(super) struct Probe(Arc<(Mutex<State>, Condvar)>);
pub(super) struct Sender {
    sender: SyncSender<Event>,
    probe: Probe,
}
pub(super) struct Consumer {
    receiver: Receiver<Event>,
    probe: Probe,
}
pub(super) struct Writer {
    sender: SyncSender<Event>,
    probe: Probe,
    channel: Channel,
    worker: Worker,
}
pub(super) fn bounded() -> (Sender, Consumer, Probe) {
    let (sender, receiver) = mpsc::sync_channel(8);
    let probe = Probe(Arc::new((
        Mutex::new(State {
            queued: 0,
            stats: Stats {
                enqueued: 0,
                read: 0,
                peak_queued_bytes: 0,
                blocked_writes: 0,
            },
        }),
        Condvar::new(),
    )));
    (
        Sender {
            sender,
            probe: probe.clone(),
        },
        Consumer {
            receiver,
            probe: probe.clone(),
        },
        probe,
    )
}
impl Probe {
    pub(super) fn stats(&self) -> io::Result<Stats> {
        Ok(self
            .0
             .0
            .lock()
            .map_err(|_| io::Error::other("output queue poisoned"))?
            .stats)
    }
}
impl Sender {
    pub(super) fn writer(&self, channel: Channel, worker: Worker) -> Writer {
        Writer {
            sender: self.sender.clone(),
            probe: self.probe.clone(),
            channel,
            worker,
        }
    }
}
impl Consumer {
    pub(super) fn receive(&self, worker: &Worker) -> io::Result<Option<Event>> {
        loop {
            worker.checkpoint()?;
            let mut state = self
                .probe
                .0
                 .0
                .lock()
                .map_err(|_| io::Error::other("output queue poisoned"))?;
            match self.receiver.try_recv() {
                Ok(event) => {
                    state.queued -= event.bytes.len();
                    state.stats.read += event.bytes.len() as u64;
                    self.probe.0 .1.notify_all();
                    return Ok(Some(event));
                }
                Err(TryRecvError::Empty) => {
                    drop(
                        self.probe
                            .0
                             .1
                            .wait_timeout(state, Duration::from_millis(20))
                            .map_err(|_| io::Error::other("output queue poisoned"))?,
                    );
                }
                Err(TryRecvError::Disconnected) => return Ok(None),
            }
        }
    }
}
impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let count = bytes.len().min(4096);
        let mut event = Event {
            channel: self.channel,
            bytes: bytes[..count].to_vec(),
        };
        loop {
            self.worker.checkpoint()?;
            // Accounting and publishing share this lock with the consumer.
            let mut state = self
                .probe
                .0
                 .0
                .lock()
                .map_err(|_| io::Error::other("output queue poisoned"))?;
            match self.sender.try_send(event) {
                Ok(()) => {
                    state.queued += count;
                    state.stats.enqueued += count as u64;
                    state.stats.peak_queued_bytes = state.stats.peak_queued_bytes.max(state.queued);
                    self.probe.0 .1.notify_all();
                    return Ok(count);
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "output consumer closed",
                    ))
                }
                Err(TrySendError::Full(pending)) => {
                    event = pending;
                    state.stats.blocked_writes = state.stats.blocked_writes.saturating_add(1);
                    drop(
                        self.probe
                            .0
                             .1
                            .wait_timeout(state, Duration::from_millis(20))
                            .map_err(|_| io::Error::other("output queue poisoned"))?,
                    );
                }
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.worker.checkpoint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::control::Control;
    use std::time::Instant;
    use std::{assert, assert_eq, matches};

    #[test]
    fn stderr_is_delivered_before_the_producer_finishes() {
        let control = Control::new();
        let worker = control.worker().unwrap();
        let (sender, consumer, probe) = bounded();
        let mut writer = sender.writer(Channel::Stderr, worker.clone());
        drop(sender);
        std::thread::scope(|scope| {
            let (ack, received) = mpsc::channel();
            let handle = scope.spawn(move || {
                writer.write_all(b"early diagnostic").unwrap();
                received.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            let event = consumer.receive(&worker).unwrap().unwrap();
            assert!(matches!(event.channel, Channel::Stderr));
            assert_eq!(event.bytes, b"early diagnostic");
            ack.send(()).unwrap();
            handle.join().unwrap();
            assert!(consumer.receive(&worker).unwrap().is_none());
        });
        assert_eq!(probe.stats().unwrap().read, 16);
    }

    #[test]
    fn full_queue_is_bounded_and_cancellation_releases_its_writer() {
        let control = Control::new();
        let worker = control.worker().unwrap();
        let (sender, consumer, probe) = bounded();
        let mut writer = sender.writer(Channel::Stdout, worker.clone());
        drop(sender);
        for _ in 0..8 {
            writer.write_all(&[0; 4096]).unwrap();
        }
        std::thread::scope(|scope| {
            let (done, result) = mpsc::channel();
            let handle = scope.spawn(move || {
                done.send(writer.write_all(b"blocked")).unwrap();
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while probe.stats().unwrap().blocked_writes == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            let stats = probe.stats().unwrap();
            control.cancel().unwrap();
            let completion = result.recv_timeout(Duration::from_secs(2));
            drop(consumer);
            handle.join().unwrap();
            assert!(stats.blocked_writes > 0);
            assert_eq!(stats.enqueued, 32768);
            assert_eq!(stats.peak_queued_bytes, 32768);
            assert_eq!(
                completion.unwrap().unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
        });
    }
}
