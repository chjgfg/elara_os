use super::{Error, Frame, Lease, Network, Queue, QUEUE_DEPTH};
use smoltcp::{
    phy::{self, DeviceCapabilities, Medium},
    time::Instant,
};
pub(super) struct Device<'a> {
    network: Option<&'a mut Network>,
    lease: Option<Lease>,
    out: &'a mut Queue<Frame, QUEUE_DEPTH>,
    mtu: usize,
    left: usize,
    pub received: usize,
    pub generated: usize,
    pub close_ack: Option<super::quiescence::CloseAck>,
}
impl<'a> Device<'a> {
    pub fn empty(out: &'a mut Queue<Frame, QUEUE_DEPTH>, mtu: usize) -> Self {
        Self {
            network: None,
            lease: None,
            out,
            mtu,
            left: 0,
            received: 0,
            generated: 0,
            close_ack: None,
        }
    }
    pub fn new(
        network: &'a mut Network,
        lease: Lease,
        out: &'a mut Queue<Frame, QUEUE_DEPTH>,
        limit: usize,
    ) -> Self {
        let mtu = network
            .tcp_config(lease)
            .expect("validated transport")
            .mtu();
        Self {
            network: Some(network),
            lease: Some(lease),
            out,
            mtu,
            left: limit,
            received: 0,
            generated: 0,
            close_ack: None,
        }
    }
}
pub(super) struct Rx(Frame);
pub(super) struct Tx<'a> {
    out: &'a mut Queue<Frame, QUEUE_DEPTH>,
    left: &'a mut usize,
    generated: &'a mut usize,
    mtu: usize,
}
impl phy::Device for Device<'_> {
    type RxToken<'a>
        = Rx
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.left == 0 || self.received >= QUEUE_DEPTH || self.out.full() {
            return None;
        }
        let frame = match self.network.as_mut()?.tcp_take(self.lease?) {
            Ok(frame) => frame,
            Err(Error::WouldBlock) => return None,
            Err(_) => unreachable!("validated serialized transport"),
        };
        self.received += 1;
        self.close_ack = super::quiescence::close_ack(frame.as_bytes());
        Some((
            Rx(frame),
            Tx {
                out: self.out,
                left: &mut self.left,
                generated: &mut self.generated,
                mtu: self.mtu,
            },
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        if self.left == 0 || self.out.full() {
            return None;
        }
        Some(Tx {
            out: self.out,
            left: &mut self.left,
            generated: &mut self.generated,
            mtu: self.mtu,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c.max_burst_size = Some(QUEUE_DEPTH);
        c
    }
}
impl phy::RxToken for Rx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.0.as_bytes())
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        assert!(len <= self.mtu, "protocol violated advertised MTU");
        let mut frame = Frame::empty();
        frame.len = len;
        let value = f(&mut frame.bytes[..len]);
        assert!(self.out.push(frame).is_ok(), "reserved output slot");
        *self.left -= 1;
        *self.generated += 1;
        value
    }
}
