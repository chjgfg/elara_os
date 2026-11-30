use super::wire;
use super::*;
use core::matches;
mod deferred_errors;
mod filters;
mod fragments;
mod icmp_errors;
mod lifecycle;
mod packets;
mod protocols;
mod sent_history;
fn network() -> Network {
    Network::new().expect("network namespace")
}
fn credit() -> Budget {
    Budget::new(1_000_000, 1_000_000, 1000)
}
fn config(n: u8) -> InterfaceConfig {
    InterfaceConfig::ethernet(mac(n), ip(n), 24, MTU).unwrap()
}
fn mac(n: u8) -> Mac {
    Mac([2, 0, 0, 0, 0, n])
}
fn ip(n: u8) -> Ipv4 {
    Ipv4([10, 0, 0, n])
}
fn endpoint(n: u8, port: u16) -> Endpoint {
    Endpoint {
        address: ip(n),
        port,
    }
}
fn udp_frame(source: Ipv4, destination: Ipv4, source_port: u16, port: u16, data: &[u8]) -> Frame {
    let udp = wire::udp_packet(source, destination, source_port, port, data);
    wire::ipv4(source, destination, 17, udp.as_bytes())
}
fn fix_ip(frame: &mut Frame) {
    frame.bytes[10..12].fill(0);
    let sum = wire::checksum(&frame.bytes[..20]);
    frame.bytes[10..12].copy_from_slice(&sum.to_be_bytes());
}
fn deliver(
    from: &mut Network,
    from_if: InterfaceId,
    to: &mut Network,
    to_if: InterfaceId,
    now: u64,
) -> usize {
    let mut count = 0;
    let mut a = credit();
    let mut b = credit();
    loop {
        match from.take_transmit(from_if, &mut a) {
            Ok(frame) => {
                to.ingest(to_if, frame.as_bytes(), now, &mut b).unwrap();
                count += 1;
            }
            Err(Error::WouldBlock) => return count,
            Err(error) => panic!("unexpected transmit error: {error:?}"),
        }
    }
}
fn loop_deliver(network: &mut Network, interface: InterfaceId, now: u64) -> usize {
    let mut count = 0;
    let mut budget = credit();
    loop {
        match network.take_transmit(interface, &mut budget) {
            Ok(frame) => {
                network
                    .ingest(interface, frame.as_bytes(), now, &mut budget)
                    .unwrap();
                count += 1;
            }
            Err(Error::WouldBlock) => return count,
            Err(error) => panic!("unexpected transmit error: {error:?}"),
        }
    }
}
