//! Byte vectors are provided by the independent Python verifier.
use super::{decode, emit};
use elara_network::network::*;
use std::matches;
pub fn run(args: &[String]) -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::ethernet(
        Mac([2, 0, 0, 0, 0, 2]),
        Ipv4([10, 0, 0, 2]),
        24,
        68,
    )?)?;
    let mut budget = Budget::new(65536, 65536, 256);
    let arp = decode(&args[0])?;
    assert_eq!(
        n.ingest(i, arp.as_bytes(), 0, &mut budget)?,
        Receive::ReplyQueued
    );
    n.take_transmit(i, &mut budget)?;
    let closed = decode(&args[1])?;
    assert_eq!(
        n.ingest(i, closed.as_bytes(), 0, &mut budget)?,
        Receive::ErrorReply {
            reason: Ignore::UnboundPort,
            reply: ErrorReply::Queued { bytes: 56 }
        }
    );
    emit("ICMP_PORT_HEX", n.take_transmit(i, &mut budget)?.as_bytes());
    assert_eq!(
        n.ingest(i, decode(&args[2])?.as_bytes(), 1, &mut budget)?,
        Receive::IcmpError
    );
    let notification = n.receive_icmp_error(i)?;
    assert_eq!(
        notification.kind,
        IcmpErrorKind::DestinationUnreachable {
            code: 4,
            next_hop_mtu: 1280
        }
    );
    emit("ICMP_UNVERIFIED_QUOTE_HEX", notification.quote.as_bytes());
    assert_eq!(n.config(i)?.mtu(), 68);
    assert!(matches!(
        n.ingest(i, decode(&args[3])?.as_bytes(), 1, &mut budget)?,
        Receive::FragmentBuffered(_)
    ));
    assert_eq!(
        n.ingest(i, arp.as_bytes(), 100, &mut budget)?,
        Receive::ReplyQueued
    );
    n.take_transmit(i, &mut budget)?;
    let report = n.expire_fragments(REASSEMBLY_MS + 1)?;
    assert_eq!(
        report.entries[0],
        FragmentExpiry::Removed {
            interface: i,
            reply: ErrorReply::Queued { bytes: 56 }
        }
    );
    emit(
        "ICMP_TIMEOUT_HEX",
        n.take_transmit(i, &mut budget)?.as_bytes(),
    );
    println!(
        "NETWORK_ICMP_WIRE_OK notifications=1 generated=2 mtu_unchanged=68 backend=in_process"
    );
    Ok(())
}
