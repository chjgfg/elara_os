//! External byte-vector entry. Only compiler-owned in-process frames are used.
use super::{decode, emit};
use elara_network::network::*;
use std::matches;

pub fn run(arp: &str, fragments: &[String]) -> Result<(), Error> {
    let mut n = Network::new()?;
    let i = n.add_interface(InterfaceConfig::ethernet(
        Mac([2, 0, 0, 0, 0, 2]),
        Ipv4([10, 0, 0, 2]),
        24,
        68,
    )?)?;
    let s = n.bind_udp(i, 2200)?;
    let mut budget = Budget::new(65536, 65536, 256);
    for (index, bytes) in fragments.iter().enumerate() {
        let bytes = decode(bytes)?;
        let received = n.ingest(i, bytes.as_bytes(), 0, &mut budget)?;
        if index + 1 == fragments.len() {
            assert_eq!(received, Receive::Udp);
        } else {
            assert!(matches!(received, Receive::FragmentBuffered(_)));
            assert_eq!(
                n.receive_udp(s, &mut [0; UDP_BYTES]),
                Err(Error::WouldBlock)
            );
        }
    }
    let mut data = [0; UDP_BYTES];
    let info = n.receive_udp(s, &mut data)?;
    emit("FRAGMENT_RECEIVED_HEX", &data[..info.bytes]);
    assert!(matches!(
        n.send_udp_fragmented(s, info.source, &data[..info.bytes], 0)?,
        SendOutcome::Resolving { .. }
    ));
    emit(
        "FRAGMENT_ARP_HEX",
        n.take_transmit(i, &mut budget)?.as_bytes(),
    );
    assert_eq!(
        n.ingest(i, decode(arp)?.as_bytes(), 0, &mut budget)?,
        Receive::NeighborLearned
    );
    assert_eq!(
        n.send_udp_fragmented(s, info.source, &data[..info.bytes], 0)?,
        SendOutcome::Queued {
            bytes: info.bytes + 28
        }
    );
    let mut count = 0;
    loop {
        match n.take_transmit(i, &mut budget) {
            Ok(frame) => {
                emit("FRAGMENT_OUT_HEX", frame.as_bytes());
                count += 1;
            }
            Err(Error::WouldBlock) => break,
            Err(e) => return Err(e),
        }
    }
    assert_eq!(n.reassembly_stats().completed, 1);
    println!(
        "NETWORK_FRAGMENT_WIRE_OK received_bytes={} inbound_frames={} outbound_frames={}",
        info.bytes,
        fragments.len(),
        count
    );
    Ok(())
}
