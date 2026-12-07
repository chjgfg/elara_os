use super::*;

#[test]
fn outbound_ticket_exhaustion_never_wraps_or_consumes_ipv4_identifiers() {
    let packets = AtomicU64::new(u64::MAX - 1);
    let ipv4 = AtomicU64::new(0);
    assert_eq!(outbound_id(&packets), Ok(u64::MAX - 1));
    for _ in 0..2 {
        assert_eq!(
            outbound_id(&packets),
            Err(Error::IdentityExhausted),
            "outbound packet tickets must never wrap on exhaustion"
        );
    }
    assert_eq!(identifier(&ipv4), Ok(0));
    assert_eq!(identifier(&ipv4), Ok(1));
    assert_eq!(packets.load(Ordering::Relaxed), u64::MAX);
}
